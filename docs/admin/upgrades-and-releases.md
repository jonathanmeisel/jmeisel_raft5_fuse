# Upgrades and releases

raft5fs has three things to ship, on separate paths:

| What | Built by | Shipped by |
|---|---|---|
| Server binaries (`raft5fs-server`, `raft5-server`, `raft`) | `deploy/build.sh`, on your machine | `deploy/install.sh`, node by node |
| The `raft5fs` client | the `release` workflow, on a `v*` tag | a GitHub release; users run `get-raft5fs.sh` |
| The web app | the `release` workflow, on a `v*` tag | GitHub Pages |

## The order of an upgrade

Servers and clients agree on a **protocol version** (currently 14). A
client that needs a newer protocol than the servers speak refuses the
feature: "the servers are too old for ...". The web app refuses older
servers outright. So:

1. Deploy the new servers.
2. Then release the client and the web app.

Older clients usually keep working against newer servers, but may lack
features. For example, clients from before protocol 8 show signed share
labels as `unreadable-<inode>`.

## Before shipping: the checks

Commit only after these pass (see [Development](../development.md#tests)):

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo clippy -p raft5fs-client -p raft5fs-web --target wasm32-unknown-unknown -- -D warnings
RUSTFLAGS='--cfg getrandom_backend="wasm_js" -C target-feature=+simd128' \
  cargo clippy -p raft5fs-embed-web --target wasm32-unknown-unknown -- -D warnings
cargo test --workspace --no-fail-fast
cd webapp && npm run wasm && npm run test:parity && npx playwright test
```

The `release` workflow runs the same on every push to `master` and every
pull request. A tag builds only once they pass.

## Deploy new server binaries

```sh
git -C ../../jmeisel_raft5 pull       # if raft5 changed
./build.sh
eval "$(./unlock)"
./install.sh --dry-run --all          # the binaries, and restarts of their services
./install.sh --all
```

- `install.sh` installs a binary whenever its bytes differ from the
  node's, whatever version it reports, and restarts only that service.
- It goes one node at a time, with a health check between, so the cluster
  stays up. A node that doesn't serve again within a minute stops the
  run.
- `raft5fs-server` uses the raft5 client library at the commit that
  `Cargo.lock` pins, but `build.sh` builds `raft5-server` from
  `RAFT5_REPO` as it is checked out. Keep that checkout at the pinned
  commit (`grep -A2 'name = "raft5-client"' ../Cargo.lock`), so the store
  and the filesystem servers come from the same raft5.
- A change to `deploy/templates/` or `cluster.conf` ships the same way.

## Release the client

The `raft5fs` client isn't built by `deploy/`. The `release` workflow
tests every push, and on a `v*` tag builds the client for Linux
(x86_64, with FUSE), macOS (Apple Silicon, WebDAV only) and Android
(aarch64, WebDAV only, no indexing), and attaches the binaries and
`SHA256SUMS` to the GitHub release named after the tag.

The tag must match `version` in the workspace `Cargo.toml`:

```sh
$EDITOR Cargo.toml                    # [workspace.package] version = "0.2.0"
git commit -am "release 0.2.0"
git tag v0.2.0
git push && git push origin v0.2.0
```

Users install or update with `get-raft5fs.sh` (see
[Getting started](../user-guide/getting-started.md#install-the-client)).

### Re-tag a version

To publish new commits under the same version (for example, a web app
fix), move the tag:

```sh
git tag -d v0.1.0 && git push origin --delete v0.1.0
git tag v0.1.0 && git push origin v0.1.0
```

## Release the web app

The same `v*` tag publishes the web app to GitHub Pages, once:

- the repository variable `PAGES` is `on`;
- `WEB_CONFIG` holds the clusters' config (`deploy/webapp-config.sh`);
- the `github-pages` environment allows the tag (only `v*` tags).

The workflow builds the app for the clusters in `WEB_CONFIG`, runs its
browser tests, and refuses to publish the example config. See
[Hosting the web app](web-app-hosting.md). Update the servers first if the
app needs a newer protocol.

## Change a search model

The models are pinned by SHA-256 in `search/data/models.json`, and every
client must use those very bytes. They are hosted as assets of a
`models-YYYY-MM-DD` GitHub release, never rebuilt as part of a build.

1. Convert the new model locally with `raft5fs-embed`'s `convert`
   example, and pin each file's URL, size and SHA-256 in `models.json`.
   A text model change also means training the query labeller again.
2. Run the **models** workflow by hand (Actions → models → Run workflow)
   with the release tag. With `upload` off, it proves that the pinned files
   come from their sources. With `upload` on, it attaches them to the
   release (made if need be), after checking them against the pins.
   The query labeller is trained, not converted; upload it by hand.
3. Update `embed/MODELS-NOTICE.txt` with the sources and licences.
4. Release the client and the web app. Native devices embed every file
   again at their next passes (a big photo volume takes hours).

## Search index format changes

The index is stored in the volumes. When a release changes its format:

- Update every native client and the web app together: older clients
  can't read a newer format.
- Nothing needs deleting. A native device's first pass after the update
  reads again what the change affects (sometimes every file), in the
  background.
- If a release notes that the old index can't be read at all, as each
  volume's owner: `raft5fs volume indexing <volume> off --delete-index`,
  update every client, then `raft5fs volume indexing <volume> on` and
  `raft5fs index --full`. Search is unavailable in between.

## Change the places table

`search/data/places.bin` names places offline. It is committed, and
clients check it against `geo::PLACES_SHA256`. To make it again, see
`search/data/README.md`.

## Change the store's format

A store made by an older raft5fs with a different store format is
refused, and there is no migration. Store format changes so far have
meant starting from an empty store.
