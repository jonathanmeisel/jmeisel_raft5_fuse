# Development

How to build, test and change raft5fs. The design is in
[Architecture](architecture/README.md); shipping changes is in
[Upgrades and releases](admin/upgrades-and-releases.md).

## Repositories

- **This repository** (`jmeisel_raft5_fuse`): the filesystem servers, the
  client, the web app, search, and the `deploy/` scripts.
- **`jmeisel_raft5`**: the raft5 key-value store (`raft5-server`, the
  `raft` admin shell, and the client library this repository uses, pinned
  in `Cargo.lock`). Its `TLS.txt` describes the store's certificate
  requirements.
- **A private cluster repo**: each cluster's settings and encrypted
  secrets (see [Cluster secrets](admin/secrets.md)).

## Building

Needs a current stable Rust (edition 2024), a C compiler (for aws-lc-rs,
the TLS crypto), and, for the mount, FUSE 3 headers (`fuse3` /
`libfuse3-dev`).

```sh
cargo build --release                         # every binary
cargo build --release -p raft5fs              # the client only
cargo build --release -p raft5fs-server       # the server only
```

The client's features:

| Feature | Default | Gives |
|---|---|---|
| `fuse` | yes | `raft5fs mount`. Needs FUSE to build. |
| `webdav` | yes | `raft5fs webdav`. |
| `index` | yes | Indexing, and search by meaning and photo content (the models, on candle). Without it, a device searches by words, places and dates, and doesn't index. |

Where there is no FUSE (a Mac without macFUSE, a container):

```sh
cargo build --release -p raft5fs --no-default-features --features webdav,index
```

The Android build has `webdav` only. The release workflow builds it with
`cargo-ndk`.

Servers for a `deploy/` cluster are built statically with
`deploy/build.sh` (musl), together with `raft5-server` from
`RAFT5_REPO`.

## A local filesystem

`web_dev` runs a new, empty filesystem on this machine: a store, servers
on plain HTTP, and a fake object store.

```sh
cargo run -p raft5fs-testkit --example web_dev
```

It writes `webapp/config/local/config.json` and
`webapp/config/local/invites.json`, with invitations for `alice` and
`bob`, whose users may also invite others and make public links. Enroll
with one in the web app, or on the command line with
`--insecure-plaintext`. It also issues new invitations for users who
enroll again, on its fourth port (`GET /reissue/<user>`).

For a setup with TLS and real processes, follow
[Manual setup](admin/manual-setup.md).

## Tests

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo clippy -p raft5fs-client -p raft5fs-web --target wasm32-unknown-unknown -- -D warnings
RUSTFLAGS='--cfg getrandom_backend="wasm_js" -C target-feature=+simd128' \
  cargo clippy -p raft5fs-embed-web --target wasm32-unknown-unknown -- -D warnings
cargo test --workspace --no-fail-fast
```

- The tests start real raft5 stores and filesystem servers (`testkit`),
  and FUSE mounts (`fuse/tests`), so the machine needs `/dev/fuse` and
  `fusermount3`.
- Some tests are ignored by default: benchmarks
  (`cargo test --release -p raft5fs-fuse --test throughput -- --ignored --nocapture`),
  tests that download the real models, and fixture writers.
- Commit only after these pass, and after the web app's tests when the
  browser side changed.

## The web app

Needs Rust with the `wasm32-unknown-unknown` target, the `wasm-bindgen`
CLI at the version `web/Cargo.toml` pins, and Node.

```sh
cd webapp
npm ci
npm run wasm                       # the client, into src/wasm
npm run model                      # the search models, into public/models
cargo run -p raft5fs-testkit --example web_dev   # in another terminal
npm run dev                        # http://localhost:5173
```

The dev server has no Content Security Policy; builds do. To try a build:

```sh
npx vite build --mode dev && npx vite preview --mode dev
cargo run -p raft5fs-testkit --example web_dev -- --origin http://localhost:4173
```

### Web app tests

```sh
cargo build -p raft5fs-testkit --example web_dev
cargo build -p raft5fs --no-default-features --features index
npm run wasm
npm run model
npm run test:parity                # the browser's models give native clients' vectors
npm run test:unit                  # the preview cache, with a fake worker
npx playwright test
MEMORY_TEST=1 npx playwright test -g memory   # what a search holds in memory (about 30 min)
```

- `test:parity` runs the app's models in Node and checks token ids and
  vectors (to cosine 0.999) against `tests/fixtures/text-vectors.json` and
  `tests/fixtures/clip-vectors.json`, which native clients wrote
  (`raft5fs-indexer`'s ignored tests `write_the_web_apps_parity_fixture`
  and `write_the_web_apps_clip_fixture`). Write them again after changing a
  model.
- `test:unit` checks that a folder with more pictures than the preview
  cache keeps (300) draws each preview once.
- The Playwright tests start their own `web_dev`, build the app for it,
  and drive it in headless Chromium: users enroll, upload and download (one
  file large enough for object storage), share with a safety code, trust
  and revoke, invite, edit text, use public links, search by words and by
  meaning (after running `raft5fs index` as a desktop would), and turn
  indexing off. They also check that the page raises no CSP violation and
  refuses to run in a frame. Stop any other `web_dev` first: they use the
  same ports.

## Search quality

`raft5fs-eval` measures search on a fixed public corpus (MIRACL passages,
XM3600 photos, generated path, place and GPS-track queries):

```sh
cargo run -p raft5fs-eval --release                     # one volume
cargo run -p raft5fs-eval --release -- --volumes 4
cargo run -p raft5fs-eval --release -- --compare        # one volume and four
cargo run -p raft5fs-eval --release -- --generation     # search compacted generations
cargo run -p raft5fs-eval --release -- recall           # recall of clustered search
cargo run -p raft5fs-eval --release -- parse            # query parsing, on data/parse.json
cargo run -p raft5fs-eval --release -- tune             # tune the ranking numbers
```

Examples in `eval/examples/` build the corpus, the query labeller's
training data, the labeller itself, the type vectors, and check language
detection and OCR quality. The ranking numbers that `tune` finds go in
`search/data/models.json` (`ranking`).

## Models and data

- `search/data/models.json` pins every model file by URL, size and
  SHA-256, and holds the ranking and search settings. Every client reads
  it.
- `embed/examples/convert.rs` converts models to the repository's GGUF and
  table formats; `embed/fetch-sources.sh` pins the sources. Licences are in
  `embed/MODELS-NOTICE.txt`.
- `search/src/vector.rs` lists every step of changing a model.
- `search/data/places.bin` is the offline places table; see
  `search/data/README.md` to rebuild it.

## Conventions

- **Protocol changes.** A change that needs servers and clients to agree
  bumps `PROTOCOL` in `proto/src/lib.rs` and adds a `since` constant.
  Clients check it before using the feature.
- **Store format.** `core/src/layout.rs` documents every key. A change that
  older servers can't read needs a format byte or a migration plan.
- **Code comments** use plain English (ASD-STE100 style): brief, active
  voice, the why rather than the what, and no history.
- **Documentation** lives in `docs/`. Update it with any change a user or
  an administrator would notice.
