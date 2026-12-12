# Architecture

## Design goals

- **Confidentiality against the servers.** Whoever runs the servers, or
  holds the store or the buckets, can't read file contents, file and
  folder names, share labels or search indexes. Clients make and hold
  every key.
- **Integrity of what is sealed.** A server can't forge or alter sealed
  data without the change being detected when it is read. It can still
  lose, withhold or roll back data; see the [threat model](threat-model.md).
- **Stateless, replaceable servers** over one replicated store, so any
  server can answer any request, and losing one node of three loses
  nothing.
- **One client library** for every front end: FUSE, WebDAV and the
  browser.

## Tiers

```
                    ┌────────────────────────────┐
 raft5fs mount ─┐   │ raft5fs-server (stateless) │      ┌───────────────────┐
 raft5fs webdav ├──▶│  logins, sessions, grants, │─────▶│ raft5 KV store    │
 web app (wasm) ┘   │  quotas, signed URLs, GC   │ mTLS │ (Raft, 3–5 nodes) │
       │            └────────────────────────────┘      └───────────────────┘
       │                                                   
       └──── presigned GET/PUT of sealed blocks ────▶ S3-compatible bucket
```

| Tier | What it holds | What it does |
|---|---|---|
| raft5 store | Every inode record, chunk, directory entry, key record, grant, account, and the server-side bookkeeping. | Replicates with Raft; transactions with shared and exclusive locks; snapshots; its own backups; ACLs and groups. Only the filesystem servers' service account may read or write. |
| Filesystem servers | Nothing lasting: an account-existence cache (`--identity-ttl`), a cache of paths up to grants (always checked), and failed-login counts. | Check logins and sessions, walk grants on every request, enforce read-only shares, quotas and key-version rules, sign object-storage URLs, measure usage, keep the activity log, sweep garbage, take snapshots and backups. |
| Clients | The account's keys (unlocked by the password), a decrypted chunk cache, write buffers, downloaded search indexes (sealed). | Seal and open contents, names, labels, key records and grants; check fingerprints and pins; index for search; re-seal after revokes. |
| Bucket | Blocks of large files, sealed. | Stores objects. Never sees a key or a name. |

A request from a client carries a session token. The server checks the
token, then walks from the inode up to the nearest grant for that account
inside the same store transaction as the change it protects (see
[Permissions](permissions.md)). Data comes back sealed, and the client
opens it with keys that the grant and the key records along the path give
it (see [Encryption](encryption.md)).

## Crates

| Crate | Role |
|---|---|
| `wire` | The byte layout shared by stored records, sealed contents and one-line strings: big-endian numbers and length-prefixed fields. No dependencies. |
| `proto` | The client/server protocol (gRPC, protobuf), errno mapping, invitations and public-link formats, and plain shared types. `PROTOCOL` is the version. |
| `crypto` | Client-side encryption: password derivation, identities and grants, per-inode key records with history, chunk and name sealing, grantee lists, pins, invitation proofs, backups, device-local sealing. No I/O. |
| `core` | The filesystem's store logic: key layout, inode records, batched writes, grants and the access walk, accounts, volumes, usage, activity, pruning and indexing claims, object pointers, garbage collection, snapshots, backups. |
| `server` | `raft5fs-server`: gRPC and gRPC-Web on top of `core`, sessions, throttling, and the admin commands. |
| `objstore` | Object names, presigned URLs, listing and deleting, and the HTTP client that clients fetch and upload blocks with. An in-memory fake for tests. |
| `client` | The client library: login, the vault of keys, sealing and opening, chunk cache, write buffer, read-ahead, pruner, indexer driver, snapshots, versions. Shared by every front end. |
| `fuse` | The FUSE front end. |
| `webdav` | The WebDAV front end, on loopback only. |
| `cli` | The `raft5fs` command. |
| `web` | The client library for browsers: a JavaScript API over a session, for the web app's Worker. wasm32 only. |
| `search` | Search over a volume: records, segments, generations, text extraction, BM25, vectors, filters, query parsing, ranking. No I/O, no models, so it builds for the browser too. |
| `embed` | The search models on candle: e5 text encoder and query labeller, CLIP text and vision. Same vectors natively and in the browser. |
| `embedweb` | `embed` for the web app's embed Worker. |
| `indexer` | Native-only indexing: PDF text, OCR (ocrs), and embedding with `embed`. |
| `testkit` | A real store and filesystem servers for tests, and `web_dev` for local web app work. |
| `eval` | Measures search quality on a fixed public corpus, and tunes ranking. |

`webapp/` holds the browser front end (Svelte and SVAR File Manager); see
[The web app](web-app.md).

## Protocol versions

Servers report their protocol version at connection. Clients check it
before using a feature that needs servers to agree, and say "the servers
are too old for ..." if not. The web app refuses older servers. The
current version is 15. Versions so far added:

| Version | Added |
|---|---|
| 2 | capabilities, invitations made by admins, public links |
| 3 | each account's trusted keys, sealed and kept on the servers |
| 4 | managing users: listing, changing, re-enrolling, removing |
| 5 | finding and deleting folders that no account can reach |
| 6 | volume owners, transfers, quotas, storage use, folder limits |
| 7 | the rule for shares nested in shares |
| 8 | share labels signed by whoever made the share |
| 9 | the activity log |
| 10 | prunes that any writer can finish, with claims |
| 11 | invitations that check keys, and introductions |
| 12 | claims on indexing a volume, and the owner's switch |
| 13 | listings that carry each entry's attributes |
| 14 | shares, revokes and public links in the activity log |
| 15 | post-quantum key bundles, and key changes that others can follow |

The constants are in `proto/src/lib.rs` (`since`).

## Further pages

- [Storage layout](storage-layout.md): how files and metadata are laid out
  in the KV store and in the bucket.
- [Encryption](encryption.md): keys, sealing, grants, pins.
- [Permissions](permissions.md): grants, the access walk, capabilities.
- [Threat model](threat-model.md): what the servers can and can't do.
- [Search indexing](search-indexing.md): how indexes are built, stored and
  searched.
- [The web app](web-app.md): how the browser client is built.
