# raft5fs-server reference

`raft5fs-server` with no arguments prints its usage. It serves, and runs
the admin commands for users, snapshots and backups. On a `deploy/`
cluster, the units and `raft5fs-admin` (through `fsadmin.sh`) pass the
options for you.

## Synopsis

```
raft5fs-server --listen <ADDR> --token-key-file <PATH>
               [--tls-cert <PEM> --tls-key <PEM>]
               [--web-listen <ADDR> --web-origin <URL> [--web-tls-cert <PEM> --web-tls-key <PEM>]]
               [options] <store options> <kv-seed-address>...
raft5fs-server user add <NAME> [<capabilities>] [--quota <SIZE>] [<invite options>] <store options> <kv-seed-address>...
raft5fs-server user set <NAME> [<capabilities>] [--quota <SIZE>] <store options> <kv-seed-address>...
raft5fs-server user del <NAME> <store options> <kv-seed-address>...
raft5fs-server user list <store options> <kv-seed-address>...
raft5fs-server snapshot create [<NAME>] <store options> <kv-seed-address>...
raft5fs-server snapshot del <NAME> <store options> <kv-seed-address>...
raft5fs-server snapshot list <store options> <kv-seed-address>...
raft5fs-server backup create <SNAPSHOT> <store options> <object options> <backup options> <kv-seed-address>...
raft5fs-server backup del <NAME> <store options> <backup options> <kv-seed-address>...
raft5fs-server backup list <backup options>
raft5fs-server backup keygen <PRIVATE-KEY-FILE>
raft5fs-server backup fetch-kv <NAME> <OUT-FILE> --backup-private-key <FILE> <backup options>
raft5fs-server backup restore-objects <NAME> <object options> <backup options>
raft5fs-server suite [<0|1>] <store options> <kv-seed-address>...
```

`<kv-seed-address>` is a store node's client address, such as
`https://10.10.0.1:27051`. Give every node's.

## Serving

| Option | Meaning |
|---|---|
| `--listen <ADDR>` | Where to serve native clients, e.g. `0.0.0.0:27060`. |
| `--token-key-file <PATH>` | The key sessions are signed with. Every server of one filesystem needs the same key. Its holder can act as any user, so keep it secret. |
| `--tls-cert <PEM>`, `--tls-key <PEM>` | Serve over TLS. Without them, clients connect in plaintext and sessions cross the network in the clear. |
| `--session-ttl <SECS>` | How long a login lasts before the client logs in again on its own. Default 86400. |
| `--identity-ttl <SECS>` | How long an account is trusted to still exist before the server looks again: how long removing a user takes to reach one who is connected. Default 5. |
| `--usage-interval <SECS>` | How often to measure every folder's size and every owner's usage. Default 600; 0 never. One server measures at a time. |
| `--activity-days <DAYS>` | How long to keep the activity log. Default 7; 0 keeps none. |
| `--chunk-size <SIZE>` | Size of each stored chunk, bytes or with a `K`/`M` suffix. Default `1M`; 4 KiB to 8 MiB. Only applies when creating a filesystem. |

## The web port

Browsers can't use the `--listen` port (plain gRPC, under the
filesystem's own CA). With `--web-listen`, the server also serves them
gRPC-Web, the same service, on a second port.

| Option | Meaning |
|---|---|
| `--web-listen <ADDR>` | Where to serve browsers, e.g. `0.0.0.0:27061`. |
| `--web-origin <URL>` | The web app's origin, e.g. `https://app.example.com` (no path). Browsers may read answers only for pages from there. |
| `--web-tls-cert <PEM>`, `--web-tls-key <PEM>` | The web port's certificate, from a public CA (e.g. Let's Encrypt). Read at start, so restart after a renewal. Without them the port is plain HTTP, for local development only. |

## Object storage

With `--object-bucket`, files made through this server keep their data
from `--object-from` on in an S3-compatible bucket. See
[Object storage](object-storage.md). Every server of one filesystem
should have the same object options.

| Option | Meaning |
|---|---|
| `--object-endpoint <URL>` | The store's base URL, e.g. `https://s3.eu-west-1.amazonaws.com`. |
| `--object-bucket <NAME>` | The bucket. |
| `--object-region <NAME>` | Default `us-east-1`. |
| `--object-path-style` | Address the bucket as `<endpoint>/<bucket>/` (MinIO, most self-hosted stores). |
| `--object-prefix <PATH>` | What every object's key starts with, ending in `/`. Default `raft5fs/`. |
| `--object-from <SIZE>` | Where in a file its data starts going to blocks. Default `10M`. |
| `--object-block <SIZE>` | How much of a file one block holds, a whole number of chunks. Default `16M`. This and `--object-from` are fixed by the first server to use them. |
| `--object-put-ttl <SECS>`, `--object-get-ttl <SECS>` | How long upload and read URLs stay good. Defaults 600 and 900. |
| `--object-ca <PEM>` | Trust this CA for the object store, besides the system's. |
| `--gc-interval <SECS>` | How often to delete objects nothing points to. Default 3600; 0 never. |
| `--no-prompt-delete` | Don't delete an object as soon as a change stops pointing at it; leave it all to the sweeps. |

Credentials: `RAFT5FS_OBJECT_ACCESS_KEY` and `RAFT5FS_OBJECT_SECRET_KEY`.

## Users

| Option | Meaning |
|---|---|
| `--volumes [on\|off]`, `--no-volumes` | May make volumes. New users have it unless `--no-volumes`. |
| `--links [on\|off]`, `--no-links` | May make public links. |
| `--admin [on\|off]`, `--no-admin` | May manage users. |
| `--quota <SIZE\|none>` | How much the volumes they own may hold (`K`, `M`, `G`, `T`: powers of 1024). Default none. |

See [Users and capabilities](users.md).

## Invite options

For `user add`, and when serving, for the invitations admins issue:

| Option | Meaning |
|---|---|
| `--invite-server <URL>` | A filesystem server's address, as users reach it. Repeatable. |
| `--invite-ca <PEM>` | The CA certificate users' clients should trust for those servers. |
| `--invite-server-name <NAME>` | The name to check the servers' certificates against, if not the addresses' hosts. |

## Snapshots

`snapshot create` pins the whole filesystem under `NAME` (letters,
digits, `.`, `_`, `-`, `:`, `+`; the time if left out). Taking and
removing snapshots needs a store account in raft5's `backup-operators`
group (or `admins`). See [Snapshots](snapshots.md).

## Backup options

| Option | Meaning |
|---|---|
| `--backup-endpoint <URL>`, `--backup-bucket <NAME>`, `--backup-region <NAME>`, `--backup-path-style`, `--backup-ca <PEM>` | The backup space, as for the `--object-*` options. |
| `--backup-prefix <PATH>` | What every key in the backup space starts with, ending in `/`. Default `raft5fs-backup/`. |
| `--backup-public-key <FILE>` | The operator public key to seal backups to. Needed by `backup create`. |
| `--backup-private-key <FILE>` | The operator private key. Needed by `backup fetch-kv`. |

Credentials: `RAFT5FS_BACKUP_ACCESS_KEY` and `RAFT5FS_BACKUP_SECRET_KEY`.
See [Backup and restore](backup-and-restore.md).

`backup list` prints one backup a line, with tabs between: name, time
(seconds since 1970), objects, object bytes, store bytes, and `old key
(X25519)` if it is sealed to an operator key without ML-KEM.

## Suite

`suite` prints the lowest [suite](../architecture/encryption.md#suites)
that the servers take for new keys, grants, labels and introductions, and
`suite 1` sets it: 0 is X25519 alone, 1 is post-quantum. With 1, an old
client can't share, and no one can share with an account that hasn't
logged in with an updated client yet, or revoke a share in a folder that
such an account has. What is stored already stays readable. `suite 0` undoes it. See
[Move to post-quantum keys](upgrades-and-releases.md#move-to-post-quantum-keys).

## Store options

| Option | Meaning |
|---|---|
| `--store-user <NAME>` | The store account to work as. It needs write access to every key. |
| `--store-ca <PEM>` | Reach the store over TLS, trusting only servers whose certificate chains to this. |
| `--store-cert <PEM>`, `--store-key <PEM>` | Present this certificate to the store, for a cluster that requires mTLS. Needs `--store-ca`. |
| `--store-server-name <NAME>` | Check the store's certificate against this name, not the host in each address. |

The password comes from `RAFT5FS_STORE_PASSWORD`.

## Environment

| Variable | Meaning |
|---|---|
| `RAFT5FS_STORE_PASSWORD` | The store account's password. |
| `RAFT5FS_OBJECT_ACCESS_KEY`, `RAFT5FS_OBJECT_SECRET_KEY` | The object store's credentials. |
| `RAFT5FS_BACKUP_ACCESS_KEY`, `RAFT5FS_BACKUP_SECRET_KEY` | The backup space's credentials. |
| `RAFT5FS_LOG=<FILTER>` | Log through `tracing`, filtered as `RUST_LOG` would be. `raft5fs_server=info` gives a line per request with how long it took and how much of that went on the store; `raft5fs_core=debug` adds a line per store call. |
| `RAFT5FS_TIMING=1` | Answer every request with how long it took and what it spent on the store, for clients (also with `RAFT5FS_TIMING=1`) to compare with what they saw. Off by default: it says a little about what a request found, even to callers who aren't logged in. |
