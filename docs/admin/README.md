# Administration guide

## The three tiers

```
user's client ──(TLS, user login)──▶ raft5fs-server ──(mTLS, service login)──▶ raft5 store
```

| Tier | Binary | What it does |
|---|---|---|
| Store | `raft5-server` (from the `jmeisel_raft5` repository), admin shell `raft` | The replicated key-value store that holds everything. Only the filesystem servers may talk to it. |
| Filesystem servers | `raft5fs-server` | Stateless. Hold the store credentials, check logins and grants, sign object-storage URLs, take snapshots and backups. Run as many as you like against one store. |
| Clients | `raft5fs`, the web app | Log in as a user, seal and open everything, buffer and cache, and use whichever server answers. |

Large files' data can live in an S3-compatible bucket, and backups go to
a second bucket. The web app is a static site, served apart from the
servers (GitHub Pages).

## Ports

| Port | Used by | Open to |
|---|---|---|
| 27051/tcp | raft5 client API | the filesystem servers and the admin shell only |
| 27052/tcp | raft5 peer API | the other store nodes only |
| 27060/tcp | filesystem servers, native clients (gRPC over TLS) | users |
| 27061/tcp | filesystem servers, browsers (gRPC-Web over TLS) | users, when the web app is on |
| 80/tcp | Let's Encrypt HTTP-01 checks (certbot) | anyone, when the web app is on |
| 51820/udp | WireGuard between nodes (`deploy/` clusters) | the other nodes only |

## Two ways to run raft5fs

- **[Manual setup](manual-setup.md)**: one store node, one filesystem
  server and one mount on a single machine, built from source, with TLS
  everywhere. Use it to learn the parts, or for a test installation.
- **[Cluster deployment](cluster-setup.md)**: the `deploy/` scripts set up
  three (or five) Debian or Ubuntu VMs, each running one store node and one
  filesystem server, joined by WireGuard, with secrets kept encrypted in a
  private git repository. This is how production runs.

## Tasks

| Task | Page |
|---|---|
| Create a cluster | [Cluster deployment](cluster-setup.md) |
| Keep and change secrets; use the recovery key | [Cluster secrets](secrets.md) |
| Move to post-quantum algorithms; replace keys that may have leaked | [Changing algorithms](changing-algorithms.md) |
| Check health, reboot, change settings, add a node, renew certificates | [Day-to-day operations](operations.md) |
| Add, change and remove users; quotas; first admin | [Users and capabilities](users.md) |
| Take and remove snapshots; hourly and daily snapshots | [Snapshots](snapshots.md) |
| Back up and restore | [Backup and restore](backup-and-restore.md) |
| Keep large files in a bucket | [Object storage](object-storage.md) |
| Serve the web app | [Hosting the web app](web-app-hosting.md) |
| Deploy code changes; release clients and the web app; upgrade index formats | [Upgrades and releases](upgrades-and-releases.md) |
| Every `raft5fs-server` option | [raft5fs-server reference](server-reference.md) |

## What an administrator can and can't do

Running the servers, or holding the store, doesn't let you read users'
files or names. You can:

- add and remove accounts, and let a user enroll again (with a new key);
- see who shares with whom, sizes, times, and the shape of the tree;
- lose, withhold or roll back data.

You can't read, or change without detection, anything users sealed. The
full list is in the [threat model](../architecture/threat-model.md).
`token.key` lets its holder act as any user, so keep it as secret as the
store's own credentials; it still doesn't open anything sealed.
