# raft5fs documentation

raft5fs is an end-to-end encrypted shared filesystem. Files, folder names
and search indexes are sealed on users' own devices before they leave. The
servers store and serve them, check who may do what, and never see a
password, a file's contents or a name.

Users reach the filesystem in three ways:

- a **mount** (FUSE) on Linux, with `raft5fs mount`;
- a **WebDAV server** on the user's own machine, with `raft5fs webdav`, for
  macOS Finder, GNOME Files, Android file managers and others;
- the **web app**, which runs the same client code in the browser.

## Where to start

| You want to | Read |
|---|---|
| Use raft5fs: enroll, open your files, share, search | [User guide](user-guide/README.md) |
| Run a cluster: set it up, add users, deploy new code, back up and restore | [Administration guide](admin/README.md) |
| Know how it works: storage layout, encryption, permissions, threat model, search | [Architecture](architecture/README.md) |
| Build, test or change the code | [Development](development.md) |

## Contents

**User guide**

- [Getting started](user-guide/getting-started.md): install the client,
  enroll, profiles, passwords, more devices.
- [The native client](user-guide/native-client.md): mount, WebDAV, mount at
  login, Android.
- [The web app](user-guide/web-app.md)
- [Files, folders and volumes](user-guide/files-and-volumes.md)
- [Sharing](user-guide/sharing.md): grants, groups, revoking, re-sealing.
- [Trusting keys](user-guide/trust.md): safety codes, invitations,
  introducers.
- [Public links](user-guide/public-links.md)
- [History](user-guide/history.md): snapshots, versions, activity.
- [Storage and ownership](user-guide/storage.md): quotas, folder limits,
  volume transfers.
- [Search](user-guide/search.md)
- [Managing users (admin capability)](user-guide/managing-users.md)
- [Command reference](user-guide/commands.md)
- [Troubleshooting](user-guide/troubleshooting.md)

**Administration guide**

- [Concepts and ports](admin/README.md)
- [Manual setup](admin/manual-setup.md): one machine, from source.
- [Cluster deployment](admin/cluster-setup.md): the `deploy/` scripts.
- [Cluster secrets](admin/secrets.md): the cluster repo, age identities,
  the recovery key.
- [Changing algorithms](admin/changing-algorithms.md): post-quantum keys,
  replacing keys that may have leaked.
- [Day-to-day operations](admin/operations.md): status, reboots, settings,
  nodes, certificates.
- [Users and capabilities](admin/users.md)
- [Snapshots](admin/snapshots.md)
- [Backup and restore](admin/backup-and-restore.md)
- [Object storage for large files](admin/object-storage.md)
- [Hosting the web app](admin/web-app-hosting.md)
- [Upgrades and releases](admin/upgrades-and-releases.md): deploy code
  changes, release clients and the web app.
- [raft5fs-server reference](admin/server-reference.md)

**Architecture**

- [Overview](architecture/README.md): tiers, crates, protocol.
- [Storage layout](architecture/storage-layout.md): the KV store and the
  object store.
- [Encryption](architecture/encryption.md)
- [Permissions](architecture/permissions.md)
- [Threat model](architecture/threat-model.md)
- [Search indexing](architecture/search-indexing.md)
- [The web app](architecture/web-app.md)

## Terms

| Term | Meaning |
|---|---|
| Store | The raft5 key-value cluster (`raft5-server`) that holds everything. |
| Filesystem server | `raft5fs-server`. Stateless; checks logins and grants, and talks to the store. |
| Client | Anything that logs in as a user: a mount, a WebDAV server, the web app, or a `raft5fs` command. |
| Account | A user: a name, a key pair, and a password that only the user's devices see. |
| Volume | A top-level folder. Its maker owns it, and it counts against the owner's quota. |
| Grant / share | Access to a folder and everything below it, given to one account, read-only or read-write. |
| Root | What a user sees at the top: the volumes and folders shared with them, under their own labels. |
| Fingerprint / safety code | Twelve words that identify an account's public key. The CLI says "fingerprint"; the web app says "safety code". |
| Pin | A key that a user has checked and trusts, for another account. |
| Snapshot | A read-only copy of the whole filesystem at one moment, shown under `.snapshot`. |
| Native device | A device that runs the `raft5fs` binary (mount, WebDAV or commands). Only native devices index for search and re-seal after a revoke. |
