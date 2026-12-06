# raft5fs

An end-to-end encrypted shared filesystem for a family or a small group.
Files, folder names and search indexes are sealed on users' own devices.
A replicated key-value store (raft5) and stateless filesystem servers store
and serve them, and check who may do what, without ever seeing a
password, a file's contents or a name.

- **Mount** it on Linux (FUSE), **serve** it over WebDAV to Finder, GNOME
  Files or an Android file manager, or open it in the **web app**.
- **Share** folders read-only or read-write, with keys checked by safety
  codes, invitations or introducers; make **public links**.
- **History**: hourly and daily snapshots, file versions, an activity log.
- **Search** by words, meaning, photo content, places and dates, indexed
  on your own devices.
- **Large files** in S3-compatible object storage; **backups** to a
  second bucket.

## Documentation

All documentation is in [docs/](docs/README.md):

- [User guide](docs/user-guide/README.md)
- [Administration guide](docs/admin/README.md)
- [Architecture](docs/architecture/README.md)
- [Development](docs/development.md)

## Install the client

```sh
curl -fsSLO https://raw.githubusercontent.com/jonathanmeisel/jmeisel_raft5_fuse/master/deploy/get-raft5fs.sh
sh get-raft5fs.sh
raft5fs enrol 'raft5fs-invite:1:...'
```

See [Getting started](docs/user-guide/getting-started.md).
