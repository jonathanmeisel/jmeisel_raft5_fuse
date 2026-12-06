# Snapshots

A snapshot pins the whole filesystem as it is at that moment, for every
user to look back at. Snapshots are the store's own (raft5) snapshots.
Users see them read-only under `/.snapshot/<name>`, each user seeing what
they could see when it was taken (see [History](../user-guide/history.md)).

## Take, list and remove

With `deploy/`:

```sh
./fsadmin.sh snapshot create before-upgrade
./fsadmin.sh snapshot list
./fsadmin.sh snapshot del before-upgrade
```

Without it, with the store options:

```sh
raft5fs-server snapshot create daily-2026-10-06 $STORE https://127.0.0.1:27051
raft5fs-server snapshot list $STORE https://127.0.0.1:27051
raft5fs-server snapshot del daily-2026-10-06 $STORE https://127.0.0.1:27051
```

- A name is letters, digits, `.`, `_`, `-`, `:` and `+`. Leave it out of
  `create` to name the snapshot by the time.
- `list` prints each name with when it was taken, in seconds since the
  Unix epoch.
- Taking and removing snapshots needs a store account in raft5's
  `backup-operators` group (or `admins`). The filesystem servers' account
  is put there at bootstrap.
- The store holds at most 32 snapshots at once.

## Hourly and daily snapshots

On a `deploy/` cluster, every node has `raft5fs-snapshots.timer`, which
keeps recent snapshots:

- `hourly-<date>T<hour>` for the past `SNAPSHOTS_HOURLY` hours (default
  24);
- `daily-<date>` for the past `SNAPSHOTS_DAILY` days (default 7);

both in UTC. It runs a few minutes past each hour, 4 minutes apart on
each node; the first node to run does the work. It removes only
`hourly-*` and `daily-*` names, so snapshots taken by hand stay until you
remove them. Together these may use at most 31, which leaves one for a
snapshot by hand: take another, and the store is full until one goes.
`./status.sh` says when the newest hourly snapshot is over 2 hours old.

Set either to 0 for none of that kind.

## What snapshots cost

Until it is removed, a snapshot keeps every old version of everything
changed or deleted since it was taken, so the store grows with every
change. With the defaults, the store keeps every version of what changed
in the past week. A file under `OBJECT_FROM` is in the store itself, on
every node. A larger one keeps its old blocks in the bucket: garbage
collection doesn't delete an object that any snapshot points to.

## The activity log

Alongside snapshots, the servers keep an activity log: who created,
edited, renamed, moved, deleted or shared what, for 7 days
(`raft5fs-server --activity-days`; 0 keeps none). The server that
measures folder sizes removes older entries. It is small: a line for each
change, and at most one every 10 minutes for each person editing a file.

## Snapshots and backups

Snapshots live on the cluster, so they don't protect against losing it. A
backup copies a snapshot to another bucket. See
[Backup and restore](backup-and-restore.md). A restored store has no
snapshots.
