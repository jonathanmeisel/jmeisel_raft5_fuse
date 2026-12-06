# Files, folders and volumes

## Your root

The top of the filesystem, as you see it, isn't the filesystem's real
root. It lists only:

- the **volumes** you made;
- the folders **shared with you**, each under the label it was shared as
  (or the label you gave it with `raft5fs relabel`);
- **groups**: folders that exist only in your view, made by labels with a
  `/` in them (see [Sharing](sharing.md#groups));
- `.snapshot`, which `ls` doesn't list, but which you can go into (see
  [History](history.md)).

Nothing above a shared folder can be reached. A new user's root is empty.

## Volumes

A volume is a top-level folder. To make one, you need the `volumes`
capability (most users have it; `raft5fs whoami` says).

```sh
mkdir ~/raft5fs/photos              # a mount
```

In the web app, add a new folder in the root.

- A new volume is shared with its maker alone, read-write.
- Its maker **owns** it: everything in it counts against the owner's
  quota, whoever writes it, and the owner always keeps read-write access.
  See [Storage and ownership](storage.md).
- `rmdir` of an empty volume in the root removes it, with every share of
  it.
- Only volumes go in the root. Files can't be made there, and nothing
  else can be made, moved or removed there.

## Working with files

Below the root, the filesystem behaves as an ordinary one: make, read,
write, rename, move and delete files and folders, with `cp`, `mv`, `rm`,
editors, or the web app.

- **Moving** a file or folder to another folder gives it a new key, so
  that whoever could read where it was can't read what is later written
  to it where it went. Everything under a moved folder gets a new key the
  next time it is written.
- **Permission bits** are kept and shown, so `chmod +x` works. Grants,
  not bits, decide who may read and write.
- **Owners** don't exist inside the filesystem: everything shows the
  local user who mounted it, and `chown` to anyone else is refused.
- **Large files** may keep their data past 10 MiB in object storage. This
  is invisible to you, except that your device must reach the bucket's
  address. See [Object storage](../admin/object-storage.md).

## What isn't supported

- hard links;
- symbolic links;
- device files, FIFOs and sockets;
- atomically swapping two names (`renameat2` with `RENAME_EXCHANGE`);
- making files in the root (make a volume first).

## Performance notes

- Data is stored in encrypted chunks (1 MiB by default). The server can't
  patch an encrypted chunk, so a write smaller than a chunk rewrites the
  whole chunk: from the mount's cache if it has it, or else read, changed
  and sealed again. Small scattered writes to files the device hasn't
  touched cost more.
- In object storage, a block (16 MiB by default) is replaced whole, so a
  small write into a large file's block uploads the block again. Large
  files written front to back, and read back, suit raft5fs best.
  Databases and VM images do worse.
- A grant, a revoke, and a move to another folder each scan every grant in
  the filesystem: fine for hundreds, slow for very many.

## Hidden files that raft5fs keeps

- `.snapshot` in the root: the snapshots, read-only.
- `.raft5fs-search` at the top of an indexed volume, and of each folder
  shared on its own: the search index, sealed like every other file. It
  counts against the volume owner's quota. Don't change it by hand;
  `raft5fs volume indexing <volume> off --delete-index` removes it. See
  [Search](search.md).
