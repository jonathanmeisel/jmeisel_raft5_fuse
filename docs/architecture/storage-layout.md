# Storage layout

Everything lives in the raft5 key-value store, except the blocks of large
files, which live in an S3-compatible bucket. The search index is
ordinary files inside each volume, so it is stored like any other file.
The authoritative description is in `core/src/layout.rs`.

## The key-value store

Keys start with a one-byte prefix. Numbers are big-endian, so keys sort
in numeric order and prefix scans find a node's rows together.

### Files and directories

| Key | Value |
|---|---|
| `0x01` ino(8) | The inode record (*Entry*): kind, permission bits, data layout, size, link count, atime, mtime, ctime, parent inode. |
| `0x02` ino(8) index(8) | One chunk of a file's data: sealed inline data, or a pointer to a block in the bucket. |
| `0x03` parent(8) tag | A directory entry: the child's inode, and the name sealed. The key holds the name's *tag* (an HMAC), never the name. |
| `0x05` ino(8) | Marker: this inode's deletion is under way. |
| `0x0A` ino(8) | An inode number reserved for a create, by user name. |
| `0x08` ino(8) | The inode's key record (see [Encryption](encryption.md#node-keys)). |

The root is inode 1, and nothing is ever granted on it. Inode numbers come
from a counter and are never used again.

**Entries.** An Entry records its parent, because there are no hard
links. The access walk follows parents up to a grant (see
[Permissions](permissions.md)). A link count of 0 marks a deletion in
progress.

**Directory entries.** The entry's key holds `HMAC(directory's name key,
name)`, so lookups by name work without the server learning the name. The
value holds the child inode and the sealed name, which is bound to the
tag, the parent, the child and the key version. So the server can't show
one entry under another's name, or point a name at another inode.

**Chunks.** A file's bytes are split into chunks of the filesystem's
chunk size (1 MiB by default, 4 KiB to 8 MiB, fixed at creation). A chunk
that was never written is absent and reads as zeros, so holes cost
nothing. The file's end is in the Entry, never in the chunks. Each sealed
chunk is 44 bytes larger than its data: a 4-byte key version, a 24-byte
nonce and a 16-byte tag. It is bound to its inode, its index and its key
version, so a chunk moved to another index or file doesn't open.

**Writes in batches.** A transaction holds at most 16 chunks or 4 MiB,
whichever comes first (one chunk always fits). This bounds how long a
transaction holds the Entry's lock. Clients buffer small sequential
writes until a batch fills, the file is closed, or `fsync` is called.

**Deleting.** A file's chunks can't all be removed in one transaction. So
one transaction removes the directory entry, marks the Entry deleted and
writes the `0x05` marker; writes refuse a marked Entry, so no new chunk
can appear. Later transactions remove the chunks, then the Entry and the
marker. A crash part way leaves the marker, and the deletion is finished
later.

### Accounts

| Key | Value |
|---|---|
| `0x06` `k/` user | The account's keys: salt and Argon2 settings, the login verifier, the public key, and the private key wrapped under the password-derived key. |
| `0x06` `e/` user | A pending enrollment code's hash, and when it was issued (codes work for 14 days). |
| `0x06` `c/` user | The account record: capabilities, kind (person or public link), who invited it, when it was made, and its quota. A public link's record also holds its maker, its folder, its expiry, and its sealed note. |
| `0x06` `p/` user | The account's pins, sealed to the account. |
| `0x06` `x/` user | The account's key changes since it enrolled, oldest first: the old public key, the new one, and the proof. |
| `0x06` `v/` user | The proof of the key it enrolled with, from its invitation. |
| `0x06` `i/` recipient `0x00` subject `0x00` introducer | One user's key, introduced to another: a time and the sealed introduction. |
| `0x06` `q/` user | How much the user's volumes hold. |

Store accounts (raft5's own) are separate: filesystem users never get
one. Only the filesystem servers' service account reads and writes these
keys.

### Sharing

| Key | Value |
|---|---|
| `0x07` ino(8) user | A grant of that directory to that user: writable or not, the key version, the directory's key sealed to the user, and the sealed label. |
| `0x09` user `0x00` ino(8) | An index of each user's grants, so a login lists them in one scan. |
| `0x0B` ino(8) | Who the directory is granted to, sealed under its key (the *grantee list*). |

### Volumes, usage and activity

| Key | Value |
|---|---|
| `0x0C` ino(8) | A volume's record: its owner, a pending transfer offer, and flags (search indexing off). |
| `0x0D` ino(8) | A folder's size, as last measured. |
| `0x0E` ino(8) | A folder's size limit. |
| `0x0F` volume(8) (max − time in ms)(8) ino(8) op(1) | One change in that volume. The inverted time sorts newest first, so a folder's log is one scan of its volume's. |

The server measuring usage walks the whole tree every `--usage-interval`
and writes folder sizes and each owner's usage. In between, each server
adds a tally of its writes and deletions every second, outside users'
transactions. The activity log is written after each change commits,
also outside the change's transaction, with names copied as the client
sealed them. An edit is noted at most once every 10 minutes per user and
file, on each server.

### Work queues and claims

| Key | Value |
|---|---|
| `0x10` ino(8) | Marker: this node's key record keeps older versions, so it waits to be re-sealed. Kept in step with every key-record write, so the index is the queue. |
| `0x11` ino(8) | A claim on re-sealing that node: who, and until when. |
| `0x12` volume(8) | A claim on indexing that volume for search: who, and until when. |

### Filesystem-wide values

| Key | Value |
|---|---|
| `0x04` `next_ino` | The inode counter. |
| `0x04` `min_suite` | The lowest [suite](encryption.md#suites) that new keys, grants, labels and introductions may use. None means 0. |
| `0x04` `chunk_size` | The chunk size, fixed when the filesystem is created. |
| `0x04` `object_grid` | Where hybrid files' blocks start, and how many chunks a block holds. |
| `0x04` `encrypted` | The store format (2). A store without it, or with another value, is refused. |
| `0x04` `gc_lease`, `usage_lease`, `backup_lease` | Which server sweeps garbage, measures usage, or runs a backup job, and until when. |
| `0x04` `unpruned_indexed` | Set once the `0x10` queue holds every node with older key versions. |

The `0x00` prefix is the store's own, and the client API can't reach it.

## Object storage

A file made through a server with a bucket is *hybrid*. Its first
`--object-from` bytes (10 MiB by default) stay in the store as inline
chunks. Past that, its data goes in **blocks** of `--object-block` (16 MiB
by default, a whole number of chunks), one object per block.

```
chunk key 0x02 ino index   →  inline:  version(4) ++ sealed chunk          ≥ 44 bytes
                           →  pointer: version(4) ++ minted_ms(8) ++ random(16) ++ segments(4) = 32 bytes
```

- A block's pointer is stored under its first chunk's key, and the block's
  other chunk keys are never written. The two kinds of value differ by
  length.
- Both start with the key version they were sealed under, so writes and
  re-sealing check versions without fetching the object.
- An object's name is `{prefix}{ino:016x}/{minted_ms:016x}-{random:032x}`.
  The server mints every name, so the inode in it is one whose grant the
  server checked, and the mint time comes from the server's clock. A
  pointer holds only the time and the random part, and the inode comes
  from the chunk key, so a pointer can only name objects of its own inode.

**Writing a block.**

1. The client seals each chunk of the block (zero-padded to whole
   chunks).
2. It asks a server for an upload URL. The server checks the grant, and
   signs a URL for exactly that many bytes, usable once
   (`If-None-Match: *`).
3. The client uploads the block, then commits the pointer. The server
   checks that the pointer is at the start of a block, sealed under the
   file's current key version, and names an object minted recently.

**Reading.** A server hands the client a signed URL for the block, and the
client fetches only the chunks it needs with range requests.

**Garbage.** Objects are written once. Every change to a block uploads a
new object. A server tries to delete the replaced object at once, and
mark-and-sweep garbage collection finds the rest:

1. Mark every block pointer in the live store, then in every snapshot.
2. List the bucket under the prefix.
3. Delete each object that has no pointer now, and had none at a sweep at
   least one read-URL lifetime ago, so nobody can still be reading it.
   Never delete an object minted too recently, because a commit naming it
   may still come.

Any failure before the delete step deletes nothing. Only the lease holder
sweeps.

## Snapshots

Snapshots are the store's own. A snapshot keeps one moment of the whole
store. Read-only operations can read at a snapshot in place of the
present: the Entry, the entries, the chunks, and the grants and key
records that control access, all as they were. So under `/.snapshot/NAME`
each user sees exactly what they could see then. The store holds at most
32 snapshots. Garbage collection counts pointers in snapshots, so a
snapshot keeps its blocks.

## Backups

A backup in the backup space holds:

- the store's own backup of a snapshot, cut into parts, each sealed under
  a random data key, which is sealed to the operator's public key;
- every object the snapshot points to, shared between backups;
- a manifest, written last, which makes the backup whole.

See [Encryption](encryption.md#backups) and
[Backup and restore](../admin/backup-and-restore.md).

## The search index

Each volume's index is files under `.raft5fs-search` at the volume's top
(and at the top of each folder shared on its own), sealed like any other
file and counted against the owner's quota. The servers know only the
claims (`0x12`) and the owner's switch (in the volume record). See
[Search indexing](search-indexing.md).

## Limits

| Limit | Value |
|---|---|
| Chunk size | 4 KiB to 8 MiB (default 1 MiB) |
| One store transaction | 10 MiB |
| Chunks per write batch | 16, or 4 MiB |
| Snapshots | 32 |
| Group depth in a root | 8 names |
