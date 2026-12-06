# Permissions

Access in raft5fs has two layers that must both allow an action:

- **The servers' rules**: grants, read-only flags, capabilities, quotas,
  ownership and key-version checks, enforced on every request.
- **The keys**: a client can only read what its keys open, and only seals
  under keys it holds.

Neither layer uses Unix owners or permission bits. Bits are stored and
shown (so `chmod +x` works), and everything shows the local user who
mounted it as its owner.

## Grants

A **grant** gives one account access to a directory and everything below
it, read-only or read-write. It is the only thing that gives access.

### The access walk

To decide whether an account may act on an inode, the server walks up
from the inode, through each Entry's parent, until it finds a directory
granted to the account. If the walk reaches the real root (inode 1), where
nothing is granted, access is refused.

- Any grant on the way up lets the account **read**.
- To **write**, one of the account's grants on the way up must be
  read-write. So a read-only share of a folder inside a read-write one
  takes nothing away, and a read-write share inside a read-only one lets
  the account write from there down.
- The walk runs inside the same store transaction as the operation it
  protects. A rename that moves the inode out from under the grant, or a
  removal of the grant, conflicts with the operation and can't happen
  between the check and the change. Reads take shared locks, so walks
  don't conflict with each other.
- Each server remembers where walks went, to read a whole path at once
  next time. What it remembers never decides anything: if a grant was
  removed or a node moved, the check fails and the walk goes on as usual.
- A removed grant stops even open files at once, because every request is
  checked.

At a snapshot, the walk reads the grants as they were then. So under
`.snapshot`, each account sees what it could see when the snapshot was
taken.

### Who may grant and revoke

- To grant a directory, an account needs a read-write grant of it. A
  volume's maker has one.
- To revoke, it needs a grant of the directory above (the new key is
  sealed under the parent's key), except for a volume.
- Nobody can drop a volume owner's grant of their volume, or make it
  read-only. Removing the owner's account, or enrolling it again, still
  drops it: the volume is then orphaned.
- Every grant and revoke scans every grant in the filesystem to keep the
  grantee lists right: fine for hundreds, slow for very many.

## The root

Each account's root is a view the client builds from its grants:

- Each grant shows under its label. A grant inside another grant the
  account holds doesn't show; the account reaches it through the outer
  one (protocol 7).
- Labels with `/` make groups, up to 8 deep, which exist only in that
  account's view. Only labels from senders the account has pinned join
  groups, because anyone can choose any label.
- `mkdir` in the root makes a **volume**: a new top-level directory under
  the real root, granted read-write to its maker alone, and owned by them.
  It needs the `volumes` capability. `rmdir` of an empty volume removes
  it with its grants. Nothing else can be made, moved or removed in the
  root.

## Read-only: servers' rule, and trust

- **A read-only grant** is the servers' rule, not the keys'. A read-only
  grantee holds the same key as a read-write one. The server refuses their
  writes. Someone with a read-only grant *and* the raw store could write a
  directory's sealed grantee list, and get a key sealed to an account of
  theirs at the next revocation.
- **Shares from unpinned senders** are read-only in the client, whatever
  the grant says. A server could make up a user and a share from them; if
  the client wrote there, the data would be sealed under a key the server
  made. Once the account pins the sender's key, the share becomes
  writable (if the grant is read-write).

## Capabilities

Capabilities decide what an account may *start*, beyond what is shared
with it. The servers enforce them.

| Capability | Allows |
|---|---|
| `volumes` | making volumes |
| `links` | making public links |
| `admin` | listing, inviting, changing, re-enrolling and removing users; setting quotas; assigning orphaned volumes; deleting unreachable folders |

An admin can't take away their own `admin` or remove themselves. The
server's own `user` commands, run with the store credentials, can do
anything, and are the way back in.

## Ownership and quotas

- Each volume has an **owner**, its maker. Everything in it counts against
  the owner, whoever writes it. A volume whose owner has no writable grant
  of it any more (removed, enrolled again), or has none, is an orphan and
  counts against nobody.
- A write that makes a file bigger is refused (`EDQUOT`) if it would take
  the owner over their quota, or a folder above it over its size limit.
  The check uses stored sizes plus the server's own recent tallies, read
  outside the write's transaction, so it never makes writes retry. Writes
  on other servers in the last few seconds aren't seen yet.
- The owner of a volume, or an admin, may set a folder's size limit.
- A transfer of ownership is the servers' record alone: nothing is
  encrypted again.

## Key-version rules

The server also refuses writes that would break the encryption's
guarantees:

- A write must be sealed under the node's current key version.
- Writes below a **stale** node (one whose key is still wrapped under an
  older version of its parent's key) are refused until the writer rotates
  it. See [Encryption](encryption.md#rotation-revocation-and-staleness).
- A re-seal can't cut a key version that something is still sealed under.

## Public links

A public link is an account with a read-only grant of one folder. Its
password is the secret in the link. It has no root of its own beyond that
folder, and its session ends within seconds once it expires or is
revoked.

## The store and the servers

- Only the filesystem servers' service account (`raft5fs`) can read or
  write store keys: the ACL on the empty prefix gives it alone `write`.
- The store requires a client certificate (mTLS), which users never get.
- `raft5fs` is in raft5's `backup-operators` group, so it can take and
  remove snapshots and backups without the store administrator.
- Users' clients never talk to the store. They log in to the filesystem
  servers, which hold the store credentials.

## Local access

- A FUSE mount is usable only by the local user who mounted it, because
  everything done there is done as the account.
- A WebDAV server listens on loopback only, requires a password it makes
  at start, and refuses requests naming another host or coming from a
  web page of another origin.
- `access(2)` is answered locally from the client's own knowledge of its
  grants, without a round trip.
