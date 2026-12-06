# Storage and ownership

## Owners and quotas

Each volume has an **owner**: whoever made it. Everything in the volume
counts against its owner, whoever writes it. What is shared with you costs
you nothing. The owner always keeps read-write access to their volume.

```sh
raft5fs whoami                    # storage: 4.2 GB of 10.0 GB used
```

The web app's account menu shows the same.

An admin may give you a **quota**. A write that would take the owner over
their quota fails with "Disk quota exceeded" (`EDQUOT`, "alice's storage
is full"). Deleting always works, and makes room at once.

- Quotas are close, not exact. One server measures every folder and every
  owner's usage every few minutes, and in between each server counts what
  is written and deleted within a second. Writes on other servers in the
  last few seconds can go a little over.
- Usage is file sizes as you see them. Snapshots, backups, encryption
  overhead and old objects not yet cleaned up don't count.
- The search index of a volume counts against its owner.

## Folder sizes

```sh
raft5fs folder size photos/shared
```

shows how much a folder holds, as last measured (every few minutes), and
its size limit. The web app shows folder sizes in the size column once
measured, and in the folder menu.

## Folder size limits

The owner of a volume, or an admin, can cap one folder, for everyone who
writes there, the owner too:

```sh
raft5fs folder limit photos/shared 5G         # K, M, G, T: powers of 1024
raft5fs folder limit photos/shared none
```

In the web app: the folder's menu → **More** → **Size limit**. A bar
above the files says how full a capped folder is.

A limit on a shared folder stops the people you share it with from
filling your quota. A limit on each person's folder in a group stops one
person filling it for everyone.

## Giving a volume to someone else

The owner of a volume can offer it to another user:

```sh
raft5fs volume owner photos           # who owns it, and any offer of it
raft5fs volume transfer photos bob    # offer it to bob
raft5fs volume offers                 # offers made to you, and by you
raft5fs volume withdraw photos        # take back your offer
```

bob then accepts or declines:

```sh
raft5fs volume accept photos
raft5fs volume decline photos
```

In the web app: the volume's menu → **More** → **Transfer ownership**.
The recipient sees a banner to **Accept** or **Decline**.

- If bob has no read-write share of the volume yet, `transfer` shares it
  with him read-write first (his key must be pinned).
- bob needs room in his quota. Once he accepts, the volume counts against
  him.
- The old owner keeps their share until the new owner revokes it.
- Nothing is encrypted again.

## Volumes without an owner

A volume whose owner was removed, or enrolled again, is an **orphan**.
It counts against nobody until an admin gives it to someone who can write
it. See [Managing users](managing-users.md#orphaned-and-unreachable-folders).

## Search indexing of a volume

The owner of a volume decides whether it is indexed for search, for
everyone. See [Search](search.md#turn-indexing-on-or-off-for-a-volume).
