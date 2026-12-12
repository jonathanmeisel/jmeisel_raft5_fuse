# Backup and restore

The store keeps a copy on every node, which protects against a dead disk,
not against a mistake: a bad deletion or a bug reaches every node at
once. Snapshots help with deletions, but they live on the cluster. A
**backup** copies a snapshot to a separate S3-compatible bucket, the
*backup space*, ideally in another region.

A backup holds:

- **the store's own backup of the snapshot**: every key, account, group
  and ACL, sealed to an **operator key pair**;
- **every object the snapshot points to** (large files' blocks). Backups
  share objects, so each copies only the objects no earlier backup has.

Everything users sealed stays sealed. The operator key also seals what
the store holds in clear (login verifiers, sizes, the tree's shape), so
whoever can read the backup space can't use those either. How backups are
sealed is in [Encryption](../architecture/encryption.md#backups).

## Set up backups

### With the `deploy/` scripts

1. **Make a backup bucket**, not `S3_BUCKET`, ideally in another region,
   with a key that can read, write, delete and list under `BACKUP_PREFIX`.
2. **Make the operator key pair** (X25519 and ML-KEM-768, after
   `./build.sh`):

   ```sh
   ./secrets.sh operator                             # the private key into the cluster repo
   ./secrets.sh operator /media/usb/raft5fs-backup.key   # or into a file, to keep offline
   ```

   The public key goes to `secrets/backup.pub`. In the repo, the private
   key is sealed to the CA and recovery identities only, so neither the
   deploy identity nor the nodes can open it. The first form refuses
   if those are X25519 identities (`age1...`, not `age1pq1...`), which
   would undo the point of a post-quantum key. Keep a second copy of an
   offline file: without the private key, no backup opens.

3. **Configure:** set `BACKUP_BUCKET`, `BACKUP_ENDPOINT`, `BACKUP_REGION`
   (and `BACKUP_PATH_STYLE=yes` for MinIO) in `cluster.conf`, then:

   ```sh
   ./secrets.sh edit backup.env   # RAFT5FS_BACKUP_ACCESS_KEY=...  RAFT5FS_BACKUP_SECRET_KEY=...
   ./install.sh --all
   ```

4. **Turn on nightly backups:** `NIGHTLY_BACKUPS=yes` (and `BACKUP_KEEP`,
   default 14), then `./install.sh --all`.

Every node then gets `raft5fs-nightly-backup.timer`: 03:00 UTC on the
first node, and 20 minutes later on each next one.

- It backs up that day's snapshot, `daily-<date>`, taking it if it isn't
  there yet. With daily snapshots off, it takes `nightly-<date>` for the
  backup and removes it after.
- It deletes nightly backups beyond the newest `BACKUP_KEEP`. It never
  deletes backups with other names.
- The first node to run does the work; the others find it done.
- A failure fails the unit. `./status.sh` shows it, and `journalctl -u
  raft5fs-nightly-backup` says why.

### By hand

Make the operator key pair on a machine you trust, give the servers only
the public key, and keep the private key offline: it opens the store
contents of every backup.

```sh
raft5fs-server backup keygen backup.key     # also writes backup.key.pub
```

The backup options, with the space's credentials in
`RAFT5FS_BACKUP_ACCESS_KEY` and `RAFT5FS_BACKUP_SECRET_KEY`:

```sh
BACKUP="--backup-endpoint https://... --backup-bucket raft5fs-backups \
        --backup-region ... --backup-public-key backup.key.pub"
```

`--backup-prefix` (default `raft5fs-backup/`), `--backup-path-style` and
`--backup-ca` work as their `--object-*` counterparts.

## Replace the operator key

Do this if the private key may have leaked, or to replace a key made
before protocol 15, which is X25519 alone. `./fsadmin.sh backup list` marks
the backups sealed to such a key with `old key (X25519)`, and `backup
create` warns about it.

1. Build and install servers of this version or later first: older ones
   can't read the new public key.
2. Make the new pair, commit, and install its public key:

   ```sh
   ./secrets.sh operator             # or with a file, as above
   ./install.sh --all
   ```

   An earlier `operator/backup.key` is kept as
   `operator/backup-until-<date>.key`.
3. Take a backup, and [check that it opens](#check-that-a-backup-opens)
   with the new key.

Each backup opens only with the key it was sealed to. **Keep the old
private key until the last backup sealed to it is gone.** If the old key
leaked, or X25519 is the worry, those backups are the ones to delete
(`./fsadmin.sh backup del <NAME>`), once newer ones have been checked. The
nightly job also deletes its own beyond `BACKUP_KEEP`.

By hand: `raft5fs-server backup keygen new.key`, then give the servers
`new.key.pub`.

## Take a backup

Snapshot first, then back up the snapshot under its name.

With `deploy/`:

```sh
./fsadmin.sh snapshot create before-cleanup
./fsadmin.sh backup create before-cleanup
./fsadmin.sh snapshot del before-cleanup   # the backup doesn't need it
./fsadmin.sh backup list
./fsadmin.sh backup del before-cleanup     # also deletes objects no other backup uses
```

By hand, with the store options, the object options if the filesystem
keeps objects (`$OBJECTS`), and the backup options:

```sh
raft5fs-server snapshot create nightly-1 $STORE https://127.0.0.1:27051
raft5fs-server backup create nightly-1 $STORE $OBJECTS $BACKUP https://127.0.0.1:27051
raft5fs-server backup list $BACKUP
raft5fs-server backup del nightly-1 $STORE $BACKUP https://127.0.0.1:27051
```

- A backup is whole once its manifest is written, last. One that fails
  part way leaves files with no manifest, which the next `backup del`
  cleans up.
- An object the snapshot points to that is missing fails the backup,
  rather than leaving a backup that can't be restored.
- Once a backup is made, its snapshot can go.
- `backup del` deletes the backup, then every object in the space that no
  other backup needs. It leaves the snapshot.
- One backup job (create or del) runs at a time, on any node. Another
  waits for it to finish, or for its lease to run out after ten minutes.

## Check that a backup opens

Do this now and then. It needs the CA identity, which opens the operator
key:

```sh
eval "$(./unlock --ca /media/usb/ca.age)"
. $RAFT5FS_CLUSTER/cluster.conf
eval "$(./secrets.sh show backup.env | sed 's/^/export /')"
./out/bin/raft5fs-server backup fetch-kv nightly-2026-10-24 /dev/shm/kv.test \
    --backup-private-key <(./secrets.sh show operator/backup.key) \
    --backup-endpoint "$BACKUP_ENDPOINT" --backup-bucket "$BACKUP_BUCKET" \
    --backup-region "$BACKUP_REGION" --backup-prefix "$BACKUP_PREFIX"
shred -u /dev/shm/kv.test
```

For an older backup, use the key it was sealed to
(`operator/backup-until-<date>.key`). "not sealed to this key" also says
whether the backup wants an older or a newer kind of key. With the key
kept offline, give its file to `--backup-private-key`.

## Restore

A restore makes a new store and fills an empty bucket. Accounts, groups
and ACLs come back with the store. Snapshots don't.

### With the `deploy/` scripts

After losing the cluster, the bucket, or both:

1. **Make new VMs and install them,** following
   [Cluster deployment](cluster-setup.md#create-a-new-cluster) steps 1, 2,
   6 and 7, with the cluster repo you have. New VMs only have root SSH:
   set `SSH_USER=root` and `SSH_HARDEN=no` for now. If the public IPs
   changed, update `NODES` and run `./certs.sh` with the CA identity,
   which reissues the public certificate. Users' profiles then need the
   new addresses too, unless the nodes have DNS names.
2. **Put the objects back,** before anything serves, if the large-files
   bucket was lost:

   ```sh
   ./fsadmin.sh backup restore-objects nightly-2026-10-24
   ```

   This copies them into `S3_BUCKET` under `S3_PREFIX`, which must be
   what the backed-up filesystem used.
3. **Open the store backup** on your machine, as in
   [Check that a backup opens](#check-that-a-backup-opens), but write it to
   `/dev/shm/store.backup`. Copy it to the first node:

   ```sh
   scp /dev/shm/store.backup root@<node1 IP>:/root/
   ```

4. **Bootstrap from it:**

   ```
   ./admin-shell.sh node1
   raft> bootstrap node1 --restore-from /root/store.backup
   raft> add_server https://10.10.0.2:27052
   raft> add_server https://10.10.0.3:27052
   raft> quit
   ```

   There is no `create_user` or `group_add` to do.
5. **Finish:** `./install.sh --all`, harden SSH again (step 10 of
   [creating a cluster](cluster-setup.md#create-a-new-cluster)), and delete
   `store.backup` on the node and in `/dev/shm`: it holds the store's
   contents in clear.
6. **Tell users** to run `raft5fs reset-versions` on each native device
   and restart their mounts, and to use the button beside the warning in
   the web app (see [below](#after-a-restore-users-must-reset-versions)).

Practise this once on a scratch cluster before relying on it.

### By hand

1. Copy the objects into the bucket the restored servers will use, under
   the same prefix as before:

   ```sh
   raft5fs-server backup restore-objects nightly-1 $OBJECTS $BACKUP
   ```

2. Open the store contents with the private key:

   ```sh
   raft5fs-server backup fetch-kv nightly-1 store.backup \
     --backup-private-key backup.key $BACKUP
   ```

3. Start a new, empty store node ([Manual setup](manual-setup.md#3-start-and-bootstrap-the-store))
   and bootstrap it from the backup:

   ```
   raft> bootstrap n1 --restore-from store.backup
   ```

4. Start the filesystem servers. Users log in as before.
5. Delete `store.backup`.

### After a restore, users must reset versions

Each device remembers the newest key records and pins it has seen, and
refuses older ones, because a server rolling back data would look the
same. After a restore, every device says that the servers handed back
something older. Users then run, on each native device:

```sh
raft5fs reset-versions
```

and restart any mount. In the web app, a button beside the message does
the same. See [History](../user-guide/history.md#after-a-restore-from-backup).

What users did after the backup was taken is lost. Shares made and keys
changed since then must be made again.

## Other copies

A copy of the store made some other way than `backup create` doesn't copy
objects. Its pointers may name objects that garbage collection has
deleted since. Bucket versioning, with old versions expiring after a few
days, is a safety net for that, and for garbage collection in general.
