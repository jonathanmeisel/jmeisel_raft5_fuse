# History

raft5fs keeps two kinds of history:

- **Snapshots**: read-only copies of the whole filesystem. A cluster set
  up with the `deploy/` scripts takes one each hour and keeps a day of
  them, and one each day and keeps a week of them. Administrators can
  also take them by hand (see [Snapshots](../admin/snapshots.md)).
- **The activity log**: who created, edited, renamed, moved, deleted or
  shared what, in each volume. The servers keep it for 7 days.

## Browse snapshots

Every mount and WebDAV server shows the snapshots under `.snapshot` in
the root. `ls` doesn't list it, so `find` and backups of the mount don't
wander into it, but you can go into it:

```sh
ls ~/raft5fs/.snapshot
ls ~/raft5fs/.snapshot/daily-2026-10-06/photos
cp ~/raft5fs/.snapshot/daily-2026-10-06/photos/cat.jpg ~/raft5fs/photos/
```

Under each snapshot is **your root as it was then**: what was shared with
you when it was taken, under the names it had then, and everything under
it as it stood, including volumes and files deleted since.

- What was shared with you only later isn't there.
- What was taken back from you since is still there.
- After you enroll again with a new key, snapshots from before stay
  sealed to your old key, and you can't open them.
- Nothing in a snapshot can be changed.

## A file's versions

```sh
raft5fs versions photos/cat.jpg
```

lists each version of a file or folder once (snapshots that hold the same
version share a line), with when it was edited and where to find it
under `.snapshot`. It looks up each snapshot at the same path, so a file
renamed since isn't found in older snapshots.

In the web app: the file's menu → **History**. It lists the versions and
the changes between them, and opens, downloads or restores one. **Restore…**
puts it back either as a copy beside the file, or in place of the file.

## A folder's activity

```sh
raft5fs activity photos              # the newest page
raft5fs activity photos --all        # every line the servers keep
```

lists what changed in a folder and below it, and who changed it, newest
first.

- Shares, revocations, and public links made or removed show only to
  those who can change the folder. Someone who can only read it doesn't
  see who else has it.
- A person editing a file makes at most one line every 10 minutes.
- The servers vouch for who did what. Nothing in the log is signed.

In the web app: the folder's menu → **History**. A name in it opens that
file's versions.

## Restore deleted files in the web app

Turn on **Show deleted** in the folder menu (the folder button in the
header). The folder then also shows, greyed out, what its snapshots hold
that it doesn't hold now:

- **Restore** puts a deleted item back where it was.
- **Open** and **Download** (or **Download as ZIP** for a folder) read it
  from the snapshot.
- An item that was moved, not deleted, offers **Go to where it is now**.

On the command line, copy from `.snapshot`.

## After a restore from backup

When an administrator restores the filesystem from a backup, the servers
hand back older key records and older copies of your pins than your
devices have seen. Each device then refuses them and says that the
servers handed back something older, because a misbehaving server would
look the same (see
[Trusting keys](trust.md#protection-against-old-copies)).

After a real restore, and only then, run this on each native device, and
restart any mount:

```sh
raft5fs reset-versions
```

In the web app, use the button beside the message. That device then
accepts what the servers give, and its own pins replace any older ones in
the restored copy.

Don't run it for any other reason: it is exactly what a server rolling
back your data would want you to do.
