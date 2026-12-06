# Managing users

An account with the `admin` capability manages users from the web app
(**Users** in the account menu) or the command line (`raft5fs admin`).
Server administrators can do the same, and more, with
`raft5fs-server user` (see [Users and capabilities](../admin/users.md)).

## Capabilities

Capabilities decide what a user may *start*, beyond what is shared with
them.

| Capability | Lets the user |
|---|---|
| `volumes` | make volumes (top-level folders) of their own |
| `links` | make [public links](public-links.md) |
| `admin` | manage users, as described here |

A user without `volumes` who is given only read-only shares can't change
anything.

## Commands

```sh
raft5fs admin users                       # every user, unused invitation and public link, with capabilities
raft5fs admin invite dave                 # a new user; prints an invitation for dave alone
raft5fs admin invite dave --volumes --links --admin
raft5fs admin set dave --links on --admin off
raft5fs admin set dave --quota 10G        # K, M, G, T: powers of 1024; `none` for no limit
raft5fs admin reenroll dave               # a new invitation, after a forgotten password
raft5fs admin delete dave                 # a user, an unused invitation, or a public link
raft5fs admin orphans                     # volumes without an owner
raft5fs admin assign <INODE> bob          # make bob the owner of one
raft5fs admin unreachable                 # folders that no account can reach any more
raft5fs admin unreachable --delete <INODE>
```

The **Users** screen in the web app does all of these: invite, change
capabilities and quotas, re-enroll, remove (giving the volumes they own
to someone first), measure storage now, and one list of orphaned folders.

## Inviting

`invite` and `reenroll` print an invitation. Send it to the person alone,
in person or over an end-to-end encrypted messenger, not by email:

- it holds a one-time enrollment code, so whoever has it can enroll as
  that user;
- it vouches for keys: your device and theirs trust each other's keys
  without reading safety codes (see [Trusting keys](trust.md#invitations)).

An invitation works for 14 days. `raft5fs admin users` shows who has one
waiting, and whose has expired.

For an invitation to hold the servers' addresses and certificate, the
servers must run with the invite options (see
[Users and capabilities](../admin/users.md#invitations)). Without them you
get only a code.

## Re-enrolling and removing

- **Re-enrolling** gives the user a new key pair. Everything shared with
  them, their own volumes included, has to be shared again, and those who
  share with them are told that their key changed. So an admin could take
  over a name, but not what was shared with it.
- **Removing** an account removes every share made to it, and cuts off its
  sessions within seconds.
- Both leave what only that user could reach (their own volumes, unless
  shared) in the store, sealed under keys that nobody has. `delete` and
  `reenroll` say what that would be, and want `--yes` before they go on.
  The web app's confirmations say so too.
- You can't take away your own `admin` or remove yourself. Another admin
  can, and so can a server administrator, who stays the way back in if no
  admin can log in.

## Orphaned and unreachable folders

- An **orphan** is a volume whose owner was removed or enrolled again, or
  that has none. It counts against nobody. Give it to someone who has
  read-write access to it: `raft5fs admin assign <INODE> <USER>`. The
  inode comes from `admin orphans`, or from the list that `delete` shows.
  It is best to do this before removing the old owner.
- An **unreachable** folder is one that no account can reach any more. Its
  name can't be read, so `admin unreachable` lists it by size and age.
  Deleting it, with everything in it, frees its space. A folder that still
  has a shared folder somewhere inside it stays, as the way down to it.

## Failed logins

The servers slow down password guessing. After 5 different wrong
passwords for a name, or 20 from one address, a server refuses attempts
for a second, doubling up to a minute ("too many failed logins"). The
right password waits too. Sessions already open carry on.
