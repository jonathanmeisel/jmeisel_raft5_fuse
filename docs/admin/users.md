# Users and capabilities

Users are managed in two ways:

- **On the servers**, with `raft5fs-server user ...`. On a `deploy/`
  cluster, `./fsadmin.sh user ...` runs it on a node with the right store
  options. This always works, so it is the way back in if no admin can
  log in.
- **By accounts with the `admin` capability**, from the web app's
  **Users** screen or `raft5fs admin ...`. See
  [Managing users](../user-guide/managing-users.md).

## Commands

```sh
./fsadmin.sh user add alice                       # prints an invitation
./fsadmin.sh user add carol --no-volumes          # sees only what is shared with her
./fsadmin.sh user add dave --admin --links --quota 10G
./fsadmin.sh user set alice --admin on --links on
./fsadmin.sh user set alice --quota 10G           # K, M, G, T: powers of 1024
./fsadmin.sh user set alice --quota none          # no limit (the default)
./fsadmin.sh user list                            # with capabilities, under whoever invited each user
./fsadmin.sh user del alice                       # the account, and every share made to it
```

`./fsadmin.sh <node> user ...` runs on another node than the first.

Without `deploy/`, the same with `raft5fs-server` and the store options
(see [Manual setup](manual-setup.md#4-start-the-filesystem-server)):

```sh
raft5fs-server user add alice --invite-server https://fs1.example.com:27060 \
  --invite-ca fs-ca.pem $STORE https://127.0.0.1:27051
raft5fs-server user set alice --admin on $STORE https://127.0.0.1:27051
raft5fs-server user list $STORE https://127.0.0.1:27051
raft5fs-server user del alice $STORE https://127.0.0.1:27051
```

## Capabilities

Capabilities decide what a user may start, beyond what is shared with
them.

| Capability | Lets the user | Default |
|---|---|---|
| `volumes` | make volumes (top-level folders) | on for `user add`, and for every user added before capabilities existed |
| `links` | make public links | off |
| `admin` | manage users (web app **Users**, `raft5fs admin`) | off |

| Option | Meaning |
|---|---|
| `--volumes [on\|off]`, `--links [on\|off]`, `--admin [on\|off]` | Turn a capability on or off. Bare means on. |
| `--no-volumes`, `--no-links`, `--no-admin` | The same as `off`. |
| `--quota <SIZE\|none>` | How much the volumes the user owns may hold, whoever writes there. |

`user add` applies them to a new user, or to an existing user's current
capabilities. `user set` changes an existing user's. A user without
`volumes` who is given only read-only shares can't change anything.

Make your first admin with `user add <name> --admin` or `user set <name>
--admin on`. Admins can then do the rest from the web app.

## Invitations

`user add` issues a one-time enrollment code. With the invite options it
prints an **invitation**: one line (`raft5fs-invite:1:...`) holding the
code, the filesystem servers' addresses and their CA certificate, which
is all `raft5fs enrol` and the web app need.

| Option | Meaning |
|---|---|
| `--invite-server <URL>` | A filesystem server, as users reach it (`https://...`). Repeatable. |
| `--invite-ca <PEM>` | The CA certificate users' clients should trust for those servers. |
| `--invite-server-name <NAME>` | The name to check the servers' certificates against, if not the addresses' hosts. |

The serving servers need the same options, so that the invitations admins
issue from their clients are whole. `deploy/` sets them from `NODES` and
`fs-ca.pem`; without them an admin gets only a code.

- An invitation is as secret as its code: whoever has it can enroll as
  the user. Hand it to the user alone, in person or over an end-to-end
  encrypted messenger.
- It works for 14 days. `raft5fs admin users` shows who has one waiting,
  and whose has expired.
- An invitation from `raft5fs-server user add` doesn't vouch for keys (no
  person made it). The new user and the people who share with them check
  fingerprints. One from an admin's client does vouch (see
  [Trusting keys](../user-guide/trust.md#invitations)).
- A new code for an existing user lets them enroll again after forgetting
  their password, with a new key pair.

## Removing users and re-enrolling

- `user del` removes the account and every share made to it. A mounted
  user who is removed is refused within `--identity-ttl` (5 seconds by
  default).
- Removing an account doesn't give anything new keys, as a revoke does.
  To shut someone out of what is written from then on, even if they get
  hold of the raw store, revoke their shares first.
- Removing a user, or letting them enroll again, leaves what only they
  could reach (their own volumes, unless shared) in the store and object
  storage, sealed under keys nobody has. Such folders are listed by
  `raft5fs admin unreachable` (web app: **Users** → orphaned folders) by
  size and age, and an admin can delete them. Their volumes become
  orphans, which an admin can give to someone who can write them (`raft5fs
  admin orphans`, `raft5fs admin assign`). See
  [Managing users](../user-guide/managing-users.md#orphaned-and-unreachable-folders).
- Re-enrolling gives the user a new key: everything shared with them, their
  own volumes included, has to be shared again, and those who share with
  them are told their key changed.

## Quotas and folder sizes

Each volume has an owner, whoever made it, and everything in it counts
against the owner, whoever writes it.

- Quotas are soft. One server at a time measures every folder and every
  owner's usage every `--usage-interval` seconds (default 600; 0 never).
  Between runs, each server adds what is written and deleted within a
  second. A write that would take the owner over their quota fails
  (`EDQUOT`, "alice's storage is full"). Deleting always works.
- Usage is file sizes as users see them. Snapshots, backups, encryption
  overhead and garbage not yet collected don't count.
- Volume owners and admins can cap one folder with `raft5fs folder limit`
  (see [Storage and ownership](../user-guide/storage.md)).
- An admin can measure storage now from the web app's **Users** screen.

## Public links

Each public link is an account of its own (`link-` and 12 letters). `user
list` shows each link under the user who made it, and `user del` removes
one like any account. See [Public links](../user-guide/public-links.md).

## Failed logins

Each server counts failed password guesses for each name and each
address.

- After 5 different wrong passwords for a name, or 20 from one address,
  attempts are refused for a second, doubling up to a minute: "too many
  failed logins". The right password waits too, because checking it would
  tell a guesser it was right. Sessions already open carry on.
- Anyone can use up a name's failures, which can keep its owner out for
  up to a minute at a time while it goes on. A restart clears the counts.
- The counts are per server, so a guesser can try each server in turn.
  That still leaves about 1,500 guesses a day per name, per server.
- Repeating one wrong password counts once, so a mount left running after
  a password change doesn't lock its owner out.
- A success clears the name's count, not the address's.
- Public links have no count by name: their secrets can't be guessed,
  and a stranger mustn't be able to block a link for everyone.

New passwords must also not be ones that guessers try early, such as a
common word with numbers after it.
