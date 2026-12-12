# Threat model

raft5fs is built for **confidentiality against the servers**: whoever
runs the filesystem servers, holds the store, or runs the buckets, can't
read what users store. It doesn't try to stop a server from losing,
withholding or rolling back data.

## Who is trusted with what

| Party | Trusted with |
|---|---|
| A user's own devices | Everything that account can reach. A device that someone took over can read and change all of it. |
| The people a user pins | Whatever they share with the user, and whatever the user writes into it (see [A pin is trust in a person](#a-pin-is-trust-in-a-person)). |
| Filesystem servers and the store | Availability, freshness, and the metadata listed below. Not contents, names or keys. |
| The bucket's operator | Availability of large files' blocks. |
| The web app's host (GitHub Pages, the domain's DNS) | The web app's code, on every visit (see [Hosting the web app](../admin/web-app-hosting.md#what-the-web-app-trusts)). |
| The backup operator key | The store's contents in every backup, but not what users sealed. |

## What the servers can't do

- **Read file contents or names**: of files, folders, or what a share is
  called. Search indexes are files, sealed the same way.
- **Forge or alter what is sealed** without the change being detected
  when it is read.
- **See a password.** They hold what a login checks and what the private
  key is wrapped under, so whoever has the store can test password guesses
  offline, at the cost of Argon2 for each guess.
- **Get a key sealed to anyone the people sharing it didn't share it
  with.** Who each folder is shared with is kept sealed under its key, and
  a client re-seals keys only to who is on that list.
- **Point a name at another file.** Every name is sealed bound to the
  inode it names.
- **Pass off a share as from a pinned user**, or with a label its sender
  didn't choose: grants prove who made them, and labels are signed.
- **Read a public link's secret**: it travels in the URL fragment, which
  browsers never send.
- **Make an invitation proof or an introduction that checks.**

## What the servers can see

- The shape of the tree, inode numbers, sizes, permission bits and times.
- With large files in a bucket, which of a file's blocks are read and
  written, and when. The bucket's operator sees each object's size, the
  inode it belongs to, and when it is read or written.
- Who is granted what, read-only or not, who made each grant (it names
  its sender in clear), and who reads and writes which inodes, and when.
- The activity log, for 7 days (`--activity-days`): who created, edited,
  renamed, moved, deleted or shared what. Its names are sealed as the
  folders' are. The servers vouch for who did what: nothing in it is
  signed.
- The names of snapshots, which are chosen in clear.
- Which volumes are indexed for search, how big each index is, and which
  device indexes it when.
- The tag each name is filed under. The tag doesn't change when the
  directory's key does, so someone revoked who also got hold of the raw
  store could test guesses at the names of new files in a directory they
  used to have.
- Account names, capabilities, quotas, and who invited whom.
- From which address each login comes.

## What the servers can always do

As the ones holding the data, they can:

- **lose it or withhold it.** A chunk withheld reads as zeros, like a
  hole;
- **change what isn't sealed**: sizes, times, permission bits, the tree's
  shape. A changed size makes a file shorter or longer;
- **hand back an older version** of something that was really written
  once. Sealing proves where data came from, not that it is the latest.
  Devices refuse key records and pin lists older than ones they have seen
  (see [Encryption](encryption.md#rollback-protection)), but a device that
  has seen nothing can't tell: a server colluding with someone revoked
  could hand a new device the old key, and have what it then writes sealed
  under a key they had;
- **show a user a share it made up, from a user it made up**, which stays
  read-only until the user pins the sender. The pins are what stop it
  reading what users share with each other, so check fingerprints;
- **hold back a proof or an introduction**, which leaves fingerprints to
  read as before;
- **show a link's maker a wrong note**: the note is sealed so only its
  maker can read it, but anyone could have sealed it;
- **refuse access**, or remove a grant.

Rollback and freshness protection for data integrity is not a goal.
Integrity checks cover authenticity, not recency.

## Read-only is the servers' rule

Anyone with a folder's key, read-only or not, can write that folder's
sealed grantee list. Read-only is enforced by the servers, not the keys.
So someone with a read-only grant and the raw store could get a key
sealed to an account of theirs at the next revocation.

## A pin is trust in a person

A share is believed because the person you pinned sealed it, whatever it
is a share of. So someone you pinned, working with a server, could give
you a share of any folder with a key of their choosing, and read what you
then write there. Pin only people you would share with. Likewise, a
device of an introducer that someone took over could vouch for false keys
to those who marked them.

## Revocation

- What is written after a revocation is sealed under keys the revoked
  user never had.
- What they could read before, they may have kept.
- What was written before stays sealed under old keys, which they had,
  until it is re-sealed. This matters only if they also get the raw store.
- Snapshots taken while they held the grant still show it to them.
- Removing an account doesn't rotate keys. Revoke its shares first to shut
  it out of what is written later.
- An expired public link keeps its grant until revoked, and the folder
  isn't re-keyed until then.

## If elliptic curves are broken

Public-key sealing doesn't rest on elliptic curves alone. Suppose someone
can break X25519, with an ordinary computer or a quantum one, and has a
copy of the whole store, its backups and the buckets.

| | Accounts and data moved to post-quantum keys | Legacy (before protocol 15, or not moved yet) |
|---|---|---|
| Contents, names and labels | Stay sealed: opening a grant also takes ML-KEM-768. | Readable: one grant opened gives the folder's key, and the keys of everything below it. |
| Shares made to look as if from a pinned person | Refused once the account's floor is up: they need an ML-DSA-65 signature. In a snapshot they can still be faked, but nothing is ever written there. | Possible. |
| An account's pins, and the links and invitations in them | Stay sealed: they don't use public-key cryptography. | Readable. |
| A false key change for someone | Refused: it needs their hash-based key-change key. | Possible once, as a **vouched** key, which clients ask to check in person. |
| A backup's store contents | Stay sealed, with an operator key made since protocol 15. | Readable. |

Moving an account isn't enough by itself, because old copies stay as they
were:

- A grant that was ever sealed the legacy way gives the folder's key as it
  was then. `raft5fs rotate` replaces those keys and seals the data again.
- Old snapshots, backups and bucket versions still hold the old grants
  and the data under the old keys. Only deleting them helps, and it
  doesn't reach copies that someone already took.
- A directory's name key doesn't change. Someone who got it can test
  guesses at names there, new ones too, against the raw store.
- The network is separate. Logins, and what the servers see anyway, are
  only as safe as TLS's own key exchange and certificates. What clients
  seal doesn't depend on it. The native port's certificate is post-quantum
  once the cluster has [a new fs-ca](../admin/changing-algorithms.md#7-a-new-fs-ca);
  the web port's depends on Let's Encrypt and browsers.

[Upgrades](../admin/upgrades-and-releases.md#move-to-post-quantum-keys) has
the steps. The symmetric parts (XChaCha20-Poly1305, SHA-256, HMAC,
Argon2id) are not affected.

## The administrator

- `token.key` lets its holder act as any user, but not read anything
  sealed.
- Admins (and the server's `user` commands) can let anyone enroll again as
  any name, with a new key. They take over the name, not what was shared
  with it: pinned users are told the key changed.
- An invitation vouches for keys, so whoever intercepts one can enroll as
  the user and be trusted by the inviter. Send invitations over end-to-end
  encrypted channels.
- The operator backup key opens the store contents of every backup (what
  the store holds in clear: verifiers, sizes, layout), never what users
  sealed.

## Costs of the design

- The server can't patch an encrypted chunk, so a write smaller than a
  chunk rewrites the whole chunk.
- Each chunk is stored 44 bytes larger.
- In a bucket, a block is replaced whole.
- A grant, a revoke and a move each scan every grant in the filesystem.
- A move gives what moved a new key, and everything under it a new key the
  next time it is written.
- Search must run on clients: devices download and decrypt the index, and
  only native devices can build it.
