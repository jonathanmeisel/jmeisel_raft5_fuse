# Encryption

Clients make and use every secret. The servers and the store hold only
what the `crypto` crate outputs. This page describes each key and what it
seals. The code is in `crypto/src/`; each module's header has the
details.

## Primitives

| Use | Primitive |
|---|---|
| Symmetric sealing (chunks, names, key records, lists, local data) | XChaCha20-Poly1305, random 24-byte nonces, 256-bit keys |
| Public-key sealing (grants, labels, introductions) | X25519 + XChaCha20-Poly1305 (crypto_box) |
| Password stretching | Argon2id, 64 MiB, 3 passes |
| Key derivation | HKDF-SHA-256 |
| Name tags, invitation proofs | HMAC-SHA-256 |
| Fingerprints | SHA-256 of the public key |
| Session tokens (servers only) | HS256 JWT signed with `token.key` |
| Connections (native port, web port, store, object store) | TLS through rustls and aws-lc-rs, offering the hybrid X25519MLKEM768 key exchange first (`proto/src/tls.rs`) |

Every ciphertext is bound, as associated data, to its purpose, its inode,
and its versions. So the server can't use one ciphertext in place of
another: a chunk moved to another index, or a wrapped key copied to
another inode, doesn't open.

## Passwords and logging in

```
password ──Argon2id(salt')──▶ master ──HKDF──┬─▶ auth  → sent at login; server stores verifier(auth)
                                             └─▶ kek   → never leaves the client; wraps the private key
salt' = H(server's salt for the user, user name)
```

- The server keeps the salt and Argon2 settings and gives them out before
  login. The client hashes the salt with the user's name, so even a server
  that gave many users one salt couldn't attack their `auth` values
  together.
- The server stores only `verifier(auth)`, a plain hash: `auth` is already
  256 random bits.
- `auth` and the verifier give no information about `kek`.
- A correct login returns the account's wrapped private key, which the
  client opens with `kek`.

Whoever holds the store can test password guesses offline, at the cost
of Argon2 for each guess. A long password is what makes that hopeless.
The servers also throttle online guessing (see
[Users](../admin/users.md#failed-logins)).

**Sessions.** A login returns a session token: a JWT signed with
`token.key`, naming the account, a binding to its current keys, and an
expiry (`--session-ttl`). Any server can check any other's tokens. A new
password or a new key pair changes the binding, which ends every other
session. The token says nothing about access: grants decide that on every
request.

## Identities

Each account has an X25519 key pair. The private key is random, not
derived from the password, so changing the password only re-wraps it,
and everything sealed to the account stays valid.

The **fingerprint** is the first 132 bits of the public key's SHA-256, as
12 words from the BIP-39 English list (11 bits each), or as hex. No two
words in the list share their first four letters.

## Node keys

Every inode has a **key record** (`0x08` in the store):

| Part | What it is |
|---|---|
| `version`, `parent_version` | In clear: the current key version, and the version of the parent's key that wraps it. The server reads only these. |
| `wrapper` | The current key, sealed under the parent's key at `parent_version`. A volume's root has none: only grants give its key to users. |
| `name_key` | The directory's key for name tags, sealed under the current key. It never changes, because a new name key would mean renaming every entry. A rotation only re-seals it. |
| `history` | Each older version, sealed under the next. Any version opens every older one down to the oldest kept (`base`), never a newer one. |

So a user with a grant of a folder has that folder's key, and, through
the wrappers down the path, the key of everything below it.

**Contents and names.** Chunks and sealed names start with the key
version they were sealed under, in clear. The server checks it (a write
must use the node's current version), and a reader uses it to pick the
right key from the history. A name has two forms: its **tag**,
`HMAC(directory's name key, name)`, which the server files the entry
under; and its **sealed** form, bound to the tag, the parent, the child
inode and the version.

## Rotation, revocation and staleness

A **rotation** gives a node a new key version. The old key is sealed
under the new one into the history, so readers can still open what was
sealed before.

- **Revoking** a share rotates the folder, and seals its new key again to
  each remaining grantee, and under the parent's key (which is why
  revoking a share of a folder needs a share of the folder above).
- A rotation doesn't change the children's keys, so they stay wrapped
  under the old version, which the revoked user had. A child whose
  `parent_version` is older than its parent's `version` is **stale**. The
  server refuses writes below a stale node, and the writer rotates it
  first. So nothing new is ever sealed under a key a revoked user had.
- **Moving** a file or folder to another directory rotates it, for the
  same reason.
- **Re-sealing** (pruning) opens everything under a node that is still
  sealed under old versions, seals it under the current one, and then
  cuts the old versions from the history. A pruner rotates a folder's
  stale children before it cuts the folder's own history, so everything
  still under a revoked key has itself or a folder above it in the queue.
  The server refuses a cut that would leave data no key opens.

## Grants

A **grant** holds a folder's key, sealed from the granter to the grantee:
an authenticated box between their key pairs.

- The granter's name is in clear at the start, so the grantee knows which
  public key opens the box. Opening it proves which key pair made it.
- The granter's name is also inside the box, with the grantee's public
  key and the inode. So the server can't show a box as from another user,
  to another user, or for another inode.
- A grant is only as safe as the grantee's trust in the sender's key. A
  server can make up a user and a grant from it, but it can't show that
  grant as from a user the grantee has pinned. Clients treat shares from
  unpinned senders as read-only.

**Labels** (what a share shows as) are sealed to the grantee and signed
by whoever made the share, so the servers can't pass a share off as
something else. The grantee re-signs a label after checking it. A label
that no one checked shows as "(unverified)".

**Grantee lists.** The server keeps the grants and says who has them. If
it could add a name to that list, the next rotation would seal the new key
to anyone it chose. So beside the grants, each granted node has a list of
its grantees (name, the public key their grant was sealed to, writable or
not), **sealed under the node's own key**. A rotation seals the new key
only to users on this list, with the keys on it. The server can remove a
grant (it can always refuse access), but can't add one. Only a list under
the node's current version counts, because a revoked user could write one
under an old version. A public link's entry also holds the link's secret,
so whoever can change the folder can show the link again.

## Pins

An account's trusted keys (its pins) are sealed for the servers to keep,
so that all its devices trust the same keys.

- The list is sealed under a key that only the account's private key
  gives, and bound to the account's name. The servers can't read it, or
  add or change an entry.
- Each entry has a time, and a forgotten key stays as an entry with no
  key, so devices that merge their changes agree on the latest.
- Each list has a counter, sealed with it, that goes up with every change.
  A device remembers the highest it has seen and refuses a lower one.
- Each pin records how its key was checked (fingerprint, invitation,
  introduction) and whether its holder is an introducer.
- The list also holds the secrets of the account's open invitations, so
  whichever of its devices is online next can check the new account's
  key.

Native devices also keep pins in `known_keys`, one file per filesystem,
named from the CA certificate the profile trusts.

## Rollback protection

Each device remembers the newest key-record version it has seen for each
node, and the newest pin counter, and refuses anything older. This stops a
server from handing back an old key record, which could make a device seal
new data under a key a revoked user has, or an old pin list, which could
bring back a replaced key. A device that has seen nothing has nothing to
compare with. `raft5fs reset-versions` forgets these, after a real
restore only.

## Invitations and introductions

**Invitation proofs.**

1. The inviter's client makes a secret and puts it in the invitation,
   which travels to the new user on a private channel. The servers never
   see it. The inviter's pin list keeps the secret.
2. The new user's client sends an HMAC of its new public key under that
   secret with its enrollment. The servers keep it (`0x06 v/`).
3. The inviter's client checks the proof against the key the servers give
   for the new user. A server that gives another key can't make a proof
   for it without the secret.

The invitation also holds the inviter's public key, so the new user
trusts the inviter.

**Introductions.** When someone checks a new key, their client seals it
in an authenticated box from them to each account whose key they checked
themselves. The servers store the boxes (`0x06 i/`) and can't read them
or make one that opens. A recipient trusts the key only if it marked the
sender as an introducer. Introductions go one step only: a key learned by
introduction isn't passed on. Old ones are dropped when read.

## Device-local data

What one device keeps of the account's data for itself, such as a
downloaded search index, is sealed under a key that only the account's
key pair gives, and each piece is bound to its name. A copy of the
device's storage is ciphertext to anyone who can't log in as the account.
A browser that stays logged in keeps the account's unlock keys under a
non-extractable WebCrypto key.

## Backups

- Each backup has its own random data key, sealed to the operator's
  public key as an anonymous sealed box. The servers that take backups
  can seal but never open one.
- The store's backup file is cut into parts. Each part is sealed under the
  data key, bound to the backup's name, its index, and whether it is the
  last. So a part doesn't open in another place or another backup, and a
  cut-short file doesn't open as whole.
- Objects are copied as they are: already sealed by clients.

## Public links

A public link is an account whose password is a random secret in the
URL's fragment, which browsers never send to a server. It logs in like
any account, and holds a read-only grant of one folder. Its note (which
folder it is for) is sealed so that only its maker can read it, but
anyone could have sealed it.
