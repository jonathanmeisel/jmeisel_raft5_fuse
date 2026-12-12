# Trusting keys

## Why keys must be checked

Sharing a folder with bob seals the folder's key to bob's public key, and
only the servers can say what that key is. A server that wanted to read
what you share could give you its own key as bob's. So raft5fs **pins**
keys: the first time you share with bob, you check his key's fingerprint
with him, and his key is pinned. After that, a different key for bob is
refused.

The check works the other way too. bob's device opens a share with the
key of whoever made it, which proves who made it. But a server could make
up a user, and a share from that user, labelled like one bob expects. So
until bob has pinned your key, what you share with him is **read-only**
for him: he can look, but nothing he writes could end up sealed under a
key the server made.

A key can be checked in three ways:

1. **Reading the fingerprint** (safety code) with the person.
2. **An invitation** from that person, or to that person from you.
3. **An introducer**: someone you checked yourself and marked as trusted
   to check others.

## Fingerprints

A fingerprint is twelve words (or 32 hex digits) derived from the public
key. The web app calls it a **safety code**; they are the same words.

- See your own: `raft5fs whoami`, or **My safety code** in the web app's
  account menu. It is worked out on your device from your own key pair.
- Read it to the other person in person, on a call, or over an
  end-to-end encrypted messenger.

Nothing on the servers can tell you what someone's fingerprint should be.
The words have to come from that person, or the check only compares the
server's key with itself.

## Commands

```sh
raft5fs pending                       # what people you don't trust yet share with you
raft5fs trust alice <her twelve words>
                                      # pin her key, if the words match it
raft5fs people                        # whose keys you trust, and how each was checked
raft5fs introducer alice on           # trust the keys that alice checks
raft5fs introducer alice off
raft5fs forget-key bob                # forget bob's pinned key
```

`raft5fs grant --fingerprint` pins the key while it shares.

`raft5fs people` ends with the people whose keys you should still check in
person (see [Vouched keys](#vouched-keys)).

In the web app:

- **Shared with me** lists shares, including those from people not
  checked yet, and checks their safety codes.
- **People** lists whose keys you trust and how: a code read, an
  invitation, or an introduction. It marks or unmarks introducers
  ("Trust people … checks"). A key marked **vouched, check in person** has
  a **Check safety code…** button (see [Vouched keys](#vouched-keys)).
- The share dialog asks for a safety code when it needs one. The code
  input checks each word as you type it.

A running mount takes a new pin the next time it writes there.

## When someone's key changes

A user who forgot their password and enrolled again has a new key pair.
Your devices refuse the new key: "the server gave a different key for bob
than before". Either bob enrolled again, or the server is lying. Check
bob's new fingerprint with him, then:

```sh
raft5fs forget-key bob
raft5fs trust bob <his new words>     # or share again with --fingerprint
```

Then share again with him what you shared before: shares sealed to his
old key don't open with the new one.

## Vouched keys

An account can also get new keys without enrolling again: its old key
proves the new one, and your devices follow by themselves. Nothing shared
between you stops working.

This happens once to every account made before post-quantum keys, at its
first login with an updated app. The old key was of a weaker kind, so its
word isn't worth as much as a check. Your devices take the new key, and
mark it **vouched**: "new key, vouched for by their old one".

Nothing is urgent, but the next time you see or call that person:

1. They open **My safety code** in the web app, or run `raft5fs whoami`.
2. You compare it, in **People** → **Check safety code…**, or with:

   ```sh
   raft5fs trust bob <his twelve words>
   ```

If it doesn't match, don't use the key. Tell your administrator: someone
may have made up the change.

Everyone's safety code changes in that move, so codes written down before
it no longer match. A later change of keys is proved by a stronger key
that each account now has, and needs no new check.

## Invitations

An invitation that a person makes (`raft5fs admin invite`, `raft5fs admin
reenroll`, or the web app's **Users** screen) also carries a secret from
that person's own client, which the servers never see.

- The new user's client proves its new key with this secret when it
  enrolls, and trusts the inviter's key, which the invitation holds.
- The inviter's devices check the proof at their next login or sync, and
  trust the new key.

No fingerprints need reading either way. This is why an invitation must
be sent in person or over an end-to-end encrypted messenger, not by
email: whoever reads it on the way can enroll as the user and be trusted
by the inviter.

An invitation from the server's admin command (`raft5fs-server user add`)
carries no such secret, since no person made it. Keys then have to be
checked by fingerprint.

## Introducers

An introducer is someone whose key you checked yourself (by fingerprint
or invitation), and whose checks you trust. The person who invited you is
one already.

- When an introducer checks someone new, they vouch for that key to
  everyone they checked, in a box that only you can open, with their key.
- You then trust the new key as "introduced by" them.
- It goes one step only. A key you were introduced to isn't passed on,
  and its holder can't be your introducer.

A server can only hold back a proof or an introduction, which leaves the
fingerprints to read as before. It can't make one that checks. But a
device of an introducer that someone took over could vouch for false
keys to those who marked them.

## What a pin means

A pin is trust in a person, not only in a key. A share is believed
because the person you pinned sealed it, whatever it is a share of. So
someone you pinned, working with a server, could give you a share of any
folder with a key of their choosing, and read what you then write there.
Pin only people you would share with.

## Pins on every device

The servers keep a copy of your pins, so that all your devices (other
machines, the web app in any browser) trust the same keys, and you check
each fingerprint once.

- The copy is sealed under a key that only your key pair gives. The
  servers can't read it, or add or change a pin.
- Every login merges this device's pins with the copy, and every trust,
  new key or `forget-key` updates it. Where two devices disagree, the
  latest change wins.
- Enrolling again drops the copy, since a new key pair can't open it.

On a native device, pins live in
`~/.config/raft5fs/filesystems/<id>/known_keys`, where `<id>` comes from
the CA certificate the profile trusts: one file per filesystem, shared by
every command and mount for it, and never chosen by a server.
`--known-keys` puts them elsewhere.

## Protection against old copies

A server could hand back an older copy of your pins, or an older key
record for a folder. An older copy could bring back a key that you have
since replaced, and an older key record could make you seal new files
under a key that a revoked user still has. So each device remembers the
newest it has seen, in files next to `known_keys` (in the browser's
storage for the web app), and refuses anything older. A device that has
seen nothing yet has nothing to compare with.

A real restore from a backup looks the same. See
[History: after a restore from backup](history.md#after-a-restore-from-backup).
