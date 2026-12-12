# Sharing

You share **folders**, never single files. A share (a *grant*) covers the
folder and everything below it, and is either read-only or read-write.

## Share a folder

```sh
raft5fs grant photos/2024 bob --ro --name from-alice \
    --fingerprint 'bob's twelve words'
```

| Part | Meaning |
|---|---|
| `photos/2024` | The folder, as your root shows it. |
| `bob` | The account to share with. |
| `--ro` | Read-only: bob's writes below it fail with "Read-only file system". Without it, bob can change anything below it, and share it further. |
| `--name <LABEL>` | What it shows as in bob's root. Default: the folder's own name. A `/` puts it in a group (below). |
| `--fingerprint <WORDS or HEX>` | bob's fingerprint, as he read it to you. Needed the first time you share with him, unless you already trust his key (an invitation, an introducer, or `raft5fs trust`). See [Trusting keys](trust.md). |

To share a folder you need a read-write share of it. You have one of
every volume you made.

In the web app: the folder's menu → **Sharing** → **Share with someone**.
Choose read-only or read-write; the default is read-write. The dialog asks
for the person's safety code when it needs one.

### Who has it

```sh
raft5fs grants photos/2024
```

lists who holds a share of the folder, read-only or read-write, including
public links. In the web app, **Sharing** shows the same list and names
the volume's owner, who can't be revoked.

## How shares combine

- Shares decide all access, and the servers check them on every request.
  A share taken back stops even files that are open, at once.
- A share of a folder inside one that bob already holds doesn't show in
  his root: he reaches it through the outer one.
- bob may write wherever any of his shares above is read-write. So a
  read-write share of `photos/2024` inside a read-only share of `photos`
  lets him change `2024` and nothing else, and a read-only share inside a
  read-write one takes nothing away.
- Shares from people bob doesn't trust yet are read-only for him until
  he checks the sharer's key. See [Trusting keys](trust.md).

## Groups

Each person's root is their own view, so a label can hold a `/`:

```sh
raft5fs grant cs101/assignments bob --ro --name CS101/assignments
raft5fs grant cs101/bob bob --name CS101/bob
```

bob's root shows one folder, `CS101`, holding those two. He can't see
that anything else is in `cs101`, or who else has a share of it.
Everything counts against the owner of `cs101`, so a size limit on each
person's folder stops one person filling it for everyone (see
[Storage and ownership](storage.md#folder-size-limits)).

- A group isn't a real folder: it holds only shares, and disappears when
  the last one goes. A `mkdir` in a group makes a new volume with the
  group in its label.
- Groups go up to 8 names deep.
- Two shares with the same label show as `assignments` and
  `assignments (2)`. Groups with the same name merge, whoever shared
  them.
- Only a share from someone you have checked joins a group, because
  anyone can choose any label. Until then it shows in the root as
  `CS101-bob`.
- A group's menu in the web app offers only **Download as ZIP**.

### Show a share under another name

```sh
raft5fs relabel CS101/bob 2026/CS101/bob
```

changes how a share shows, for you only. In the web app: the share's menu
→ **More** → **Show as**, or rename it.

## Revoke a share

```sh
raft5fs revoke photos/2024 bob
```

In the web app: **Sharing** → **Revoke…** beside the person.

Revoking a share of a folder needs a share of the folder above it (its
new key is sealed under that one's), except for a volume. The revocation
gives the folder a new key, and everything under it gets a new key before
anything new is written there. So what is written after the revocation is
sealed under keys bob never had.

What revoking can't do:

- take back what bob could read before. He may have kept a copy;
- hide snapshots taken while he held the share. They still show it to him
  (see [History](history.md)).

## Re-sealing after a revoke

What was written before the revocation stays sealed under the old keys,
which bob had, until the folder is **re-sealed** (pruned): everything
under it is sealed again under the new keys, and the old keys are
dropped. This matters only if bob also gets hold of the raw store, but it
is worth finishing.

- A revocation queues the folder for re-sealing on the servers, and
  returns at once.
- A running mount or WebDAV server of anyone who can write the folder
  works through the queue in the background, one item at a time, leaving
  the servers to what you are doing.
- The web app doesn't re-seal. If nobody who can write the folder runs a
  native device, the old data stays under the old keys.
- Whoever re-seals a folder claims it on the servers, so other devices
  leave it alone. A claim lasts two minutes unless renewed, and a mount
  that stops gives it up.
- A re-seal rewrites everything under the folder, so a big tree takes as
  long as uploading it again.

To re-seal now, in the foreground:

```sh
raft5fs prune                       # everything queued, now
raft5fs prune --status              # what is queued, and who is re-sealing it
raft5fs prune photos/2024           # one folder, queued or not
raft5fs prune photos/2024 --dry-run # count what it would do; change nothing
raft5fs prune --all                 # everything shared with you read-write
```

### Look at a folder's keys

```sh
raft5fs keys photos/2024            # key version, whether it waits to be
                                    # re-sealed and who claims it, whether its
                                    # parent's key moved on, who it is shared with
raft5fs keys photos --deep          # also count what below it is still under
                                    # old keys (as prune --dry-run does)
```

It shows versions and names only, never a key.

## Post-quantum sealing

Shares are sealed with keys that should hold even against a quantum
computer (see [Encryption](../architecture/encryption.md#suites)).
Accounts, shares and data from before that are moved once. Your
administrator says when.

1. **Update raft5fs on all your devices, then log in once.** Your account
   gets its new keys by itself. After that, older versions of raft5fs can't
   log in to your account.
2. **Seal your shares again.** The web app does this at each login. On the
   command line:

   ```sh
   raft5fs reseal-grants
   ```

   It names anyone who hasn't logged in with an updated app yet. Run it
   again after they have.
3. **Give your folders new keys,** once everyone you share them with has
   done step 1:

   ```sh
   raft5fs rotate --all            # every share you can write
   raft5fs rotate photos/2024      # or one folder
   ```

   This seals all the data again, so it takes as long as reading and
   writing everything. If it stops, run it again: it goes on where it
   stopped. A running mount also finishes it in the background. The web app
   can't do this. Public links keep their addresses.
4. **Refuse the old sealing:**

   ```sh
   raft5fs suite                   # what still uses it, and what to do about each
   raft5fs suite 1                 # refuse it, on all your devices, for good
   ```

   It refuses to go up while a share would stop opening or could no longer
   be revoked. `--force` raises it anyway. The web app raises it by itself
   once nothing old is left.

## Shares in the activity log

Sharing, revoking, and making or removing a public link show in the
folder's activity log, for those who can change the folder. Someone who
can only read it doesn't see who else has it. See
[History](history.md#a-folders-activity).

## Removing a user

When an admin removes an account, every share made to it goes too, and
it is refused within seconds. But removing an account doesn't give
anything new keys. To shut someone out of what is written from then on,
even if they get hold of the raw store, revoke their shares first.
