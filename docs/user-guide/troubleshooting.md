# Troubleshooting

## Logging in and enrolling

| Message | Meaning and fix |
|---|---|
| "login refused: the username or password was wrong" | Also what a user who hasn't enrolled yet gets. |
| "login: cannot decrypt the account's private key" | The account has post-quantum keys, and this raft5fs is too old to read them. Update it. |
| "this filesystem needs post-quantum keys: update raft5fs" | The administrator turned the old kind of key off. Update raft5fs. |
| "too many failed logins: try again in N seconds" | Too many different wrong passwords for this name, or from this address. Wait a minute and try again. |
| "no such enrolment code" | The code is wrong, was issued to someone else, or was used: codes work once. Ask for a new invitation. |
| "<user>'s invitation has expired" | Invitations work for 14 days. Ask for a new one. |
| "which profile?" | There is more than one profile. Give `--profile` (`raft5fs profile list`). |
| "refusing to log in without TLS" / "only https:// addresses" | Give `--ca` and `https://` addresses. `--insecure-plaintext` with `http://` is only for throwaway setups. |
| "invalid peer certificate: UnknownIssuer" | This device doesn't trust the servers' certificate. Most likely it was off while the filesystem moved to a new CA. Get the new `fs-ca.pem` from your administrator, in a way you trust, and run `raft5fs profile set-ca fs-ca.pem`. If nobody changed anything, someone may be posing as the server: ask first. |
| "learned the filesystem's new CA certificate from its servers" | Nothing to do. Restart any mount or WebDAV server that was already running. |
| "this says it is for the filesystem that profile <name> uses, but with a CA certificate that <name> doesn't trust" | The invitation or profile line may be a fake. Run `raft5fs whoami --profile <name>` first, to learn a new CA from the servers themselves, then try again. |
| "... known_keys is no longer read" | Pins used to be one file for every filesystem. Move each pin into the file for its filesystem (see [Trusting keys](trust.md#pins-on-every-device)), then remove the old file. |

## Files

| Message | Meaning and fix |
|---|---|
| "Operation not permitted" making a file at the top of a mount | Only volumes go in the root. `mkdir` one, and put files in it. |
| "Read-only file system" | The share is read-only, or it comes from someone you don't trust yet (below). |
| "Disk quota exceeded" (`EDQUOT`), "<user>'s storage is full" | The volume's owner is at their quota, or the folder at its size limit. Delete something, or ask an admin. See [Storage](storage.md). |
| "Operation not supported" reading a large file | Its data is in object storage, and this client is too old to read it. Update `raft5fs`. |
| "Transport endpoint is not connected" | A mount was killed. Run `raft5fs mount` there again; it clears the broken mount first. |
| Large files fail while small ones work | This device can't reach the object store's address. Check the network. |

## Sharing and keys

| Message | Meaning and fix |
|---|---|
| "the server gave a different key for <user> than before" | Either they enrolled again, or the server is lying. Check their fingerprint with them before `raft5fs forget-key <user>`. See [Trusting keys](trust.md#when-someones-key-changes). |
| "Permission denied" writing under something shared with you, "... whose key isn't pinned here" | Whoever shared it isn't trusted yet. `raft5fs pending` shows who; check their fingerprint with them, then `raft5fs trust`. |
| "the server's list of who it is granted to doesn't match the one sealed under its key" | The server says the folder is shared with someone its key holders never shared it with. Nothing was sealed to them. If the name is no one you know, revoke it, and tell your administrator. |
| "... can't reach" (revoke) | Revoking a share of a folder takes a share of the folder above it. Ask someone who has one, or revoke at the volume. |
| "this filesystem needs post-quantum sealing ..." | The other person's keys are the old kind. They log in once with an updated raft5fs or the web app; then try again. |
| A person's key shows as "vouched" | They got new keys, and only their old key says so. Compare safety codes when you next can. See [Vouched keys](trust.md#vouched-keys). |
| A share shows as `name (unverified)` | Nobody that you trust has vouched for the share's label. The share works; the label may not be what its sender chose. |
| A share shows as `CS101-bob` instead of inside `CS101` | Only shares from people you have checked join groups. Check the sender's key. |
| "the server handed back key version N, older than version M seen before", "the servers' copy of your trusted keys is change N, older than change M seen on this device" | After a real restore from backup, run `raft5fs reset-versions`. Otherwise, tell your administrator: a server may be rolling data back. See [History](history.md#after-a-restore-from-backup). |

## WebDAV and Android

- The file manager can't connect: check that the server is still running,
  that the address is `http://`, not `https://`, and that the password is
  the one the server printed (or the one in `--password-file`).
- On Android, set Termux's battery use to **Unrestricted**, and run
  `termux-wake-lock`, or Android stops the server. See
  [Android](native-client.md#android-termux).

## Search

| Symptom | Meaning and fix |
|---|---|
| A new file isn't found | Only native devices index. Wait for a mount's next pass, or run `raft5fs index`. |
| "Being indexed elsewhere" | Another device holds the volume's indexing claim. It says when the claim runs out. |
| A volume isn't searched in the browser | Its index is over 500 MiB. Allow the download in the volume's **More** → **Search indexing**. |
| No results by meaning in the browser | The models haven't downloaded, or the browser lacks WebAssembly SIMD. |
| A result ranks oddly | `raft5fs search --explain` shows how each score was made. |

## Servers

| Message | Meaning and fix |
|---|---|
| A server that "did not answer" | Over TLS, this is often a refused handshake, not a dead server: a missing client certificate, or a certificate whose subjectAltName doesn't cover the address dialled. |
| "the servers are too old for <feature>" | The servers speak an older protocol than this client needs for that feature. An administrator must update the servers. |

Server-side errors are in [Day-to-day operations](../admin/operations.md#troubleshooting).
