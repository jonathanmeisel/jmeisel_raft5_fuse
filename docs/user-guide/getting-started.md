# Getting started

## Install the client

The `raft5fs` binary does everything a user does from the command line:
mount, serve over WebDAV, enroll, share, search. You don't need it to use
the [web app](web-app.md), but only native devices index for search and
finish re-sealing after a revoke (see [Sharing](sharing.md#re-sealing-after-a-revoke)).

Each GitHub release has one binary per platform, and `SHA256SUMS` to check
them:

| File | Platform | Can do |
|---|---|---|
| `raft5fs-linux-x86_64` | Linux, 64-bit Intel/AMD | mount (FUSE 3) and WebDAV, indexing |
| `raft5fs-macos-aarch64` | macOS, Apple Silicon | WebDAV and indexing; no mount |
| `raft5fs-android-aarch64` | Android, in Termux | WebDAV only; no indexing ([Android](native-client.md#android-termux)) |

**With the install script.** It picks the binary for this machine, checks
it against `SHA256SUMS`, and installs it as `~/bin/raft5fs` (`$PREFIX/bin`
under Termux):

```sh
curl -fsSLO https://raw.githubusercontent.com/jonathanmeisel/jmeisel_raft5_fuse/master/deploy/get-raft5fs.sh
sh get-raft5fs.sh                 # the newest release
sh get-raft5fs.sh v0.1.0          # a given release
sh get-raft5fs.sh --dest ~/.local/bin
```

The script replaces the file in one step, so a running `raft5fs` keeps
its old file until it restarts. Run it again to update.

**By hand:**

```sh
url=https://github.com/jonathanmeisel/jmeisel_raft5_fuse/releases/latest/download
curl -LO $url/raft5fs-linux-x86_64 -LO $url/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing      # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
install -m 755 raft5fs-linux-x86_64 ~/.local/bin/raft5fs
```

Put `download/v0.1.0` in place of `latest/download` for a given release.
The binaries aren't signed. A binary downloaded with a browser on macOS is
blocked until you run `xattr -d com.apple.quarantine raft5fs`. One
downloaded with `curl` runs as is.

Mounting needs FUSE 3 (`fusermount3`, from the `fuse3` package on most
distributions). To build the client from source, see
[Development](../development.md#building).

## Enroll

Your administrator, or someone with the `admin` capability, sends you an
**invitation**: one line that starts with `raft5fs-invite:1:`. It holds a
one-time enrollment code, the servers' addresses and the certificate to
trust for them. Whoever has it can enroll as you, so it should reach you
in person or over an end-to-end encrypted messenger, not by email. It
works for 14 days.

On the command line:

```sh
raft5fs enrol 'raft5fs-invite:1:...'
```

In the web app, open the invitation link you were sent, or choose
**Enroll with an invitation** on the login screen and paste it.

Enrolling does this:

1. You choose your password. It must be at least 12 characters, and it
   must not be one that guessers try early, such as a common word with
   numbers after it. Make it long: everything shared with you depends on
   it.
2. Your device makes your key pair, and stores the private key on the
   servers, sealed under a key that only your password gives.
3. The command line saves a **profile** (below), so that no other command
   needs to be told the servers, the certificate or your name.
4. It prints your key's **fingerprint**: twelve words, and the same in
   hex. People you share with may ask you to read it to them. `raft5fs
   whoami` shows it again at any time; the web app shows it under
   **My safety code** in the account menu.
5. If the invitation came from a person (not from the server's admin
   command), your device also trusts that person's key, and they trust
   yours. See [Trusting keys](trust.md#invitations).

An invitation from `raft5fs-server user add` without the invite options
holds only the code. Then give the rest yourself:

```sh
raft5fs enrol <CODE> --user alice --ca ca.pem --server https://fs1.example.com:27060
```

## Your account

```sh
raft5fs whoami
```

shows your name, your fingerprint (worked out on this device from your
own key pair), your capabilities (what you may start: volumes, links,
admin), and how much of your quota you use.

### Change your password

```sh
raft5fs passwd
```

Everything shared with you stays readable, because your private key is
random and only re-wrapped under the new password. Changing the password
ends every other session of the account, including browsers that stay
logged in. The web app has no password change; use the command line.

### A forgotten password

It can't be recovered. Ask an admin to let you enroll again (`raft5fs
admin reenroll`). You get a new key pair, so:

- everything shared with you, your own volumes included, must be shared
  with you again;
- people who share with you are told that your key changed, and must
  check your new fingerprint;
- snapshots taken before stay sealed to the old key.

## Profiles

A profile holds what each command would otherwise need on its command
line. `raft5fs enrol` writes one to
`~/.config/raft5fs/profiles/<account>.toml`, with the CA certificate
beside it.

```sh
raft5fs profile list
raft5fs profile show [<name>]
```

Every command uses the profile when there is only one. With several, give
`--profile <name>`. An option on the command line wins over the
profile's.

| Profile field | Command-line option | Meaning |
|---|---|---|
| `user` | `--user` | The account name. |
| `servers` | `--server` (repeatable) | The filesystem servers, `https://host:port`. Requests go to whichever answers. |
| `ca` | `--ca` | The CA certificate (PEM) that the servers' certificates chain to. |
| `tls_server_name` | `--tls-server-name` | Check the servers' certificates against this name, not the host in each address. |
| `known_keys` | `--known-keys` | Where pins are kept, if not in the default place (below). |
| `cache_size` | `--cache-size` (mount, webdav) | Memory for decrypted file data. |
| `insecure_plaintext` | `--insecure-plaintext` | Allow `http://` servers. Only for throwaway setups. |
| `object_ca` | — | A CA (PEM) to trust for the object store, for a bucket behind a private CA. |
| `index_skip` | `--index-skip` (mount, webdav) | Volumes this device does not index. |

Pins of other users' keys live in
`~/.config/raft5fs/filesystems/<id>/known_keys`, where `<id>` comes from
the CA certificate the profile trusts: one file per filesystem, shared by
every profile for it. See [Trusting keys](trust.md).

## Use the account on another device

An account works on any number of devices: your password unlocks your
keys wherever you type it. A new device needs only the profile. On a
device that has it:

```sh
raft5fs profile export
```

prints one line: the servers, their CA, and the keys you have pinned. On
the new device:

```sh
raft5fs profile import '<line>'           # --name <profile> to choose its name
```

Nothing in the line is secret, but it decides whom the new device trusts.
Move it yourself (a note to yourself, a password manager): a CA swapped on
the way would point the device at other servers. A key the new device
already pins for a user is kept over the line's, and the command says so.

Your pins also sync between your devices through the servers, sealed so
that the servers can't read or change them (see
[Trusting keys](trust.md#pins-on-every-device)).

## Next

- [Mount or serve the filesystem](native-client.md), or
  [use the web app](web-app.md).
- [Make a volume and add files](files-and-volumes.md).
- [Share a folder](sharing.md).
