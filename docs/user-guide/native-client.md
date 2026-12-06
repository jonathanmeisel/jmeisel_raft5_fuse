# The native client

The `raft5fs` binary opens the filesystem in two ways: a FUSE mount
(Linux), or a WebDAV server on your own machine (every platform). Both
decrypt on your machine, and both do the background work that only
native devices do:

- **re-sealing** folders after a revoke ([Sharing](sharing.md#re-sealing-after-a-revoke));
- **indexing** volumes for search ([Search](search.md#indexing)).

## Mount (Linux)

As the local user who will use the mount, not root:

```sh
mkdir -p ~/raft5fs
raft5fs mount ~/raft5fs
```

It asks for your password on the terminal, or reads it from the
`RAFT5FS_PASSWORD` environment variable. It runs in the foreground: leave
it running, and use `~/raft5fs` from another shell.

Everything done through the mount is done as your account, whichever
local user does it. So only the local user who mounted it can use it.
Each person mounts with their own login.

### Mount options

| Option | Meaning |
|---|---|
| `--cache-size <SIZE>` | Memory for decrypted file data that this machine read or wrote: bytes, or with a `K` or `M` suffix. Default `64M`; `0` turns caching off. Each read still checks a cached chunk with a server (a few bytes, not the chunk), so the cache is never stale. Also `cache_size` in the profile. |
| `--no-write-buffer` | Store every write at once. By default, small sequential writes are buffered until a batch fills, the file is closed, or `fsync` is called. Slower; mostly for debugging. |
| `--no-background-prune` | Don't re-seal, in the background, the folders that wait for it. |
| `--no-background-index` | Don't index volumes for search in the background. |
| `--background-index` | Index in the background where it is off by default (Android). |
| `--index-skip <VOLUME>` | Don't index this volume on this device (others still do). Repeatable; adds to the profile's `index_skip`. |

`RAFT5FS_OCR=off` in the environment stops this device from reading the
text in pictures, for a slow machine. Other devices still do it.

### How the mount behaves

- The mount fails over between every server in the profile.
- A folder's listing comes with each entry's size and dates, so `ls -l`
  of a large folder is one round trip.
- Shares from people you don't trust yet are read-only. The mount says so
  on its terminal the first time it opens one. See
  [Trusting keys](trust.md).
- Everything shows the local user who mounted it as its owner, and
  `chown` to anyone else is refused. Permission bits are kept and shown,
  so `chmod +x` works, but grants decide who may read and write.
- Buffered writes are stored before an unmount completes. A program that
  must know its data is stored should call `fsync`, or check the result
  of `close`.

### Unmount

```sh
fusermount3 -u ~/raft5fs
```

Ctrl-C or SIGTERM does the same. If a program still has something open in
the mount, the mount stores what is buffered and then detaches itself;
that program then gets errors. A second Ctrl-C stops at once and loses
what is buffered.

A mount that was killed (SIGKILL, a crash) leaves a broken mount point
("Transport endpoint is not connected"). The next `raft5fs mount` there
clears it first.

## WebDAV

Where there is no FUSE (macOS without macFUSE, a container without
`/dev/fuse`, Android), serve the filesystem over WebDAV to a file manager
on the same machine:

```sh
raft5fs webdav                              # http://127.0.0.1:8080/
raft5fs webdav --listen 127.0.0.1:9000
```

It asks for your password as `mount` does, runs in the foreground, and
shows the same root as a mount: your volumes, your shares, and
`.snapshot`.

A WebDAV server is a mount by other means: everything in it is decrypted,
and everything done through it is done as you. So:

- it listens on loopback only, and refuses any other address;
- every request must carry a password that it makes when it starts. It
  prints the password and writes it to
  `$XDG_RUNTIME_DIR/raft5fs/<profile>.webdav` (readable only by you; under
  `~/.local/state/raft5fs/run` where there is no `$XDG_RUNTIME_DIR`, as on
  macOS). Log in with your account name and that password;
- requests that name any host but `localhost`, `127.0.0.1` or `[::1]`, or
  that come from a web page of another origin, are refused, so a web page
  can't reach it through your browser.

| Client | How to connect |
|---|---|
| macOS Finder | Go → Connect to Server (Cmd-K): `http://localhost:8080/` |
| GNOME Files | Other Locations → Connect to Server: `dav://localhost:8080/` |
| davfs2 | `mount -t davfs http://localhost:8080/ ~/raft5fs` |
| rclone | a `webdav` remote with URL `http://localhost:8080/` |

### WebDAV options

| Option | Meaning |
|---|---|
| `--listen <ADDR>` | A loopback address and port. Default `127.0.0.1:8080`. |
| `--password-file <FILE>` | Keep the password in this file, readable only by you, and use it again on every start, so a client that saves passwords needs it only once. Made if missing. |
| `--keep-apple-double` | Store the `._*` and `.DS_Store` files that Finder makes next to everything. Refused by default. |
| `--cache-size`, `--no-write-buffer`, `--no-background-prune`, `--no-background-index`, `--background-index`, `--index-skip` | As for `mount`. |

A PUT is answered only once its body is stored, so a client that reports
a copy done has had it stored. Ctrl-C or SIGTERM stops the server, after
storing what is still buffered.

## Mount at login (Linux)

Re-sealing and indexing happen only while a native device has the
filesystem open. A mount that starts at login does them without thought.
A systemd **user** service can start it: it runs as you, stops when you
log out, and keeps running while the screen is locked.

1. Store the password in the desktop keyring (GNOME Keyring or KWallet,
   through libsecret's `secret-tool`):

   ```sh
   secret-tool store --label="raft5fs alice" service raft5fs user alice
   ```

2. Write `~/.config/systemd/user/raft5fs.service`. Give the full path to
   `raft5fs` (`command -v raft5fs`), because a user service doesn't read
   your shell's `PATH`:

   ```ini
   [Unit]
   Description=raft5fs mount
   # Give up after 5 failed starts in 10 minutes, so a wrong password
   # isn't tried for ever.
   StartLimitIntervalSec=10min
   StartLimitBurst=5

   [Service]
   ExecStartPre=/usr/bin/mkdir -p %h/raft5fs
   # $$ is systemd's way to write $.
   ExecStart=/bin/sh -c 'p=$$(secret-tool lookup service raft5fs user alice) && [ -n "$$p" ] && RAFT5FS_PASSWORD="$$p" exec /usr/local/bin/raft5fs mount %h/raft5fs'
   Restart=on-failure
   RestartSec=30
   # Time to store buffered writes.
   TimeoutStopSec=2min

   [Install]
   WantedBy=default.target
   ```

3. Start it:

   ```sh
   systemctl --user daemon-reload
   systemctl --user enable --now raft5fs
   ```

How it behaves:

- A failed start (the keyring is still locked, no network yet, no server
  answers) exits with an error, and systemd tries again 30 seconds later.
- `systemctl --user stop raft5fs` stores what is buffered and unmounts,
  as Ctrl-C does.
- `fusermount3 -u ~/raft5fs` by hand ends the service normally, so it
  stays stopped. `systemctl --user start raft5fs` mounts it again.
- `journalctl --user -u raft5fs` shows what the mount said, for example
  shares from people not trusted yet.
- Don't turn on lingering (`loginctl enable-linger`) for it. The service
  would then start at boot, before any keyring is unlocked.

## Android (Termux)

An Android phone can't mount, but it can run `raft5fs webdav` in Termux,
for a WebDAV file manager on the same phone. Everything is decrypted on
the phone, as on a computer. The Android build has no FUSE and no search
indexing: `raft5fs search` on it finds files by their words, places and
dates, not by meaning. Your other devices index.

### Set up, once

1. From F-Droid, install Termux (the Play Store's Termux is out of date)
   and a file manager that speaks WebDAV: Material Files is free; Solid
   Explorer and CX File Explorer work too.
2. In Android's settings, under Apps → Termux → Battery, choose
   **Unrestricted**. Otherwise Android stops the server in the background,
   and the file manager finds nothing.
3. In Termux, install the client. The script picks the Android build and
   installs it in `$PREFIX/bin`:

   ```sh
   pkg update && pkg install curl
   curl -fsSLO https://raw.githubusercontent.com/jonathanmeisel/jmeisel_raft5_fuse/master/deploy/get-raft5fs.sh
   sh get-raft5fs.sh
   ```

4. Make the profile. On your computer, run `raft5fs profile export`; get
   the line to the phone yourself; in Termux, run
   `raft5fs profile import '<line>'`. A new user with no account yet
   enrolls on the phone instead: `raft5fs enrol '<invitation>'`.
5. Start the server (below), then add it in the file manager: a WebDAV
   server at host `127.0.0.1`, port `8080`, plain HTTP (not HTTPS), path
   `/`; user: your account name; password: what
   `cat ~/.config/raft5fs/webdav.pw` shows in Termux.

### Each time the phone starts

The password is never stored, so this is done by hand:

```sh
termux-wake-lock
raft5fs webdav --password-file ~/.config/raft5fs/webdav.pw
```

Type the account's password and leave Termux running; its notification
shows that it is. The wake lock keeps the server running with the screen
off. To stop: Ctrl-C (which stores what is buffered), then
`termux-wake-unlock`.

To update, run `get-raft5fs.sh` again. To remove everything:
`rm $PREFIX/bin/raft5fs` and `rm -r ~/.config/raft5fs`.

If the file manager can't connect, check that Termux still shows the
server running (see step 2), that the address is `http://`, not
`https://`, and that the password matches `webdav.pw`. If large files
fail to open while small ones work, the phone can't reach the object
store: check its network.
