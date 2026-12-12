# Command reference: `raft5fs`

`raft5fs help` and `raft5fs <command> --help` print the same, from the
binary itself. Paths are as your root shows them (`photos/2024`), not
paths on your machine.

## Global options

Every command takes these. Each overrides the profile's setting (see
[Profiles](getting-started.md#profiles)).

| Option | Meaning |
|---|---|
| `--profile <NAME>` | The profile to use. Default: the only one. |
| `--user <NAME>` | The account. |
| `--server <URL>` | A filesystem server, `https://host:port`. Repeatable; requests go to whichever answers. |
| `--ca <PEM>` | The CA certificate that the servers' certificates chain to. |
| `--tls-server-name <NAME>` | Check the servers' certificates against this name. |
| `--known-keys <FILE>` | Where pins of other users' keys are kept. |
| `--insecure-plaintext` | Allow `http://` servers without TLS. Throwaway setups only: anyone who sees a login can test password guesses against it, and act as the user. |
| `-V`, `--version` | Print the version. |

## Environment

| Variable | Meaning |
|---|---|
| `RAFT5FS_PASSWORD` | The account's password, for `mount` and `webdav`, in place of asking. |
| `RAFT5FS_OCR=off` | Don't read text in pictures on this device (mount, webdav). |
| `CANDLE_NUM_THREADS` | How many threads the search models use. |

## Account and devices

| Command | What it does | Guide |
|---|---|---|
| `enrol <INVITATION or CODE>` | Set up an account from an invitation, choose its password, save a profile. A bare code needs `--user`, `--server` and `--ca`. | [Getting started](getting-started.md#enroll) |
| `passwd` | Change the password. Everything stays readable. | [Getting started](getting-started.md#change-your-password) |
| `whoami` | Your fingerprint, capabilities and storage use. | [Getting started](getting-started.md#your-account) |
| `profile list` | List profiles. | [Profiles](getting-started.md#profiles) |
| `profile show [<NAME>]` | Show a profile. | |
| `profile export` | Print the profile as one line, for another device. | [Another device](getting-started.md#use-the-account-on-another-device) |
| `profile import <LINE> [--name <NAME>]` | Make a profile from that line. | |
| `profile set-ca <FILE> [--name <NAME>]` | Trust a new CA certificate for the profile's servers. Only for a device that was off while the filesystem changed its CA; the others learn it by themselves. | [Troubleshooting](troubleshooting.md) |

## Opening the filesystem

| Command | What it does | Guide |
|---|---|---|
| `mount <MOUNTPOINT>` | Mount with FUSE, in the foreground. Options: `--cache-size`, `--no-write-buffer`, `--no-background-prune`, `--no-background-index`, `--background-index`, `--index-skip <VOLUME>`. | [Mount](native-client.md#mount-linux) |
| `webdav` | Serve over WebDAV on loopback, in the foreground. Options: `--listen <ADDR>`, `--password-file <FILE>`, `--keep-apple-double`, and those of `mount`. | [WebDAV](native-client.md#webdav) |

## Sharing and trust

| Command | What it does | Guide |
|---|---|---|
| `grant <PATH> <USER> [--ro] [--name <LABEL>] [--fingerprint <WORDS>]` | Share a folder. | [Sharing](sharing.md#share-a-folder) |
| `revoke <PATH> <USER>` | Remove a share, or a public link (`link-...`). | [Revoke](sharing.md#revoke-a-share) |
| `grants <PATH>` | Who a folder is shared with. | [Sharing](sharing.md#who-has-it) |
| `relabel <PATH> <LABEL>` | Show a share under another name, for you only. | [Groups](sharing.md#show-a-share-under-another-name) |
| `pending` | Shares from people you don't trust yet. | [Trusting keys](trust.md#commands) |
| `trust <USER> <FINGERPRINT>...` | Pin a user's key after checking its fingerprint. | |
| `forget-key <USER>` | Forget a pinned key. | |
| `people` | Whose keys you trust, and how each was checked. | |
| `introducer <USER> on\|off` | Trust, or stop trusting, the keys a person checks. | [Introducers](trust.md#introducers) |
| `prune [<PATH>...] [--all] [--dry-run] [--status]` | Re-seal folders after a revoke. | [Re-sealing](sharing.md#re-sealing-after-a-revoke) |
| `reseal-grants` | Seal the shares you made, and the names of those you were given, again with post-quantum keys. Quick. | [Post-quantum sealing](sharing.md#post-quantum-sealing) |
| `rotate <PATH>...\|--all` | Give folders new keys, and seal everything in them again. Takes as long as reading and writing it all. | |
| `suite [1] [--force]` | Show what still uses the old sealing; with `1`, refuse the old sealing for good on all your devices. | |
| `keys <PATH> [--deep]` | A file's or folder's key versions and re-seal state. Shows no key. | [Keys](sharing.md#look-at-a-folders-keys) |

## Public links

| Command | What it does | Guide |
|---|---|---|
| `link create <PATH> [--expires <TIME>] [--name <NAME>] [--app <URL>]` | Make a public link. Needs `links`. | [Public links](public-links.md) |
| `link list` | The links you made. | |

## History

| Command | What it does | Guide |
|---|---|---|
| `versions <PATH>` | What a file or folder was in each snapshot. | [History](history.md#a-files-versions) |
| `activity <PATH> [--all]` | What changed in a folder lately, and who changed it. | [Activity](history.md#a-folders-activity) |
| `reset-versions` | After a real restore from backup only: forget the versions this device remembers. | [After a restore](history.md#after-a-restore-from-backup) |

## Storage and volumes

| Command | What it does | Guide |
|---|---|---|
| `folder size <PATH>` | A folder's size and limit. | [Storage](storage.md#folder-sizes) |
| `folder limit <PATH> <SIZE\|none>` | Cap a folder (volume owner or admin). | [Limits](storage.md#folder-size-limits) |
| `volume owner <PATH>` | Who owns a volume, and any offer of it. | [Ownership](storage.md#giving-a-volume-to-someone-else) |
| `volume transfer <PATH> <USER>` | Offer a volume you own to someone. | |
| `volume offers` | Offers made to you and by you. | |
| `volume accept <PATH>` / `decline <PATH>` | Answer an offer. | |
| `volume withdraw <PATH>` | Withdraw your offer. | |
| `volume indexing <PATH> [on\|off] [--delete-index]` | Show, or as owner set, whether a volume is indexed. | [Search](search.md#turn-indexing-on-or-off-for-a-volume) |

## Search

| Command | What it does | Guide |
|---|---|---|
| `search <QUERY> [--in <VOLUME or FOLDER>] [--limit <N>] [--without <ID>] [--explain] [--rules]` | Search. | [Search](search.md#search) |
| `index [<VOLUME>...] [--full] [--dry-run] [--status] [--check-recall] [--show <PATH>] [--texty-report] [--no-ocr]` | Index now, or show how far indexing got. | [Indexing](search.md#index-by-hand) |

## Administration (admin capability)

| Command | What it does | Guide |
|---|---|---|
| `admin users` | Every user, unused invitation and public link. | [Managing users](managing-users.md) |
| `admin invite <USER> [--volumes] [--links] [--admin]` | Invite a new user. | |
| `admin set <USER> [--volumes on\|off] [--links on\|off] [--admin on\|off] [--quota <SIZE\|none>]` | Change what a user may do. | |
| `admin reenroll <USER> [--yes]` | A new invitation after a forgotten password. | |
| `admin delete <USER> [--yes]` | Remove a user, an invitation, or a public link. | |
| `admin orphans` | Volumes without an owner. | [Orphans](managing-users.md#orphaned-and-unreachable-folders) |
| `admin assign <INODE> <USER>` | Make a user the owner of a volume. | |
| `admin unreachable [--delete <INODE>]` | Folders no account can reach; delete one. | |
