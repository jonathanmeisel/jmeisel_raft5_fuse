# Changing algorithms

Which algorithm each key of a `deploy/` cluster uses, and how to change or
replace it. The first section moves an existing cluster off elliptic
curves: it assumes X25519 (and elliptic-curve signatures) could be broken
by ordinary computers, not only by a future quantum computer.

Users' own keys (accounts, grants, backups' data keys) are described in
[Encryption](../architecture/encryption.md). To move those, see
[Move to post-quantum keys](upgrades-and-releases.md#move-to-post-quantum-keys).

## The keys

| Key | Algorithm | How to change it |
|---|---|---|
| TLS key exchange, every port | X25519MLKEM768 first, X25519 for peers that lack it | Automatic with current builds of both repos. [Step 1](#1-post-quantum-tls). |
| Internal CA and node certificates (store mTLS) | ML-DSA-65 or ECDSA P-256 (`CERT_KEY` when the CA was made) | `./certs.sh new-ca`. [Step 5](#5-a-new-internal-ca). |
| `fs-ca` and `fs.pem` (the native port) | ML-DSA-65 or ECDSA P-256 (`CERT_KEY` when the CA was made) | `./certs.sh new-ca fs-ca`, with every user's devices following. [Step 7](#7-a-new-fs-ca). |
| Web port certificate | Let's Encrypt's choice | Nothing to do. |
| WireGuard | Curve25519, with a preshared key per pair of nodes | `./certs.sh rotate-wg`. [Step 3](#3-wireguard-preshared-keys-and-new-secrets). |
| age identities (the cluster repo) | X25519, or ML-KEM-768 + X25519 (`age1pq1...`) | New identities. [Step 2](#2-post-quantum-age-identities). |
| `jwt.secret`, `token.key` | HMAC-SHA-256 | `./certs.sh rotate-secrets`. [Step 3](#3-wireguard-preshared-keys-and-new-secrets). |
| `store.pw`, `admin.pw` | passwords | raft5 has no command to change one. See [Store passwords](#store-passwords). |
| Bucket keys (`s3.env`, `backup.env`) | the provider's (HMAC) | New keys from the provider. [Step 4](#4-bucket-keys). |
| SSH: key exchange, host keys, your login key | the node's OpenSSH; your key's type | [Step 6](#6-ssh). |
| Operator backup key | X25519, or ML-KEM-768 + X25519 | `./secrets.sh operator`. [Replace the operator key](backup-and-restore.md#replace-the-operator-key). |

The symmetric keys (HMAC, the passwords, preshared keys) are already
post-quantum safe. They're changed only because old copies of them may
have leaked.

## Moving a cluster off elliptic curves

Do the steps in order, except that a new SSH login key ([step 6](#6-ssh))
is best made first: someone who can break the old one can log in and read
whatever the other steps install. Steps 2 and 3 go together: new secrets
should only ever be sealed to the new identities.

### 1. Post-quantum TLS

Build and install with both repositories at a version that uses
aws-lc-rs (raft5's `TLS.txt` says "POST-QUANTUM"):

```sh
git -C "$RAFT5_REPO" pull          # the store's repository, cluster.conf's RAFT5_REPO
./build.sh
./install.sh --all
```

The scripts refuse to install on a cluster with no WireGuard preshared
keys. If yours has none yet, run `./certs.sh` before this, and
`./install.sh --no-check --all` instead (step 3 says why).

Check that a node offers the hybrid exchange (OpenSSL 3.5 or later):

```sh
openssl s_client -connect <node's public name>:27060 -groups X25519MLKEM768 </dev/null 2>&1 | grep group
```

It should print `Negotiated TLS1.3 group: X25519MLKEM768`. A server that
lacked it would refuse a client offering nothing else.

Native clients older than this build still connect, with plain X25519.
Update them to protect their traffic.

### 2. Post-quantum age identities

Make a new identity of each kind, as in
[Replace a lost identity](secrets.md#replace-a-lost-identity), but with
`age-keygen -pq` (age 1.3 or later; checked with sops 3.13):

```sh
age-keygen -pq | age -p >~/.config/raft5fs/age/deploy.age.new   # the deploy passphrase
age-keygen -pq | age -p >/media/usb/ca.age.new                  # the CA passphrase
age-keygen -pq -o /dev/shm/recovery.txt                         # into the password manager, then delete
```

Their public keys start `age1pq1` and are about 2,000 characters long.
Put them in `.sops.yaml` in place of the old ones, then, with the old
identities unlocked (deploy and CA, or the recovery key):

```sh
./secrets.sh updatekeys
mv ~/.config/raft5fs/age/deploy.age.new ~/.config/raft5fs/age/deploy.age
mv /media/usb/ca.age.new /media/usb/ca.age
eval "$(./unlock --ca /media/usb/ca.age)"
./secrets.sh check
```

Replace the recovery key in the password manager. Commit and push.

From now on secrets are sealed with ML-KEM-768 + X25519. But the old
encryptions are still in the repo's git history, and the old identities
(or a broken X25519) open them. So change every secret: steps 3 and 4.

### 3. WireGuard preshared keys and new secrets

```sh
./certs.sh rotate-wg          # new WireGuard keys, and a preshared key for each pair of nodes
./certs.sh rotate-secrets     # new jwt.secret and token.key
git -C "$RAFT5FS_CLUSTER" add -A && git -C "$RAFT5FS_CLUSTER" commit -m "New WireGuard keys and secrets"
./install.sh --no-check --all
./status.sh
```

`--no-check`, because a node with new WireGuard keys can't reach nodes
that don't have them yet, and a node with a new `jwt.secret` refuses the
others' store logins. Installing every node at once keeps a majority
connected at each step. Expect errors for the minute it takes. Every
user is logged out once (new `token.key`).

On a cluster without preshared keys yet, plain `./certs.sh` adds them
without changing the WireGuard keys. Install the same way.

### 4. Bucket keys

In the provider's console (DigitalOcean: the Spaces access keys page),
make new keys for the large-files bucket and the backup bucket, limited to their
own bucket if the provider allows it. Then:

```sh
./secrets.sh edit s3.env        # RAFT5FS_OBJECT_ACCESS_KEY, RAFT5FS_OBJECT_SECRET_KEY
./secrets.sh edit backup.env    # RAFT5FS_BACKUP_ACCESS_KEY, RAFT5FS_BACKUP_SECRET_KEY
./install.sh --all
```

Check that files and backups work (`./status.sh`, and
`./fsadmin.sh backup create <snapshot>`), then delete the old keys at the
provider.

### 5. A new internal CA

Needs step 1 on every node (the old ring builds can't check ML-DSA), the
CA identity, and OpenSSL 3.5 or later on your machine. `CERT_KEY` in
`cluster.conf` (default `ml-dsa-65`) sets the new CA's key type.

```sh
eval "$(./unlock --ca /media/usb/ca.age)"
./certs.sh new-ca            # a new CA; the old one stays trusted
./install.sh --all           # every node trusts both
./certs.sh renew             # node certificates from the new CA
./install.sh --all           # every node uses one
./certs.sh new-ca --finish   # stop trusting the old CA
./install.sh --all
```

Commit after each `certs.sh`. Each one checks that the previous install
reached every node (over SSH), and refuses if not, because a node that
trusts only one CA can't talk to a node with a certificate from the
other. A certificate always gets its CA's key type, so `renew` also gives
`fs.pem` a new certificate of `fs-ca`'s type. [Step 7](#7-a-new-fs-ca)
replaces `fs-ca` itself.

### 6. SSH

OpenSSH 9.0 and later offer a post-quantum key exchange first
(`sntrup761x25519`, and from 9.9 `mlkem768x25519`). Nothing to configure
if both ends have it. `install.sh` warns about a node whose OpenSSH
doesn't. Check a login:

```sh
ssh -v <admin user>@<node> true 2>&1 | grep "kex: algorithm"
```

It should name `mlkem768x25519-sha256` or `sntrup761x25519-sha512`.

**Your login key** is separate. Breaking an Ed25519 or ECDSA key turns its
public half into the private one, and so into an admin login on every node.
Recorded sessions stay secret, but a key that can be broken must go.

- **OpenSSH 10.6 or later on every node and on your machine:**
  `ssh-keygen -t mldsa44-ed25519`. It holds if either half does. Check a
  node with `sudo sshd -T | grep -i ssh-mldsa44-ed25519`.
- **Older** (Ubuntu up to 26.10): `ssh-keygen -t rsa -b 4096`. RSA doesn't
  rest on elliptic curves, but a quantum computer would break it. Change it
  once the nodes have OpenSSH 10.6.

Add the new key to the cluster's `authorized_keys`, `./install.sh --all`,
and log in to every node with it alone
(`ssh -F none -o IdentitiesOnly=yes -i <key> <admin user>@<node>`). Only
then remove the old key's line, and install again. Any weaker key left in
the file is still a way in.

**Host keys:** to not accept an elliptic-curve one, set `HostKeyAlgorithms`
for the nodes in `~/.ssh/config`, to `rsa-sha2-512` or, where the nodes have
such a key, `ssh-mldsa44-ed25519`. Check the fingerprints first, over a login
you trust.

### 7. A new fs-ca

Native clients know the servers by `fs-ca`. Someone who can break its key
could pose as a server to them, take over logins, and test password guesses.
The browser doesn't use it.

The new CA names the filesystem's id, so trusted keys, public links and the
web app's config stay valid. Each device learns the new CA from the servers,
over a connection that the old one still vouches for. Do it before the old
key can be broken: later, the devices could be told a false one.

It needs raft5fs 0.2.0 or later on the servers and on every native device,
and OpenSSL 3.5 or later on your machine.

```sh
eval "$(./unlock --ca /media/usb/ca.age)"
./certs.sh new-ca fs-ca            # make it; the servers announce it
./install.sh --all
```

Now each device of each user connects once: any command, such as
`raft5fs whoami`, prints "learned the filesystem's new CA certificate".
Restart mounts and WebDAV servers too, or they stop connecting after the
next step. Browsers need nothing. Wait for everyone, then:

```sh
./certs.sh new-ca fs-ca --switch   # the servers' certificate comes from it
./install.sh --all
./certs.sh new-ca fs-ca --finish   # devices stop trusting the old one
./install.sh --all
```

Commit after each `certs.sh`. `--switch` and `--finish` refuse until the
install before them has reached every node, but they can't tell which devices
have connected. A device that missed the switch says the certificate isn't
trusted. Send its user `secrets/fs-ca.pem` (it isn't secret, but they must
know it is from you) for `raft5fs profile set-ca fs-ca.pem`. Invitations
and `raft5fs profile export` lines made before the switch stop working: make
new ones.

## Store passwords

`store.pw` (the filesystem servers' store account) and `admin.pw` (the
store's administrator) can't be changed in place: raft5 has no command
for it. The store's ports are open only on WireGuard, so after
[step 3](#3-wireguard-preshared-keys-and-new-secrets) an old password
alone gets no one in. To change one anyway, make the account again:
[Manual setup](manual-setup.md) lists what the `raft5fs` account needs.
