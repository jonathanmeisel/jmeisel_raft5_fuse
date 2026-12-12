# Cluster secrets

Every secret of a `deploy/` cluster lives in a private git repository,
the **cluster repo**, encrypted with [sops](https://github.com/getsops/sops)
to [age](https://age-encryption.org/) identities. The scripts decrypt
secrets into a temporary directory in memory, which is deleted when they
exit, however they exit. Plaintext secrets never touch the disk.

## The cluster repo

```
raft5fs-clusters/          a private GitHub repository
  README.md
  .sops.yaml               which age identity opens which secret
  .githooks/pre-commit     refuses a plaintext secret, or a .sops file that isn't encrypted
  .gitignore               ignores plaintext secrets (*.key, *.pw, *.secret, *.env)
  prod/                    one directory per cluster
    cluster.conf           the cluster's settings (from deploy/cluster.conf.example)
    authorized_keys        SSH public keys for the nodes' admin user
    secrets/               certificates, keys, passwords
```

`./secrets.sh init` makes it. In `secrets/`, certificates and public keys
are plain files. Each secret is kept only as a sops-encrypted
`<name>.sops`, one file each, so a diff shows which secret changed.
Commit and push the cluster repo after every change.

## The age identities

| Identity | Kept | Opens | Used for |
|---|---|---|---|
| deploy | `~/.config/raft5fs/age/deploy.age`, passphrase-protected | everything but the CA keys and the operator backup key | every install |
| CA | offline if you can (a USB drive); otherwise a separate file with its own passphrase, e.g. `~/.config/raft5fs/age/ca.age` | the CA keys and `operator/backup.key` | signing certificates; opening a backup |
| recovery | a password manager (and paper); never on the laptop | everything | getting back in after losing the laptop or a passphrase |

Make them with `age-keygen -pq` (age 1.3 or later): post-quantum
identities (`age1pq1...`), whose secrets stay sealed even if X25519 is
broken. Older `age1...` identities work too; [Changing
algorithms](changing-algorithms.md#2-post-quantum-age-identities) replaces
them.

`eval "$(./unlock)"` decrypts the deploy identity once (one passphrase)
into this shell's environment only. `eval "$(./unlock --ca <file>)"` adds
the CA identity. The examples in these docs use `/media/usb/ca.age`; put
the path of yours in its place.

## What's in `secrets/`

| File | What it is | Opens with | Where it goes |
|---|---|---|---|
| `internal-ca.pem`, `internal-ca.key.sops`, `internal-ca.srl` | The store's own CA, for mTLS between nodes, and from the filesystem servers and the admin shell to the store. Nothing outside the cluster sees it. | CA | `.pem` on every node |
| `nodes/<node>.pem`, `nodes/<node>.key.sops` | Each node's certificate, for its WireGuard address, signed by `internal-ca`. Used as the store node, by the filesystem server logging in to the store, and by the admin shell. | deploy | that node |
| `fs-ca.pem`, `fs-ca.key.sops`, `fs-ca.srl` | The CA for the filesystem servers' public port. Users trust `fs-ca.pem`: it is in their invitations and profiles. While it is being [replaced](changing-algorithms.md#7-a-new-fs-ca), also `fs-ca.next.pem` (with `operator/fs-ca-next.key.sops`), then `fs-ca.prev.pem`. | CA | the `.pem`s, as one file, on every node |
| `fs.pem`, `fs.key.sops`, `fs.san` | The filesystem servers' certificate, covering every node's public name and IP (`fs.san` records which). | deploy | every node |
| `internal-ca.prev.pem` | Only during a CA change (`certs.sh new-ca`): the old store CA, still trusted. | — | every node, with `internal-ca.pem` |
| `wg/<node>.key.sops`, `wg/<node>.pub` | Each node's WireGuard key pair. | deploy | that node's `wg0.conf`, and its peers' |
| `wg/<a>+<b>.psk.key.sops` | The WireGuard preshared key of nodes `a` and `b`: it keeps their tunnel secret even if Curve25519 is broken. | deploy | both nodes' `wg0.conf` |
| `jwt.secret.sops` | Signs the store's login tokens. | deploy | every node (raft5-server) |
| `token.key.sops` | Signs users' sessions on the filesystem servers. Anyone holding it can act as any user (though still not read anything). | deploy | every node (raft5fs-server) |
| `admin.pw.sops` | The store administrator's password, for `admin-shell.sh`. | deploy | only on the first node, while bootstrapping |
| `store.pw.sops` | The password of the store account the filesystem servers use (`raft5fs`). | deploy | every node |
| `s3.env.sops` | The large-files bucket's key (`RAFT5FS_OBJECT_ACCESS_KEY`, `RAFT5FS_OBJECT_SECRET_KEY`), if there is a bucket. | deploy | every node |
| `s3-ca.pem` | That bucket's CA, if private (optional). | — | every node |
| `backup.env.sops` | The backup bucket's key (`RAFT5FS_BACKUP_ACCESS_KEY`, `RAFT5FS_BACKUP_SECRET_KEY`). | deploy | every node, for `raft5fs-admin` only |
| `backup.pub` | The operator public key that backups are sealed to. | — | every node |
| `backup-ca.pem` | The backup bucket's CA, if private (optional). | — | every node |
| `operator/backup.key.sops` | The operator private key: the only way to open a backup's store contents. | CA | nowhere: used on your machine to restore |

`.sops.yaml` decides each file's identities by its path. `certs.sh`
writes the certificates, keys, `jwt.secret`, `token.key` and the
passwords. New CAs are ML-DSA-65 unless `CERT_KEY=ec` in `cluster.conf`;
[Changing algorithms](changing-algorithms.md) has how to replace keys. You add the bucket keys and the operator key yourself.

## Handling secrets

| Task | Command |
|---|---|
| Print one | `./secrets.sh show admin.pw` |
| Edit one (made if missing) | `./secrets.sh edit s3.env` |
| Add or replace a file | `./secrets.sh put backup-ca.pem ./ca.pem` |
| Copy a plaintext secrets directory in, encrypting it | `./secrets.sh import <dir>` |
| Check every secret is encrypted and opens, and nothing plaintext is staged | `./secrets.sh check` |
| Re-encrypt to the identities in `.sops.yaml`, after changing them | `./secrets.sh updatekeys` |

`<path>` is relative to the cluster's `secrets/`, without `.sops`.

After changing a secret, install it and commit:

```sh
./install.sh --dry-run --all
./install.sh --all
git -C $RAFT5FS_CLUSTER commit -am "..." && git -C $RAFT5FS_CLUSTER push
```

## Using the recovery key

Every secret is also encrypted to the recovery identity, so it opens
everything, including the CA keys and the operator backup key. Use it
when another identity is gone:

- the laptop is lost or broken, and `deploy.age` with it;
- a passphrase is forgotten;
- the CA identity is lost.

Use it only for the time it takes, on a machine you trust, and keep it
out of files and shell history. `read -rs` takes it without echoing or
recording it:

```sh
read -rs SOPS_AGE_KEY && export SOPS_AGE_KEY     # paste the AGE-SECRET-KEY-... line, then Enter
./secrets.sh check                               # everything opens, nothing "locked"
```

With `SOPS_AGE_KEY` set, every script works as if unlocked, with the CA
identity too. When done, `unset SOPS_AGE_KEY`, or close the terminal.

### Replace a lost identity

For example, on a new laptop:

1. Clone the cluster repo, and set `RAFT5FS_CLUSTER` to its cluster
   directory.
2. Make the new identity:

   ```sh
   mkdir -p -m 700 ~/.config/raft5fs/age
   age-keygen -pq | age -p >~/.config/raft5fs/age/deploy.age  # a new deploy passphrase
   age -d ~/.config/raft5fs/age/deploy.age | age-keygen -y   # its public key
   ```

3. In `.sops.yaml`, replace the lost identity's public key (`age1...`)
   with the new one: in the comment at the top, and in every `age:` line
   it appears in.
4. Load the recovery key as above, and re-encrypt every secret:

   ```sh
   ./secrets.sh updatekeys
   ./secrets.sh check
   unset SOPS_AGE_KEY
   ```

5. Commit and push. From now on, `eval "$(./unlock)"` works with the new
   identity.

A lost CA identity is replaced the same way, with its own passphrase and
its own `age:` line. A forgotten passphrase is a lost identity too.

### If an identity may have leaked

Replace it as above. That stops it opening any secret from now on. But
the secrets' old encryptions are still in the cluster repo's git history,
and the leaked identity still opens those. So also change the secrets it
could open:

- certificates: `./certs.sh renew`;
- WireGuard keys: `./certs.sh rotate-wg`;
- `jwt.secret` and `token.key`: `./certs.sh rotate-secrets`;
- bucket keys: new keys from your provider;
- store passwords: see [Store passwords](changing-algorithms.md#store-passwords).

[Changing algorithms](changing-algorithms.md#3-wireguard-preshared-keys-and-new-secrets)
has the order, and how to install them.

Then reinstall. The same goes for the recovery key itself: if it leaks,
make a new one, put it in `.sops.yaml`, and run `./secrets.sh updatekeys`
with the deploy and CA identities unlocked.
