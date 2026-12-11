# Cluster deployment

The `deploy/` scripts run a raft5fs cluster on ordinary Debian or Ubuntu
VMs at any provider, usually three. Each VM runs one store node
(`raft5-server`) and one filesystem server (`raft5fs-server`), and the
VMs talk to each other over WireGuard. Losing any one VM of three loses
nothing. Clients get every server's address and fail over among them.

```
                 internet                     ┌──────── wg0 (10.10.0.0/24) ────────┐
 user's client ─── :27060 (TLS) ──▶ node1: raft5fs-server ──▶ raft5-server :27051/:27052
               ─── :27060 (TLS) ──▶ node2: raft5fs-server ──▶ raft5-server
               ─── :27060 (TLS) ──▶ node3: raft5fs-server ──▶ raft5-server
                                              └────────────────────────────────────┘
```

Open to the internet: SSH, WireGuard (51820/udp, from the nodes only),
the filesystem servers (27060/tcp), and with the web app on, the web port
(27061/tcp) and 80/tcp for Let's Encrypt. The store listens only on the
WireGuard addresses, and the firewall allows its ports only on `wg0`.

## Tools and data

A cluster has two halves:

- **`deploy/` in this repository**: the tools, the same for every
  cluster.
- **A cluster repo**: a private git repository with each cluster's
  settings (`cluster.conf`) and secrets (`secrets/`), every secret
  encrypted with sops and age. The scripts find it through
  `RAFT5FS_CLUSTER`. See [Cluster secrets](secrets.md).

Every session starts the same way:

```sh
cd deploy
export RAFT5FS_CLUSTER=~/projects/raft5fs-clusters/prod
eval "$(./unlock)"        # only for scripts that read secrets; asks for the deploy passphrase
```

Your machine needs `openssl` (3.5 or later, for ML-DSA certificates),
`wg` (`wireguard-tools`), `age` (1.3 or later), `sops`,
`ssh`, Rust with the `x86_64-unknown-linux-musl` target and `musl-gcc`,
and a checkout of the raft5 store's repository (`RAFT5_REPO` in
`cluster.conf`).

## The scripts

| Script | What it does | Needs `unlock` |
|---|---|---|
| `certs.sh` | Makes every secret the cluster needs: two CAs, certificates, WireGuard keys and preshared keys, shared secrets, passwords. Makes only what is missing; `renew` reissues every certificate. `rotate-wg`, `rotate-secrets` and `new-ca` replace keys ([Changing algorithms](changing-algorithms.md)). | yes; `--ca` to sign |
| `build.sh` | Builds the server binaries, statically linked, into `out/bin`: `raft5fs-server` from this repository, `raft5-server` and `raft` from `RAFT5_REPO`. | no |
| `install.sh` | Installs or upgrades nodes over SSH, one at a time, waiting for each to serve before the next. Changes only files that differ, restarts only their services. `--dry-run` says what would change. | yes |
| `render.sh` | Builds each node's bundle into a directory; `install.sh` runs it in memory. Use it alone only to inspect a bundle: `./render.sh --out DIR [<node>...]`. The bundle holds secrets in plaintext, so remove `DIR` after. | yes |
| `unlock` | Unlocks the cluster's secrets for this shell: `eval "$(./unlock)"`, or `eval "$(./unlock --ca <file>)"` to add the CA identity. | — |
| `secrets.sh` | Makes a cluster repo; shows, edits, adds, checks and re-keys its secrets. | to read secrets |
| `fsadmin.sh` | Filesystem administration on a node: users, snapshots, backups. | no |
| `admin-shell.sh` | Opens the store's admin shell (`raft`) on a node, as the store administrator. | no |
| `status.sh` | One look at the cluster's health. | for the drift check |
| `reboot.sh` | Reboots the nodes that need it, one at a time, each checked. | no |
| `webapp-config.sh` | Prints the web app's config, for the `WEB_CONFIG` variable on GitHub. | no |
| `get-raft5fs.sh` | Installs the `raft5fs` client from a GitHub release, checked against its checksums. | no |
| `check.sh` | Runs shellcheck on every script here. CI runs it on every change to `deploy/`. | no |
| `templates/` | What gets installed on the nodes: the systemd units, `raft5fs-admin`, `raft5-shell`, the certificate check, the snapshot and nightly-backup jobs, the web certificate hook, and the node-side installer. | — |

A script that needs `unlock` and doesn't have it stops before doing
anything, and says so.

## `cluster.conf`

Copy `deploy/cluster.conf.example` into the cluster repo as
`<cluster>/cluster.conf`. It is shell syntax.

| Setting | Default | Meaning |
|---|---|---|
| `NODES` | — | One line per node: `<name> <public IP> <WireGuard IP> <public DNS name or ->`. The name is also the store node's raft id; the name and WireGuard IP never change after bootstrap. The cluster is bootstrapped on the first node listed. Users connect at the DNS name if there is one, else the public IP. |
| `SSH_USER` | `root` | How the scripts log in. Needs root, or sudo without a password. |
| `SSH_PORT` | `22` | sshd's port, which the firewall keeps open. If wrong, `install.sh` locks you out. |
| `WG_PORT` | `51820` | WireGuard's port between nodes. |
| `RAFT5_REPO` | `../../jmeisel_raft5` | The raft5 store's checkout, relative to `deploy/`. |
| `CHUNK_SIZE` | `1M` | The filesystem's chunk size, fixed when it is created. |
| `S3_BUCKET`, `S3_ENDPOINT`, `S3_REGION`, `S3_PATH_STYLE`, `S3_PREFIX` | empty, ..., `no`, `raft5fs/` | Large files' bucket. See [Object storage](object-storage.md). |
| `OBJECT_FROM`, `OBJECT_BLOCK` | `10M`, `16M` | Where in a file data starts going to the bucket, and how much one object holds. Fixed by the first server to use them. |
| `GC_INTERVAL` | `3600` | Seconds between sweeps for unused objects. |
| `BACKUP_BUCKET`, `BACKUP_ENDPOINT`, `BACKUP_REGION`, `BACKUP_PATH_STYLE`, `BACKUP_PREFIX` | empty, ..., `no`, `raft5fs-backup/` | The backup bucket, which must not be `S3_BUCKET`. See [Backup and restore](backup-and-restore.md). |
| `NIGHTLY_BACKUPS` | `no` | Back up each day's snapshot every night. |
| `BACKUP_KEEP` | `14` | How many nightly backups to keep. |
| `SNAPSHOTS_HOURLY`, `SNAPSHOTS_DAILY` | `24`, `7` | How many hourly and daily snapshots to keep. See [Snapshots](snapshots.md). |
| `ADMIN_USER` | empty | A sudo user that accepts the keys in the cluster's `authorized_keys`. |
| `SSH_HARDEN` | `no` | `yes`: SSH keys only, no root login. Needs `SSH_USER=ADMIN_USER`. |
| `SWAP_SIZE` | empty | A swap file of this size on each node (e.g. `1G`), so a memory spike slows a node rather than getting `raft5-server` killed. |
| `WEB_ORIGIN` | empty | The web app's origin, e.g. `https://app.example.com`. Turns the web port on. See [Hosting the web app](web-app-hosting.md). |
| `WEB_PORT` | `27061` | The web port. |
| `LETSENCRYPT_EMAIL` | empty | Where Let's Encrypt sends notices. |
| `CERT_DAYS` | `397` | How long issued certificates last. CAs last ten years. |
| `CERT_KEY` | `ml-dsa-65` | The key type of new CAs: `ml-dsa-65` (needs OpenSSL 3.5 or later), or `ec` (ECDSA P-256). A certificate gets its CA's type. See [Changing algorithms](changing-algorithms.md). |

Credentials never go in `cluster.conf`; they go in `secrets/`.

## Create a new cluster

**1. Make the VMs.** Three, say, with Debian or Ubuntu and your SSH key
for root. Note their public IPs. Give them DNS names (`fs1`, `fs2`,
`fs3`) if you can: users' profiles list the servers' addresses, and names
survive a change of IP. Test the disks first, because every write waits
on the disk:

```sh
fio --name=sync --rw=write --bs=4k --size=64m --fsync=1 --filename=/root/fio.test
```

Low single-digit milliseconds of fsync latency is good; tens of
milliseconds makes every write slow.

**2. Make the cloud firewall,** in front of each VM's own (`ufw`). On
DigitalOcean: Networking → Firewalls, applied to the VMs:

| Direction | Protocol | Port | Sources |
|---|---|---|---|
| Inbound | TCP | 22 (SSH) | all |
| Inbound | TCP | 27060 (filesystem) | all |
| Inbound | TCP | 27061 (web app, if on) | all |
| Inbound | TCP | 80 (Let's Encrypt, if the web app is on) | all |
| Inbound | UDP | 51820 (WireGuard) | the nodes' public IPs only |
| Outbound | ICMP, TCP, UDP | all | all |

**3. Make the age identities,** once per operator, not per cluster. See
[Cluster secrets](secrets.md#the-age-identities):

```sh
mkdir -p -m 700 ~/.config/raft5fs/age
age-keygen -pq | age -p >~/.config/raft5fs/age/deploy.age   # the deploy passphrase
age-keygen -pq | age -p >/media/usb/ca.age                 # a different passphrase
age-keygen -pq -o /dev/shm/recovery.txt                    # copy the AGE-SECRET-KEY line into
shred -u /dev/shm/recovery.txt                             #   your password manager first
```

`-pq` makes post-quantum identities (age 1.3 or later). Their public keys
(`age1pq1...`, about 2,000 characters): `age-keygen` prints the recovery
one; for the others, `age -d <file> | age-keygen -y`.

**4. Make the cluster repo:**

```sh
./secrets.sh init ~/projects/raft5fs-clusters prod \
    --deploy age1... --ca age1... --recovery age1...
cp cluster.conf.example ~/projects/raft5fs-clusters/prod/cluster.conf
cp ~/.ssh/id_ed25519.pub ~/projects/raft5fs-clusters/prod/authorized_keys
gh repo create raft5fs-clusters --private --source ~/projects/raft5fs-clusters
export RAFT5FS_CLUSTER=~/projects/raft5fs-clusters/prod
```

Edit `cluster.conf`: `NODES`, `RAFT5_REPO`, `CHUNK_SIZE`. Leave
`SSH_USER=root` and `SSH_HARDEN=no` for now, and set `ADMIN_USER=admin`.

**5. Large files (optional).** Set up a bucket as in
[Object storage](object-storage.md#with-the-deploy-scripts).

**6. Make the secrets and build:**

```sh
eval "$(./unlock --ca /media/usb/ca.age)"      # signing needs the CA identity
./certs.sh
rustup target add x86_64-unknown-linux-musl    # once; also install musl-gcc
./build.sh
```

**7. Install.** The first node gets the bootstrap login. The others can't
serve until the store is bootstrapped, hence `--no-check`:

```sh
./install.sh --bootstrap node1
./install.sh --no-check node2 node3
```

Each node now has `wg0` up, its firewall on, the admin user, and both
services installed. `raft5fs-server` keeps restarting until step 8.

**8. Bootstrap the store.** The admin shell asks for `./secrets.sh show
admin.pw`; `create_user` asks for `./secrets.sh show store.pw`:

```
./admin-shell.sh node1
raft> bootstrap node1
raft> add_server https://10.10.0.2:27052
raft> add_server https://10.10.0.3:27052
raft> endpoints
raft> create_user raft5fs
raft> acl_set "" user:raft5fs=write
raft> group_add backup-operators user:raft5fs
raft> quit
```

`endpoints` should list every node. See
[Manual setup](manual-setup.md#3-start-and-bootstrap-the-store) for why
each command is needed.

**9. Finish:** `./install.sh --all` removes the bootstrap login from
`node1` and checks every node. The first filesystem server to start
creates the filesystem.

**10. Harden SSH.** Check the admin user works on every node, switch to
it, then turn root and password logins off:

```sh
ssh admin@<node> sudo -n true                  # on each node
$EDITOR $RAFT5FS_CLUSTER/cluster.conf          # SSH_USER=admin
./install.sh --dry-run --all                   # works as admin; nothing would change
$EDITOR $RAFT5FS_CLUSTER/cluster.conf          # SSH_HARDEN=yes
./install.sh --all
```

`install.sh` refuses `SSH_HARDEN=yes` while `SSH_USER=root`, so this order
can't lock you out. Keep a second key in `authorized_keys`, and a way in
through the provider's console, in case your laptop's key is lost.

**11. Backups and swap.** Set up backups
([Backup and restore](backup-and-restore.md#set-up-backups)), then set
`NIGHTLY_BACKUPS=yes`, and `SWAP_SIZE=1G` on small VMs, and run
`./install.sh --all`.

**12. The web app (optional).** See [Hosting the web app](web-app-hosting.md).

**13. Add users.** Make your first admin, who can invite everyone else
from the web app:

```sh
./fsadmin.sh user add alice --admin --links
```

See [Users and capabilities](users.md). Commit and push the cluster repo.

## What a node runs

| Unit | What it does |
|---|---|
| `raft5-server.service` | The store node. |
| `raft5fs-server.service` | The filesystem server, with the object, web and invite options from `cluster.conf`. |
| `raft5fs-snapshots.timer` | Hourly and daily snapshots ([Snapshots](snapshots.md)). |
| `raft5fs-nightly-backup.timer` | Nightly backups, if on. |
| `raft5fs-cert-check.timer` | Daily: fails 30 days before a certificate expires. |
| `raft5fs-web-cert` | certbot's hook for the web port's certificate, if the web app is on. |
| `wg-quick@wg0` | WireGuard. |
| unattended upgrades | Security updates, daily. Nodes never reboot by themselves. |

On each node, `raft5fs-admin` runs `raft5fs-server`'s admin commands with
the node's store options (`fsadmin.sh` calls it), and `raft5-shell` opens
the store's admin shell (`admin-shell.sh` calls it).
