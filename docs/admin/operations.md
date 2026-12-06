# Day-to-day operations

These tasks use the `deploy/` scripts. Start each session as in
[Cluster deployment](cluster-setup.md#tools-and-data).

## Check on the cluster

Nothing alerts yet, so look now and then (weekly, say):

```sh
./status.sh               # ends with "all good", or lists what needs attention
./status.sh --no-drift    # skip the drift check
```

For each node, it shows:

- its services, and failed units (a failed nightly backup or certificate
  check shows here);
- a pending reboot;
- the days until its first certificate expires;
- disk, memory and swap;
- with the web app on, its web port, as a browser on the app's page sees
  it ("web ok"), and a web certificate within 14 days of expiry.

For the cluster, it shows the snapshot count, whether the newest hourly
snapshot is over 2 hours old, and the newest backup's age. With the
secrets unlocked, it also checks for drift from the cluster repo (it runs
`install.sh --dry-run`). It exits 1 if anything needs attention.

## Reboots and updates

Security updates install on each node daily. Nodes never reboot by
themselves, because a reboot outside `reboot.sh` takes a node down
without checking that the others are up. When `./status.sh` reports a
pending reboot:

```sh
./reboot.sh               # only the nodes that need it, one at a time, each checked
./reboot.sh node2         # these nodes, whether they need it or not
```

## Change settings or secrets

Edit `$RAFT5FS_CLUSTER/cluster.conf`, or a secret with `./secrets.sh
edit`, then:

```sh
./install.sh --dry-run --all      # what would change and restart; changes nothing
./install.sh --all
git -C $RAFT5FS_CLUSTER commit -am "..." && git -C $RAFT5FS_CLUSTER push
```

`install.sh` changes only files that differ, restarts only their
services, and applies WireGuard peer changes in place. A node's own
WireGuard address can't change this way.

## Deploy new server code

See [Upgrades and releases](upgrades-and-releases.md#deploy-new-server-binaries).

## The store's admin shell

```sh
./secrets.sh show admin.pw        # the password it asks for
./admin-shell.sh [<node>]
```

Rarely needed: cluster membership (`endpoints`, `add_server`), store
accounts, ACLs and groups.

## Look at a node

```sh
ssh admin@<node> sudo journalctl -u raft5fs-server -n 50
ssh admin@<node> sudo journalctl -u raft5-server -n 50
ssh admin@<node> systemctl --failed
ssh admin@<node> sudo raft5fs-cert-check
```

`RAFT5FS_LOG` and `RAFT5FS_TIMING` make a filesystem server log where
time goes (see [raft5fs-server reference](server-reference.md#environment)).

## Add a node

1. **Make the VM,** with your SSH key for root, and add its public IP to
   the cloud firewall's WireGuard rule.
2. **Make its admin user by hand.** The scripts log in as `ADMIN_USER`,
   which a new VM doesn't have yet:

   ```sh
   ssh root@<new IP> 'getent group admin >/dev/null && g="-g admin"; id admin || useradd -m -s /bin/bash $g admin
     install -d -m 700 -o admin -g "$(id -gn admin)" ~admin/.ssh
     cat >~admin/.ssh/authorized_keys; chown admin ~admin/.ssh/authorized_keys; chmod 600 ~admin/.ssh/authorized_keys
     echo "admin ALL=(ALL) NOPASSWD:ALL" >/etc/sudoers.d/raft5fs-admin; chmod 440 /etc/sudoers.d/raft5fs-admin' \
     <$RAFT5FS_CLUSTER/authorized_keys
   ssh admin@<new IP> sudo -n true
   ```

   (Ubuntu has an `admin` group already; the `-g` handles that.)
3. **Add it to `NODES`** in `cluster.conf`, with the next free WireGuard
   address, then make its certificate and WireGuard key. This also
   reissues the filesystem servers' certificate to cover the new address:

   ```sh
   eval "$(./unlock --ca /media/usb/ca.age)"
   ./certs.sh
   ```

4. **Update the existing nodes first,** so they have the new WireGuard
   peer and certificate: `./install.sh node1 node2 node3`.
5. **Install the new node:** `./install.sh --no-check node4`. It runs idle:
   it isn't a store member yet.
6. **Add it to the store:** in `./admin-shell.sh`, run
   `add_server https://10.10.0.4:27052`, then `endpoints`.
7. **Check:** `./install.sh node4` (nothing to change; it waits for the
   node to serve), then `./status.sh`. Commit the cluster repo.
8. **With the web app on,** add a DNS record for the new node's name, run
   `./webapp-config.sh`, update `WEB_CONFIG`, and tag a release (see
   [Hosting the web app](web-app-hosting.md#more-than-one-cluster)).

Clients learn about the new server only from their profile. Give users
its address, or new invitations; or let them use the servers they have.
Odd sizes are the useful ones: three nodes survive one failure, five
survive two.

## Rotate certificates

Leaf certificates (each node's, and the filesystem servers') last
`CERT_DAYS` (default 397). The CAs last ten years. Each node checks daily
(`raft5fs-cert-check.timer`) and fails that unit 30 days before expiry;
`./status.sh` shows the days left. Both servers read certificates only at
startup, so renewing reinstalls, one node at a time:

```sh
eval "$(./unlock --ca /media/usb/ca.age)"
./certs.sh renew
./install.sh --dry-run --all          # the certificates, and restarts of both servers
./install.sh --all
git -C $RAFT5FS_CLUSTER add -A && git -C $RAFT5FS_CLUSTER commit -m "renew certificates" && git -C $RAFT5FS_CLUSTER push
```

The CAs stay the same, so users need nothing new. Changing a node's
public name or IP in `cluster.conf`, then running `./certs.sh`, reissues
the filesystem servers' certificate by itself.

The web port's certificates come from Let's Encrypt and renew by
themselves (see [Hosting the web app](web-app-hosting.md#running-it)).

## Troubleshooting

| Message | Meaning and fix |
|---|---|
| "cannot log in to the store as raft5fs" | `RAFT5FS_STORE_PASSWORD` is wrong, or the store certificate options don't match the store's (`--store-ca`, and `--store-cert`/`--store-key` if the store requires client certificates). |
| "this store holds a filesystem made by an older raft5fs" | There is no migrating it. Start from an empty store. |
| A server that "did not answer" | Over TLS this is often a refused handshake: a missing client certificate, or a certificate whose subjectAltName doesn't cover the address dialled. |
| "uploading a block" / "fetching a block: object store refused the request (403)" | The bucket refused a URL a server signed: the servers' bucket key lacks a permission, a server's clock is wrong (check NTP), or the client sat on the URL too long. |
| "... keeps data in object storage, which this server can't reach" | A server without the object options served a file whose data is in the bucket. Give every server the same object options. |
| "the servers are too old for ..." (from clients) | Clients need a newer protocol than the servers speak. Deploy new server binaries. |
| `raft5fs-server` keeps restarting after install | Before bootstrap, this is expected. After it, read `journalctl -u raft5fs-server`. |
| A failed `raft5fs-nightly-backup` unit | `journalctl -u raft5fs-nightly-backup` says why. |
| A failed `raft5fs-cert-check` unit | A certificate expires within 30 days: renew. |
| "web" not ok in `status.sh` | `journalctl -u certbot`: certbot isn't renewing, or port 80 is closed. |
