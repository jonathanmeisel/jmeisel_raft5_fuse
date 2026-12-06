# Manual setup

This page sets up one store node, one filesystem server and one mount on
a single machine, from source, with TLS everywhere. It shows what the
[`deploy/` scripts](cluster-setup.md) do for you, and suits a test
installation. Commands run from a scratch directory, `$WORK`.

For a throwaway filesystem with no setup at all, see `web_dev` in
[Development](../development.md#a-local-filesystem).

## 1. Build

The store, from the `jmeisel_raft5` repository:

```sh
cd jmeisel_raft5
cargo build --release -p raft5-server -p raft5-client
# target/release/raft5-server   a store node
# target/release/raft           the store's admin shell
```

The filesystem, from this repository:

```sh
cd jmeisel_raft5_fuse
cargo build --release
# target/release/raft5fs-server  a filesystem server, and its admin commands
# target/release/raft5fs         the client
```

Keep the `jmeisel_raft5` checkout at the commit that this repository's
`Cargo.lock` pins for `raft5-client`, so the store and the filesystem
servers come from the same raft5:

```sh
grep -A2 'name = "raft5-client"' Cargo.lock
```

The examples below assume these binaries are on your `PATH`.

## 2. Certificates and secrets

One self-signed certificate, used by every tier: the store serves with it
and requires it of clients (mTLS), the filesystem servers present it to
the store and serve their own clients with it, and every client trusts
it.

```sh
cd $WORK
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -nodes -days 365 -subj "/CN=raft5fs" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "extendedKeyUsage=serverAuth,clientAuth" \
  -keyout key.pem -out cert.pem
```

List every host name or IP that clients will dial in `subjectAltName`.
For separate certificates per tier, or your own CA, see `TLS.txt` in the
`jmeisel_raft5` repository; its requirements apply here too. A cluster
made with `deploy/` uses two CAs (see [Cluster secrets](secrets.md)).

Then two secrets and a password:

```sh
head -c 48 /dev/urandom | base64 > jwt.secret   # signs the store's login tokens
head -c 48 /dev/urandom > token.key             # signs users' sessions on the filesystem servers
echo 'choose-an-admin-password' > admin.pw      # the store's first administrator
chmod 600 key.pem jwt.secret token.key admin.pw
```

Every filesystem server needs the same `token.key`. Anyone holding it can
act as any user (though still not read anything they couldn't before), so
keep it secret. Only users' machines need `cert.pem`. `key.pem`,
`jwt.secret` and `token.key` stay on the servers.

## 3. Start and bootstrap the store

Start a node:

```sh
raft5-server --id n1 --db $WORK/db \
  --client-addr 127.0.0.1:27051 --peer-addr 127.0.0.1:27052 \
  --jwt-secret-file jwt.secret \
  --initial-admin-user admin --initial-admin-password-file admin.pw \
  --client-tls-cert cert.pem --client-tls-key key.pem \
  --client-tls-ca cert.pem
```

`--client-tls-ca` makes the store require a client certificate. Users
never get `key.pem`, so they can't even connect to the store.

Open the admin shell in another terminal. It asks for the admin password:

```sh
raft --nodes https://127.0.0.1:27051 \
  --ca-cert cert.pem --cert cert.pem --key key.pem --user admin
```

Bootstrap the cluster, create the filesystem servers' account and lock
the store down. `create_user` asks for the new account's password:

```
raft> bootstrap n1
raft> create_user raft5fs
raft> acl_set "" user:raft5fs=write
raft> group_add backup-operators user:raft5fs
raft> quit
```

| Command | Why |
|---|---|
| `create_user raft5fs` | The service account that the filesystem servers work as. Filesystem users don't get store accounts: they log in to the filesystem servers, with keys of their own. |
| `acl_set "" user:raft5fs=write` | An ACL on the empty prefix governs every key: only `raft5fs` may read or write anything. Without it, every key is open to any logged-in store account. |
| `group_add backup-operators user:raft5fs` | Lets `raft5fs` take and remove snapshots and backups. It can already read every key, so this gives it nothing new to read. |

The `--initial-admin-*` flags only matter until the bootstrap. After it,
the stored admin account takes over, and they can be left off.

## 4. Start the filesystem server

The store options, used here and by every admin command:

```sh
export RAFT5FS_STORE_PASSWORD='<the raft5fs password>'
STORE="--store-user raft5fs --store-ca cert.pem --store-cert cert.pem --store-key key.pem"
```

```sh
raft5fs-server --listen 127.0.0.1:27060 \
  --token-key-file token.key \
  --tls-cert cert.pem --tls-key key.pem \
  --invite-server https://127.0.0.1:27060 --invite-ca cert.pem \
  $STORE https://127.0.0.1:27051
```

The first server to start on an empty store creates the filesystem.

- `--chunk-size` (default `1M`) is fixed when the filesystem is created.
- `--invite-server` and `--invite-ca` make the invitations that admins
  issue from their own clients whole (servers and CA, not only a code).
- To keep large files in a bucket, add the object options
  ([Object storage](object-storage.md)).
- To serve the web app, add the web options
  ([Hosting the web app](web-app-hosting.md)).

[raft5fs-server reference](server-reference.md) lists every option.

Leaving off `--tls-cert` and `--tls-key` serves in plaintext, and the
server warns you: what is stored stays encrypted, but logins and sessions
cross the network in the clear, for anyone watching to reuse, and a login
is enough to test password guesses against. Clients refuse such a server
unless given `--insecure-plaintext` and `http://` addresses. Use it for
throwaway setups only.

A store made by an older raft5fs (one that could make unencrypted
filesystems, or whose grants and names were sealed differently) is
refused. There is no migrating one.

## 5. Add a user

```sh
raft5fs-server user add alice --admin \
  --invite-server https://127.0.0.1:27060 --invite-ca cert.pem \
  $STORE https://127.0.0.1:27051
```

prints an invitation. alice enrolls with it (`raft5fs enrol
'raft5fs-invite:1:...'`), as in
[Getting started](../user-guide/getting-started.md#enroll). With
`--admin`, she can then invite others herself. See
[Users and capabilities](users.md).

## 6. Mount

As the local user, not root:

```sh
mkdir -p ~/raft5fs
raft5fs mount ~/raft5fs
```

See [The native client](../user-guide/native-client.md).

## More than one of each

**More filesystem servers.** Start another `raft5fs-server` the same way,
on any machine that can reach the store, with the same `token.key` and
the same object options. Servers keep no state of their own, so a client
can use any of them, and an open file survives its server restarting.
Give clients every server's address (in invitations, `--invite-server`
more than once).

Changing `token.key` logs every client out. Clients log back in on their
own, from the login secret they kept.

**More store nodes.** Start each node with its own `--id` and `--db`,
plus the peer TLS flags (`--peer-tls-cert`, `--peer-tls-key`,
`--peer-tls-ca`; every node must agree). Use `--advertise` and
`--advertise-client` when nodes reach each other at addresses other than
the ones they bind. Then add it from the admin shell, connected to the
cluster:

```
raft> add_server https://<new-node>:<peer-port>
raft> endpoints
```

Give filesystem servers every store node's client address as seeds (the
trailing arguments). Odd sizes are the useful ones: three nodes survive
one failure, five survive two.
