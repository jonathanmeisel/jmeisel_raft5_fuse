# Object storage for large files

The store keeps every byte on every node, and every write goes through
one leader. That suits small files. For large ones, the filesystem
servers can keep each file's data past a point in an S3-compatible bucket
(AWS S3, DigitalOcean Spaces, MinIO). The bucket only ever sees sealed
data. How it works is in
[Storage layout](../architecture/storage-layout.md#object-storage).

## What the bucket needs

- **Conditional writes** (`If-None-Match`), which AWS S3, DigitalOcean
  Spaces and current MinIO support. They stop an upload URL being used to
  overwrite an object.
- **A key** allowed to get, put, delete and list under the prefix, and
  nothing else. Every URL the servers sign acts with its rights.
- **The servers' clocks kept right** (NTP). Upload names carry the time
  they were minted, and a commit too long after that is refused.
- **Reachable from users' devices.** Clients upload and download blocks
  directly, through URLs the servers sign.
- **Optionally, versioning**, with old versions expiring after a few
  days, as a safety net for garbage collection.
- **CORS**, if the web app is on (see
  [Hosting the web app](web-app-hosting.md#set-it-up), step 6).

## With the deploy scripts

Make a private bucket and a key as above, then set in `cluster.conf`:

| Setting | Meaning |
|---|---|
| `S3_BUCKET` | The bucket's name. Empty: keep everything in the store. |
| `S3_ENDPOINT` | The endpoint URL, e.g. `https://s3.eu-west-1.amazonaws.com` or `https://<region>.digitaloceanspaces.com`. |
| `S3_REGION` | The region. |
| `S3_PATH_STYLE` | `yes` for MinIO and most self-hosted stores (`<endpoint>/<bucket>/` URLs). |
| `S3_PREFIX` | What every object's key starts with (default `raft5fs/`). |
| `OBJECT_FROM` | Where in a file its data starts going to the bucket (default `10M`). |
| `OBJECT_BLOCK` | How much one object holds, a whole number of chunks (default `16M`). |
| `GC_INTERVAL` | Seconds between garbage sweeps (default 3600). |

Then put the key in the secrets and install:

```sh
./secrets.sh edit s3.env      # RAFT5FS_OBJECT_ACCESS_KEY=...  RAFT5FS_OBJECT_SECRET_KEY=...
./secrets.sh put s3-ca.pem ./ca.pem     # only for a bucket behind a private CA
./install.sh --dry-run --all
./install.sh --all
```

## By hand

```sh
export RAFT5FS_OBJECT_ACCESS_KEY='<the bucket key>'
export RAFT5FS_OBJECT_SECRET_KEY='<its secret>'
raft5fs-server ... \
  --object-endpoint https://s3.eu-west-1.amazonaws.com \
  --object-bucket <BUCKET> --object-region eu-west-1 \
  $STORE https://127.0.0.1:27051
```

The other options (`--object-path-style`, `--object-prefix`,
`--object-ca`, `--object-from`, `--object-block`, `--object-put-ttl`,
`--object-get-ttl`, `--gc-interval`, `--no-prompt-delete`) are in the
[raft5fs-server reference](server-reference.md#object-storage).

## Rules

- **Every server of a filesystem must have the same object options.** A
  server without them can't serve files whose data is in the bucket.
- **The first server to start with a bucket records `--object-from` and
  `--object-block` for good.** Files made before keep everything in the
  store.
- **Users' clients must reach the endpoint.** For a bucket behind a
  private CA, users add `object_ca = "/path/to/s3-ca.pem"` to their
  profile.
- **Old clients**, which can't read blocks, get "Operation not supported"
  reading a large file past `--object-from`. They never get zeros in place
  of data.

## Choosing the block size

A block is replaced whole: a small write into one fetches whatever of it
isn't cached and uploads the whole block again. A client also holds up to
a block per file being written before it uploads it.

- 16 MiB suits files written front to back, and read back: media,
  archives.
- Databases and VM images, which make small random writes, do better with
  4 MiB, or in a filesystem without a bucket.

Bigger blocks mean fewer objects.

## Garbage collection

Objects are never changed, only replaced. Every change to a block (a
write in it, a truncate into it, a re-seal) uploads a new object, and the
old one is left behind.

- A server tries to delete the replaced object at once
  (`--no-prompt-delete` turns this off).
- Each server with a bucket also sweeps for leftovers every
  `--gc-interval` seconds, one server at a time (a lease in the store).
- A sweep deletes an object only once two sweeps, at least
  `--object-get-ttl` plus five minutes apart, have found nothing pointing
  at it, live or in any snapshot.
- It never deletes an object minted too recently to be sure of, or
  anything under the prefix that isn't one of its own object names.
- A sweep that fails part way deletes nothing.

A snapshot keeps its blocks for as long as it exists. Backups copy the
objects they need (see [Backup and restore](backup-and-restore.md)).

## Costs

- Each object's size, the inode it belongs to, and when it is read or
  written are visible to whoever runs the bucket. Contents are sealed.
- Usage counts file sizes, not objects: garbage not yet collected and
  snapshot-only blocks don't count against quotas.
