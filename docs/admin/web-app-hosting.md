# Hosting the web app

The web app (`webapp/` in this repository) is the filesystem in a
browser: no install, and still end-to-end encrypted, because the client
library runs in the page (WebAssembly) and seals everything before it
leaves. It is a static site on GitHub Pages at `app.<domain>`.

With `WEB_ORIGIN` set, each filesystem server also serves browsers on a
second port, `WEB_PORT` (27061): gRPC-Web, answered only for pages from
`WEB_ORIGIN`, under a Let's Encrypt certificate for the node's DNS name.
The native port and its own CA don't change. Users enroll with the same
invitations as the command line, or log in with the account they have.

How the app is built is in [The web app](../architecture/web-app.md).

## What the web app trusts

The web app trusts more than the native client does:

- **The code comes from GitHub Pages on every visit.** Whoever controls
  your GitHub account, the release workflow, the domain's DNS or its
  registrar can serve a changed app that captures passwords. Use
  two-factor login on all three, and keep write access to the repository
  to yourself.
- **The first visit isn't protected.** GitHub Pages doesn't tell browsers
  to insist on HTTPS (HSTS) for a custom domain. Someone on the network
  could answer a visit that starts at `http://` with a changed app. This
  is accepted, to stay on GitHub Pages. Tell users to bookmark the
  `https://` address.
- **The web port's identity is the public web PKI,** not `fs-ca`. A CAA
  record limits who may issue certificates for the domain.
- **Port 80 is open on the nodes,** for Let's Encrypt to check each
  node's name (HTTP-01). Nothing listens there except certbot, for a
  minute every ~60 days while it renews. The nodes hold no DNS
  credentials, so a compromised node can't repoint the app's name.
- **"Stay logged in on this device"** (opt-in at login) keeps the
  account's unlock keys in the browser for 7 days, encrypted under a key
  the browser won't export. Anyone who can use that browser profile can
  open the account until then. Changing the password, from any device,
  ends it within seconds, along with every other session. Logging out
  ends it in that browser.
- **A service worker** streams video, audio, PDFs and downloads. It stays
  registered in the browser between visits and could see the app's
  requests. It answers only `/stream/` URLs, and browsers check for a new
  one on every visit, so a release replaces it. It holds no keys (it asks
  the app's tab for each piece), and a file's type comes only from an
  allowlist, so a stream can't become a page. Like the Worker, it runs
  without the page's Content Security Policy.
- **Re-sealing after a revoke and indexing** don't run in the browser.
  Native devices do both.

## Set it up

1. **Buy the domain,** ideally in a TLD that browsers only ever reach over
   HTTPS (`.dev`, `.app`, `.page`), at a registrar whose DNS has CAA
   records.
2. **DNS, at the registrar:**
   - a CNAME `app` → `<your GitHub user>.github.io`;
   - an A record for each node's name (e.g. `node1.fs` → its public IP);
   - a CAA record on the domain itself: `0 issue "letsencrypt.org"`.
3. **`cluster.conf`:** each node's DNS name in `NODES`
   (`node1.fs.<domain>`, ...), `WEB_ORIGIN=https://app.<domain>`,
   `WEB_PORT=27061` and `LETSENCRYPT_EMAIL`. The native certificate must
   cover the new names, and new invitations then use them:

   ```sh
   eval "$(./unlock --ca /media/usb/ca.age)"
   ./certs.sh
   ```

4. **The cloud firewall:** inbound TCP 27061 and 80 from anywhere.
5. **Install.** Each node gets its certificate on the way:

   ```sh
   ./install.sh --dry-run --all
   ./install.sh --all
   ./status.sh                 # each node shows "web ok"
   ```

6. **CORS on the large-files bucket,** so pages from the app can fetch and
   upload blocks through the URLs the servers sign. With the bucket's key
   from `s3.env` in the AWS CLI's environment:

   ```sh
   cat >cors.json <<'JSON'
   {"CORSRules": [{
     "AllowedOrigins": ["https://app.<domain>"],
     "AllowedMethods": ["GET", "PUT"],
     "AllowedHeaders": ["range", "if-none-match", "content-type"],
     "ExposeHeaders": ["Content-Range", "ETag"],
     "MaxAgeSeconds": 86400
   }]}
   JSON
   aws s3api put-bucket-cors --endpoint-url "$S3_ENDPOINT" --bucket "$S3_BUCKET" \
       --cors-configuration file://cors.json
   ```

7. **The app's config:**

   ```sh
   ./webapp-config.sh
   ```

   prints one line of JSON: for each cluster in the cluster repo with
   `WEB_ORIGIN` set, its servers' web addresses, the origin of its bucket's
   signed URLs, and its filesystem id. On GitHub, in the repository's
   Settings → Secrets and variables → Actions → Variables, make (or update)
   the variable `WEB_CONFIG` with that line. Nothing in it is secret: every
   visitor can read it in the published app.
8. **GitHub Pages:**
   - Verify the domain for your account (your profile's Settings → Pages →
     Add a domain; a TXT record at the registrar), so no one else's
     repository can claim `app.<domain>`.
   - The repository's Settings → Pages → Source: GitHub Actions; Custom
     domain: `app.<domain>`; once DNS has spread, Enforce HTTPS.
   - Settings → Environments → `github-pages` → Deployment branches and
     tags: only tags matching `v*`.
   - Settings → Secrets and variables → Actions → Variables: `PAGES` =
     `on`. Until then, tags don't publish the app. Without `WEB_CONFIG`,
     publishing fails rather than ship the example config.
9. **Release:** tag a version (see
   [Upgrades and releases](upgrades-and-releases.md#release-the-web-app)).
   Open `https://app.<domain>`.
10. **Optional:** a Certificate Transparency alert for `<domain>` (on
    crt.sh, say), to see any certificate you didn't ask for.

Without `deploy/`, give `raft5fs-server` the web options (`--web-listen`,
`--web-origin`, `--web-tls-cert`, `--web-tls-key`; see the
[raft5fs-server reference](server-reference.md#the-web-port)), and restart
the server after each certificate renewal.

## Running it

- certbot renews each node's web certificate 30 days before it expires,
  over port 80, and then restarts that node's `raft5fs-server` (clients
  move to another node meanwhile). `./status.sh` checks each web port as a
  browser on the app's page would, and flags a web certificate within 14
  days of expiry: then certbot isn't renewing (`journalctl -u certbot`).
- A new app version ships with a tag. Servers must be at least as new as
  the app's protocol: the app refuses older ones and says so. So update
  the servers before tagging an app that needs them.
- To turn the web port off: empty `WEB_ORIGIN`, `./install.sh --all`, and
  set `PAGES` to `off`.

## More than one cluster

One app serves every cluster. Its login screen offers a choice, named
after each cluster's directory in the cluster repo, and an invitation
goes to the cluster it is for. Each cluster's browser data (pinned keys,
a device that stays logged in, search data) is kept apart. To add a
cluster to the app:

1. Set it up, with `WEB_ORIGIN` the same app origin as the others, and do
   steps 2 to 6 above for it.
2. Run `./webapp-config.sh` again, and replace `WEB_CONFIG` with its
   output.
3. Tag a release: the app's Content Security Policy now allows the new
   cluster's servers and bucket.
