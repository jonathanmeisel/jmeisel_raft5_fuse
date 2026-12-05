# raft5fs web app

The filesystem in a browser. The client library is compiled to WebAssembly
(the `raft5fs-web` crate) and runs in a Web Worker, so files are sealed and
opened in the browser and the servers see only what they see from a native
client. The UI is [SVAR File Manager](https://svar.dev/svelte/filemanager/)
(MIT) in Svelte.

## Layout

- `src/lib/worker.js`: the Worker. It holds the session and IndexedDB
  (pins and a remembered login; the pins are also merged
  with the account's sealed copy on the servers at each login and change,
  so every browser and device trusts the same keys), keeps the account's
  other tabs up to date with its saves. It doesn't re-seal after a revoke,
  as it doesn't index: native devices do both (`raft5fs prune --status`
  shows what waits).
- `src/lib/rpc.js`: the page's calls into the Worker.
- `src/lib/route.js`: where the app is, in the URL's fragment (never sent to
  a server): `#/<path>` opens a folder or a file, browsing adds history
  entries, `#invite=<invitation>` opens the enroll screen filled in, and
  `#link=<…>` opens a public link. Logging out clears it.
- `src/lib/previews.js`: thumbnails for images and text files (up to
  20 MB), which the Worker decrypts and draws. Showing a folder fetches
  its images to make them. A RAW photo's (DNG, ARW, CR2, NEF, ORF, RW2,
  PEF) is the preview inside it, which the Worker reads in small ranges
  (the wasm `PictureReader`), whatever the file's size. It also says what
  the viewer can open, and as what type: from the extension, or for a
  file whose extension says nothing, from its first bytes (the wasm
  `sniff`, which knows only pictures, video, sound and PDFs). Every type
  comes from one allowlist (`allowed`), so no file opens as a page. SVG
  is never shown, because it can carry scripts.
- `src/lib/sharedIcons.js`: shared folders show SVAR's folder with a
  white person (shared with someone) or chain link (a public link) on it,
  in the card and list views. The Worker learns which folders are shared
  from each volume's grants (one request per volume, kept 30 seconds), so
  only those who can change a volume see its marks; folders shared with
  this account are marked in the top folder. The folder menu in the
  header (`FolderMenu.svelte`) says how the open folder is shared: with
  whom, by public link, and through which folder above it; or, in a folder
  this account only reads, who shared it. It also sets how folders show
  (list, grid or two panels) and the details pane: the app has one bar,
  and SVAR's own toolbar is hidden. On a phone, a button beside it opens
  the folder tree.
- `src/components/Viewer.svelte`: double-clicking an image, text, a video,
  audio or a PDF opens it here; "Open in new tab" too. A picture named
  for one type and holding another (a JPEG named .heic) shows as what it
  holds; one the browser can't decode says so, with Download.
  Text up to 1 MB can be edited (**Edit**, then Save or Ctrl+S) where the
  account can change the file (the Worker's `canWrite`, answered locally
  as the mount answers access(2)). `saveText` writes it back with its byte
  order mark and line ends, and asks before replacing a version someone
  else saved since it was opened; earlier versions stay in History.
- `public/sw.js` and `src/lib/streams.js`: a service worker that streams
  video, audio, PDFs and downloads a byte range at a time (playback and
  seeking start at once; downloads go straight to disk). It holds no keys:
  it asks the page, whose Worker decrypts. Where service workers aren't
  available (Firefox's private windows, say), files are decrypted whole
  into memory instead, with size limits.
- The right-click menu keeps to what is used most. **History** opens a
  file's versions, or a folder's activity; what was deleted from a folder
  shows in the folder itself, with **Show deleted** in the folder menu. A
  folder's **More** opens a panel with Size limit, and for a top-level
  folder Show as and Transfer ownership. It is a panel, not a submenu,
  because SVAR's submenus open only on hover, which a phone doesn't have.
- `src/components/Versions.svelte`: **History** on a file lists what it
  was in each snapshot (the wasm `versions`, one row for each
  distinct version), and opens, downloads or restores one: as a copy beside
  it, or in place of the file. On a cluster, snapshots are hourly for a day
  and daily for a week (`deploy/README.md`).
- `src/components/Activity.svelte`: a folder's **History** lists who
  created, edited, renamed, moved or deleted what in it, newest first (the
  wasm `activity`). The servers keep it for 7 days. A name opens its
  versions. Those who can change the folder also see who shared it, took
  a share back, or made or removed a public link.
- Groups: a share's label can hold a `/`, and `CS101/notes` shows inside a
  `CS101` folder that exists only in that person's view, up to 8 names deep.
  Only a share from someone checked joins a group; until then it shows as
  `CS101-notes`. **More → Show as** (or renaming) in a share's menu changes it for
  yourself. A group's menu only offers the ZIP.
- `src/lib/folders.js` and `src/lib/zip.js`: folders. **Upload folder**, or
  dropping one, keeps its shape. A new folder that wouldn't fit is refused
  before anything stays, and existing files prompt one question for the whole
  folder: skip them, replace them all, or cancel. A folder's menu, several
  selected items, and a button for a public link's visitor give one **ZIP**,
  stored uncompressed and streamed through the service worker, so its size
  isn't limited by memory where streams are available. What can't be read is
  listed in `DOWNLOAD-ERRORS.txt` in the ZIP.
- `src/components/`: the screens and dialogs. `Files.svelte` sends every
  SVAR action to the Worker and then lists the folders again. What the
  account may do (its capabilities) decides what the account menu
  (`AccountMenu.svelte`, the user's initial and name in the header)
  offers:
  **Users** (`UsersDialog.svelte`: invite, change capabilities and
  quotas, re-enroll, remove (giving the folders they own to someone
  first), measure storage now, and, in one list of orphaned folders,
  give top-level folders without an owner to someone and delete what
  nobody can reach any more) needs `admin`,
  making a
  top-level folder needs `volumes`, and public links (`LinkDialog.svelte`
  from a folder's menu, `LinksDialog.svelte` from the account menu) need
  `links`.
- Storage: the account menu shows what the account's top-level folders
  hold, and its quota. Folders show their size, as last measured, in the
  size column (blank until measured). A folder's **More → Size limit**
  (`LimitDialog.svelte`) shows its size, and lets the owner of its
  top-level folder, or an admin, cap it; the bar above the files says how
  full a capped folder is. A top-level folder's **More → Transfer ownership**
  (`TransferDialog.svelte`) offers it to someone with read-write access,
  who sees a banner to accept or decline it. **Shared with…** names the
  owner, who can't be revoked.
- Safety codes: what the command line calls a fingerprint, in words people can
  read to each other. `Fingerprint.svelte` shows one and `CodeInput.svelte`
  takes one, checking each word as it's typed. A folder's **Sharing**
  (`SharedWith.svelte`) lists who has it and leads to sharing further
  (`ShareDialog.svelte`) and public links. **People** (`People.svelte`) lists
  whose key this account trusts and how: a code read, an invitation, or an
  introduction from someone marked "Trust people … checks" (an introducer).
  An invitation made in the app vouches for both keys: after enrolling, the
  worker logs in once to trust the inviter (`acceptInvitation`), and the
  inviter's next sync checks the new key's proof (`SETUP.txt` 7.3). **Shared with me**
  (`Pending.svelte`) lists what others have shared. The app looks for new
  shares every minute, and when the tab comes back into view.
- Public links: `#link=<…>` logs in as the link's own account, in a
  Worker that stores nothing (no IndexedDB), and shows its one
  folder read-only. The fragment leaves the address bar at once. Whoever
  can change a folder can show its links again (`LinkField.svelte`, in
  "Shared with…"): their secrets are in the folder's sealed grantee list.
- Search: the box in the header (`Search.svelte`) searches the open
  folder and what is under it, or with **All** everything this account
  can open, by words and by meaning (the wasm `search`; `SETUP.txt`
  section 15). A result opens the file. A top-level folder's indexes are
  its own and those of the folders in it shared on their own
  (partitions), read at once and searched as one; a folder shared on its
  own with this account is searched by its own index.
  - The browser doesn't index: native devices (a mount, WebDAV, or
    `raft5fs index`) write the index, words, vectors and thumbnails. An
    upload from the app is found once a native device's next pass has
    indexed it.
  - `src/lib/embedWorker.js` is a Worker of its own, so loading the models
    never holds up the session's calls. It embeds queries with the search
    models (the `raft5fs-embed-web` crate: raft5fs-embed, the code native
    clients run, built with WebAssembly SIMD), and with the text model's
    query labeller (`label`) reads a query's words as filters for the
    meaning pass; without it, the rules' reading stands. It holds no keys, and ends after a minute without work, giving back the
    models' memory; the next search loads them again from the browser.
  - The models are served by the app from `public/models/`, which
    `npm run model` (`scripts/fetch-models.mjs`) fetches as
    `search/data/models.json` pins them for every client (about 130 MB for
    text, 150 MB more for photos, checked against their SHA-256s, split
    into pieces under GitHub Pages' 100 MB limit). A model's body and
    tokenizer are kept in the Cache API. Its word table, most of its size,
    goes to OPFS, checked as it streams in, and each query reads only its
    tokens' rows from there: in memory, a model is its body (24 MB for
    text, 49 MB for photos) and its tokenizer.
  - A search shows what matches by words at once, then searches by meaning
    too and shows those results when the model is ready, with the
    download's progress the first time. On a phone or tablet, with Data
    Saver, or on a slow connection, it asks before that download
    (`searchSetting.js`): **Download**, **Not now** (until the page
    reloads), or **Never on this device**.
  - A folder's index is downloaded whole: its recent segments, and its
    generation's server files, kept piece by piece in IndexedDB's `search`
    store, sealed to the account in the wasm client (raft5fs-crypto's
    `local`). In memory are only the generation's rows and centres and the
    recent segments; a query reads its keyword shards and nearest
    clusters from the store (SETUP.txt section 15). Searching again
    fetches only what is new; a new generation downloads in the
    background while the old one is searched, and then what it replaced
    is dropped (`cacheKeep`). **Keep search data on this device** off
    keeps nothing, for a borrowed computer.
  - An index over 500 MiB isn't downloaded unless this browser is asked
    to, in the folder's **More → Search indexing** (`searchSetting.js`);
    one not downloaded isn't searched, and the results say so. A big
    download shows its progress in the results. After keeping an index
    of over 50 MB, the page asks for persistent storage
    (`navigator.storage.persist`).
  - Filters: the wasm `search` reads the query as filters and words
    (raft5fs-search's `query`), against the places, cameras, people and
    folders the searched indexes hold, and returns them as chips, which
    `Search.svelte` shows above the results, each as its syntax (its id:
    `type:photo`, `date:2026-08`). Tapping a chip passes its id
    in `off`; the query stays as typed. With meaning, a query that names
    no type may get a suggested one (`query::suggest`), passed in `on`
    once tapped.
  - Photos' thumbnails, which native devices make, show with results.
  - Photos are found by what they show with CLIP (its multilingual text
    side only, served beside the text model): native devices give photos
    their image vectors, and a search of a folder whose photos have them
    embeds the query with it too. The download question counts it (about
    150 MB more).
  - A top-level folder's **More → Search indexing** (`IndexingDialog.svelte`)
    shows whether it is indexed; its owner can turn that off, which removes
    its index.
- `src/wasm/`: generated by `npm run wasm`; not committed.
- `public/icons/`: SVAR's icon font, copied from `cdn.svar.dev/fonts/wxi/`
  so the page loads nothing from other origins.
- `config/`: which filesystems a build is for (see `vite.config.js` and
  `example.json`). The release's `prod.json` isn't kept here: CI writes it
  from the `WEB_CONFIG` variable, which `deploy/webapp-config.sh` prints
  from the cluster repo. `config/local/` comes from the dev backend.

## Developing

Needs Rust with the `wasm32-unknown-unknown` target, the `wasm-bindgen` CLI
at the version `web/Cargo.toml` pins, and Node.

```sh
npm ci
npm run wasm                       # the client, into src/wasm
npm run model                      # the search models, into public/models
cargo run -p raft5fs-testkit --example web_dev   # in another terminal
npm run dev                        # http://localhost:5173
```

`web_dev` runs a new, empty filesystem on this machine (servers on plain
HTTP, a fake object store) and writes `config/local/config.json` and
`config/local/invites.json`, an invitation for `alice` and `bob`. Enroll
with one in the app. Its users may also invite others and make public
links.

The dev server has no Content Security Policy; builds do. To try a build:
`npx vite build --mode dev && npx vite preview --mode dev`, with `web_dev
--origin http://localhost:4173`.

## Tests

```sh
cargo build -p raft5fs-testkit --example web_dev
cargo build -p raft5fs --no-default-features --features index
npm run wasm
npm run model
npm run test:parity                # the model gives native clients' vectors
npm run test:unit                  # the preview cache, with a fake worker
npx playwright test
MEMORY_TEST=1 npx playwright test -g memory   # what a search holds (about 30 min)
```

`test:unit` checks that a folder with more pictures than the preview
cache keeps (300) draws each preview once: SVAR draws every card, so the
cache keeps all of the open folder's previews and drops only other
folders'.

`test:parity` runs the app's models module in Node and checks its token
ids, and its vectors to cosine 0.999, against
`tests/fixtures/text-vectors.json` and `tests/fixtures/clip-vectors.json`,
which native clients wrote
(raft5fs-indexer's ignored tests `write_the_web_apps_parity_fixture` and
`write_the_web_apps_clip_fixture`; run them again after changing a
model). The search tests upload text, Word and PDF files, run `raft5fs
index` (the CLI, as a desktop would), find them by their words and by
meaning in another language, check that what the browser keeps of the
index is sealed, and turn indexing off as the owner.

The tests start their own `web_dev`, build the app for it, and drive it in
headless Chromium: two users enroll, upload and download (one file large
enough for object storage), share with a fingerprint, trust and
revoke; one user invites another, who enrolls from the link; a public
link opens its folder in a fresh browser, then stops working once another
writer revokes it. They also check that the page raises no CSP violation and refuses
to run in a frame. `web_dev` issues new invitations for users who enroll
again on its fourth port (`GET /reissue/<user>`), which the tests use. Stop any other `web_dev` first: they use the same ports.
