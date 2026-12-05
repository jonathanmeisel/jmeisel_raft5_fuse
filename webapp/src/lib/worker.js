// The Web Worker that holds the session. Everything is sealed and opened
// here, in the wasm client, so keys never reach the page. The page calls
// it through `rpc.js`: {id, method, args} in, {id, value} or {id, error}
// out, and {id, progress} on the way for uploads and downloads.
//
// - The app may serve several filesystems (`filesystems`, from its build
//   config). Each call works on one, chosen at login, or by an invitation's
//   filesystem id at enrolment. Everything stored is filed by that id.
// - IndexedDB keeps pins, under `<fsId>/<user>/<name>`.
//   Each tab on an account keeps its own copy in the wasm client; every
//   save also goes to the account's other tabs (a BroadcastChannel), so
//   none of them saves over another's change.
// - Search: the embed Worker (embedWorker.js) runs the model and reads
//   PDFs. IndexedDB's "search" store keeps the index segments this browser
//   has read, sealed to the account by the wasm client, unless the page's
//   setting says not to keep them.
// - With "stay unlocked", it also keeps the account's unlock keys (what a
//   password gives a login), for one account per filesystem and for
//   REMEMBER_MS. They are encrypted (AES-GCM) under a key that WebCrypto
//   made non-extractable. That stops someone copying the browser's files to
//   another machine. It doesn't stop a script on this origin, which can ask
//   the browser to decrypt them. Logging out deletes them.
import init, * as wasm from "../wasm/raft5fs_web.js";
import { zipStream } from "./zip.js";

const filesystems = __RAFT5FS_FILESYSTEMS__;
/// The filesystem of the session (or the enrolment) in this Worker.
let config = null;
const PIECE = 4 << 20;
const REMEMBER_MS = 7 * 24 * 60 * 60 * 1000;
let ready = null;
/// The client module's exports, once loaded (for `memoryReport`).
let exports = null;
let fs = null;
/// Uploads told to stop (see `uploadTree`), by key.
const cancelledUploads = new Set();
/// Archives being read (see `zipOpen`), by id.
const zips = new Map();
let nextZip = 1;

// ---------------------------------------------------------------- storage

function openDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("raft5fs", 3);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains("blobs")) db.createObjectStore("blobs");
      if (!db.objectStoreNames.contains("unlock")) db.createObjectStore("unlock");
      if (!db.objectStoreNames.contains("search")) db.createObjectStore("search");
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function done(transaction) {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error);
    transaction.onabort = () => reject(transaction.error);
  });
}

/// The account's blobs, by name.
async function loadBlobs(db, prefix) {
  const blobs = new Map();
  const transaction = db.transaction("blobs", "readonly");
  const range = IDBKeyRange.bound(prefix, prefix + "￿");
  await new Promise((resolve, reject) => {
    const request = transaction.objectStore("blobs").openCursor(range);
    request.onsuccess = () => {
      const cursor = request.result;
      if (!cursor) return resolve();
      blobs.set(cursor.key.slice(prefix.length), new Uint8Array(cursor.value));
      cursor.continue();
    };
    request.onerror = () => reject(request.error);
  });
  return blobs;
}

/// Saves blobs to IndexedDB, and tells the account's other tabs.
function persister(db, prefix, channel) {
  return async (name, bytes) => {
    channel.postMessage({ name, bytes });
    try {
      const transaction = db.transaction("blobs", "readwrite");
      transaction.objectStore("blobs").put(bytes.slice().buffer, prefix + name);
      await done(transaction);
    } catch (e) {
      // The page shows it: unsaved pins matter.
      postMessage({ event: "storage-error", message: String(e) });
    }
  };
}

async function getRecord(db, store, key) {
  const transaction = db.transaction(store, "readonly");
  const request = transaction.objectStore(store).get(key);
  await done(transaction);
  return request.result;
}

async function putRecord(db, store, key, value) {
  const transaction = db.transaction(store, "readwrite");
  if (value === undefined) transaction.objectStore(store).delete(key);
  else transaction.objectStore(store).put(value, key);
  await done(transaction);
}

/// What the encryption binds the keys to, so a record can't be moved to
/// another account or given a later expiry.
const aad = (user, expires) => new TextEncoder().encode(`raft5fs-unlock:1:${config.fsId}:${user}:${expires}`);

async function remember(db, user, keys) {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const expires = Date.now() + REMEMBER_MS;
  const sealed = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad(user, expires) },
    key,
    keys,
  );
  keys.fill(0);
  await putRecord(db, "unlock", config.fsId, { user, key, iv, sealed, expires });
}

/// The filesystem with id `fsId`.
function filesystem(fsId) {
  const found = filesystems.find((f) => f.fsId === fsId);
  if (!found) {
    throw Object.assign(new Error("this app isn't set up for that filesystem"), {
      code: "EINVAL",
    });
  }
  return found;
}

/// The remembered account of `config`'s filesystem and its keys, or null.
/// Drops an expired record.
async function recall(db) {
  const record = await getRecord(db, "unlock", config.fsId);
  if (!record) return null;
  if (!(record.expires > Date.now())) {
    await putRecord(db, "unlock", config.fsId, undefined);
    return null;
  }
  try {
    const keys = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: record.iv, additionalData: aad(record.user, record.expires) },
      record.key,
      record.sealed,
    );
    return { user: record.user, keys: new Uint8Array(keys), expires: record.expires };
  } catch {
    await putRecord(db, "unlock", config.fsId, undefined);
    return null;
  }
}

// ------------------------------------------------------------------ tabs

/// The account's channel to its other tabs, opened before its blobs are
/// read, so no save made meanwhile is missed: saves that arrive before
/// the session exists wait in `early`.
function openChannel(user) {
  const channel = new BroadcastChannel(`raft5fs:${config.fsId}:${user}`);
  const early = [];
  channel.onmessage = ({ data: { name, bytes } }) => {
    if (fs) fs.storeUpdated(name, bytes);
    else early.push([name, bytes]);
  };
  return { channel, early };
}

/// Once the session exists: applies the saves that arrived first, and
/// gives search its tools. Native devices index for search and re-seal
/// after a revoke; the browser does neither.
function joined(user, { early }) {
  for (const [name, bytes] of early.splice(0)) fs.storeUpdated(name, bytes);
  searchPrefix = `${config.fsId}/${user}/`;
  fs.setSearchTools({ embed, cacheGet, cachePut, cacheKeep, clip: clipQuery, label });
}

// ----------------------------------------------------------------- search

/// Whether to keep index segments in IndexedDB (the page's setting).
let keepSearch = true;
/// The account's keys in the "search" store start with this.
let searchPrefix = "";

let embedder = null;
let nextEmbed = 1;
const embedCalls = new Map();

/// How long the embed Worker may go without work before it ends.
/// WebAssembly memory never shrinks, so ending the Worker is the only way
/// to give back what its models took; it starts again, and loads them from
/// the browser's cache, on the next search.
const IDLE_MS = 60_000;
/// `IDLE_MS`, unless a browser test shortens it (`setEmbedIdle`).
let idleMs = IDLE_MS;

/// Calls that ask how things are, and are not work: polling them must
/// not keep the Worker alive.
const ASKING = new Set(["state", "memory"]);

/// When the embed Worker last finished work, and the timer that ends it
/// once it has been idle for `IDLE_MS`.
let lastWork = 0;
let idleTimer = 0;

/// Arms the idle timer, if it isn't: when it fires, it ends the Worker if
/// no work came for `idleMs`, else waits out what is left. Calls don't
/// re-arm it, so asking the state often doesn't put the end off.
function armIdle(wait = idleMs) {
  if (idleTimer) return;
  idleTimer = setTimeout(() => {
    idleTimer = 0;
    if (!embedder) return;
    const busy = [...embedCalls.values()].some((c) => !c.asking);
    const quiet = Date.now() - lastWork;
    if (!busy && quiet >= idleMs) restartEmbedder("the search model was idle");
    else armIdle(busy ? idleMs : idleMs - quiet);
  }, wait);
}

/// Ends the embed Worker, failing every call it hasn't answered.
function restartEmbedder(why) {
  for (const call of embedCalls.values()) call.reject(new Error(why));
  embedCalls.clear();
  embedder?.terminate();
  embedder = null;
}

/// A call to the embed Worker, started on first use.
function embedCall(message) {
  if (!embedder) {
    embedder = new Worker(new URL("./embedWorker.js", import.meta.url), { type: "module" });
    embedder.onmessage = ({ data }) => {
      const call = embedCalls.get(data.id);
      if (!call) return;
      embedCalls.delete(data.id);
      if (data.error) call.reject(new Error(data.error));
      else call.resolve(data);
    };
    embedder.onerror = (e) => restartEmbedder(e.message || "the search model failed");
  }
  const id = nextEmbed++;
  const asking = ASKING.has(message.op);
  if (!asking) lastWork = Date.now();
  armIdle();
  return new Promise((resolve, reject) => {
    const done = (f) => (value) => {
      if (!asking) lastWork = Date.now();
      f(value);
    };
    embedCalls.set(id, { resolve: done(resolve), reject: done(reject), asking });
    embedder.postMessage({ id, ...message });
  });
}

/// The vectors of `texts` (an array of strings), as Float32Arrays.
const embed = async (texts, query) => (await embedCall({ op: "embed", texts, query })).vectors;

/// What the query labeller says of a query's tokens (`{scores, starts,
/// count}`), or null without one.
const label = async (text) => (await embedCall({ op: "label", text })).labels;

/// A query's vector for photos (CLIP's text side), as a Float32Array.
const clipQuery = async (text) => (await embedCall({ op: "clip", text })).vector;

async function cacheGet(key) {
  if (!keepSearch) return null;
  try {
    const kept = await getRecord(await openDb(), "search", searchPrefix + key);
    return kept ? new Uint8Array(kept) : null;
  } catch {
    return null;
  }
}

async function cachePut(key, bytes) {
  if (!keepSearch) return;
  try {
    await putRecord(await openDb(), "search", searchPrefix + key, bytes.slice().buffer);
  } catch {
    // Full or refused: the segment is read again next time.
  }
}

/// Removes the segments kept for volume `volume` (an inode) whose keys
/// aren't in `keys`: segments compacted away.
async function cacheKeep(volume, keys) {
  try {
    const keep = new Set(keys.map((k) => searchPrefix + k));
    const prefix = `${searchPrefix}${volume}/`;
    const transaction = (await openDb()).transaction("search", "readwrite");
    const store = transaction.objectStore("search");
    const request = store.getAllKeys(IDBKeyRange.bound(prefix, prefix + "\uffff"));
    request.onsuccess = () => {
      for (const key of request.result) if (!keep.has(key)) store.delete(key);
    };
    await done(transaction);
  } catch {
    // Left for next time: it only takes space.
  }
}

/// Removes every segment this browser keeps, for every account.
async function clearSearch() {
  const transaction = (await openDb()).transaction("search", "readwrite");
  transaction.objectStore("search").clear();
  await done(transaction);
}

// ----------------------------------------------------------------- reading

/// Previews' colours: the app's dark panels, behind transparent images
/// and text.
const PREVIEW_BACKGROUND = "#2a2b2d";
const PREVIEW_TEXT = "rgba(255, 255, 255, 0.9)";

/// How much of a text file its preview draws from.
const TEXT_PREVIEW_BYTES = 8 << 10;

/// Up to `max` bytes from the start of file `path`.
async function readHead(path, max) {
  const s = session();
  const { size } = await s.stat(path);
  const want = Math.min(size, max);
  const handle = await s.open(path, false, false);
  const parts = [];
  let got = 0;
  try {
    while (got < want) {
      const piece = await s.read(handle, got, Math.min(PIECE, want - got));
      if (piece.length === 0) break;
      parts.push(piece);
      got += piece.length;
    }
  } finally {
    await s.close(handle);
  }
  const bytes = new Uint8Array(got);
  let at = 0;
  for (const part of parts) {
    bytes.set(part, at);
    at += part.length;
  }
  return bytes;
}

/// How many bytes `fileKind` reads to tell what a file is.
const SNIFF_BYTES = 4 << 10;

/// The most a RAW photo's preview may cost to read. Its reader asks for
/// about 1 MB of a 25 MB file; this stops a damaged file costing more.
const RAW_READ_MAX = 24 << 20;

/// `len` bytes of open file `handle` from `offset` (fewer at its end).
async function readRange(s, handle, offset, len) {
  const parts = [];
  let got = 0;
  while (got < len) {
    const piece = await s.read(handle, offset + got, Math.min(PIECE, len - got));
    if (piece.length === 0) break;
    parts.push(piece);
    got += piece.length;
  }
  if (parts.length === 1) return parts[0];
  const bytes = new Uint8Array(got);
  let at = 0;
  for (const part of parts) {
    bytes.set(part, at);
    at += part.length;
  }
  return bytes;
}

/// The preview picture inside RAW photo `path` (see raw.rs), or null. Only
/// the ranges its reader asks for are read.
async function rawPicture(path) {
  const s = session();
  const { size } = await s.stat(path);
  const reader = new wasm.PictureReader(path.slice(path.lastIndexOf("/") + 1), size);
  const handle = await s.open(path, false, false);
  let read = 0;
  try {
    for (;;) {
      const want = reader.wants();
      if (want.length === 0) break;
      for (let i = 0; i < want.length; i += 2) {
        read += want[i + 1];
        if (read > RAW_READ_MAX) return null;
        reader.add(want[i], await readRange(s, handle, want[i], want[i + 1]));
      }
    }
    return reader.picture() ?? null;
  } finally {
    reader.free();
    await s.close(handle);
  }
}

/// `bytes` as UTF-8 text, or null if it looks like something else: a NUL,
/// or many bytes that aren't UTF-8. A character cut off at the end is fine.
function asText(bytes) {
  if (bytes.includes(0)) return null;
  const text = new TextDecoder("utf-8").decode(bytes);
  const bad = (text.match(/\uFFFD/g) || []).length;
  return bad > 4 + text.length / 100 ? null : text;
}

// ----------------------------------------------------------------- methods

function session() {
  if (!fs) throw Object.assign(new Error("not logged in"), { code: "EACCES" });
  return fs;
}

/// Logs the new account `user` in once, trusts the key of whoever made
/// `invitation` (and the people they check), and logs out. Unlike `login`,
/// it leaves any account remembered in this browser as it is.
async function acceptInvitation(user, password, invitation) {
  const db = await openDb();
  const prefix = `${config.fsId}/${user}/`;
  const tabs = openChannel(user);
  let session = null;
  try {
    session = await wasm.login(
      config,
      user,
      password,
      await loadBlobs(db, prefix),
      persister(db, prefix, tabs.channel),
    );
    await session.acceptInvitation(invitation);
  } finally {
    await session?.logout().catch(() => {});
    tabs.channel.close();
  }
}

const methods = {
  /// Enrols with `invitation`, on the filesystem it is for.
  async enrol(invitation, password) {
    let fsId;
    try {
      fsId = wasm.invitationFsId(invitation);
    } catch (e) {
      throw Object.assign(new Error(e.message), { code: e.code });
    }
    config = filesystems.find((f) => f.fsId === fsId);
    if (!config) {
      throw Object.assign(
        new Error("not a valid invitation"),
        { code: "EINVAL" },
      );
    }
    const enrolled = await wasm.enrol(config, invitation, password);
    let inviterTrusted = false;
    let inviterError = null;
    if (enrolled.inviter) {
      try {
        await acceptInvitation(enrolled.user, password, invitation);
        inviterTrusted = true;
      } catch (e) {
        inviterError = e.message;
      }
    }
    return { ...enrolled, fsId, inviterTrusted, inviterError };
  },

  /// Logs in to filesystem `fsId`. With `stay`, remembers the account on
  /// this device; without it, forgets any account remembered here for that
  /// filesystem.
  async login(fsId, user, password, stay) {
    config = filesystem(fsId);
    const tabs = openChannel(user);
    const db = await openDb();
    const prefix = `${config.fsId}/${user}/`;
    const blobs = await loadBlobs(db, prefix);
    try {
      fs = await wasm.login(config, user, password, blobs, persister(db, prefix, tabs.channel));
    } catch (e) {
      tabs.channel.close();
      throw e;
    }
    joined(user, tabs);
    if (stay) await remember(db, user, fs.unlockKeys());
    else await putRecord(db, "unlock", config.fsId, undefined);
    return { ...fs.whoami(), remembered: !!stay, fsId: config.fsId, filesystem: config.name };
  },

  /// Logs the remembered account in, if there is one (the newest, if
  /// several filesystems have one); else null. Forgets it if the servers
  /// refuse it (its password changed), but not if they can't be reached.
  async resume() {
    const db = await openDb();
    let remembered = null;
    for (const candidate of filesystems) {
      config = candidate;
      const found = await recall(db);
      if (found && (!remembered || found.expires > remembered.found.expires)) {
        remembered?.found.keys.fill(0);
        remembered = { found, config: candidate };
      } else {
        found?.keys.fill(0);
      }
    }
    if (!remembered) return null;
    config = remembered.config;
    remembered = remembered.found;
    const { user, keys } = remembered;
    const tabs = openChannel(user);
    const prefix = `${config.fsId}/${user}/`;
    const blobs = await loadBlobs(db, prefix);
    try {
      fs = await wasm.resume(config, user, keys, blobs, persister(db, prefix, tabs.channel));
    } catch (e) {
      tabs.channel.close();
      // The keys are still good if the servers can't be reached, or are holding
      // back logins for a moment.
      if (e.code !== "EHOSTUNREACH" && e.code !== "EBUSY") {
        await putRecord(db, "unlock", config.fsId, undefined);
      }
      throw e;
    } finally {
      keys.fill(0);
    }
    joined(user, tabs);
    return { ...fs.whoami(), remembered: true, fsId: config.fsId, filesystem: config.name };
  },

  /// Opens public link `link` on the filesystem it is for, as its
  /// visitor. Nothing is stored in this browser (no pins, no remembered
  /// login). Gives the shared folder's name.
  async visit(link) {
    const dead = () => Object.assign(new Error("This link no longer works."), { code: "ELINK" });
    let fsId;
    try {
      fsId = wasm.linkFsId(link);
    } catch {
      throw dead();
    }
    config = filesystems.find((f) => f.fsId === fsId);
    if (!config) throw dead();
    fs = await wasm.visit(config, link, () => {});
    const folder = (await fs.readdir("/")).find((e) => e.kind === "folder" && e.name !== ".snapshot");
    if (!folder) throw dead();
    return { visitor: true, folder: folder.name, fsId: config.fsId, filesystem: config.name };
  },

  checkNewPassword: (password) => wasm.checkNewPassword(password),
  checkSafetyCode: (text) => wasm.checkSafetyCode(text),
  whoami: () => session().whoami(),
  readdir: (path) => session().readdir(path),
  stat: (path) => session().stat(path),
  sharingHere: (path) => session().sharingHere(path),
  mkdir: (path) => session().mkdir(path),
  remove: (path) => session().remove(path),
  rename: (from, to, replace) => session().rename(from, to, replace),
  versions: (path) => session().versions(path),
  deleted: (path) => session().deleted(path),
  locate: (moved) => session().locate(moved),
  activity: (path, after) => session().activity(path, after ?? undefined),
  copy: (from, to) => session().copy(from, to),

  /// Writes `file` (a File) to `path`, a piece at a time.
  ///
  /// - First asks the servers for room for it, so an upload over a quota
  ///   or a folder limit fails before it creates or truncates anything.
  /// - If a write still fails (others wrote meanwhile: quotas are soft),
  ///   a file this upload made is removed again; a replaced one stays as
  ///   far as it got.
  /// - `key` names the folder upload it is part of. Cancelling that stops it
  ///   the same way, with `ECANCELED`.
  async upload(path, file, overwrite, key) {
    const s = session();
    const existing = await s.stat(path).then(
      (entry) => entry,
      (e) => (e.code === "ENOENT" ? null : Promise.reject(e)),
    );
    if (existing && !overwrite) {
      throw Object.assign(new Error(`${path} already exists`), {
        code: "EEXIST",
      });
    }
    const growth = file.size - (existing?.size ?? 0);
    if (growth > 0) {
      await s.checkRoom(path.slice(0, path.lastIndexOf("/")) || "/", growth);
    }
    const handle = await s.open(path, true, true);
    // Closing stores what is buffered, so it can fail as a write does.
    let closing = false;
    try {
      for (let at = 0; at < file.size; at += PIECE) {
        if (key && cancelledUploads.has(key)) {
          throw Object.assign(new Error("cancelled"), { code: "ECANCELED" });
        }
        const piece = new Uint8Array(
          await file.slice(at, at + PIECE).arrayBuffer(),
        );
        await s.write(handle, at, piece);
        this.progress(Math.min(at + PIECE, file.size), file.size);
      }
      closing = true;
      await s.close(handle);
    } catch (e) {
      if (!closing) await s.close(handle).catch(() => {});
      if (!existing) await s.remove(path).catch(() => {});
      throw e;
    }
  },

  checkRoom: (path, bytes) => session().checkRoom(path, bytes),

  cancelUploads(key) {
    cancelledUploads.add(key);
  },

  /// Starts an archive of `paths`, files or folders with all they hold, under
  /// their own names. Gives its `id`, and the `bytes` its files hold. A folder
  /// that can't be listed is left out, and reported as `zipRead` reads.
  async zipOpen(paths) {
    const s = session();
    const entries = [];
    const errors = [];
    async function walk(path, name, modified) {
      entries.push({ name, modified, dir: true, path });
      let list;
      try {
        list = await s.readdir(path);
      } catch (e) {
        errors.push(`${name}: ${e.message}`);
        return;
      }
      for (const entry of list) {
        const child = `${path}/${entry.name}`;
        const under = `${name}/${entry.name}`;
        if (entry.kind === "folder") await walk(child, under, entry.modified);
        else entries.push({ name: under, modified: entry.modified, size: entry.size, path: child });
      }
    }
    for (const path of paths) {
      const name = path.slice(path.lastIndexOf("/") + 1);
      const { kind, modified, size } = await s.stat(path);
      if (kind === "folder") await walk(path, name, modified);
      else entries.push({ name, modified, size, path });
    }
    async function* read(entry) {
      const handle = await s.open(entry.path, false, false);
      try {
        // Only what the listing said: the sizes can't change once started.
        for (let at = 0; at < entry.size; ) {
          const len = Math.min(PIECE, entry.size - at);
          const piece = await s.read(handle, at, len);
          if (piece.length === 0) return;
          at += piece.length;
          yield piece;
        }
      } finally {
        await s.close(handle);
      }
    }
    const id = nextZip++;
    zips.set(id, { stream: zipStream(entries, read, errors), errors });
    return { id, bytes: entries.reduce((n, e) => n + (e.size ?? 0), 0) };
  },

  /// The next bytes of archive `id`, empty at its end.
  async zipRead(id) {
    const { value } = await zips.get(id).stream.next();
    return value ?? new Uint8Array();
  },

  /// Ends archive `id`, finished or not. Gives what couldn't be read.
  async zipClose(id) {
    const zip = zips.get(id);
    zips.delete(id);
    if (!zip) return [];
    await zip.stream.return();
    return zip.errors;
  },

  /// Open files, for streams (see streams.js): a handle, its bytes from
  /// `offset` (fewer at the end), and closing it.
  openFile: (path) => session().open(path, false, false),
  readFile: (handle, offset, len) => session().read(handle, offset, len),
  closeFile: (handle) => session().close(handle),

  /// The whole of file `path`, as a Blob of `type` (see previews.js
  /// `mimeOf`).
  async download(path, type) {
    const s = session();
    const { size } = await s.stat(path);
    const handle = await s.open(path, false, false);
    const parts = [];
    try {
      for (let at = 0; at < size; at += PIECE) {
        const piece = await s.read(handle, at, PIECE);
        if (piece.length === 0) break;
        parts.push(piece);
        this.progress(Math.min(at + piece.length, size), size);
      }
    } finally {
      await s.close(handle);
    }
    return new Blob(parts, { type: type || "application/octet-stream" });
  },

  /// A preview of file `path`, as a small image Blob that fits in
  /// `width` x `height`: the picture shrunk, or the start of the text
  /// drawn. `kind` is "image", "raw" (its preview inside) or "text" (see
  /// previews.js). Null if it doesn't decode.
  async preview(path, kind, width, height) {
    const bytes =
      kind === "raw"
        ? await rawPicture(path)
        : await readHead(path, kind === "text" ? TEXT_PREVIEW_BYTES : Infinity);
    if (!bytes) return null;
    const canvas = new OffscreenCanvas(width, height);
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = PREVIEW_BACKGROUND;
    ctx.fillRect(0, 0, width, height);
    if (kind !== "text") {
      let bitmap;
      try {
        bitmap = await createImageBitmap(new Blob([bytes]));
      } catch {
        return null;
      }
      const scale = Math.min(1, width / bitmap.width, height / bitmap.height);
      const w = Math.max(1, Math.round(bitmap.width * scale));
      const h = Math.max(1, Math.round(bitmap.height * scale));
      canvas.width = w;
      canvas.height = h;
      ctx.fillStyle = PREVIEW_BACKGROUND;
      ctx.fillRect(0, 0, w, h);
      ctx.drawImage(bitmap, 0, 0, w, h);
      bitmap.close();
    } else {
      const text = asText(bytes);
      if (text === null) return null;
      // Large enough to read on a card, which shows it at about half size.
      ctx.fillStyle = PREVIEW_TEXT;
      ctx.font = "22px ui-monospace, monospace";
      const lines = text.split("\n");
      const lineHeight = 28;
      for (let i = 0; i < lines.length && (i + 1) * lineHeight < height - 16; i++) {
        ctx.fillText(lines[i].replace(/\t/g, "    ").slice(0, 100), 16, 16 + (i + 1) * lineHeight - 6);
      }
    }
    // PNG keeps drawn text sharp; JPEG is smaller for pictures.
    return canvas.convertToBlob(
      kind === "text" ? { type: "image/png" } : { type: "image/jpeg", quality: 0.85 },
    );
  },

  /// What file `path` is, from its first bytes: {kind, mime} for a
  /// picture, video, sound or PDF (wasm `sniff`), else null.
  async fileKind(path) {
    return wasm.sniff(await readHead(path, SNIFF_BYTES));
  },

  /// The preview inside RAW photo `path`, as a Blob of the type its bytes
  /// say (JPEG, or BMP for a small thumbnail); null if it has none.
  async rawPicture(path) {
    const bytes = await rawPicture(path);
    const found = bytes && wasm.sniff(bytes.subarray(0, 64));
    return found?.kind === "image" ? new Blob([bytes], { type: found.mime }) : null;
  },

  /// The start of text file `path`, up to `max` bytes, or null if it isn't
  /// text: {text, truncated, version}. `version` is what `saveText` needs
  /// to write it back as it was, and to see if it changed meanwhile:
  /// {size, modified, bom, crlf, exact}. `exact` says the bytes are UTF-8
  /// throughout, so writing the text back loses none. A "\uFFFD" stored
  /// in the file is still exact; one made for bytes that aren't UTF-8 isn't.
  async readText(path, max) {
    const { size, modified } = await session().stat(path);
    const bytes = await readHead(path, max + 1);
    const truncated = bytes.length > max;
    const head = truncated ? bytes.subarray(0, max) : bytes;
    const text = asText(head);
    if (text === null) return null;
    const bom = head[0] === 0xef && head[1] === 0xbb && head[2] === 0xbf;
    // Windows line ends, if every line ends so: a text box gives "\n".
    const crlf = text.includes("\r\n") && !/(^|[^\r])\n/.test(text);
    let exact = true;
    try {
      new TextDecoder("utf-8", { fatal: true }).decode(head);
    } catch {
      exact = false;
    }
    return { text, truncated, version: { size, modified, bom, crlf, exact } };
  },

  /// Writes `text` over text file `path`, with the byte order mark and
  /// line ends `version` (from `readText`) says it had. Unless `force`,
  /// fails with ECHANGED if the file changed since `version`: someone
  /// else saved it meanwhile. Gives the new version.
  async saveText(path, text, version, force) {
    const s = session();
    const now = await s.stat(path);
    if (!force && (now.size !== version.size || now.modified !== version.modified)) {
      throw Object.assign(new Error(`${path} changed since it was opened`), { code: "ECHANGED" });
    }
    const body = new TextEncoder().encode(version.crlf ? text.replace(/\r?\n/g, "\r\n") : text);
    const parts = version.bom ? [new Uint8Array([0xef, 0xbb, 0xbf]), body] : [body];
    await methods.upload.call(this, path, new Blob(parts), true);
    const { size, modified } = await s.stat(path);
    return { ...version, size, modified };
  },

  canWrite: (path) => session().canWrite(path),

  isPinned: (user) => session().isPinned(user),
  userExists: (user) => session().userExists(user),
  people: () => session().people(),
  share: (path, user, writable, label, fingerprint) =>
    session().share(path, user, writable, label, fingerprint || undefined),
  sharedWith: (path) => session().sharedWith(path),
  revoke: (path, user) => session().revoke(path, user),
  pending: () => session().pending(),
  trust: (user, words) => session().trust(user, words),
  forgetKey: (user) => session().forgetKey(user),
  setIntroducer: (user, on) => session().setIntroducer(user, on),
  trustWarnings: () => session().trustWarnings(),
  syncPins: () => session().syncPins(),
  topFolder: (path) => session().topFolder(path),
  relabelShare: (path, label) => session().relabelShare(path, label),
  resetVersions: () => session().resetVersions(),
  replaceKey: (user, words) => session().replaceKey(user, words),
  account: () => session().account(),
  issueInvite: (user, caps) => session().issueInvite(user, caps),
  listUsers: () => session().listUsers(),
  setCapabilities: (user, on, off) => session().setCapabilities(user, on, off),
  reissueInvite: (user) => session().reissueInvite(user),
  deleteUser: (user) => session().deleteUser(user),
  listUnreachable: () => session().listUnreachable(),
  deleteUnreachable: (ino) => session().deleteUnreachable(ino),
  removalImpact: (user) => session().removalImpact(user),
  setQuota: (user, quota) => session().setQuota(user, quota ?? undefined),
  measureUsage: () => session().measureUsage(),
  listOrphans: () => session().listOrphans(),
  removalOrphans: (user) => session().removalOrphans(user),
  assignOwner: (ino, user) => session().assignOwner(ino, user),
  storage: () => session().storage(),
  volume: (path) => session().volume(path),
  offerVolume: (path, user) => session().offerVolume(path, user),
  withdrawOffer: (path) => session().withdrawOffer(path),
  answerOffer: (path, accept) => session().answerOffer(path, accept),
  offers: () => session().offers(),
  folderSize: (path) => session().folderSize(path),
  setFolderLimit: (path, limit) => session().setFolderLimit(path, limit ?? undefined),
  createLink: (path, label, expires) => session().createLink(path, label, expires ?? undefined),
  listLinks: () => session().listLinks(),
  revokeLink: (user) => session().revokeLink(user),

  searchLoad: (path, download) => session().searchLoad(path, download ?? undefined),
  searchSize: (path) => session().searchSize(path),
  /// For the browser tests only: the download limits, in bytes.
  setSearchLimits(ask, background) {
    if (import.meta.env.MODE !== "production") session().setSearchLimits(ask, background);
  },
  search: (query, volumes, limit, meaning, off, on, within) =>
    session().search(query, volumes, limit, meaning, off ?? [], on ?? [], within ?? undefined),
  /// Whether the search model is loaded, loading (and how far), or kept
  /// in this browser so that loading it downloads nothing.
  modelState: async () => (await embedCall({ op: "state" })).state,
  /// For the browser tests only: how long the embed Worker may be idle.
  setEmbedIdle(ms) {
    if (import.meta.env.MODE !== "production") idleMs = ms;
  },
  /// What this Worker and the embed Worker hold, for measuring memory:
  /// bytes of WebAssembly memory, and the loaded indexes' sizes.
  async memoryReport() {
    // Garbage isn't what a search holds: collect it first, where the
    // browser allows (the browser tests start Chromium with --expose-gc).
    globalThis.gc?.();
    const embed = embedder ? (await embedCall({ op: "memory" }).catch(() => null))?.memory : null;
    return {
      sessionWasm: exports?.memory?.buffer.byteLength ?? 0,
      index: fs ? session().searchMemory() : null,
      embed,
    };
  },
  searchThumb: (id) => session().searchThumb(id),
  searchFacts: (path) => session().searchFacts(path),
  volumeIndexing: (path) => session().volumeIndexing(path),
  setVolumeIndexing: (path, on) => session().setVolumeIndexing(path, on),
  /// Whether this browser keeps the index segments it has read. Turning
  /// it off removes what it kept.
  async setKeepSearch(on) {
    keepSearch = on;
    if (!on) await clearSearch();
  },

  /// Logs out, and forgets the account if this device remembered it.
  async logout() {
    if (fs) await fs.logout();
    fs = null;
    embedder?.terminate();
    embedder = null;
    if (config) await putRecord(await openDb(), "unlock", config.fsId, undefined);
  },
};

onmessage = async ({ data: { id, method, args } }) => {
  try {
    ready ??= init().then((e) => (exports = e));
    await ready;
    const call = methods[method];
    if (!call) throw new Error(`no method ${method}`);
    // Long calls report how far they got through `this.progress`.
    const progress = (done, total) => postMessage({ id, progress: { done, total } });
    const value = await call.apply({ progress }, args);
    postMessage({ id, value });
  } catch (e) {
    postMessage({
      id,
      error: { message: e?.message ?? String(e), code: e?.code ?? "EIO" },
    });
  }
};
