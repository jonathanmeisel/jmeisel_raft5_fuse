// Previews of files, for SVAR's cards and preview pane: images shrunk, and
// the start of text files drawn. The Worker decrypts and draws them (see
// worker.js `preview`); here they are kept as blob: URLs.
//
// - SVAR asks for a preview while it renders, so `url` answers at once:
//   the preview if it is ready, else null, and it starts the work. The map
//   of ready previews is reactive, so SVAR renders again when one arrives.
// - A key goes into the map, as null, as soon as its work is queued. A
//   SvelteMap read of a missing key wakes the reader on every change to
//   the map: the details pane would read its file's facts again, and
//   blink, on each other preview that arrives.
// - A preview means fetching and decrypting the file (the start of it, for
//   text), so only files up to MAX_BYTES get one, two at a time. A RAW
//   photo's comes from the small preview inside it, which costs about 1 MB
//   to read, whatever its size.
// - At most MAX_KEPT stay cached, but never fewer than the open folder
//   shows: SVAR draws a card for every file, so a dropped preview of the
//   open folder is asked for again at once, and would push out the next.
//   Only previews from other folders go (see `folderChanged`).
// - HEIC pictures are tried: Safari shows them, other browsers don't, but
//   some phones save JPEGs with that name.
// - SVG never gets one: it can carry scripts.
import { SvelteMap } from "svelte/reactivity";

const IMAGE = new Set(["jpg", "jpeg", "png", "gif", "webp", "bmp", "avif", "ico", "heic", "heif"]);
/// RAW photos built like TIFF files (see raw.rs): shown by their preview.
const RAW = new Set(["dng", "arw", "cr2", "nef", "orf", "rw2", "pef"]);
const TEXT = new Set([
  "txt", "md", "markdown", "log", "csv", "tsv", "json", "yaml", "yml", "toml", "ini",
  "conf", "cfg", "env", "sh", "bash", "zsh", "py", "js", "mjs", "ts", "rs", "go",
  "c", "h", "cc", "cpp", "hpp", "java", "kt", "swift", "rb", "php", "pl", "lua",
  "sql", "html", "htm", "css", "xml", "tex", "srt", "vtt",
]);
const MAX_BYTES = 20 << 20;
const MAX_KEPT = 300;
const AT_ONCE = 2;
/// The size that previews are drawn at: SVAR's preview pane's, which the
/// cards show smaller.
const WIDTH = 400;
const HEIGHT = 500;

/// What the browser can show of other files, by extension, and as what
/// type. A file's type comes from here, or from its first bytes (wasm
/// `sniff`), which find only pictures, video, sound and PDFs: never a
/// type a browser runs as a page in the app's origin (`allowed`).
const MEDIA = {
  mp4: ["video", "video/mp4"],
  m4v: ["video", "video/mp4"],
  mov: ["video", "video/quicktime"],
  webm: ["video", "video/webm"],
  mkv: ["video", "video/x-matroska"],
  ogv: ["video", "video/ogg"],
  mp3: ["audio", "audio/mpeg"],
  m4a: ["audio", "audio/mp4"],
  aac: ["audio", "audio/aac"],
  ogg: ["audio", "audio/ogg"],
  oga: ["audio", "audio/ogg"],
  opus: ["audio", "audio/ogg"],
  wav: ["audio", "audio/wav"],
  flac: ["audio", "audio/flac"],
  pdf: ["pdf", "application/pdf"],
};
const IMAGE_TYPES = {
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  png: "image/png",
  gif: "image/gif",
  webp: "image/webp",
  bmp: "image/bmp",
  avif: "image/avif",
  ico: "image/x-icon",
  heic: "image/heic",
  heif: "image/heif",
};

/// Every type a file's bytes are ever given here: the ones above, and
/// those `sniff` finds.
const ALLOWED = new Set([
  ...Object.values(IMAGE_TYPES),
  ...Object.values(MEDIA).map(([, type]) => type),
  "image/tiff",
  "audio/mpeg",
  "audio/flac",
]);

/// Whether a file's bytes may be given type `mime`: never one a browser
/// runs (HTML, SVG, XML), whatever said it.
export function allowed(mime) {
  return ALLOWED.has(mime);
}

function extension(name) {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
}

/// What the viewer can show of a file, by its name: "image", "raw" (a RAW
/// photo's preview), "text", "video", "audio", "pdf", or null.
export function kindOf(name) {
  const ext = extension(name);
  if (IMAGE.has(ext)) return "image";
  if (RAW.has(ext)) return "raw";
  if (TEXT.has(ext)) return "text";
  return MEDIA[ext]?.[0] ?? null;
}

/// The type to give a file's bytes in the browser: from the extension
/// alone, and a plain download for anything else.
export function mimeOf(name) {
  const ext = extension(name);
  return IMAGE_TYPES[ext] ?? MEDIA[ext]?.[1] ?? "application/octet-stream";
}

export function previews(fs) {
  /// Previews, by key: a blob: URL, "" for a file that has none, or null
  /// while it is drawn.
  const ready = new SvelteMap();
  const waiting = [];
  const started = new Set();
  /// Keys queued during this render, to put in `ready` after it.
  const fresh = [];
  /// Keys asked for since the open folder changed: their cards may show.
  let inView = new Set();
  let running = 0;

  // A file's key changes when it changes, so an edited file is drawn
  // again.
  const keyOf = (file) => `${file.id}\n${file.size}\n${file.date?.getTime?.() ?? ""}`;

  // Puts the keys just queued in the map, then starts their work. Not
  // while SVAR renders: a render can't change state.
  function start() {
    for (const key of fresh) if (!ready.has(key)) ready.set(key, null);
    fresh.length = 0;
    next();
  }

  function next() {
    while (running < AT_ONCE && waiting.length) {
      const { key, file, kind } = waiting.shift();
      running++;
      fs.preview(file.id, kind, WIDTH, HEIGHT)
        .then((blob) => (blob ? URL.createObjectURL(blob) : ""))
        .catch(() => "")
        .then((url) => {
          ready.set(key, url);
          trim();
        })
        .finally(() => {
          running--;
          next();
        });
    }
  }

  // Drops the oldest previews past MAX_KEPT that no card shows now.
  function trim() {
    for (const [key, url] of ready) {
      if (ready.size <= MAX_KEPT) break;
      if (url === null || inView.has(key)) continue;
      if (url) URL.revokeObjectURL(url);
      ready.delete(key);
      started.delete(key);
    }
  }

  return {
    /// The preview URL of SVAR's `file`, or null for now.
    url(file) {
      if (file.type !== "file" || !(file.size > 0)) return null;
      const kind = kindOf(file.name ?? file.id);
      if (kind !== "image" && kind !== "text" && kind !== "raw") return null;
      if (kind !== "raw" && file.size > MAX_BYTES) return null;
      const key = keyOf(file);
      inView.add(key);
      if (!started.has(key)) {
        started.add(key);
        waiting.push({ key, file, kind });
        if (!fresh.length) queueMicrotask(start);
        fresh.push(key);
      }
      return ready.get(key) || null;
    },

    /// Lets `trim` drop previews of the folder left: its cards are gone.
    folderChanged() {
      inView = new Set();
    },

    /// Frees every preview, at logout.
    clear() {
      waiting.length = 0;
      fresh.length = 0;
      for (const url of ready.values()) if (url) URL.revokeObjectURL(url);
      ready.clear();
      started.clear();
      inView.clear();
    },
  };
}
