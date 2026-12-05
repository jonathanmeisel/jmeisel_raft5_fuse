<script>
  // A file opened in the app: an image, a video, audio or a PDF shown by the
  // browser itself, or text up to MAX_TEXT bytes shown as text.
  //
  // - A file's type comes from its extension (`mimeOf`), or from its first
  //   bytes (`as`, or `fileKind` for a picture), and only ever from the
  //   allowlist (`allowed`): nothing in a file can make it run as a page.
  // - A picture the browser can't decode (HEIC outside Safari, or bytes
  //   that aren't a picture) says so, and can still be downloaded.
  // - A RAW photo shows the preview inside it.
  // - With streaming (`streams`, see streams.js), video, audio and PDFs play
  //   at once from a stream URL, with no size limit, and fall back to the
  //   whole file if the browser can't play the stream.
  // - Otherwise the whole file is decrypted into memory first (a blob: URL).
  // - Text can be edited (`editable`) when this account can change the file,
  //   all of it is shown, and it decodes without loss. Saving writes it back
  //   with the byte order mark and line ends it had, unless someone else
  //   saved it since it was opened: then it asks first. Old versions stay in
  //   History. Closing with changes not saved asks first.
  import { onDestroy } from "svelte";
  import Dialog from "./Dialog.svelte";
  import { allowed, kindOf, mimeOf } from "../lib/previews.js";

  let {
    fs,
    path,
    as = null,
    streams = null,
    ondownload,
    onversions = null,
    onclose,
    onmedia = () => {},
    editable = false,
    onsaved = () => {},
  } = $props();
  const MAX_TEXT = 1 << 20;
  const name = path.slice(path.lastIndexOf("/") + 1);
  // What the file holds, by its first bytes if they were read, else by its
  // name.
  // svelte-ignore state_referenced_locally
  let kind = $state(as?.kind ?? kindOf(name));
  // svelte-ignore state_referenced_locally
  let type = as && allowed(as.mime) ? as.mime : mimeOf(name);

  let url = $state("");
  let text = $state(null);
  let error = $state("");
  /// Whether the text can be edited here, and what the editor holds.
  let canEdit = $state(false);
  let editing = $state(false);
  let draft = $state("");
  let saving = $state(false);
  let saved = $state(false);
  let saveError = $state("");
  /// The file changed since it was opened: saving needs a second yes.
  let changed = $state(false);
  /// What to do once changes not saved are given up: "close" or "stop".
  let discarding = $state(null);
  const dirty = $derived(editing && draft !== text?.text);
  /// The stream's token, while the viewer shows a stream.
  let token = null;
  /// Whether the file was opened in another tab, which still needs it.
  let shared = false;

  async function wholeFile() {
    return URL.createObjectURL(await fs.download(path, undefined, type));
  }

  async function load() {
    try {
      if (!kind) {
        // A name that says nothing the app shows (from History, say).
        const found = await fs.fileKind(path).catch(() => null);
        if (!found || !allowed(found.mime)) {
          error = "The browser can't show this file. Download it to open it.";
          return;
        }
        kind = found.kind;
        type = found.mime;
      } else if (kind === "image" && !as) {
        // A JPEG named .heic shows as the JPEG it is.
        const found = await fs.fileKind(path).catch(() => null);
        if (found?.kind === "image" && allowed(found.mime)) type = found.mime;
      }
      if (kind === "raw") {
        const blob = await fs.rawPicture(path);
        if (blob && allowed(blob.type)) url = URL.createObjectURL(blob);
        else error = "This RAW photo has no preview the browser can show.";
      } else if (kind === "text") {
        text = await fs.readText(path, MAX_TEXT);
        if (text === null) error = "This file isn't text.";
        else if (editable && !text.truncated && text.version.exact) {
          canEdit = await fs.canWrite(path).catch(() => false);
        }
      } else if (kind !== "image" && streams?.available()) {
        ({ token, url } = await streams.open(path, type));
      } else {
        url = await wholeFile();
      }
    } catch (e) {
      error = e.message;
    }
  }
  load();

  // A browser that can't play the stream (Safari has quirks with media
  // through a service worker) gets the whole file instead, once.
  async function streamFailed() {
    if (!token) return;
    const failed = token;
    token = null;
    streams.close(failed);
    url = "";
    try {
      url = await wholeFile();
    } catch (e) {
      error = e.message;
    }
  }

  function edit() {
    draft = text.text;
    saved = false;
    editing = true;
  }

  async function save(force = false) {
    saving = true;
    saveError = "";
    try {
      const version = await fs.saveText(path, draft, $state.snapshot(text.version), force);
      text = { ...text, text: draft, version };
      editing = false;
      changed = false;
      saved = true;
      onsaved();
    } catch (e) {
      if (e.code === "ECHANGED") changed = true;
      else saveError = e.message;
    } finally {
      saving = false;
    }
  }

  /// Stops editing, or closes, asking first if changes would be lost.
  function leave(then) {
    if (dirty) {
      discarding = then;
      return;
    }
    discarded(then);
  }

  function discarded(then) {
    discarding = null;
    editing = false;
    changed = false;
    saveError = "";
    if (then === "close") onclose();
  }

  function keys(e) {
    if ((e.ctrlKey || e.metaKey) && e.key === "s") {
      e.preventDefault();
      if (dirty && !saving) save();
    }
  }

  function openInTab() {
    shared = true;
    window.open(url, "_blank", "noopener");
  }

  onDestroy(() => {
    onmedia(false);
    if (token) {
      // A stream open in another tab keeps working until logout.
      if (!shared) streams.close(token);
    } else if (url) {
      const blob = url;
      setTimeout(() => URL.revokeObjectURL(blob), shared ? 60_000 : 0);
    }
  });
</script>

<svelte:window onbeforeunload={(e) => dirty && e.preventDefault()} />

<Dialog title={name} wide keep={editing} onclose={() => leave("close")}>
  {#if error}
    <p class="error">{error}</p>
  {:else if text}
    {#if editing}
      <!-- svelte-ignore a11y_autofocus -->
      <textarea bind:value={draft} aria-label="Text of {name}" spellcheck="false" autofocus onkeydown={keys}></textarea>
    {:else}
      <pre>{text.text}</pre>
    {/if}
    {#if text.truncated}<p class="note">Only the first megabyte is shown; download it for the rest.</p>{/if}
    {#if saved}<p class="note">Saved. Earlier versions are in History.</p>{/if}
    {#if saveError}<p class="error">{saveError}</p>{/if}
    {#if changed}
      <p class="error">
        Someone changed this file since you opened it. Saving now replaces their change; it stays in History.
      </p>
    {/if}
  {:else if url && (kind === "image" || kind === "raw")}
    <img src={url} alt={name} onerror={() => (error = "This browser can't show this picture.")} />
  {:else if url && kind === "video"}
    <!-- svelte-ignore a11y_media_has_caption -->
    <video
      src={url}
      controls
      autoplay
      onerror={streamFailed}
      onplaying={() => onmedia(true)}
      onpause={() => onmedia(false)}
      onended={() => onmedia(false)}
    ></video>
  {:else if url && kind === "audio"}
    <audio
      src={url}
      controls
      autoplay
      onerror={streamFailed}
      onplaying={() => onmedia(true)}
      onpause={() => onmedia(false)}
      onended={() => onmedia(false)}
    ></audio>
  {:else if url && kind === "pdf"}
    <iframe src={url} title={name}></iframe>
  {:else}
    <p class="note">Opening…</p>
  {/if}
  {#if discarding}
    <p>
      Your changes aren't saved.
      <button class="primary" onclick={() => (discarding = null)}>Keep editing</button>
      <button onclick={() => discarded(discarding)}>Discard changes</button>
    </p>
  {:else if editing}
    <p>
      {#if changed}
        <button class="primary" disabled={saving} onclick={() => save(true)}>Save anyway</button>
      {:else}
        <button class="primary" disabled={!dirty || saving} onclick={() => save()}>
          {saving ? "Saving…" : "Save"}
        </button>
      {/if}
      <button onclick={() => leave("stop")}>Cancel</button>
    </p>
  {:else}
    <p>
      <button class="primary" onclick={ondownload}>Download</button>
      {#if canEdit}<button onclick={edit}>Edit</button>{/if}
      {#if onversions}<button onclick={onversions}>History</button>{/if}
      {#if url}<button onclick={openInTab}>Open in new tab</button>{/if}
      <button onclick={onclose}>Close</button>
    </p>
  {/if}
</Dialog>

<style>
  img, video {
    display: block;
    max-width: 100%;
    max-height: 70vh;
    margin: 0 auto;
  }
  audio {
    display: block;
    width: 100%;
  }
  iframe {
    display: block;
    width: 100%;
    height: 72vh;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: #fff;
  }
  textarea {
    box-sizing: border-box;
    display: block;
    width: 100%;
    height: 65vh;
    resize: vertical;
    background: var(--bg);
    color: inherit;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 10px 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.9em;
  }
  pre {
    max-height: 65vh;
    overflow: auto;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 10px 12px;
    font-size: 0.9em;
    white-space: pre-wrap;
    word-break: break-word;
  }
</style>
