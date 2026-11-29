<script>
  // Search, in the header: by words and by meaning, in the open top-level
  // folder or in all of them (see the wasm `search`).
  //
  // - Each folder's index is read the first time it is searched, and again
  //   once it is a minute old (the wasm `searchLoad` decides). The Worker
  //   keeps what it has read (unless this browser's setting says not to),
  //   so reading again fetches only what is new.
  // - A folder's index is downloaded whole, unless it is big (over 500 MiB)
  //   and this browser wasn't asked to (its Search indexing dialog). One
  //   not downloaded isn't searched here, and the results say so. A big
  //   download runs in the background: the results show how far it is,
  //   and search it once it is in.
  // - Once an index of over 50 MB is kept, the page asks the browser to
  //   keep this site's storage (`navigator.storage.persist`).
  // - A share of a folder inside someone's top-level folder has no index of
  //   its own yet, so it isn't searched.
  // - Typing searches after a pause; Enter searches at once; Escape closes
  //   the results.
  // - On a narrow screen it is a button, so the header keeps room for the
  //   folder menu: the button opens the search bar across the whole header,
  //   and its own close button shuts it again.
  // - Filters: the query is read as filters and text ("photos from
  //   lisbon" is Photos and Lisbon). Each filter shows as a chip above the
  //   results; tapping it turns it off (and on again), with the query as
  //   typed. A new query turns them all back on. A query of filters alone
  //   lists the files they keep, newest first.
  // - With meaning, a query that names no type may get a suggested one
  //   ("excel": Only spreadsheets?), as a dashed chip that applies when
  //   tapped.
  // - Words first, at once; then meaning, which may need the model loaded
  //   (and the first time, downloaded), so its results replace the first
  //   ones when they come. Where a download is worth asking about (a phone,
  //   Data Saver, a slow connection), it asks first (searchSetting.js).
  import * as searchSetting from "../lib/searchSetting.js";
  import { onDestroy } from "svelte";
  import { SvelteMap } from "svelte/reactivity";

  let { fs, folder, onopen } = $props();

  const PAUSE_MS = 300;

  /// On a narrow screen: whether the search bar is open over the header.
  let expanded = $state(false);
  let box = $state(null);

  function expand() {
    expanded = true;
    // Once the bar shows.
    setTimeout(() => box?.focus());
  }

  function collapse() {
    expanded = false;
    open = false;
  }

  let query = $state("");
  let everywhere = $state(false);
  let open = $state(false);
  let busy = $state(false);
  let results = $state([]);
  let status = $state([]);
  /// The filters the query was read as (`{id, label, applied}`), the ids
  /// turned off, and the query they are for: a new one turns all on.
  let chips = $state([]);
  let off = $state([]);
  /// Filters the meaning search suggests (`{id, label, applied}`), and the
  /// ids of those turned on.
  let suggested = $state([]);
  let on = $state([]);
  let chipsFor = "";
  /// Whether the hits are a list of what the filters keep (no words).
  let listed = $state(false);
  /// Words the query asks to be without, which search can't leave out
  /// yet, so it didn't search for them.
  let without = $state([]);
  let error = $state("");
  /// The meaning search: "" (none, or done), "asking" (whether to
  /// download the model), "loading", or a note on why it gave words only.
  let meaning = $state("");
  /// How far the model's download is: {loaded, total}, while it loads.
  let download = $state(null);
  /// "Not now", for the rest of this page's life.
  let notNow = false;
  /// The models the last search needs to search by meaning: "text" for
  /// text, "clip" for photos.
  let needed = $state([]);
  const neededMB = $derived(
    (needed.includes("text") ? searchSetting.MODEL_MB : 0) +
      (needed.includes("clip") ? searchSetting.PHOTO_MODEL_MB : 0),
  );
  /// Photos' thumbnails, by id, as blob: URLs (null while loading or if
  /// one can't be read).
  const thumbs = new SvelteMap();
  onDestroy(() => {
    for (const url of thumbs.values()) if (url) URL.revokeObjectURL(url);
  });

  /// Fetches the thumbnails of the results that have one and aren't
  /// fetched yet. (Not from the markup: rendering mustn't change state.)
  $effect(() => {
    for (const hit of results) {
      const id = hit.thumb;
      if (!id || thumbs.has(id)) continue;
      thumbs.set(id, null);
      fs.searchThumb(id).then(
        (bytes) => thumbs.set(id, URL.createObjectURL(new Blob([bytes], { type: "image/jpeg" }))),
        () => {},
      );
    }
  });
  let asked = 0;
  let timer = null;

  /// The top-level folder of `path`, or null for the root.
  const volumeOf = (path) => {
    const first = path.split("/").filter(Boolean)[0];
    return first ? "/" + first : null;
  };

  /// The volumes in group `name` (a top-level folder of shares).
  async function groupVolumes(name) {
    const out = [];
    for (const inner of await fs.readdir("/" + name).catch(() => [])) {
      if (inner.kind === "folder") out.push(`/${name}/${inner.name}`);
    }
    return out;
  }

  /// What to search: `{volumes, within}`. In a folder, that folder and
  /// what is under it (`within`), unless asked for everything: at the top,
  /// or with All, every top-level folder (and those in groups). A group's
  /// own folder covers its volumes.
  async function scope() {
    const list = await fs.readdir("/");
    const names = folder.split("/").filter(Boolean);
    if (names.length && !everywhere) {
      const top = list.find((e) => e.name === names[0]);
      if (top?.group && names.length === 1) return { volumes: await groupVolumes(top.name), within: null };
      // The volume: the top-level folder, or a group's folder in it.
      const volume = "/" + names.slice(0, top?.group ? 2 : 1).join("/");
      return { volumes: [volume], within: folder };
    }
    const out = [];
    for (const e of list) {
      if (e.kind !== "folder" || e.name === ".snapshot") continue;
      if (e.group) out.push(...(await groupVolumes(e.name)));
      else out.push("/" + e.name);
    }
    return { volumes: out, within: null };
  }

  async function ensureRead(volumes) {
    // All at once: a load mostly waits on the servers.
    const results = await Promise.allSettled(volumes.map((v) => fs.searchLoad(v, searchSetting.download(v))));
    const loaded = [];
    for (const r of results) {
      if (r.status === "fulfilled") loaded.push(r.value);
      // A share of a folder inside a volume, or a group: not searched.
      else if (r.reason?.code !== "EINVAL") throw r.reason;
    }
    if (loaded.some((l) => l.downloaded && l.bytes > PERSIST_BYTES)) keepStorage();
    return loaded;
  }

  const PERSIST_BYTES = 50e6;
  let persisting = false;
  /// Asks the browser to keep this site's storage, once: else it may
  /// delete a large index when the disk runs low, and it is downloaded
  /// again.
  function keepStorage() {
    if (persisting) return;
    persisting = true;
    navigator.storage?.persist?.().catch(() => {});
  }

  /// While an index downloads in the background: searches again once a
  /// second, so its progress shows, and its results once it is in.
  let again = null;
  $effect(() => () => clearTimeout(again));
  function whileDownloading(loaded, mine) {
    clearTimeout(again);
    if (loaded.some((l) => l.downloading) && open)
      again = setTimeout(() => {
        if (mine === asked) run();
      }, 1000);
  }

  async function run() {
    clearTimeout(timer);
    const q = query.trim();
    if (!q) {
      results = [];
      chips = [];
      return;
    }
    if (q !== chipsFor) {
      off = [];
      on = [];
      suggested = [];
      chipsFor = q;
    }
    const mine = ++asked;
    busy = true;
    error = "";
    meaning = "";
    open = true;
    let volumes, within;
    try {
      const chosen = await scope();
      within = chosen.within;
      const loaded = await ensureRead(chosen.volumes);
      volumes = loaded.filter((l) => l.downloaded).map((l) => l.volume);
      const found = volumes.length
        ? await fs.search(q, volumes, 50, false, [...off], [...on], within)
        : { hits: [], meaning: false, chips: [], listed: false };
      if (mine !== asked) return;
      status = loaded;
      whileDownloading(loaded, mine);
      results = found.hits;
      chips = found.chips;
      listed = found.listed;
      without = found.without ?? [];
      if (!found.meaning) return;
      needed = [...(found.vectors ? ["text"] : []), ...(found.images ? ["clip"] : [])];
    } catch (e) {
      if (mine === asked) error = e.message;
      return;
    } finally {
      if (mine === asked) busy = false;
    }
    await byMeaning(mine, q, volumes, within);
  }

  /// Searches again by meaning too, if the model is here or may be fetched.
  async function byMeaning(mine, q, volumes, within) {
    const allowed = searchSetting.meaningAllowed();
    const model = await fs.modelState().catch(() => null);
    if (mine !== asked) return;
    const here = !!model && needed.every((m) => model[m]?.ready || model[m]?.cached);
    if (!here && (allowed === "no" || (allowed === "ask" && notNow))) return;
    if (!here && allowed === "ask") {
      meaning = "asking";
      return;
    }
    meaning = "loading";
    const watch = here
      ? null
      : setInterval(async () => {
          const s = await fs.modelState().catch(() => null);
          if (s && mine === asked) download = { loaded: s.loaded, total: s.total };
        }, 500);
    try {
      const found = await fs.search(q, volumes, 50, true, [...off], [...on], within);
      if (mine !== asked) return;
      results = found.hits;
      chips = found.chips;
      suggested = found.suggested;
      listed = found.listed;
      without = found.without ?? [];
      meaning = found.meaningError ? `Searching by words only: ${found.meaningError}` : "";
    } catch (e) {
      if (mine === asked) meaning = `Searching by words only: ${e.message}`;
    } finally {
      clearInterval(watch);
      download = null;
    }
  }

  /// Turns filter `id` off, or on again, and searches again.
  function toggle(id) {
    off = off.includes(id) ? off.filter((x) => x !== id) : [...off, id];
    run();
  }

  /// Turns suggested filter `id` on, or off again, and searches again.
  function toggleSuggested(id) {
    on = on.includes(id) ? on.filter((x) => x !== id) : [...on, id];
    suggested = suggested.map((c) => (c.id === id ? { ...c, applied: on.includes(id) } : c));
    run();
  }

  function answer(yes, always) {
    if (always || yes) searchSetting.setMeaningAllowed(yes);
    if (!yes) notNow = true;
    meaning = "";
    if (yes) run();
  }

  const mb = (bytes) => Math.round(bytes / 1e6);

  function typed() {
    clearTimeout(timer);
    timer = setTimeout(run, PAUSE_MS);
  }

  function key(event) {
    if (event.key === "Enter") run();
    if (event.key === "Escape") {
      if (open) open = false;
      else expanded = false;
    }
  }

  function choose(hit) {
    open = false;
    expanded = false;
    onopen(hit.path);
  }

  const ago = (ms) => {
    const s = Math.round((Date.now() - ms) / 1000);
    if (s < 120) return `${s}s ago`;
    if (s < 7200) return `${Math.round(s / 60)}m ago`;
    if (s < 172800) return `${Math.round(s / 3600)}h ago`;
    return `${Math.round(s / 86400)}d ago`;
  };

  const notIndexed = $derived(status.filter((s) => !s.indexed && !s.off).map((s) => s.volume.slice(1)));
  const notHere = $derived(status.filter((s) => s.indexed && !s.off && !s.downloaded && !s.downloading));
  const downloading = $derived(status.filter((s) => s.downloading));
  const turnedOff = $derived(status.filter((s) => s.off).map((s) => s.volume.slice(1)));
  /// The filters applied: read in the query, or suggested and turned on.
  const applied = $derived([
    ...chips.filter((c) => c.applied).map((c) => ({ ...c, undo: () => toggle(c.id) })),
    ...suggested.filter((c) => c.applied).map((c) => ({ ...c, undo: () => toggleSuggested(c.id) })),
  ]);
  const placeholder = $derived(
    everywhere || !volumeOf(folder) ? "Search all folders" : `Search ${folder.split("/").filter(Boolean).at(-1)}`,
  );
</script>

<div class="search" class:expanded>
  <button class="opener" aria-label="Open search" onclick={expand}>
    <i class="wxi-search"></i>
  </button>
  <input
    type="search"
    aria-label="Search"
    {placeholder}
    bind:this={box}
    bind:value={query}
    oninput={typed}
    onkeydown={key}
    onfocus={() => query && (open = true)}
  />
  {#if volumeOf(folder)}
    <label class="scope" title="Search everything you can open, not only this folder">
      <input type="checkbox" bind:checked={everywhere} onchange={run} /> All
    </label>
  {/if}
  <button class="shut" aria-label="Close search" onclick={collapse}>
    <i class="wxi-close"></i>
  </button>
  {#if open && query.trim()}
    <div class="results" role="listbox" aria-label="Search results">
      {#if chips.length || suggested.length}
        <div class="chips" role="group" aria-label="Filters">
          {#each chips as chip (chip.id)}
            <button
              class="chip"
              class:on={chip.applied}
              aria-pressed={chip.applied}
              aria-label={chip.applied ? `Remove filter: ${chip.id}` : `Add filter: ${chip.id}`}
              onclick={() => toggle(chip.id)}
            >
              <span class="label">{chip.id}</span>
              <i class={chip.applied ? "wxi-close" : "wxi-plus"} aria-hidden="true"></i>
            </button>
          {/each}
          {#each suggested as chip (chip.id)}
            <button
              class="chip suggested"
              class:on={chip.applied}
              aria-pressed={chip.applied}
              aria-label={chip.applied ? `Remove filter: ${chip.id}` : `Suggested filter: ${chip.id}`}
              onclick={() => toggleSuggested(chip.id)}
            >
              <span class="label">{chip.applied ? chip.id : `${chip.id}?`}</span>
              <i class={chip.applied ? "wxi-close" : "wxi-plus"} aria-hidden="true"></i>
            </button>
          {/each}
        </div>
      {/if}
      {#if error}
        <p class="error">{error}</p>
      {:else if busy && results.length === 0}
        <p class="note">Searching…</p>
      {:else if results.length === 0 && meaning !== "loading" && applied.length}
        <div class="note none">
          <span>Nothing matches these filters.</span>
          <span class="undo">
            {#each applied as chip (chip.id)}
              <button onclick={chip.undo}>Without {chip.id}</button>
            {/each}
          </span>
        </div>
      {:else if results.length === 0 && meaning !== "loading"}
        <p class="note">Nothing found.</p>
      {:else if listed}
        <p class="note">Every file these filters keep, newest first.</p>
      {/if}
      {#if without.length}
        <p class="note">Search can't leave out “{without.join(" ")}” yet, so it didn't search for it.</p>
      {/if}
      {#if meaning === "asking"}
        <div class="ask">
          <span>
            Also search by meaning, in any language{needed.includes("clip") ? ", and photos by what they show" : ""}?
            This downloads the search {needed.length > 1 ? "models" : "model"} once (about {neededMB} MB).
          </span>
          <span>
            <button onclick={() => answer(true)}>Download</button>
            <button onclick={() => answer(false)}>Not now</button>
            <button onclick={() => answer(false, true)}>Never on this device</button>
          </span>
        </div>
      {:else if meaning === "loading"}
        <p class="note">
          {download && download.loaded < download.total
            ? `Downloading the search model: ${mb(download.loaded)} of ${mb(download.total)} MB…`
            : "Searching by meaning…"}
        </p>
      {:else if meaning}
        <p class="note">{meaning}</p>
      {/if}
      {#each results as hit (hit.path)}
        <button class="hit" role="option" aria-selected="false" onclick={() => choose(hit)}>
          {#if hit.thumb}
            {@const url = thumbs.get(hit.thumb)}
            {#if url}<img class="thumb" src={url} alt="" />{:else}<span class="thumb"></span>{/if}
          {/if}
          <span class="words">
            <span class="path">{hit.path.slice(1)}</span>
            {#if hit.preview}<span class="preview">{hit.preview}</span>{/if}
          </span>
        </button>
      {/each}
      <p class="status">
        {#each downloading as s (s.volume)}
          <span>
            Downloading the index of {s.volume.slice(1)}: {Math.floor((100 * s.downloading[0]) / Math.max(1, s.downloading[1]))}%
            ({mb(s.downloading[1])} MB); it is searched once it is in.
          </span>
        {/each}
        {#if notHere.length}
          <span>
            Not searched here, its index not downloaded: {notHere.map((s) => `${s.volume.slice(1)} (${mb(s.bytes)} MB)`).join(", ")}.
            A folder's More → Search indexing can download it.
          </span>
        {/if}
        {#each status.filter((s) => s.downloadError) as s (s.volume)}
          <span>The index of {s.volume.slice(1)} didn't download: {s.downloadError}</span>
        {/each}
        {#each status.filter((s) => s.indexed && !s.off && s.downloaded) as s (s.volume)}
          <span>{s.volume.slice(1)}: {s.files} files, indexed {ago(s.updatedMs)}{s.by ? ` by ${s.by}` : ""}</span>
          {#if s.photos > s.photosSeen}
            <span>
              {s.photos - s.photosSeen} of its {s.photos} photos can only be found by their dates and places
              so far: a computer running raft5fs makes them searchable by what they show.
            </span>
          {/if}
        {/each}
        {#if notIndexed.length}
          <span>Not indexed yet: {notIndexed.join(", ")}</span>
        {/if}
        {#if turnedOff.length}
          <span>Indexing is off: {turnedOff.join(", ")}</span>
        {/if}
      </p>
      <button class="close" onclick={() => (open = false)}>Close</button>
    </div>
  {/if}
</div>

<style>
  .search { position: relative; display: flex; align-items: center; gap: 6px; flex: 0 1 340px; min-width: 120px; }
  input[type="search"] {
    flex: 1; min-width: 0; height: 32px; padding: 0 10px;
    border: var(--wx-border-medium); border-radius: var(--wx-radius-major, 6px);
    background: var(--wx-background-alt); color: var(--wx-color-font);
  }
  .scope { display: flex; align-items: center; gap: 4px; white-space: nowrap; font-size: 0.9em; }
  .results {
    position: absolute; top: 40px; left: 0; z-index: 20;
    width: min(560px, calc(100vw - 32px)); max-height: 70vh; overflow-y: auto;
    padding: 8px; display: flex; flex-direction: column; gap: 2px;
    background: var(--wx-background); border: var(--menu-border);
    border-radius: var(--wx-radius-major, 6px); box-shadow: 0 8px 24px rgba(0, 0, 0, 0.4);
  }
  .hit {
    display: flex; flex-direction: row; align-items: center; gap: 10px;
    padding: 6px 8px; border: none; border-radius: 4px; text-align: left;
    background: none; color: var(--wx-color-font); cursor: pointer;
  }
  .hit:hover, .hit:focus { background: var(--wx-background-alt); }
  .words { display: flex; flex-direction: column; align-items: flex-start; gap: 2px; min-width: 0; }
  .thumb {
    flex: none; width: 64px; height: 64px; object-fit: cover; border-radius: 4px;
    background: var(--wx-background-alt);
  }
  .path { font-weight: 600; overflow-wrap: anywhere; }
  .preview { opacity: 0.75; font-size: 0.9em; overflow-wrap: anywhere; }
  .note, .error, .status { margin: 4px 8px; }
  .error { color: var(--danger); }
  .status { display: flex; flex-direction: column; gap: 2px; font-size: 0.85em; opacity: 0.7; }
  .close { align-self: flex-end; }
  /* Filters: filled in the accent when applied, outlined when off. On a
     phone the row scrolls sideways. */
  .chips {
    display: flex; gap: 6px; padding: 2px 4px 8px; overflow-x: auto; flex: none;
    scrollbar-width: none;
  }
  .chip {
    display: inline-flex; align-items: center; gap: 4px; flex: none;
    height: 28px; padding: 0 8px 0 12px; border-radius: 14px; white-space: nowrap;
    border: 1px solid var(--wx-color-primary); background: transparent;
    color: var(--wx-color-font); font-size: 13px; cursor: pointer;
  }
  .chip.on { background: var(--wx-color-primary); color: #fff; }
  .chip:not(.on):not(.suggested) .label { text-decoration: line-through; opacity: 0.75; }
  .chip.suggested:not(.on) { border-style: dashed; }
  .chip i { font-size: 16px; }
  .none { display: flex; flex-direction: column; gap: 6px; }
  .undo { display: flex; gap: 6px; flex-wrap: wrap; }
  .ask {
    margin: 4px 8px; display: flex; flex-direction: column; gap: 6px;
    padding: 8px; border-radius: 4px; background: var(--wx-background-alt);
  }
  .ask span:last-child { display: flex; gap: 6px; flex-wrap: wrap; }
  .opener, .shut {
    display: none; flex: none; align-items: center; justify-content: center;
    width: 36px; height: 36px; border: none; border-radius: var(--wx-radius-major, 6px);
    background: var(--wx-background-alt); color: var(--wx-color-font); font-size: 20px;
  }
  /* A phone: a button, which opens the bar across the header (Files.svelte
     makes the header the bar's container). */
  @media (max-width: 640px) {
    .search { flex: none; min-width: 0; position: static; }
    .search:not(.expanded) > :not(.opener) { display: none; }
    .search:not(.expanded) > .opener { display: inline-flex; }
    .search.expanded {
      position: absolute; inset: 0; z-index: 30;
      padding: 0 12px; background: var(--wx-background);
    }
    .search.expanded > .shut { display: inline-flex; }
    .results {
      position: fixed; top: 56px; left: 8px; right: 8px; width: auto;
      max-height: calc(100vh - 72px);
    }
  }
</style>
