# Search indexing

The servers can't read files, so clients build each volume's search index
and keep it in the volume itself, as sealed files under `.raft5fs-search`.
Only native devices build it. Every client, browsers included, searches
it with the same code.

| Crate | Role |
|---|---|
| `search` | Records, segments, manifests, generations, compaction, text extraction, BM25, vectors, clusters, filters, query parsing, ranking. No I/O and no models, so it builds for the browser too. |
| `embed` | The models on candle: the e5 text encoder and query labeller, CLIP text and vision. The same code natively and in the browser, so both give the same vectors. |
| `indexer` | Native only: PDF text, OCR with ocrs, and embedding. |
| `client` (`indexer.rs`, `indexer/`) | The indexing pass: claims, partitions, the activity log, segments, compaction. |
| `web` (`search.rs`), `webapp` | Downloading, caching and searching in the browser. |

## Claims and passes

- **Claims.** Before it works on a volume, an indexer claims it on the
  servers (`0x12` in the store), and renews the claim as it goes, so two
  devices don't index one volume at once. A claim lasts 10 minutes unless
  renewed. Anyone who can write the volume can claim it, unless its owner
  turned indexing off (a flag in the volume record).
- **A pass** follows the volume's activity log from the newest cursor in
  any manifest, and indexes what changed. It also re-indexes what this
  device can do more for than whoever indexed it last (vectors a browser
  left out, OCR a device without it skipped), and what an older reader
  read (each extractor has a version, `READER`, and records name it).
  Once a day, or when the log can't say what changed (a folder moved), it
  walks the whole volume.
- **Gaps in the log.** An edit is noted at most once every ten minutes per
  user and file, so a pass checks again for a while after a noted edit.
  The log is best effort and kept only some days; the daily walk finds
  what it missed.
- **Resumable.** A pass stores what it has every few hundred files, or
  sooner once they reach a size. A pass cut short is finished by whoever
  claims the volume next: files already indexed as they are now are
  skipped.
- **Stuck passes.** A pass that makes no progress for 30 minutes stops and
  gives up its claim.

## Partitions

A folder granted to someone on its own has an index of its own, in its
own `.raft5fs-search`, of the files under it but not under a deeper such
folder, sealed with that folder's key. The volume's index leaves those
files out.

- Whoever the folder is shared with can search it, and learns nothing of
  the rest of the volume.
- A pass over a volume is a pass over each partition, its top first,
  under the volume's one claim. A partition's records' paths start at its
  folder.
- A search of the volume reads every partition, and searches them as one.
- A folder shared later gets its own index at the next pass (the share is
  in the activity log), and its files are read again for it, once.

## From a file to a record

1. **Format.** From the extension, or from the first bytes where the
   extension says nothing or the wrong thing (pictures, video, audio,
   PDF). A file named as text is always read as text.
2. **Extraction** (`search::extract`, and `indexer` for PDF and OCR):
   text from plain text, code, HTML, Office Open XML, OpenDocument, PDF
   and chat exports; facts from GPS tracks (with the offline places
   table), EXIF in photos and RAW files, and the headers of video and
   audio files, fetched by range so a video isn't downloaded.
3. **Places.** Coordinates become town, region and country names offline,
   from `search/data/places.bin` (GeoNames and Natural Earth).
4. **Text in pictures.** For a photo whose CLIP vector looks like it holds
   text, and a PDF page with next to no text (a scan), ocrs detects and
   reads text lines. Lines whose recognition confidence is low are
   dropped; one-letter lines too.
5. **Chunks.** Text is cut into overlapping chunks of about a fixed number
   of words, so a phrase across a cut is still in one chunk. Words are
   split by the Unicode rules and lowercased; Han, Hiragana and Katakana
   runs become letter pairs.
6. **Language check.** Text that isn't language (codes, keys, hashes, OCR
   noise) gets no vector, only its words. Text read from a picture is
   judged as a whole, and a photo needs 20 words of it to get a vector.
7. **Vectors.** Each chunk that passes gets a unit vector from
   multilingual-e5-small (`passage:` prefix), quantized to one byte per
   dimension plus a scale; a dot product moves by about 0.01. Each photo
   gets a CLIP image vector and a thumbnail (about 12 KB).
8. **The record** keeps the file's path, inode, kind, facts (dates,
   place, camera, size, length, pages, distance, climb, who uploaded it
   and when, from the activity log), thumbnail, and for each chunk a short
   preview, its word counts and its vector. Not the full text. The record
   names the model, so a record from another model counts as out of date.

A **tombstone** says a file left the volume. For each inode, the newest
entry from any indexer wins.

## Storage: segments, manifests and generations

```
.raft5fs-search/
  index-<indexer>              one manifest per indexer (device): its segments, its cursor,
                               the generation (if it compacted last), retired files
  recent-<indexer>-<n>         recent segments: append-only batches of entries, deflated
  thumbs-<indexer>-<n>         the thumbnails that segment n's records show, written first
  gen-<id>-head                the generation's header: counts, keyed-hash key, dropped words,
                               where each piece is
  gen-<id>-<n>                 the generation's server files, about 8 MB each
```

- **Recent segments.** Each device writes its own small files of what
  changed, and never changes them. A segment holds its words once, and its
  entries name them by number.
- **Manifests.** Each indexer has its own, named by its id, and changes
  only that one. Whoever indexes next reads every manifest and goes on from
  the newest cursor.
- **Generations.** Now and then the device holding the claim compacts the
  recent segments, with the generation before, into a new generation: a
  few large files of separately compressed pieces:
  - records: one row per file (path, kind, date, place, thumbnail);
  - previews: each file's chunk previews;
  - keyword shards: each word's files and counts, the shard picked by a
    keyed hash of the word, with a random key per generation kept in the
    sealed header, so the server can't tell which shard holds which word;
  - text and photo clusters: vectors grouped around centres;
  - text and photo centres, and samples of vectors used for ranking.

**Compaction** happens when the recent segments hold more than 7.5% as
many files as the generation, or 25,000 pieces of text, or 64 files, or
when more than 30% of the generation's files are out of date; not for
fewer than 200 recent files.

- Words in more than a quarter of the files, in a volume of 1,000 files or
  more, are dropped as common. Each chunk keeps its 50 most telling words
  (count times rarity).
- Text vectors are grouped by spherical k-means into about the square root
  of their number of clusters, retrained every compaction, around the
  vectors' mean. Under about 50,000 text chunks there is one cluster, so
  every vector is compared. Photos always have one cluster.
- Buckets for postings and vectors spill to the device's disk (sealed, in
  `~/.cache/raft5fs`), so memory stays small. A compacting device needs
  about 300–450 MB for the models and 150–250 MB more.
- What a compaction replaced is kept for a day, for readers part way
  through it, then a later pass deletes it.

## Searching

A search runs in steps, so the caller can load pieces from wherever it
keeps them:

1. **Read the query** into filters and text (below).
2. **Needs:** the keyword shards of the query's words, and the text
   clusters nearest the query's vector until they hold about 20,000
   vectors.
3. **Rank** files in four lists:
   - **paths**: the share of the query's word weight a path matches;
   - **keywords**: BM25 over whole files, graded against an ideal match,
     times coverage;
   - **meaning**: the query's e5 vector (`query:` prefix) against chunk
     vectors;
   - **photos**: the query's CLIP text vector against photo vectors.
4. **Merge.** Each list grades items from 0 to 1 against a fixed
   reference, not the list's own best. For meaning and photos, the grade
   is how far a match stands above what the query scores on the volume's
   typical files, less what the luckiest of that many unrelated files would
   reach (a z-score, from the generation's samples), so a "best of a bad
   lot" grades about 0. The merged score is a weighted sum of the grades,
   plus a bonus for each list beyond the first. Items below a fraction of
   the best score are dropped.
5. **Previews** for the hits are read last.

The weights and limits are in `search/data/models.json` (`ranking`), set
by measuring with `raft5fs-eval`. `raft5fs search --explain` prints each
result's grades.

Several volumes are searched as one ranking. Filters apply to the facts in
the records.

## Reading the query

- **Rules** (`search::query`): words are matched by word lists and a small
  date grammar. Places, people, cameras and volumes match only what the
  searched indexes hold, so a name that is also a common word ("nice",
  "turkey") filters only where the files have it. When unsure, a word
  stays text: a missed filter costs little, but a wrong one hides files.
  Terms written in the filter syntax are taken as written.
- **The query labeller**: a token classifier that shares e5's lower
  layers and word table, plus its own top layers and a labelling layer
  (about 8 MB). It labels each word (type, date, place, person, camera,
  measure, folder, volume, sort, negation, text), and the rules' code
  turns the labelled spans into the same filters. Labels below a
  confidence threshold stay text.
- **Type suggestions**: where a query names no type, the text model may
  suggest one, from stored type vectors, applied only when tapped.

## Browsers

- A browser downloads a volume's whole index, never only what a query
  needs, so what it fetches says nothing about what is searched. It keeps
  each piece in IndexedDB, sealed to the account, and then fetches only
  what is new. A new generation downloads in the background while the old
  one is still searched.
- In memory are only the generation's rows and centres and the recent
  segments. A query reads its keyword shards and nearest clusters from
  storage.
- An index over 500 MiB isn't downloaded unless the user allows it in
  that browser.
- Models are served by the app, kept in the Cache API (bodies,
  tokenizers) and OPFS (word tables, read a few rows per query), and run in
  a separate Worker that holds no keys and ends after a minute idle.

## What the index reveals

Only what the servers already see: which volumes are indexed, the size of
each index, and which device indexes when. The index itself is sealed. A
vector says roughly what its text is about, and someone with the index
could partly recover the text from it, so it is sealed as strongly as the
files.

## Changing a model

See `search/src/vector.rs` ("Changing a model") for every step, and
[Upgrades and releases](../admin/upgrades-and-releases.md#change-a-search-model).
In short: convert and pin the model with a new name listing the old one in
`replaces`; devices on the new version embed old records again; the next
compaction trains new centres; a text model change means retraining the
query labeller and the type vectors, and measuring the ranking again.
