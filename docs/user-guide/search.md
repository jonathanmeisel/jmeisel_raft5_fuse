# Search

Each volume can have a search index, so its files can be found by the
words in them, by what they are about, by what photos show, and by facts
such as dates and places, not only by name. The servers can't read your
files, so your native devices build the index and store it in the volume,
sealed like every other file. Whoever can read the volume can search it.
Whoever can write it can index it.

## Search

```sh
raft5fs search "tax receipts 2024"        # every volume you can read that has an index
raft5fs search --in photos "lake"         # one volume
raft5fs search "receipts" --in taxes/2025 # one folder and what is under it
```

| Option | Meaning |
|---|---|
| `--in <VOLUME or FOLDER>` | Search only there. Repeatable. |
| `--limit <N>` | How many results to show. Default 20. |
| `--without <ID>` | Leave out a filter that the query was read as, by its id (as the `Filters:` line shows it). Repeatable. |
| `--explain` | Under each result, show how its score was made: its grade by file name, keywords, meaning and photo content, and for meaning and photos how far it stands above chance. |
| `--rules` | Read the query with the rules only, not the query labeller, to compare them. |

**In the web app**, the search box in the header searches the open folder
and what is under it, or with **All**, everything you can open. A result
opens the file. Results that match by words show at once; results by
meaning follow when the models are ready.

## How matching works

A search matches in four ways, and merges them into one ranking:

- **File names.**
- **Words** in the file's text (keyword search).
- **Meaning**: each piece of text has a vector from a language model
  (multilingual-e5-small), and so does the query. So "rutas en bicicleta
  por Vermont" finds an English note about cycling in Vermont with none of
  those words.
- **What a photo shows**, in any language ("Strand am Meer", "kids at the
  beach"), with a CLIP model.

Results that match in several ways come first. A match by meaning or by
photo content counts by how far it stands out from the other files for
that search. So text that is only the least unrelated doesn't crowd out
photos that show what you asked for, and a volume with nothing on the
subject gives nothing by meaning. A search of several volumes ranks them
as one.

## Filters

A query can also keep only some files, for certain. "photos from
guatemala last summer" keeps photos taken in Guatemala in June to August
of the summer just past. "pictures of volcanoes in guatemala" searches
for "volcanoes" among those.

A query is read as filters plus the words left over. You can write
filters in plain English:

| Kind | Examples |
|---|---|
| Type | photos, screenshots, selfies, videos, recordings, PDFs, documents, spreadsheets, presentations, rides, runs, hikes, archives, code; "not pdfs" leaves them out |
| Date | 2019, march 2022, the 90s, last summer, christmas 2021, yesterday, last week, 3 years ago, between 2018 and 2020, since may |
| Date uploaded or edited | uploaded last week, added in 2024, edited yesterday |
| Place | from lisbon, in vermont, trip to the usa |
| Who | by alice, alice's photos, uploaded by bo |
| Size | over 10 mb, longer than 10 minutes, more than 100 pages, over 50 km, with 1000 m of climbing |
| Camera | taken with an iphone, shot on my pixel 7 |
| Where kept | in my taxes folder, in CS101 (a volume or group) |
| Order | newest, oldest |

A date with no "uploaded" or "edited" means when a photo or video was
taken, a ride ridden, or a recording made; for other files, when the file
last changed. Places are names of places where the volume's photos,
videos and rides are.

### Filter syntax

Each filter also has an exact form, which you can type, and which the
command line prints on its `Filters:` line and the web app shows as chips:

| Filter | Meaning |
|---|---|
| `type:` | `type:photo`, `type:pdf`, `type:spreadsheet`, ... |
| `activity:` | the activity of a ride, run or hike |
| `date:` | when taken (else last changed): `date:2024`, `date:2024-06`, `date:2024-06..2024-09`, `date:2026-03..` |
| `uploaded:`, `modified:` | when uploaded, when last changed |
| `place:` | a place name, or a country's code such as `PT` |
| `near:` | `near:<latitude>,<longitude>,<km>` |
| `by:` | who uploaded it |
| `size:`, `length:`, `pages:`, `distance:`, `climb:` | `size:>10MB`, `length:>10min`, ... |
| `camera:` | the camera make or model |
| `shape:` | `portrait`, `landscape`, `square`, `panorama` |
| `is:selfie` | selfies |
| `in:` | a folder |
| `volume:` | a volume |
| `sort:newest`, `sort:oldest` | the order |

A leading `-` leaves out what a filter matches: `-type:pdf`, `-in:old`.

```sh
raft5fs search "photos from lisbon"
#   Filters: type:photo, place:Lisbon
raft5fs search "photos from lisbon" --without place:Lisbon
raft5fs search "type:pdf uploaded:2026-03.. -in:old receipts"
```

- Who uploaded a file, and when, come from the volume's activity log,
  which the servers keep for a week. A file uploaded before a device first
  indexed the volume has neither: "uploaded" falls back to when it last
  changed, and "by" leaves it out.
- A word the rules aren't sure of stays a search word: "nice sunset" looks
  for a nice sunset; "sunset in nice" looks for a sunset in Nice, if the
  volume has photos from there.
- Words that a query asks to be without ("photos without cats") are not
  searched for, since search can't yet leave things out by meaning. It
  says so.

### Chips in the web app

The web app shows each filter as a chip above the results, in the syntax
above, so you see exactly what is applied. Tapping a chip turns it off,
or on again. Where a query names no type, the language model may suggest
one ("excel" → `type:spreadsheet?`), which applies only when tapped.

### The query labeller

Where the text model is loaded (searching by meaning, on the command line
and in the browser), a small trained model, the **query labeller**, reads
the query in place of the rules. It labels each word (a type, a date, a
place, a person, a camera, a size, what to look for, ...) and the same
code turns the labels into filters. It reads phrasings no rule was
written for ("shots from our trip to lisbon"). The rules still give the
first, instant reading in the browser, and the reading wherever the
labeller isn't loaded. `raft5fs search --rules` uses the rules only.

## What is indexed

| Kind | Formats | Found by |
|---|---|---|
| Text | plain text and source code, HTML, chat exports | words and meaning |
| Documents | Word, PowerPoint and Excel (docx, pptx, xlsx), OpenDocument, PDF | words and meaning |
| GPS tracks and routes | GPX, TCX | name, activity, month, distance, climb, and the towns, states and countries they pass through |
| Photos | JPEG, HEIC, PNG, WebP, TIFF, GIF, BMP | when, where and with what camera (EXIF); what they show; text in them |
| RAW photos | Sony ARW, DNG, Canon CR2, Nikon NEF, Olympus ORF, Panasonic RW2, Pentax PEF | EXIF, and the preview the camera keeps inside, for the thumbnail and what the photo shows |
| Video and audio | MP4, QuickTime, M4A, MP3, FLAC, WAV | when, where and how long, from the headers only, so a video isn't downloaded to index it |
| Other media | Ogg, Matroska, AVI | their kind only |
| Everything else | — | name only |

- RAW photos: only the parts that hold the EXIF data and the preview are
  read, about 1 MB of a 25 MB file. Some files keep no preview (some
  phones' DNGs, Olympus ORF): those are found by their EXIF data only.
  Canon CR3 and Fujifilm RAF are found by name only. A RAW photo and the
  JPEG the camera saved with it are two results.
- HEIC photos get their dates and places, but no thumbnail or photo
  vector yet: native devices can't decode them.
- A file whose name says nothing (no extension, or an unknown one), or
  the wrong thing (some phones save JPEGs named `.heic`), is read as what
  its first bytes say, if they say a picture, a video, a recording or a
  PDF. A file named as text is always read as text.
- Places are named offline, from a table that every client keeps (from
  GeoNames and Natural Earth; see `search/data/README.md`). Where a photo
  was taken never leaves your device. A point within about 500 m of a
  border can get the state on the other side.

### Text in pictures

Native devices also read the text in photos that look like they hold
some (screenshots, receipts, forms, signs, photographed pages), and in
scanned PDFs (pages with fewer than 20 words of text).

- The photo model picks which photos to read by what they show. Most
  photos (about 93% of ordinary ones) are never read. A picture takes
  about half a second.
- The text is read with ocrs, which reads Latin letters without accents:
  "estación" is found as "estacion".
- Of a scanned PDF, the picture on each of its first 30 pages is read
  (JPEG, grey, colour or black-and-white; old fax-style scans are left
  out).
- `raft5fs index --texty-report` lists the photos that would be read, and
  changes nothing.
- To leave this to other devices on a slow machine, use `raft5fs index
  --no-ocr`, or set `RAFT5FS_OCR=off` for a mount or WebDAV server.

### Text that isn't language

Codes, keys, hashes and what OCR makes of a texture get no meaning
vector: the model can make no sense of them, and their vectors would come
up for searches they have nothing to do with. Such text is still found by
its words: search for a code and you find it.

- Of text read from a picture, the lines the OCR model isn't sure of are
  left out, even for words. They are mostly what it made of print too
  small to read, patterns and textures.
- The rest is judged as a whole: searched by meaning if it reads as
  language, else by words only.
- A photo needs 20 words of text (a page, a receipt) for its text to be
  searched by meaning. A few words (a status bar, a sign) are found by
  their words, and the photo by what it shows.
- Source code is allowed its long names and symbols.

### What a file can be found by

The web app's details pane, and `raft5fs index --show <path>`, say what a
file can be found by ("Searchable by"):

- for a photo: metadata (a date, a place, a camera, a size), OCR text,
  image contents;
- for other files: file text and metadata;
- or the file name only.

```sh
raft5fs index --show "/photos/2024/IMG_0412.jpg"
```

also shows the facts that filters read.

## Indexing

Indexing runs by itself. A mount or WebDAV server indexes, in the
background, each volume your account can write (not on Android). The web
app never indexes: a file uploaded there is found once a native device's
next pass has indexed it. So a volume can be searched only after a native
device has indexed it.

- **Devices take turns.** One claims a volume on the servers, and the
  others leave it alone. "Being indexed elsewhere" means another device
  holds the claim; it says when the claim runs out.
- A pass renews its claim while it makes progress, and gives it up when it
  ends or its device stops (a mount closing, Ctrl-C in `raft5fs index`).
  A device that vanishes mid-pass leaves its claim until it runs out (10
  minutes). A pass stuck for 30 minutes stops and gives up its claim.
- **A pass reads only what changed**, by following the volume's activity
  log. Once a day it walks the whole volume, for anything the log missed.
- **Folders shared on their own** get an index of their own, under their
  own `.raft5fs-search`, sealed with that folder's key. Whoever it is
  shared with can search it, and learns nothing of the rest of the volume.
  The volume's index leaves those files out, and a search of the volume
  reads both as one. A folder shared later gets its own index within a
  minute or so (its files are read again for it, once). It keeps its own
  index after its share is revoked.

### Index by hand

```sh
raft5fs index                        # every volume you can write
raft5fs index photos --full          # walk the whole volume
raft5fs index --status               # how far each volume got, and which device did it
raft5fs index photos --dry-run       # read everything; say how big the index would be; store nothing
raft5fs index --check-recall         # how much searching only the nearest clusters loses
raft5fs index --show <path>          # what the index holds for one file
raft5fs index --texty-report         # photos that look like they hold text
raft5fs index --no-ocr               # don't read text in pictures on this device
```

### Keep one device off a volume

For a laptop and a big photo volume, say: give the mount `--index-skip
photos`, or put `index_skip = ["photos"]` in the profile. Other devices
still index it, and this one still searches it.

### Turn indexing on or off for a volume

The owner of a volume decides for everyone:

```sh
raft5fs volume indexing photos                       # on or off?
raft5fs volume indexing photos off --delete-index    # off, and free the index's space
raft5fs volume indexing photos on                    # on again, indexed from the start
```

In the web app: the volume's menu → **More** → **Search indexing**.

## The models

The models run on each device that indexes or searches, never on the
servers. They download the first time they are needed, from this
project's GitHub releases (which see only that a machine fetched them),
and each file is checked against a pinned SHA-256 before use.

| Model | Size | Used for |
|---|---|---|
| Text (multilingual-e5-small) and query labeller | about 140 MB | meaning of text and queries; reading queries as filters |
| Photos (multilingual CLIP ViT-B/32) | about 250 MB (native), 150 MB (browser, text side only) | what photos show |
| OCR (ocrs) | about 12 MB | text in pictures (native only) |

- Native devices keep them in `~/.cache/raft5fs/models`. They keep the
  model's word table on disk and read only the rows they use.
- Indexing with the models uses about half the CPU cores, at most four,
  while a pass runs. `CANDLE_NUM_THREADS` sets another number.
- When a new release changes a model, native devices embed every file
  again at their next passes. A big photo volume takes some hours, in
  the background. Until then, search by meaning finds only what is done.

### Searching in a browser

- The app serves the models itself, and the browser keeps them after the
  first search. Word tables go to the browser's private file storage
  (OPFS), and each query reads only a few rows.
- Searching by meaning takes about 120 MB more memory while it runs (both
  models), given back a minute after the last search.
- On a phone or tablet, with Data Saver, or on a slow connection, the app
  asks before the download: **Download**, **Not now** (until the page
  reloads), or **Never on this device**.
- A browser downloads a volume's whole index, never only the parts a
  query needs, so what it fetches says nothing about what you search. It
  keeps the index sealed to your account and then fetches only what is
  new. Turn off **Keep search data on this device** in the account menu
  to keep nothing.
- A volume whose index is over 500 MiB isn't downloaded unless you ask,
  in its **More** → **Search indexing**, in that browser. Until then it
  isn't searched there, and the results say so.

## What indexing costs

- The index counts against the volume owner's quota, and snapshots keep
  old parts of it as they keep old files.
- It holds, for each piece of text, a short preview, its words, and a
  vector (about 400 bytes), not the whole text. For a photo, it holds a
  thumbnail and a vector of what it shows (about 13 KB).
- A vector says roughly what its text is about, and someone with the
  index could partly recover the text from it. So the index is sealed as
  strongly as the files.

How the index is built and stored is in
[Search indexing](../architecture/search-indexing.md).
