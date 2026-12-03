//! A reader for each file format: which bytes of a file to read, what the
//! file says, and the picture to show and embed.
//!
//! - **Whole files** (text, office, tracks, photos) are read in one go, up
//!   to a size cap. A bigger file is indexed by its name only.
//! - **Ranges** (video and audio, RAW photos) are read in rounds: first
//!   `head` bytes, then the ranges `more` asks for, until it asks for none.
//!   So a 2 GB video or a 60 MB RAW file costs only the bytes that hold its
//!   facts and its preview.
//! - The indexer handles every format the same way: it reads what the
//!   reader asks for, takes its `picture` for the image vector, thumbnail
//!   and OCR, and its `extract` for text and facts.
//!
//! To read a new format, write a reader here and add its row to
//! `formats::FORMATS`.

use std::borrow::Cow;

use super::{Extracted, Format, media, office, photo, track};
use crate::geo::Places;
use crate::record::{DocKind, Extra};

/// The most bytes of a plain text or HTML file read, and of any other
/// whole file.
pub const PLAIN_MAX: u64 = 16 << 20;
pub const WHOLE_MAX: u64 = 64 << 20;
/// The most rounds of ranges a reader may ask for. A video asks for one
/// round for each of its top-level boxes, which are few.
pub const MAX_ROUNDS: usize = 80;

/// How a reader reads a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reads {
    /// Not at all: the file is indexed by its name.
    Nothing,
    /// The whole file, if it has at most this many bytes.
    Whole(u64),
    /// Its first `head` bytes, then the ranges `Reader::more` asks for.
    Ranges { head: u64 },
}

impl Reads {
    /// Whether a file of `size` bytes is read.
    pub fn takes(self, size: u64) -> bool {
        match self {
            Reads::Nothing => false,
            Reads::Whole(most) => size <= most,
            Reads::Ranges { .. } => true,
        }
    }
}

/// The bytes read of a file: the whole file, or some ranges of it.
#[derive(Debug, Clone, Default)]
pub struct Input {
    /// The file's size.
    pub size: u64,
    /// (offset, bytes), in the order read.
    parts: Vec<(u64, Vec<u8>)>,
}

impl Input {
    /// A whole file.
    pub fn whole(bytes: Vec<u8>) -> Self {
        Self {
            size: bytes.len() as u64,
            parts: vec![(0, bytes)],
        }
    }

    /// None yet of a file of `size` bytes.
    pub fn of_size(size: u64) -> Self {
        Self {
            size,
            parts: Vec::new(),
        }
    }

    /// Adds `bytes` read at `offset`.
    pub fn add(&mut self, offset: u64, bytes: Vec<u8>) {
        self.parts.push((offset, bytes));
    }

    /// The bytes read from the start: the whole file, or its head.
    pub fn bytes(&self) -> &[u8] {
        self.from(0).unwrap_or(&[])
    }

    /// `bytes`, owned.
    pub fn into_bytes(self) -> Vec<u8> {
        self.parts
            .into_iter()
            .find(|(at, _)| *at == 0)
            .map(|(_, b)| b)
            .unwrap_or_default()
    }

    /// The most that one part holds from `offset` on, if a part holds
    /// `offset`.
    pub fn from(&self, offset: u64) -> Option<&[u8]> {
        self.parts
            .iter()
            .filter_map(|(at, b)| {
                let start = offset.checked_sub(*at)?;
                (start < b.len() as u64 || (start == 0 && b.is_empty()))
                    .then(|| &b[start as usize..])
            })
            .max_by_key(|b| b.len())
    }

    /// The `len` bytes at `offset`, if one part holds all of them.
    pub fn get(&self, offset: u64, len: u64) -> Option<&[u8]> {
        let from = self.from(offset)?;
        from.get(..usize::try_from(len).ok()?)
    }

    /// How many bytes were read in all.
    pub fn read_len(&self) -> u64 {
        self.parts.iter().map(|(_, b)| b.len() as u64).sum()
    }
}

/// What one format's reader does.
pub trait Reader: Sync {
    /// The reader version at which this reader last found more in a file
    /// (see `READER`). A file whose record has an older one is read again.
    fn version(&self) -> u32;

    /// Which bytes of a file it reads first.
    fn reads(&self) -> Reads;

    /// The ranges (offset, length) of file `name` still wanted, given what
    /// was read. Asked again after each round, until it gives none.
    fn more(&self, name: &str, got: &Input) -> Vec<(u64, u64)> {
        let _ = (name, got);
        Vec::new()
    }

    /// What file `name` says: its text and facts. `None` for a damaged
    /// file, or one this crate can't read.
    fn extract(&self, name: &str, got: &Input, places: Option<&Places>) -> Option<Extracted>;

    /// The picture to embed, thumbnail and read for text, as an encoded
    /// image (JPEG, PNG…): the photo itself, or a preview inside the file.
    fn picture<'a>(&self, got: &'a Input) -> Option<Cow<'a, [u8]>> {
        let _ = got;
        None
    }
}

impl Format {
    /// The reader of this format.
    pub fn reader(self) -> &'static dyn Reader {
        const fn whole(format: Format) -> Text {
            Text {
                format,
                most: WHOLE_MAX,
            }
        }
        match self {
            Format::Plain => &Text {
                format: Format::Plain,
                most: PLAIN_MAX,
            },
            Format::Html => &Text {
                format: Format::Html,
                most: PLAIN_MAX,
            },
            Format::Docx => &const { whole(Format::Docx) },
            Format::Pptx => &const { whole(Format::Pptx) },
            Format::Xlsx => &const { whole(Format::Xlsx) },
            Format::OpenDocument => &const { whole(Format::OpenDocument) },
            Format::Gpx => &Track {
                format: Format::Gpx,
            },
            Format::Tcx => &Track {
                format: Format::Tcx,
            },
            Format::Photo => &Photo,
            Format::Raw => &super::raw::Raw,
            Format::Video | Format::Audio => &Media,
            Format::Pdf => &Pdf,
            Format::Other => &Unread,
        }
    }
}

/// The plain-text "Extracted" of a text format.
fn text(text: String) -> Extracted {
    Extracted {
        kind: DocKind::Text,
        text,
        extra: Extra {
            reader: super::READER,
            ..Extra::default()
        },
        thumb: None,
    }
}

/// Plain text, HTML and office files: their text.
struct Text {
    format: Format,
    most: u64,
}

impl Reader for Text {
    fn version(&self) -> u32 {
        3
    }

    fn reads(&self) -> Reads {
        Reads::Whole(self.most)
    }

    fn extract(&self, _: &str, got: &Input, _: Option<&Places>) -> Option<Extracted> {
        let bytes = got.bytes();
        Some(text(match self.format {
            Format::Plain => super::plain(bytes)?,
            Format::Html => super::markup::html_text(&String::from_utf8_lossy(bytes)),
            Format::Docx => office::docx(bytes)?,
            Format::Pptx => office::pptx(bytes)?,
            Format::Xlsx => office::xlsx(bytes)?,
            Format::OpenDocument => office::open_document(bytes)?,
            _ => return None,
        }))
    }
}

/// GPX and TCX: where a track goes, and its activity.
struct Track {
    format: Format,
}

impl Reader for Track {
    fn version(&self) -> u32 {
        3
    }

    fn reads(&self) -> Reads {
        Reads::Whole(WHOLE_MAX)
    }

    fn extract(&self, _: &str, got: &Input, places: Option<&Places>) -> Option<Extracted> {
        let bytes = got.bytes();
        let t = match self.format {
            Format::Gpx => track::parse_gpx(bytes)?,
            _ => track::parse_tcx(bytes)?,
        };
        Some(t.extracted(places))
    }
}

/// JPEG, HEIC, PNG, WebP, TIFF, GIF and BMP: their EXIF data, and the
/// picture.
struct Photo;

impl Reader for Photo {
    // Records say whether text was read in the picture (OCR).
    fn version(&self) -> u32 {
        5
    }

    fn reads(&self) -> Reads {
        Reads::Whole(WHOLE_MAX)
    }

    fn extract(&self, _: &str, got: &Input, places: Option<&Places>) -> Option<Extracted> {
        Some(photo::photo_info(got.bytes()).extracted(places))
    }

    fn picture<'a>(&self, got: &'a Input) -> Option<Cow<'a, [u8]>> {
        Some(Cow::Borrowed(got.bytes()))
    }
}

/// Videos and recordings: their headers, and for MP4 and QuickTime their
/// `moov` box, found by reading only the top-level boxes' headers.
struct Media;

/// Where a walk of a file's top-level boxes got to.
enum Walk {
    /// It needs these bytes (offset, length) to go on.
    Need(u64, u64),
    /// The `moov` box's body is here (offset, length).
    Moov(u64, u64),
    /// No `moov` box, or no box structure.
    Done,
}

fn walk(got: &Input) -> Walk {
    let size = got.size;
    let mut at = 0u64;
    // A file has a few top-level boxes; more is not an MP4.
    for _ in 0..64 {
        if at + 8 > size {
            return Walk::Done;
        }
        let header = match got.from(at) {
            Some(h) if h.len() >= 16 || at + h.len() as u64 == size => h,
            _ => return Walk::Need(at, 16.min(size - at)),
        };
        let Some(b) = media::next_box(header, at, size) else {
            return Walk::Done;
        };
        if &b.kind == b"moov" {
            let len = b.len - b.head;
            if len > media::MOOV_MAX {
                return Walk::Done;
            }
            return Walk::Moov(b.offset + b.head, len);
        }
        at = b.offset + b.len;
    }
    Walk::Done
}

impl Reader for Media {
    fn version(&self) -> u32 {
        3
    }

    fn reads(&self) -> Reads {
        Reads::Ranges { head: media::HEAD }
    }

    fn more(&self, name: &str, got: &Input) -> Vec<(u64, u64)> {
        if !media::has_boxes(name) {
            return Vec::new();
        }
        match walk(got) {
            Walk::Need(at, len) => vec![(at, len)],
            Walk::Moov(at, len) if got.get(at, len).is_none() => vec![(at, len)],
            _ => Vec::new(),
        }
    }

    fn extract(&self, name: &str, got: &Input, places: Option<&Places>) -> Option<Extracted> {
        let moov = match (media::has_boxes(name), walk(got)) {
            (true, Walk::Moov(at, len)) => got.get(at, len),
            _ => None,
        };
        media::extracted(name, got.size, got.bytes(), moov, places)
    }
}

/// PDF: read by each client's own library, not by this crate.
struct Pdf;

impl Reader for Pdf {
    // Records say whether text was read in scanned pages (OCR).
    fn version(&self) -> u32 {
        5
    }

    fn reads(&self) -> Reads {
        Reads::Nothing
    }

    fn extract(&self, _: &str, _: &Input, _: Option<&Places>) -> Option<Extracted> {
        None
    }
}

/// Formats this crate doesn't read: indexed by name.
struct Unread;

impl Reader for Unread {
    // Checked by their first bytes (`sniff`).
    fn version(&self) -> u32 {
        5
    }

    fn reads(&self) -> Reads {
        Reads::Nothing
    }

    fn extract(&self, _: &str, _: &Input, _: Option<&Places>) -> Option<Extracted> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_finds_bytes_in_its_parts() {
        let mut got = Input::of_size(100);
        got.add(0, vec![1, 2, 3, 4]);
        got.add(50, vec![9; 10]);
        assert_eq!(got.bytes(), &[1, 2, 3, 4]);
        assert_eq!(got.get(1, 2), Some(&[2, 3][..]));
        assert_eq!(got.get(3, 2), None);
        assert_eq!(got.get(55, 5), Some(&[9; 5][..]));
        assert_eq!(got.from(60), None);
        assert_eq!(got.read_len(), 14);
    }

    /// A box: its 32-bit size, its kind, and its body.
    fn mp4_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = ((body.len() + 8) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn media_asks_for_box_headers_then_the_moov_body() {
        let mut file = mp4_box(b"ftyp", b"isom0000");
        file.extend(mp4_box(b"mdat", &vec![0; 400_000]));
        let moov_at = file.len() as u64 + 8;
        file.extend(mp4_box(b"moov", b"mvhd-and-more"));
        let reader = Format::Video.reader();
        let Reads::Ranges { head } = reader.reads() else {
            panic!("media read ranges")
        };
        let mut got = Input::of_size(file.len() as u64);
        got.add(0, file[..head as usize].to_vec());
        let mut rounds = 0;
        loop {
            let want = reader.more("clip.mp4", &got);
            if want.is_empty() {
                break;
            }
            for (at, len) in want {
                got.add(at, file[at as usize..(at + len) as usize].to_vec());
            }
            rounds += 1;
            assert!(rounds < MAX_ROUNDS);
        }
        assert_eq!(got.get(moov_at, 13), Some(&b"mvhd-and-more"[..]));
        // The media data itself isn't read.
        assert!(got.read_len() < head + 100);
    }
}
