//! The text of a file, from its name and bytes, for the formats that pure
//! Rust can read the same way everywhere:
//!
//! - plain text and source code (by extension), including chat exports;
//! - HTML, without its tags, scripts and styles;
//! - Office Open XML (docx, pptx, xlsx) and OpenDocument (odt, odp, ods);
//! - GPS tracks and routes (GPX, TCX): their names, descriptions and
//!   activity, and with a places table, where they go;
//! - photos (JPEG, HEIC, PNG, WebP, TIFF, GIF, BMP): when, where and with what they
//!   were taken, from their EXIF data.
//!
//! PDF is not here: each client reads it with its own library (see
//! `Format::Pdf`). A file's format comes from its extension, or from its
//! first bytes where the extension says nothing or the wrong thing
//! (`sniff`).

pub mod formats;
mod markup;
pub mod media;
mod office;
pub mod photo;
pub mod raw;
pub mod reader;
pub mod sniff;
pub mod track;

pub use reader::{Input, Reader, Reads};

use crate::geo::Places;
use crate::record::{DocKind, Extra};

/// The formats that the indexer knows, by extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Plain,
    Html,
    Docx,
    Pptx,
    Xlsx,
    OpenDocument,
    Gpx,
    Tcx,
    /// JPEG, HEIC, PNG, WebP, TIFF, GIF or BMP: a photo, by its EXIF data.
    Photo,
    /// RAW photos built like TIFF files: their EXIF data and the preview
    /// inside them (`raw`).
    Raw,
    /// Read by the client's own PDF library, not by this crate.
    Pdf,
    /// Videos and recordings: their headers, read without the rest of
    /// the file (`media`).
    Video,
    Audio,
    Other,
}

impl Format {
    /// The format of file `name`, by its extension (`formats::FORMATS`).
    pub fn of(name: &str) -> Format {
        formats::row_of(&formats::extension(name)).map_or(Format::Other, |r| r.format)
    }
}

/// What a file's text is, and what sort of file it is.
#[derive(Debug, Clone, PartialEq)]
pub struct Extracted {
    pub kind: DocKind,
    pub text: String,
    /// What else the file says: when and where, for a track or a photo.
    pub extra: Extra,
    /// A photo's thumbnail (JPEG), which the client makes, not this crate:
    /// it needs an image decoder (see `THUMB_PX`).
    pub thumb: Option<Vec<u8>>,
}

/// The longest side of a photo's thumbnail, in pixels.
pub const THUMB_PX: u32 = 256;

/// The version of these readers, which records keep (`Extra::reader`).
/// It goes up when a reader finds more in a file than before, so that
/// files read by an older one are read again.
///
/// - 2: place names in tracks, and photos' dates, cameras and places.
/// - 3: the facts filters read (`Meta`): places by name and code, cameras,
///   picture sizes, pages, activities and lengths; and videos' and
///   recordings' headers (`media`).
/// - 4: the text in pictures that hold some, and in scanned PDFs (OCR, by
///   native indexers).
/// - 5: formats found from a file's first bytes (`sniff`), for files
///   whose names say nothing this reads; GIF, BMP and RAW photos; and
///   whether text was read in a picture (`Meta::picture_text`).
/// - 6: only text that reads as language gets a vector, and text read from
///   pictures that doesn't is kept for keywords only (the indexer's
///   language check, in raft5fs-client).
/// - 7: text read from pictures keeps only the lines the OCR model is sure
///   of, and is judged as language as a whole.
/// - 8: text read from a photo needs 20 words for a vector.
pub const READER: u32 = 8;

/// The reader version at which the reader of `format` last found more in
/// a file (`Reader::version`). A file whose record has an older one is
/// read again; one of another format is not, so that a change to one
/// reader doesn't download every file again.
pub fn reader_of(format: Format) -> u32 {
    format.reader().version()
}

/// `reader_of` file `name`'s format, or the version from which that
/// format reads `name`'s extension if later (`formats::Row::since`).
pub fn reader_of_name(name: &str) -> u32 {
    let since = formats::row_of(&formats::extension(name)).map_or(0, |r| r.since);
    reader_of(Format::of(name)).max(since)
}

/// The text of file `name`, or `None` if this crate does not read its
/// format (`Other` and `Pdf`) or the file is damaged.
pub fn extract(name: &str, bytes: &[u8]) -> Option<Extracted> {
    extract_with(name, bytes, None)
}

/// `extract`, with `places` to name where tracks and photos are.
pub fn extract_with(name: &str, bytes: &[u8], places: Option<&Places>) -> Option<Extracted> {
    Format::of(name)
        .reader()
        .extract(name, &Input::whole(bytes.to_vec()), places)
}

/// Bytes as text: UTF-8 (with a BOM or not) or UTF-16 with a BOM. Bytes
/// with NULs in them and no UTF-16 BOM are binary, not text.
pub(crate) fn plain(bytes: &[u8]) -> Option<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return Some(utf16(rest, u16::from_le_bytes));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return Some(utf16(rest, u16::from_be_bytes));
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if bytes.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(bytes).into_owned())
}

fn utf16(bytes: &[u8], read: fn([u8; 2]) -> u16) -> String {
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| read(*c)).collect();
    String::from_utf16_lossy(&units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_come_from_the_extension() {
        assert_eq!(Format::of("Notes.TXT"), Format::Plain);
        assert_eq!(Format::of("a.b/report.docx"), Format::Docx);
        assert_eq!(Format::of("ride.gpx"), Format::Gpx);
        assert_eq!(Format::of("scan.pdf"), Format::Pdf);
        assert_eq!(Format::of("photo.JPG"), Format::Photo);
        assert_eq!(Format::of("clip.MOV"), Format::Video);
        assert_eq!(Format::of("memo.m4a"), Format::Audio);
        assert_eq!(Format::of("Makefile"), Format::Other);
    }

    /// A record is written with `READER`, so no format may need a newer
    /// one: its files would be read again at every pass.
    #[test]
    fn no_format_needs_a_newer_reader_than_records_get() {
        for name in [
            "a.txt", "a.html", "a.docx", "a.pptx", "a.xlsx", "a.odt", "a.gpx", "a.tcx", "a.jpg",
            "a.pdf", "a.mp4", "a.mp3", "a.gif", "a",
        ] {
            assert!(reader_of_name(name) <= READER, "{name}");
        }
    }

    #[test]
    fn plain_text_in_its_encodings() {
        assert_eq!(plain(b"\xEF\xBB\xBFhi").unwrap(), "hi");
        assert_eq!(plain(&[0xFF, 0xFE, b'h', 0, b'i', 0]).unwrap(), "hi");
        assert_eq!(plain(&[0xFE, 0xFF, 0, b'h', 0, b'i']).unwrap(), "hi");
        assert!(plain(b"bin\0ary").is_none());
    }

    #[test]
    fn formats_this_crate_does_not_read_give_none() {
        assert!(extract("a.pdf", b"%PDF-1.7").is_none());
        assert!(extract("a.zip", b"PK\x03\x04").is_none());
        assert!(extract("a.docx", b"not a zip").is_none());
    }

    #[test]
    fn a_chat_export_is_plain_text() {
        let chat = "[12/06/2024, 09:15:02] Alice: Ride on Saturday?\n\
                    [12/06/2024, 09:16:40] Bob: Yes, the lake loop";
        let got = extract("WhatsApp Chat with Bob.txt", chat.as_bytes()).unwrap();
        assert_eq!(got.kind, DocKind::Text);
        assert!(got.text.contains("lake loop"));
    }
}
