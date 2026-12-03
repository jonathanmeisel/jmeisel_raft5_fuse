//! What a file is, from its first bytes: for a file whose name says
//! nothing (no extension, or one this doesn't know), or the wrong thing (a
//! JPEG named `.heic`).
//!
//! - **Only formats that can't run code are known:** pictures, video,
//!   sound and PDF. HTML, SVG, XML and text are never recognised here, so
//!   the web app can't be led to open a file as a page by its contents.
//! - **Signatures are checked strictly** (a BMP's header size, an MP4's
//!   brand), so text that starts with the same letters isn't taken for one.

use super::Format;

/// How many bytes `sniff` looks at.
pub const SNIFF_BYTES: usize = 64;

/// How a browser can show a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Display {
    Picture,
    Video,
    Audio,
    Pdf,
}

impl Display {
    /// The web app's name for it.
    pub fn name(self) -> &'static str {
        match self {
            Display::Picture => "image",
            Display::Video => "video",
            Display::Audio => "audio",
            Display::Pdf => "pdf",
        }
    }
}

/// What a file's first bytes say it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sniffed {
    /// The format that reads it (`Format::Other` for one nothing reads).
    pub format: Format,
    /// Its media type, for a browser.
    pub mime: &'static str,
    pub display: Display,
}

const fn picture(format: Format, mime: &'static str) -> Sniffed {
    Sniffed {
        format,
        mime,
        display: Display::Picture,
    }
}

const fn video(mime: &'static str) -> Sniffed {
    Sniffed {
        format: Format::Video,
        mime,
        display: Display::Video,
    }
}

const fn audio(mime: &'static str) -> Sniffed {
    Sniffed {
        format: Format::Audio,
        mime,
        display: Display::Audio,
    }
}

/// The ISO media brands (an MP4 `ftyp` box's) of HEIF pictures.
const HEIF: &[&[u8; 4]] = &[
    b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1",
];
/// Brands of MP4 video.
const MP4: &[&[u8; 4]] = &[
    b"isom", b"iso2", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"avc1", b"dash", b"M4V ",
    b"M4VP", b"3gp4", b"3gp5", b"3gp6", b"3g2a", b"MSNV", b"f4v ",
];

/// What `head` (a file's first bytes, at least `SNIFF_BYTES` of them if
/// the file has that many) says the file is, if it is one of the formats
/// this knows.
pub fn sniff(head: &[u8]) -> Option<Sniffed> {
    let h = |range: std::ops::Range<usize>| head.get(range).unwrap_or(&[]);
    let u32le = |at: usize| h(at..at + 4).try_into().ok().map(u32::from_le_bytes);
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(picture(Format::Photo, "image/jpeg"));
    }
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(picture(Format::Photo, "image/png"));
    }
    if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        return Some(picture(Format::Photo, "image/gif"));
    }
    // A BMP: "BM", then a header of one of the sizes the format has.
    if head.starts_with(b"BM")
        && u32le(14).is_some_and(|n| [12, 40, 52, 56, 64, 108, 124].contains(&n))
    {
        return Some(picture(Format::Photo, "image/bmp"));
    }
    if head.starts_with(b"II*\0") || head.starts_with(b"MM\0*") {
        return Some(picture(Format::Photo, "image/tiff"));
    }
    if head.starts_with(b"RIFF") {
        return match h(8..12) {
            b"WEBP" => Some(picture(Format::Photo, "image/webp")),
            b"WAVE" => Some(audio("audio/wav")),
            _ => None,
        };
    }
    if h(4..8) == b"ftyp" {
        return ftyp(head);
    }
    if head.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        let webm = head.windows(4).any(|w| w == b"webm");
        return Some(video(if webm {
            "video/webm"
        } else {
            "video/x-matroska"
        }));
    }
    if head.starts_with(b"%PDF-") {
        return Some(Sniffed {
            format: Format::Pdf,
            mime: "application/pdf",
            display: Display::Pdf,
        });
    }
    if head.starts_with(b"ID3") {
        return Some(audio("audio/mpeg"));
    }
    if head.starts_with(b"fLaC") {
        return Some(audio("audio/flac"));
    }
    if head.starts_with(b"OggS") {
        return Some(audio("audio/ogg"));
    }
    // An MPEG audio frame (MP3) or an ADTS one (AAC), with no tag before.
    match h(0..2) {
        [0xFF, 0xFB | 0xFA | 0xF3 | 0xF2] => Some(audio("audio/mpeg")),
        [0xFF, 0xF1 | 0xF9] => Some(audio("audio/aac")),
        _ => None,
    }
}

/// An ISO media file, by the brands its `ftyp` box names.
fn ftyp(head: &[u8]) -> Option<Sniffed> {
    let size = head
        .get(0..4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes)? as usize;
    let end = size.clamp(16, head.len().max(16)).min(head.len());
    let major = head.get(8..12)?;
    // The major brand, then the compatible ones (after the minor version).
    let brands: Vec<&[u8]> = std::iter::once(major)
        .chain(
            head.get(16..end)
                .unwrap_or(&[])
                .as_chunks::<4>()
                .0
                .iter()
                .map(|b| &b[..]),
        )
        .collect();
    let has = |list: &[&[u8; 4]]| brands.iter().any(|b| list.iter().any(|l| &l[..] == *b));
    if brands.iter().any(|b| *b == b"avif" || *b == b"avis") {
        return Some(picture(Format::Other, "image/avif"));
    }
    if has(HEIF) {
        return Some(picture(Format::Photo, "image/heic"));
    }
    match major {
        b"qt  " => Some(video("video/quicktime")),
        b"M4A " | b"M4B " => Some(audio("audio/mp4")),
        // Canon's CR3 RAW: not shown or read.
        b"crx " => None,
        _ if has(MP4) => Some(video("video/mp4")),
        _ => None,
    }
}

/// Whether formats `a` and `b` are both video or sound: a file named as
/// one and holding the other keeps its name's, since MP4 brands don't
/// tell a recording from a video.
fn both_media(a: Format, b: Format) -> bool {
    let media = |f| matches!(f, Format::Video | Format::Audio);
    media(a) && media(b)
}

/// The format that reads file `name`, whose first bytes are `head`.
///
/// - Its contents decide when its name says nothing this reads, or says a
///   binary format (picture, video, sound, PDF) that its bytes contradict.
/// - A text format by name (plain text, HTML, office, GPS tracks) stays
///   that: its contents may well start like anything.
pub fn detect(name: &str, head: &[u8]) -> Format {
    let by_name = Format::of(name);
    let binary = matches!(
        by_name,
        Format::Other | Format::Photo | Format::Video | Format::Audio | Format::Pdf
    );
    match sniff(head) {
        Some(s)
            if binary
                && s.format != Format::Other
                && s.format != by_name
                && !both_media(s.format, by_name) =>
        {
            s.format
        }
        _ => by_name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ftyp_box(major: &[u8; 4], compatible: &[&[u8; 4]]) -> Vec<u8> {
        let mut body = major.to_vec();
        body.extend_from_slice(&[0, 0, 0, 0]);
        for c in compatible {
            body.extend_from_slice(*c);
        }
        let mut out = ((body.len() + 8) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(b"ftyp");
        out.extend(body);
        out
    }

    fn mime(head: &[u8]) -> Option<&'static str> {
        sniff(head).map(|s| s.mime)
    }

    #[test]
    fn pictures_video_sound_and_pdf_are_known() {
        assert_eq!(mime(b"\xFF\xD8\xFF\xE0\0\x10JFIF"), Some("image/jpeg"));
        assert_eq!(mime(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"), Some("image/png"));
        assert_eq!(mime(b"GIF89a\x01\0\x01\0"), Some("image/gif"));
        let mut bmp = b"BM".to_vec();
        bmp.extend_from_slice(&[0; 12]);
        bmp.extend_from_slice(&40u32.to_le_bytes());
        assert_eq!(mime(&bmp), Some("image/bmp"));
        assert_eq!(mime(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(mime(b"II*\0\x08\0\0\0"), Some("image/tiff"));
        assert_eq!(
            mime(&ftyp_box(b"heic", &[b"mif1", b"heic"])),
            Some("image/heic")
        );
        assert_eq!(
            mime(&ftyp_box(b"mif1", &[b"avif", b"mif1"])),
            Some("image/avif")
        );
        assert_eq!(
            mime(&ftyp_box(b"isom", &[b"isom", b"mp41"])),
            Some("video/mp4")
        );
        assert_eq!(
            mime(&ftyp_box(b"qt  ", &[b"qt  "])),
            Some("video/quicktime")
        );
        assert_eq!(
            mime(&ftyp_box(b"M4A ", &[b"M4A ", b"isom"])),
            Some("audio/mp4")
        );
        assert_eq!(
            mime(b"\x1A\x45\xDF\xA3\x9f\x42\x82\x84webm"),
            Some("video/webm")
        );
        assert_eq!(mime(b"%PDF-1.7\n"), Some("application/pdf"));
        assert_eq!(mime(b"ID3\x04\0"), Some("audio/mpeg"));
        assert_eq!(mime(b"fLaC\0\0\0\x22"), Some("audio/flac"));
        assert_eq!(mime(b"OggS\0\x02"), Some("audio/ogg"));
        assert_eq!(mime(b"RIFF\0\0\0\0WAVEfmt "), Some("audio/wav"));
        assert_eq!(mime(&[0xFF, 0xFB, 0x90, 0x64]), Some("audio/mpeg"));
    }

    /// Nothing that a browser could run as a page is ever recognised, and
    /// text that starts like a signature isn't taken for one.
    #[test]
    fn pages_and_text_are_never_recognised() {
        for head in [
            &b"<!DOCTYPE html><html><script>alert(1)</script>"[..],
            b"<html><body>",
            b"<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\">",
            b"<svg onload=alert(1)>",
            b"\xEF\xBB\xBF<html>",
            b"BM is a bowel movement, the doctor said",
            b"RIFF raff",
            b"plain text",
            b"",
            &ftyp_box(b"crx ", &[b"crx "]),
        ] {
            assert_eq!(sniff(head), None, "{:?}", String::from_utf8_lossy(head));
        }
    }

    #[test]
    fn contents_decide_only_where_the_name_is_silent_or_wrong() {
        let jpeg = b"\xFF\xD8\xFF\xE1\0\x10Exif";
        assert_eq!(detect("photo.dat", jpeg), Format::Photo);
        assert_eq!(detect("IMG_0001", jpeg), Format::Photo);
        assert_eq!(detect("IMG_0001.heic", jpeg), Format::Photo);
        assert_eq!(detect("scan.jpg", b"%PDF-1.4"), Format::Pdf);
        // Text by name stays text.
        assert_eq!(detect("notes.txt", jpeg), Format::Plain);
        assert_eq!(detect("page.html", b"%PDF-1.4"), Format::Html);
        // An MP4 brand doesn't tell a recording from a video.
        let mp4 = ftyp_box(b"isom", &[b"isom"]);
        assert_eq!(detect("memo.m4a", &mp4), Format::Audio);
        assert_eq!(detect("clip", &mp4), Format::Video);
        // Nothing known: the name decides.
        assert_eq!(detect("archive.zip", b"PK\x03\x04"), Format::Other);
        assert_eq!(detect("README", b"hello"), Format::Other);
    }
}
