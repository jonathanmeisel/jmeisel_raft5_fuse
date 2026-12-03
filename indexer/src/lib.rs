//! Search indexing for native clients: `Native` reads everything that
//! raft5fs-search reads, and PDF too; `embed` runs the embedding model;
//! `ocr` reads the text in pictures that hold some (`texty`) and in
//! scanned PDFs (`scan`).
//!
//! PDF parsing is slow and can panic on damaged files, so it runs on a
//! blocking thread, and a panic there only means "no text".

pub mod clip;
pub mod embed;
pub mod manifest;
pub mod ocr;
pub mod scan;
pub mod texty;

use std::sync::Arc;

use raft5fs_client::indexer::{Extract, Tools};
use raft5fs_search::extract::{Extracted, Format, Input, Reads};
use raft5fs_search::geo::Places;
use raft5fs_search::record::DocKind;

/// The most bytes of a PDF that are read.
const PDF_MAX: u64 = 64 << 20;

/// The places table, built into native clients (5 MB; the web app fetches
/// it apart, only when it indexes).
static PLACES_BIN: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../search/data/places.bin"
));

/// The places table, read the first time a track or photo needs it.
pub fn places() -> &'static Places {
    static PLACES: std::sync::OnceLock<Places> = std::sync::OnceLock::new();
    PLACES.get_or_init(|| Places::decode(PLACES_BIN).expect("the built-in places table reads"))
}

/// The text reader for mounts, WebDAV servers and the CLI.
pub struct Native;

impl Extract for Native {
    fn reads(&self, format: Format) -> Reads {
        match format {
            Format::Pdf => Reads::Whole(PDF_MAX),
            format => format.reader().reads(),
        }
    }

    fn extract<'a>(
        &'a self,
        name: &'a str,
        format: Format,
        got: Input,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<Extracted>> + Send + 'a>> {
        Box::pin(async move {
            if format == Format::Pdf {
                let bytes = got.into_bytes();
                let (text, pages) = tokio::task::spawn_blocking(move || pdf_pages(&bytes))
                    .await
                    .ok()
                    .flatten()?;
                return Some(Extracted {
                    kind: DocKind::Text,
                    text,
                    extra: raft5fs_search::record::Extra {
                        reader: raft5fs_search::extract::READER,
                        meta: raft5fs_search::record::Meta {
                            pages,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    thumb: None,
                });
            }
            let name = name.to_string();
            // Decoding a picture takes a while: not on the runtime.
            tokio::task::spawn_blocking(move || {
                let reader = format.reader();
                let mut got_ex = reader.extract(&name, &got, Some(places()))?;
                if let Some(picture) = reader.picture(&got) {
                    // The picture's own orientation: a RAW file's preview
                    // carries the file's (`raw`).
                    let turned = raft5fs_search::extract::photo::photo_info(&picture).orientation;
                    let (thumb, size) = thumbnail_and_size(&picture, turned);
                    got_ex.thumb = thumb;
                    // A picture without EXIF sizes: the decoded size.
                    let meta = &mut got_ex.extra.meta;
                    if meta.width == 0
                        && let Some((w, h)) = size
                    {
                        (meta.width, meta.height) = (w, h);
                    }
                }
                Some(got_ex)
            })
            .await
            .ok()
            .flatten()
        })
    }
}

/// What mounts, WebDAV servers and the CLI index with: `Native`, the text
/// model, CLIP for photos, and OCR for the pictures that hold text (all
/// downloaded on first use). Without OCR if `RAFT5FS_OCR=off`.
pub fn native_tools() -> Tools {
    let clip = Arc::new(clip::Clip::cached());
    Tools {
        extract: Arc::new(Native),
        embed: Some(Arc::new(embed::Embedder::cached())),
        image: Some(Arc::new(clip::ImageEmbedder(Arc::clone(&clip)))),
        ocr: ocr::wanted()
            .then(|| Arc::new(ocr::Reader::new(clip)) as Arc<dyn raft5fs_client::indexer::Ocr>),
    }
}

/// A photo's thumbnail: at most `THUMB_PX` on its longest side, turned
/// upright by its EXIF `orientation`, as a JPEG. `None` for a format this
/// can't decode (HEIC) or a damaged file.
pub fn thumbnail(bytes: &[u8], orientation: u16) -> Option<Vec<u8>> {
    thumbnail_and_size(bytes, orientation).0
}

/// `thumbnail`, and the picture's size in pixels, upright.
pub fn thumbnail_and_size(bytes: &[u8], orientation: u16) -> (Option<Vec<u8>>, Option<(u32, u32)>) {
    let Some(decoded) = std::panic::catch_unwind(|| image::load_from_memory(bytes))
        .ok()
        .and_then(Result::ok)
    else {
        return (None, None);
    };
    let (w, h) = (decoded.width(), decoded.height());
    let size = if (5..=8).contains(&orientation) {
        (h, w)
    } else {
        (w, h)
    };
    (shrink(&decoded, orientation), Some(size))
}

fn shrink(decoded: &image::DynamicImage, orientation: u16) -> Option<Vec<u8>> {
    use image::imageops::FilterType;
    let px = raft5fs_search::extract::THUMB_PX;
    let small = decoded.resize(px, px, FilterType::Triangle);
    let upright = match orientation {
        2 => small.fliph(),
        3 => small.rotate180(),
        4 => small.flipv(),
        5 => small.rotate90().fliph(),
        6 => small.rotate90(),
        7 => small.rotate270().fliph(),
        8 => small.rotate270(),
        _ => small,
    };
    let mut out = Vec::new();
    let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 75);
    upright.to_rgb8().write_with_encoder(encoder).ok()?;
    Some(out)
}

/// The text of a PDF, or `None` if it has none or can't be read.
pub fn pdf_text(bytes: &[u8]) -> Option<String> {
    pdf_pages(bytes).map(|(text, _)| text)
}

/// The text of a PDF and its number of pages, or `None` if it has no text
/// or can't be read.
pub fn pdf_pages(bytes: &[u8]) -> Option<(String, u32)> {
    let pages = std::panic::catch_unwind(|| pdf_extract::extract_text_from_mem_by_pages(bytes))
        .ok()?
        .ok()?;
    let text = pages.concat();
    (!text.trim().is_empty()).then_some((text, pages.len() as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A one-page PDF that says `text`, with a correct cross-reference
    /// table.
    fn pdf(text: &str) -> Vec<u8> {
        let stream = format!("BT /F1 24 Tf 72 720 Td ({text}) Tj ET");
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
             /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"
                .to_string(),
            format!(
                "<< /Length {} >>\nstream\n{stream}\nendstream",
                stream.len()
            ),
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
        ];
        let mut out = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        for (i, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
        }
        let xref = out.len();
        out.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
        );
        for o in offsets {
            out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    #[test]
    fn a_pdf_gives_its_text() {
        let text = pdf_text(&pdf("Quarterly tax receipts")).expect("text");
        assert!(text.contains("Quarterly tax receipts"), "{text:?}");
        assert_eq!(pdf_pages(&pdf("one page")).map(|p| p.1), Some(1));
    }

    #[test]
    fn a_damaged_pdf_gives_none() {
        assert!(pdf_text(b"%PDF-1.4 nothing here").is_none());
        let mut cut = pdf("words");
        cut.truncate(cut.len() / 2);
        assert!(pdf_text(&cut).is_none());
    }

    /// The search crate's fixture, 320 by 240.
    const LAKE: &[u8] = include_bytes!("../../search/src/extract/testdata/lake.jpg");

    #[test]
    fn a_thumbnail_is_small_and_upright() {
        let thumb = thumbnail(LAKE, 1).unwrap();
        let img = image::load_from_memory(&thumb).unwrap();
        assert_eq!((img.width(), img.height()), (256, 192));
        assert!(thumb.len() < 20_000, "{}", thumb.len());
        // Orientation 6: the camera was turned, so the picture is too.
        let img = image::load_from_memory(&thumbnail(LAKE, 6).unwrap()).unwrap();
        assert_eq!((img.width(), img.height()), (192, 256));
        assert!(thumbnail(b"not a picture", 1).is_none());
        assert_eq!(thumbnail_and_size(LAKE, 1).1, Some((320, 240)));
        assert_eq!(thumbnail_and_size(LAKE, 6).1, Some((240, 320)));
    }

    /// GIF and BMP are photos: decoded for a thumbnail and their size.
    #[test]
    fn gif_and_bmp_pictures_get_thumbnails() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let lake = image::load_from_memory(LAKE).unwrap();
        for (name, format) in [
            ("lake.gif", image::ImageFormat::Gif),
            ("lake.bmp", image::ImageFormat::Bmp),
        ] {
            let mut bytes = std::io::Cursor::new(Vec::new());
            lake.write_to(&mut bytes, format).unwrap();
            let got = rt
                .block_on(Native.extract(name, Format::of(name), Input::whole(bytes.into_inner())))
                .unwrap();
            assert_eq!(got.kind, DocKind::Photo, "{name}");
            assert!(got.thumb.is_some(), "{name}");
            assert_eq!(
                (got.extra.meta.width, got.extra.meta.height),
                (320, 240),
                "{name}"
            );
        }
    }

    /// A RAW photo's thumbnail comes from the preview inside it, turned as
    /// the RAW file says.
    #[test]
    fn a_raw_photos_thumbnail_comes_from_its_preview() {
        // A little-endian TIFF: IFD0 with an orientation and a JPEG preview.
        let mut file = b"II*\0\x08\0\0\0".to_vec();
        let preview = 100u32;
        let entries: [(u16, u16, u32); 3] =
            [(274, 3, 6), (513, 4, preview), (514, 4, LAKE.len() as u32)];
        file.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (tag, kind, value) in entries {
            file.extend_from_slice(&tag.to_le_bytes());
            file.extend_from_slice(&kind.to_le_bytes());
            file.extend_from_slice(&1u32.to_le_bytes());
            file.extend_from_slice(&value.to_le_bytes());
        }
        file.extend_from_slice(&[0; 4]);
        file.resize(preview as usize, 0);
        file.extend_from_slice(LAKE);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let got = rt
            .block_on(Native.extract("DSC0001.ARW", Format::Raw, Input::whole(file)))
            .unwrap();
        assert_eq!(got.kind, DocKind::Photo);
        assert!(got.text.contains("RAW ARW"), "{}", got.text);
        let thumb = image::load_from_memory(&got.thumb.unwrap()).unwrap();
        assert_eq!((thumb.width(), thumb.height()), (192, 256));
    }

    #[test]
    fn other_formats_go_to_their_readers() {
        use raft5fs_client::indexer::BuiltIn;
        assert_eq!(Native.reads(Format::Pdf), Reads::Whole(PDF_MAX));
        for format in [Format::Video, Format::Photo, Format::Plain] {
            assert_eq!(Native.reads(format), BuiltIn.reads(format));
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let got = rt
            .block_on(Native.extract(
                "a.txt",
                Format::Plain,
                Input::whole(b"plain words".to_vec()),
            ))
            .unwrap();
        assert_eq!(got.text, "plain words");
        let got = rt
            .block_on(Native.extract("a.pdf", Format::Pdf, Input::whole(pdf("from a pdf"))))
            .unwrap();
        assert!(got.text.contains("from a pdf"));
    }
}
