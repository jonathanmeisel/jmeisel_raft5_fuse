//! The pictures of a scanned PDF's pages, for OCR: a scanner or a phone
//! app puts each page in a PDF as one picture, with no text.
//!
//! - **Which picture:** the largest on each page, at least `MIN_SIDE`
//!   pixels on both sides (smaller ones are logos and stamps).
//! - **Formats:** JPEG (`DCTDecode`), and raw gray, RGB or black-and-white
//!   pixels, compressed or not (`FlateDecode`, `LZWDecode`). Fax-style
//!   scans (CCITT, JBIG2) and JPEG 2000 are left out.
//! - **At most `MAX_PAGES` pages** are read, so a long scan costs a bounded
//!   time.

use image::{DynamicImage, GrayImage, ImageFormat, RgbImage};
use lopdf::Document;
use lopdf::xobject::PdfImage;

/// The most pages of one PDF that are read.
pub const MAX_PAGES: usize = 30;
/// The fewest pixels on each side of a page's picture.
const MIN_SIDE: i64 = 300;

/// Each page's picture (up to `MAX_PAGES`), and how many pages the PDF
/// has. `None` for a PDF this can't read.
pub fn page_pictures(bytes: &[u8]) -> Option<(Vec<DynamicImage>, u32)> {
    std::panic::catch_unwind(|| {
        let doc = Document::load_mem(bytes).ok()?;
        let pages = doc.get_pages();
        let mut out = Vec::new();
        for id in pages.values().take(MAX_PAGES) {
            let Ok(images) = doc.get_page_images(*id) else {
                continue;
            };
            let best = images
                .iter()
                .filter(|i| i.width >= MIN_SIDE && i.height >= MIN_SIDE)
                .max_by_key(|i| i.width * i.height);
            if let Some(img) = best.and_then(|i| decode(&doc, i)) {
                out.push(img);
            }
        }
        Some((out, pages.len() as u32))
    })
    .ok()
    .flatten()
}

fn decode(doc: &Document, img: &PdfImage) -> Option<DynamicImage> {
    let filters = img.filters.clone().unwrap_or_default();
    if filters.iter().any(|f| f == "DCTDecode") {
        return match filters.as_slice() {
            [only] if only == "DCTDecode" => {
                image::load_from_memory_with_format(img.content, ImageFormat::Jpeg).ok()
            }
            _ => None,
        };
    }
    if !filters
        .iter()
        .all(|f| f == "FlateDecode" || f == "LZWDecode")
    {
        return None;
    }
    let raw = if filters.is_empty() {
        img.content.to_vec()
    } else {
        doc.get_object(img.id)
            .ok()?
            .as_stream()
            .ok()?
            .decompressed_content()
            .ok()?
    };
    let (w, h) = (
        u32::try_from(img.width).ok()?,
        u32::try_from(img.height).ok()?,
    );
    let n = (w as usize).checked_mul(h as usize)?;
    match (
        img.color_space.as_deref(),
        img.bits_per_component.unwrap_or(8),
    ) {
        (Some("DeviceGray"), 8) => {
            GrayImage::from_raw(w, h, raw.get(..n)?.to_vec()).map(DynamicImage::ImageLuma8)
        }
        (Some("DeviceRGB"), 8) => RgbImage::from_raw(w, h, raw.get(..n.checked_mul(3)?)?.to_vec())
            .map(DynamicImage::ImageRgb8),
        // Black and white: 1 is white, each row padded to a whole byte.
        (Some("DeviceGray") | None, 1) => {
            let row = (w as usize).div_ceil(8);
            if raw.len() < row * h as usize {
                return None;
            }
            let px = GrayImage::from_fn(w, h, |x, y| {
                let byte = raw[y as usize * row + x as usize / 8];
                let bit = (byte >> (7 - x % 8)) & 1;
                image::Luma([if bit == 1 { 255 } else { 0 }])
            });
            Some(DynamicImage::ImageLuma8(px))
        }
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use lopdf::{Object, Stream, dictionary};

    /// A PDF of one page per picture: each an image of `dict` and `data`.
    pub(crate) fn pdf_of(pictures: Vec<(lopdf::Dictionary, Vec<u8>)>) -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let mut kids = Vec::new();
        for (dict, data) in pictures {
            let mut d = dictionary! {"Type" => "XObject", "Subtype" => "Image"};
            d.extend(&dict);
            let img = doc.add_object(Stream::new(d, data));
            let content = doc.add_object(Stream::new(
                dictionary! {},
                b"q 595 0 0 842 0 0 cm /Im0 Do Q".to_vec(),
            ));
            let page = doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "Contents" => content,
                "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
                "Resources" => dictionary! {"XObject" => dictionary! {"Im0" => img}},
            });
            kids.push(Object::Reference(page));
        }
        let count = kids.len() as i64;
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {"Type" => "Pages", "Kids" => kids, "Count" => count}),
        );
        let catalog = doc.add_object(dictionary! {"Type" => "Catalog", "Pages" => pages_id});
        doc.trailer.set("Root", catalog);
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    fn image(w: i64, h: i64, space: &str, bits: i64) -> lopdf::Dictionary {
        dictionary! {
            "Width" => w,
            "Height" => h,
            "ColorSpace" => Object::Name(space.as_bytes().to_vec()),
            "BitsPerComponent" => bits,
        }
    }

    pub(crate) fn jpeg_of(img: &DynamicImage) -> Vec<u8> {
        let mut out = Vec::new();
        let enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 90);
        img.to_rgb8().write_with_encoder(enc).unwrap();
        out
    }

    #[test]
    fn each_pages_picture_is_decoded() {
        // A JPEG page.
        let gray = DynamicImage::ImageLuma8(GrayImage::from_fn(400, 500, |x, _| {
            image::Luma([(x % 256) as u8])
        }));
        let mut jpeg = image(400, 500, "DeviceRGB", 8);
        jpeg.set("Filter", "DCTDecode");
        // A compressed gray page.
        let mut flate = Stream::new(image(320, 300, "DeviceGray", 8), vec![200u8; 320 * 300]);
        flate.compress().unwrap();
        // A black-and-white page: black above, white below.
        let row = 400usize.div_ceil(8);
        let mut bits = vec![0u8; row * 150];
        bits.extend(vec![0xFF; row * 150]);
        // A fax-style page, and a page with only a small logo.
        let mut fax = image(1000, 1000, "DeviceGray", 1);
        fax.set("Filter", "CCITTFaxDecode");
        let pdf = pdf_of(vec![
            (jpeg, jpeg_of(&gray)),
            (flate.dict.clone(), flate.content.clone()),
            (image(400, 300, "DeviceGray", 1), bits),
            (fax, vec![0; 16]),
            (image(64, 64, "DeviceGray", 8), vec![0; 64 * 64]),
        ]);
        let (pictures, pages) = page_pictures(&pdf).unwrap();
        assert_eq!(pages, 5);
        let sizes: Vec<(u32, u32)> = pictures.iter().map(|p| (p.width(), p.height())).collect();
        assert_eq!(sizes, [(400, 500), (320, 300), (400, 300)]);
        assert_eq!(pictures[1].to_luma8().get_pixel(5, 5).0, [200]);
        let bw = pictures[2].to_luma8();
        assert_eq!(bw.get_pixel(10, 10).0, [0]);
        assert_eq!(bw.get_pixel(10, 200).0, [255]);
    }

    #[test]
    fn a_damaged_pdf_has_no_pictures() {
        assert!(page_pictures(b"%PDF-1.5 not really").is_none());
    }
}
