//! The text in pictures (OCR), with `ocrs`: a model that finds the words
//! and one that reads each line. Native clients only.
//!
//! - **Which pictures:** only those whose image vector looks like it holds
//!   text (`texty`), so most photos are never read; and the page pictures
//!   of PDFs with next to no text: scans (`scan`).
//! - **The picture** is turned upright and shrunk to at most `MAX_SIDE`
//!   pixels on its long side first: that keeps the time per picture near
//!   half a second, and loses little.
//! - **Letters:** `ocrs` reads Latin letters without accents, so "estación"
//!   comes back as "estacion".
//! - **Lines it isn't sure of** are left out (`MIN_LINE_CONFIDENCE`): what
//!   the model makes of textures, patterns and print too small to read is
//!   letters it guesses, and their vector matches every search. To know how
//!   sure it is, the lines are read here (`lines`), as `ocrs` reads them,
//!   which doesn't tell.
//! - **Files** download on first use into `cache_dir()`, each checked
//!   against its SHA-256, as `search/data/models.json` pins them (`ocr`).
//! - **Switched off** on a device with `RAFT5FS_OCR=off` (a slow machine);
//!   another device reads the text then.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use image::DynamicImage;
use image::imageops::FilterType;
use ocrs::{ImageSource, OcrEngine, OcrEngineParams};
use raft5fs_client::indexer::Ocr;
pub use raft5fs_client::indexer::{PHOTO_TEXT_MIN_WORDS, PICTURE_TEXT};
use rten_tensor::NdTensor;
use rten_tensor::prelude::*;

use crate::clip::Clip;
use crate::texty::Texty;

/// The longest side of a picture as it is read, in pixels.
pub const MAX_SIDE: u32 = 2000;
/// The most characters kept from one picture.
pub const MAX_CHARS: usize = 20_000;
/// The lowest mean probability of a line's letters for the line to be
/// kept. From raft5fs-eval's `language_check`: real lines in screenshots
/// have a median of 0.95, and 84% are kept; lines read in pictures without
/// text have a median of 0.50, and 1.5% are kept.
pub const MIN_LINE_CONFIDENCE: f32 = 0.8;

/// The letters of `ocrs`'s recognition model: class `i + 1` is letter `i`,
/// class 0 is "no letter". As in `ocrs`, which doesn't export it.
const ALPHABET: &str = " 0123456789!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~EABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// What `ocrs` pads line pictures with (black).
const PAD: f32 = -0.5;
/// Lines are read in batches of about the same width (rounded up to this
/// many pixels), at most `BATCH_LINES` at once, as `ocrs` does.
const BATCH_WIDTH: usize = 50;
const BATCH_LINES: usize = 20;

/// Where the OCR models are kept: beside `embed`'s.
pub fn cache_dir() -> PathBuf {
    crate::embed::models_dir().join(&crate::manifest::model("ocr").name)
}

/// Whether this device reads text in pictures: not with `RAFT5FS_OCR=off`.
pub fn wanted() -> bool {
    !matches!(
        std::env::var("RAFT5FS_OCR").as_deref(),
        Ok("off" | "0" | "no" | "false")
    )
}

/// `ocrs`, to find the lines, and the recognition model, to read them.
pub struct Engine {
    ocrs: OcrEngine,
    recognizer: rten::Model,
}

/// The OCR engine, its models downloaded first if need be.
pub fn engine() -> Result<Engine, String> {
    let manifest = crate::manifest::model("ocr");
    let dir = cache_dir();
    manifest.fetch(&dir)?;
    let model = |role: &str| {
        let path = dir.join(&manifest.file(role).local);
        rten::Model::load_file(&path).map_err(|e| format!("cannot load {}: {e}", path.display()))
    };
    // `ocrs` needs its own copy of the recognition model to prepare the
    // lines' pictures (about 10 MB).
    let ocrs = OcrEngine::new(OcrEngineParams {
        detection_model: Some(model("detection")?),
        recognition_model: Some(model("recognition")?),
        ..Default::default()
    })
    .map_err(|e| format!("cannot start OCR: {e}"))?;
    Ok(Engine {
        ocrs,
        recognizer: model("recognition")?,
    })
}

/// `ocrs` as the indexer's `Ocr`, with mCLIP to pick the pictures.
pub struct Reader {
    clip: Arc<Clip>,
    texty: OnceLock<Result<Texty, String>>,
    engine: OnceLock<Result<Arc<Engine>, String>>,
}

impl Reader {
    pub fn new(clip: Arc<Clip>) -> Self {
        Self {
            clip,
            texty: OnceLock::new(),
            engine: OnceLock::new(),
        }
    }

    fn engine(&self) -> Result<Arc<Engine>, String> {
        self.engine.get_or_init(|| engine().map(Arc::new)).clone()
    }

    /// The text in `bytes`, on this thread: `Ok(None)` for a picture that
    /// can't be decoded or has no text.
    pub fn text_now(&self, bytes: &[u8]) -> Result<Option<String>, String> {
        let engine = self.engine()?;
        let orientation = raft5fs_search::extract::photo::photo_info(bytes).orientation;
        let Some(img) = std::panic::catch_unwind(|| image::load_from_memory(bytes))
            .ok()
            .and_then(Result::ok)
        else {
            return Ok(None);
        };
        Ok(read(&engine, upright(shrink(img), orientation)))
    }
}

impl Ocr for Reader {
    fn looks_like_text(&self, image: &[f32]) -> bool {
        match self.texty.get_or_init(|| Texty::new(&self.clip)) {
            Ok(t) => t.looks_like_text(image),
            Err(_) => false,
        }
    }

    fn scanned<'a>(
        &'a self,
        pdf: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Option<(String, u32)>, String>> + Send + 'a>>
    {
        Box::pin(async move {
            let engine = self.engine()?;
            tokio::task::spawn_blocking(move || Ok(read_scan(&engine, &pdf)))
                .await
                .map_err(|e| format!("OCR stopped: {e}"))?
        })
    }

    fn text<'a>(
        &'a self,
        bytes: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Option<String>, String>> + Send + 'a>> {
        Box::pin(async move {
            // Load first, on the runtime's terms: a download may take a while.
            let engine = self.engine()?;
            tokio::task::spawn_blocking(move || {
                let orientation = raft5fs_search::extract::photo::photo_info(&bytes).orientation;
                let Some(img) = std::panic::catch_unwind(|| image::load_from_memory(&bytes))
                    .ok()
                    .and_then(Result::ok)
                else {
                    return Ok(None);
                };
                Ok(read(&engine, upright(shrink(img), orientation)))
            })
            .await
            .map_err(|e| format!("OCR stopped: {e}"))?
        })
    }
}

/// The text in scanned PDF `pdf`'s page pictures, a page a paragraph, and
/// how many pages it has. `None` if it has no pictures this reads, or no
/// text in them.
pub fn read_scan(engine: &Engine, pdf: &[u8]) -> Option<(String, u32)> {
    let (pictures, pages) = crate::scan::page_pictures(pdf)?;
    let mut text = String::new();
    for img in pictures {
        if let Some(t) = read(engine, shrink(img)) {
            if !text.is_empty() {
                text.push_str("\n\n");
            }
            text.push_str(&t);
        }
        if text.chars().count() >= MAX_CHARS {
            break;
        }
    }
    (!text.is_empty()).then_some((text, pages))
}

/// Shrunk to at most `MAX_SIDE` pixels on its long side.
pub fn shrink(img: DynamicImage) -> DynamicImage {
    if img.width().max(img.height()) <= MAX_SIDE {
        img
    } else {
        img.resize(MAX_SIDE, MAX_SIDE, FilterType::Triangle)
    }
}

/// Turned as its EXIF `orientation` says.
pub fn upright(img: DynamicImage, orientation: u16) -> DynamicImage {
    match orientation {
        2 => img.fliph(),
        3 => img.rotate180(),
        4 => img.flipv(),
        5 => img.rotate90().fliph(),
        6 => img.rotate90(),
        7 => img.rotate270().fliph(),
        8 => img.rotate270(),
        _ => img,
    }
}

/// A line of text read in a picture.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub text: String,
    /// The mean probability of its letters.
    pub confidence: f32,
}

/// The text `engine` reads in `img`: its lines that it is sure of
/// (`MIN_LINE_CONFIDENCE`), one a line, without the one-letter ones
/// (mostly noise). `None` for none.
pub fn read(engine: &Engine, img: DynamicImage) -> Option<String> {
    let text: Vec<String> = lines(engine, img)
        .into_iter()
        .filter(|l| l.confidence >= MIN_LINE_CONFIDENCE && l.text.trim().chars().count() > 1)
        .map(|l| l.text)
        .collect();
    let mut text = text.join("\n").trim().to_string();
    if text.is_empty() {
        return None;
    }
    if let Some((cut, _)) = text.char_indices().nth(MAX_CHARS) {
        text.truncate(cut);
    }
    Some(text)
}

/// Every line `engine` reads in `img`, in reading order, as `ocrs` reads
/// it, with how sure the model is of it. A panic in the engine is no
/// lines.
///
/// - `ocrs` finds the lines and prepares each one's picture.
/// - Lines of about the same width are read together, padded to one width.
/// - For each step along the line, the model gives the probability of
///   each letter. The most likely one is taken; "no letter" and a repeat
///   of the step before are skipped. Steps in the padding are skipped.
pub fn lines(engine: &Engine, img: DynamicImage) -> Vec<Line> {
    let rgb = img.to_rgb8();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let ocrs = &engine.ocrs;
        let src = ImageSource::from_bytes(rgb.as_raw(), rgb.dimensions()).ok()?;
        let input = ocrs.prepare_input(src).ok()?;
        let words = ocrs.detect_words(&input).ok()?;
        let found = ocrs.find_text_lines(&input, &words);
        let pictures = found
            .iter()
            .map(|l| ocrs.prepare_recognition_input(&input, l))
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        let mut widths: std::collections::BTreeMap<usize, Vec<usize>> = Default::default();
        for (i, p) in pictures.iter().enumerate() {
            widths
                .entry(p.size(1).next_multiple_of(BATCH_WIDTH))
                .or_default()
                .push(i);
        }
        let batches: Vec<(usize, &[usize])> = widths
            .iter()
            .flat_map(|(&w, all)| all.chunks(BATCH_LINES).map(move |b| (w, b)))
            .collect();
        // In parallel, as `ocrs` does: most of the time goes here.
        let done: Vec<Vec<(usize, Option<Line>)>> = rten::thread_pool().run(|| {
            use rayon::prelude::*;
            batches
                .into_par_iter()
                .map(|(width, batch)| read_batch(&engine.recognizer, &pictures, width, batch))
                .collect::<Option<_>>()
        })?;
        let mut read: Vec<Option<Line>> = vec![None; pictures.len()];
        for (i, line) in done.into_iter().flatten() {
            read[i] = line;
        }
        Some(read.into_iter().flatten().collect())
    }))
    .ok()
    .flatten()
    .unwrap_or_default()
}

/// Lines `batch` of `pictures`, read together at `width` pixels: each
/// one's index and what it reads. `None` if the model fails.
fn read_batch(
    recognizer: &rten::Model,
    pictures: &[NdTensor<f32, 2>],
    width: usize,
    batch: &[usize],
) -> Option<Vec<(usize, Option<Line>)>> {
    let height = pictures[batch[0]].size(0);
    let mut x = NdTensor::full([batch.len(), 1, height, width], PAD);
    for (b, &i) in batch.iter().enumerate() {
        let p = &pictures[i];
        for r in 0..height {
            for c in 0..p.size(1) {
                x[[b, 0, r, c]] = p[[r, c]];
            }
        }
    }
    let y = recognizer.run_one(x.into_dyn().view().into(), None).ok()?;
    // [steps, lines, classes] of log probabilities.
    let y: NdTensor<f32, 3> = y.try_into().ok()?;
    let step = (width as f32 / y.size(0).max(1) as f32).round().max(1.0) as usize;
    Some(
        batch
            .iter()
            .enumerate()
            .map(|(b, &i)| {
                // Steps past the line's own width read the padding.
                let steps = y.size(0).min(pictures[i].size(1).div_ceil(step));
                (i, decode(steps, y.size(2), |s, c| y[[s, b, c]]))
            })
            .collect(),
    )
}

/// The line in `steps` steps of `classes` log probabilities (`logp(step,
/// class)`), and the mean probability of its letters. `None` if it has
/// none.
fn decode(steps: usize, classes: usize, logp: impl Fn(usize, usize) -> f32) -> Option<Line> {
    let letters: Vec<char> = ALPHABET.chars().collect();
    let (mut text, mut sum, mut n, mut before) = (String::new(), 0f32, 0usize, 0usize);
    for s in 0..steps {
        let (mut best, mut p) = (0, f32::NEG_INFINITY);
        for c in 0..classes {
            if logp(s, c) > p {
                (best, p) = (c, logp(s, c));
            }
        }
        if best != 0 && best != before {
            text.push(letters.get(best - 1).copied().unwrap_or('?'));
            sum += p.exp();
            n += 1;
        }
        before = best;
    }
    (n > 0).then(|| Line {
        text,
        confidence: sum / n as f32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With the real models (downloaded first, about 160 MB with mCLIP):
    /// the browser tests' receipt is picked and read; a photo is not
    /// picked.
    #[test]
    #[ignore = "needs the OCR models and mCLIP"]
    fn the_receipt_fixture_is_picked_and_read() {
        let clip = Arc::new(Clip::cached());
        crate::manifest::model("clip")
            .fetch(&crate::clip::cache_dir())
            .unwrap();
        let reader = Reader::new(Arc::clone(&clip));
        let receipt = include_bytes!("../../webapp/tests/fixtures/receipt.png");
        let v = clip.image_now(receipt, 1).unwrap().unwrap();
        assert!(reader.looks_like_text(&v));
        let text = reader.text_now(receipt).unwrap().unwrap();
        assert!(text.contains("4711"), "{text}");
        let lisbon = include_bytes!("../../webapp/tests/fixtures/lisbon.jpg");
        let v = clip.image_now(lisbon, 1).unwrap().unwrap();
        assert!(!reader.looks_like_text(&v));
    }

    /// With the real models: a scanned PDF of the receipt is read.
    #[test]
    #[ignore = "needs the OCR models"]
    fn a_scanned_pdf_is_read() {
        use lopdf::dictionary;
        let receipt =
            image::load_from_memory(include_bytes!("../../webapp/tests/fixtures/receipt.png"))
                .unwrap();
        let mut dict = dictionary! {
            "Width" => i64::from(receipt.width()),
            "Height" => i64::from(receipt.height()),
            "ColorSpace" => "DeviceRGB",
            "BitsPerComponent" => 8,
        };
        dict.set("Filter", "DCTDecode");
        let pdf = crate::scan::tests::pdf_of(vec![(dict, crate::scan::tests::jpeg_of(&receipt))]);
        let engine = engine().unwrap();
        let (text, pages) = read_scan(&engine, &pdf).unwrap();
        assert_eq!(pages, 1);
        assert!(text.contains("4711"), "{text}");
    }

    /// The lines read here are the lines `ocrs` reads, letter for letter:
    /// what ties `lines` to `ocrs`'s alphabet and padding. `OCR_SAME` adds
    /// pictures (colon-separated paths) and prints the time each takes.
    #[test]
    #[ignore = "needs the OCR models"]
    fn lines_are_read_as_ocrs_reads_them() {
        let engine = engine().unwrap();
        let mut pictures = vec![
            image::load_from_memory(include_bytes!("../../webapp/tests/fixtures/receipt.png"))
                .unwrap(),
            image::load_from_memory(include_bytes!("../../webapp/tests/fixtures/lisbon.jpg"))
                .unwrap(),
        ];
        if let Ok(more) = std::env::var("OCR_SAME") {
            pictures.extend(more.split(':').map(|p| image::open(p).unwrap()));
        }
        for img in pictures {
            let img = shrink(img);
            let rgb = img.to_rgb8();
            let t = std::time::Instant::now();
            let src = ImageSource::from_bytes(rgb.as_raw(), rgb.dimensions()).unwrap();
            let input = engine.ocrs.prepare_input(src).unwrap();
            let words = engine.ocrs.detect_words(&input).unwrap();
            let found = engine.ocrs.find_text_lines(&input, &words);
            let theirs: Vec<String> = engine
                .ocrs
                .recognize_text(&input, &found)
                .unwrap()
                .into_iter()
                .flatten()
                .map(|l| l.to_string())
                .collect();
            let t_theirs = t.elapsed();
            let t = std::time::Instant::now();
            let ours: Vec<String> = lines(&engine, img).into_iter().map(|l| l.text).collect();
            println!(
                "{} lines: ocrs {t_theirs:?}, here {:?}",
                ours.len(),
                t.elapsed()
            );
            assert_eq!(ours, theirs);
        }
    }

    #[test]
    fn a_line_is_its_likeliest_letters_once_each() {
        // Steps: "a", "a" again (one letter), none, "a" (a second), "b"
        // unsure, none.
        let a = 1 + ALPHABET.find('a').unwrap();
        let b = 1 + ALPHABET.find('b').unwrap();
        let likeliest = [(a, 0.9), (a, 0.9), (0, 0.9), (a, 1.0), (b, 0.4), (0, 0.9)];
        let logp = |s: usize, c: usize| {
            let (best, p): (usize, f32) = likeliest[s];
            if c == best {
                p.ln()
            } else {
                ((1.0 - p) / 100.0).ln()
            }
        };
        let line = decode(likeliest.len(), ALPHABET.len() + 1, logp).unwrap();
        assert_eq!(line.text, "aab");
        assert!((line.confidence - (0.9 + 1.0 + 0.4) / 3.0).abs() < 1e-5);
        assert_eq!(
            decode(2, ALPHABET.len() + 1, |_, c| if c == 0 {
                0.0
            } else {
                -9.0
            }),
            None
        );
    }
}
