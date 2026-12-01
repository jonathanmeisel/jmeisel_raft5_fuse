//! The text in pictures (OCR), with `ocrs`: a model that finds the words
//! and one that reads each line. Native clients only.
//!
//! - **Which pictures:** only those whose image vector looks like it holds
//!   text (`texty`), so most photos are never read.
//! - **The picture** is turned upright and shrunk to at most `MAX_SIDE`
//!   pixels on its long side first: that keeps the time per picture near
//!   half a second, and loses little.
//! - **Letters:** `ocrs` reads Latin letters without accents, so "estación"
//!   comes back as "estacion".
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

use crate::clip::Clip;
use crate::texty::Texty;

/// The longest side of a picture as it is read, in pixels.
pub const MAX_SIDE: u32 = 2000;
/// The most characters kept from one picture.
pub const MAX_CHARS: usize = 20_000;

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

fn load_engine() -> Result<OcrEngine, String> {
    let manifest = crate::manifest::model("ocr");
    let dir = cache_dir();
    manifest.fetch(&dir)?;
    let model = |role: &str| {
        let path = dir.join(&manifest.file(role).local);
        rten::Model::load_file(&path).map_err(|e| format!("cannot load {}: {e}", path.display()))
    };
    OcrEngine::new(OcrEngineParams {
        detection_model: Some(model("detection")?),
        recognition_model: Some(model("recognition")?),
        ..Default::default()
    })
    .map_err(|e| format!("cannot start OCR: {e}"))
}

/// `ocrs` as the indexer's `Ocr`, with mCLIP to pick the pictures.
pub struct Reader {
    clip: Arc<Clip>,
    texty: OnceLock<Result<Texty, String>>,
    engine: OnceLock<Result<Arc<OcrEngine>, String>>,
}

impl Reader {
    pub fn new(clip: Arc<Clip>) -> Self {
        Self {
            clip,
            texty: OnceLock::new(),
            engine: OnceLock::new(),
        }
    }

    fn engine(&self) -> Result<Arc<OcrEngine>, String> {
        self.engine
            .get_or_init(|| load_engine().map(Arc::new))
            .clone()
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

fn shrink(img: DynamicImage) -> DynamicImage {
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

/// The text `engine` reads in `img`: its lines, one a line, without the
/// one-letter ones (mostly noise). `None` for none; a panic in the engine
/// is none too.
pub fn read(engine: &OcrEngine, img: DynamicImage) -> Option<String> {
    let rgb = img.to_rgb8();
    let text = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let src = ImageSource::from_bytes(rgb.as_raw(), rgb.dimensions()).ok()?;
        let input = engine.prepare_input(src).ok()?;
        let words = engine.detect_words(&input).ok()?;
        let lines = engine.find_text_lines(&input, &words);
        let read = engine.recognize_text(&input, &lines).ok()?;
        Some(
            read.into_iter()
                .flatten()
                .map(|l| l.to_string())
                .filter(|l| l.trim().chars().count() > 1)
                .collect::<Vec<_>>()
                .join("\n"),
        )
    }))
    .ok()
    .flatten()?;
    let mut text = text.trim().to_string();
    if text.is_empty() {
        return None;
    }
    if let Some((cut, _)) = text.char_indices().nth(MAX_CHARS) {
        text.truncate(cut);
    }
    Some(text)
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
}
