//! What the app can show of a file from its bytes, for the Worker:
//!
//! - `sniff`: what a file's first bytes say it is, so a file with no
//!   known extension (or the wrong one) opens as what it holds. Only
//!   pictures, video, sound and PDFs are ever found, never a page.
//! - `PictureReader`: the preview inside a RAW photo, read in the ranges
//!   its reader asks for, so a 25 MB file costs about 1 MB.

use raft5fs_search::extract::reader::MAX_ROUNDS;
use raft5fs_search::extract::{Format, Input, Reads, sniff};
use serde::Serialize;
use wasm_bindgen::prelude::*;

use crate::to_js;

/// What the first bytes of a file (`head`, at least 64 of them if it has
/// that many) say it is: `{kind, mime}`, where `kind` is "image", "video",
/// "audio" or "pdf". Null for anything else.
#[wasm_bindgen]
pub fn sniff(head: &[u8]) -> Result<JsValue, JsValue> {
    #[derive(Serialize)]
    struct Sniffed {
        kind: &'static str,
        mime: &'static str,
    }
    match sniff::sniff(head) {
        Some(s) => to_js(&Sniffed {
            kind: s.display.name(),
            mime: s.mime,
        }),
        None => Ok(JsValue::NULL),
    }
}

/// Reads the picture inside a file whose reader reads it in ranges (a RAW
/// photo). The Worker asks `wants()`, reads those ranges and gives them to
/// `add()`, until `wants()` is empty; then `picture()`.
#[wasm_bindgen]
pub struct PictureReader {
    name: String,
    format: Format,
    got: Input,
    rounds: usize,
}

#[wasm_bindgen]
impl PictureReader {
    /// For file `name` of `size` bytes.
    #[wasm_bindgen(constructor)]
    pub fn new(name: String, size: f64) -> PictureReader {
        PictureReader {
            format: Format::of(&name),
            name,
            got: Input::of_size(size as u64),
            rounds: 0,
        }
    }

    /// The ranges to read next, as `[offset, length, offset, length…]`:
    /// the head first, then what the reader asks for. Empty when it has
    /// all it needs, or the format isn't read in ranges.
    pub fn wants(&mut self) -> Vec<f64> {
        let reader = self.format.reader();
        let Reads::Ranges { head } = reader.reads() else {
            return Vec::new();
        };
        if self.rounds >= MAX_ROUNDS {
            return Vec::new();
        }
        self.rounds += 1;
        let size = self.got.size;
        let want = if self.rounds == 1 {
            vec![(0, head.min(size))]
        } else {
            reader.more(&self.name, &self.got)
        };
        want.into_iter()
            .filter(|&(_, len)| len > 0)
            .flat_map(|(at, len)| [at as f64, len as f64])
            .collect()
    }

    /// The bytes read at `offset`.
    pub fn add(&mut self, offset: f64, bytes: Vec<u8>) {
        self.got.add(offset as u64, bytes);
    }

    /// The picture found, if any: a JPEG, or a BMP made from a small RGB
    /// thumbnail.
    pub fn picture(&self) -> Option<Vec<u8>> {
        self.format
            .reader()
            .picture(&self.got)
            .map(|p| p.into_owned())
    }
}
