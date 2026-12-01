//! Whether a picture looks like it holds text (a screenshot, a receipt, a
//! form, a page), from its mCLIP image vector alone. The indexer reads text
//! from only those pictures (OCR), which are a small share of photos.
//!
//! - **The score** is the best match among descriptions of pictures with
//!   text, less the best match among descriptions of ordinary photos. A
//!   busy photo matches both, so it scores low.
//! - **The descriptions and the threshold** are pinned in `models.json`
//!   (`models.clip.texty`), chosen with raft5fs-eval's `texty` example.
//! - Stored vectors give the same score, so photos indexed before need no
//!   download to be judged.

use serde::Deserialize;

use crate::clip::Clip;
use crate::manifest;

/// `models.clip.texty` in `models.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct Pins {
    pub prompts: Vec<String>,
    pub others: Vec<String>,
    pub threshold: f32,
}

/// The descriptions' vectors, and the threshold.
#[derive(Debug, Clone)]
pub struct Texty {
    prompts: Vec<Vec<f32>>,
    others: Vec<Vec<f32>>,
    threshold: f32,
}

impl Texty {
    /// The pinned descriptions, embedded with `clip`'s text side.
    pub fn new(clip: &Clip) -> Result<Self, String> {
        let pins = manifest::model("clip")
            .texty
            .as_ref()
            .ok_or("models.json has no models.clip.texty")?;
        let embed = |list: &[String]| -> Result<Vec<Vec<f32>>, String> {
            list.iter().map(|t| clip.text_now(t)).collect()
        };
        Ok(Self::from_vectors(
            embed(&pins.prompts)?,
            embed(&pins.others)?,
            pins.threshold,
        ))
    }

    /// From vectors made elsewhere (tests).
    pub fn from_vectors(prompts: Vec<Vec<f32>>, others: Vec<Vec<f32>>, threshold: f32) -> Self {
        Self {
            prompts,
            others,
            threshold,
        }
    }

    pub fn threshold(&self) -> f32 {
        self.threshold
    }

    /// How much more `image` (an image vector) looks like a picture of text
    /// than an ordinary photo.
    pub fn score(&self, image: &[f32]) -> f32 {
        let best = |list: &[Vec<f32>]| {
            list.iter()
                .map(|p| cosine(p, image))
                .fold(f32::NEG_INFINITY, f32::max)
        };
        best(&self.prompts) - best(&self.others)
    }

    pub fn looks_like_text(&self, image: &[f32]) -> bool {
        !image.is_empty() && self.score(image) >= self.threshold
    }
}

fn cosine(a: &[f32], b: &[f32]) -> f32 {
    let dot: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let na: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let nb: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    if na == 0.0 || nb == 0.0 {
        0.0
    } else {
        dot / (na * nb)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_picture_nearer_a_text_description_passes() {
        let t = Texty::from_vectors(vec![vec![1.0, 0.0]], vec![vec![0.0, 1.0]], 0.1);
        assert!(t.looks_like_text(&[0.9, 0.1]));
        assert!(!t.looks_like_text(&[0.1, 0.9]));
        // Equally near both: not text.
        assert!(!t.looks_like_text(&[0.5, 0.5]));
        // No vector (a picture the model couldn't read).
        assert!(!t.looks_like_text(&[]));
    }

    #[test]
    fn the_pins_read() {
        let pins = manifest::model("clip").texty.as_ref().unwrap();
        assert!(!pins.prompts.is_empty() && !pins.others.is_empty());
    }
}
