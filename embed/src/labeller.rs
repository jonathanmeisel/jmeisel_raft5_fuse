//! A token labeller: a copy of a text model's top layers, fine-tuned to
//! say what each word of a query is (a type, a date, a place, text to
//! search…), and a linear head that scores each label.
//!
//! - It reads the base model's hidden states after layer `from`, so the
//!   layers below are shared with the base model: only its own layers
//!   and head cost memory.
//! - Its file is a body like the base model's (`gguf`), with the same
//!   tensor names for its layers (`layers.0` is the base model's layer
//!   `from`), the head as `head.{weight,bias}`, and as metadata the base
//!   model's name (`base`), `from`, the labels (`labels`, joined by
//!   `,`), and the settings its layers need (`hidden`, `heads`, `eps`,
//!   `act`, `layers`).
//! - A file made for another base model is refused: its layers read
//!   hidden states that model doesn't make.

use std::io::{Read, Seek};

use candle_core::{D, Tensor};

use crate::encoder::{Act, Layer, Linear, Settings};
use crate::gguf::Body;
use crate::{Error, Result};

/// What a labeller says of a text.
#[derive(Debug, Clone, PartialEq)]
pub struct Labelled {
    /// The text's tokens, as the model reads them.
    pub ids: Vec<u32>,
    /// Whether each token starts a word.
    pub word_starts: Vec<bool>,
    /// Each token's label scores, as probabilities.
    pub scores: Vec<Vec<f32>>,
}

pub struct Labeller {
    from: usize,
    layers: Vec<Layer>,
    head: Linear,
    labels: Vec<String>,
}

impl Labeller {
    /// The labeller in `r`, for base model `base` (its pinned name).
    pub fn load<R: Read + Seek>(r: &mut R, base: &str, dense: bool) -> Result<Self> {
        let body = Body::read(r)?;
        let made_for = body.string("base")?;
        if made_for != base {
            return Err(Error(format!(
                "the labeller was made for {made_for}, not {base}"
            )));
        }
        let s = Settings {
            hidden: body.usize("hidden")?,
            layers: body.usize("layers")?,
            heads: body.usize("heads")?,
            positions: 0,
            position_offset: 0,
            token_types: false,
            eps: f64::from(body.f32("eps")?),
            act: Act::parse(&body.string("act")?)?,
            vocab: 0,
        };
        let mut layers = Vec::with_capacity(s.layers);
        for i in 0..s.layers {
            layers.push(Layer::load(&body, r, &format!("layers.{i}"), &s, dense)?);
        }
        Ok(Self {
            from: body.usize("from")?,
            layers,
            head: Linear::load(&body, r, "head", dense)?,
            labels: body
                .string("labels")?
                .split(',')
                .map(str::to_string)
                .collect(),
        })
    }

    /// The base model's layer its own layers follow.
    pub fn from(&self) -> usize {
        self.from
    }

    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// Each token's label scores (batch, tokens, labels), as
    /// probabilities, from the base model's hidden states after layer
    /// `from`.
    pub(crate) fn forward(&self, x: &Tensor, mask: Option<&Tensor>) -> Result<Tensor> {
        let mut x = x.clone();
        for layer in &self.layers {
            x = layer.forward(&x, mask)?;
        }
        let (b, t, h) = x.dims3()?;
        let logits = self.head.forward(&x.reshape((b * t, h))?)?;
        let probs = candle_nn::ops::softmax(&logits, D::Minus1)?;
        Ok(probs.reshape((b, t, self.labels.len()))?)
    }
}
