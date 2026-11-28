//! Training a labeller (feature `train`, native only): a copy of a text
//! model's top layers and a head, as candle variables, trained on hidden
//! states that the model's lower layers gave once.
//!
//! - The layers compute what `encoder::Layer` computes, but with ops that
//!   pass gradients: dense matmuls, `ops::softmax` and
//!   `ops::layer_norm_slow` (candle's faster softmax and norm, and its
//!   Q8_0 matmuls, don't). A test holds the two to the same output.
//! - They start as the model's own layers `from..`, and the head at
//!   small random values.
//! - `save` writes a labeller body (`labeller`): Q8_0 linear weights,
//!   f32 biases and norms, and the metadata `Labeller::load` reads.

use std::io::{Read, Seek, Write};

use candle_core::quantized::gguf_file::{self, Value};
use candle_core::quantized::{GgmlDType, QTensor};
use candle_core::{D, DType, Device, Tensor, Var};
use candle_nn::{AdamW, Optimizer, ParamsAdamW};

use crate::gguf::Body;
use crate::{Error, Result};

/// A weight and its bias, as variables.
struct Dense {
    w: Var,
    b: Var,
}

impl Dense {
    fn forward(&self, x: &Tensor) -> Result<Tensor> {
        Ok(x.matmul(&self.w.t()?)?.broadcast_add(&self.b)?)
    }
}

struct Norm {
    w: Var,
    b: Var,
}

struct TrainLayer {
    qkv: Dense,
    out: Dense,
    attn_norm: Norm,
    up: Dense,
    down: Dense,
    ffn_norm: Norm,
}

/// A labeller being trained.
pub struct Trainee {
    layers: Vec<TrainLayer>,
    head: Dense,
    heads: usize,
    eps: f32,
    from: usize,
    labels: Vec<String>,
}

fn var(t: Tensor) -> Result<Var> {
    Ok(Var::from_tensor(&t.to_dtype(DType::F32)?)?)
}

impl Trainee {
    /// Layers `from..` of the base model whose body `r` reads, and a new
    /// head for `labels`.
    pub fn from_base<R: Read + Seek>(r: &mut R, from: usize, labels: Vec<String>) -> Result<Self> {
        let body = Body::read(r)?;
        let count = body.usize("layers")?;
        if from >= count {
            return Err(Error(format!(
                "the model has {count} layers, not more than {from}"
            )));
        }
        if body.string("act")? != "gelu" {
            return Err(Error::from("only models with GELU are trained here"));
        }
        let mut dense = |name: &str| -> Result<Dense> {
            Ok(Dense {
                w: var(body.tensor(r, &format!("{name}.weight"))?)?,
                b: var(body.tensor(r, &format!("{name}.bias"))?)?,
            })
        };
        let mut layers = Vec::new();
        for i in from..count {
            let at = format!("layers.{i}");
            layers.push(TrainLayer {
                qkv: dense(&format!("{at}.attn.qkv"))?,
                out: dense(&format!("{at}.attn.out"))?,
                attn_norm: {
                    let d = dense(&format!("{at}.attn_norm"))?;
                    Norm { w: d.w, b: d.b }
                },
                up: dense(&format!("{at}.ffn.up"))?,
                down: dense(&format!("{at}.ffn.down"))?,
                ffn_norm: {
                    let d = dense(&format!("{at}.ffn_norm"))?;
                    Norm { w: d.w, b: d.b }
                },
            });
        }
        let hidden = body.usize("hidden")?;
        let head = Dense {
            w: Var::randn(0f32, 0.02, (labels.len(), hidden), &Device::Cpu)?,
            b: Var::zeros(labels.len(), DType::F32, &Device::Cpu)?,
        };
        Ok(Self {
            layers,
            head,
            heads: body.usize("heads")?,
            eps: body.f32("eps")?,
            from,
            labels,
        })
    }

    fn layer_vars(&self) -> Vec<Var> {
        self.layers
            .iter()
            .flat_map(|l| {
                [
                    &l.qkv.w,
                    &l.qkv.b,
                    &l.out.w,
                    &l.out.b,
                    &l.attn_norm.w,
                    &l.attn_norm.b,
                    &l.up.w,
                    &l.up.b,
                    &l.down.w,
                    &l.down.b,
                    &l.ffn_norm.w,
                    &l.ffn_norm.b,
                ]
            })
            .cloned()
            .collect()
    }

    fn layer(&self, l: &TrainLayer, x: &Tensor, mask: Option<&Tensor>) -> Result<Tensor> {
        let (b, t, h) = x.dims3()?;
        let hd = h / self.heads;
        let qkv = l
            .qkv
            .forward(&x.reshape((b * t, h))?)?
            .reshape((b, t, 3, self.heads, hd))?
            .permute((2, 0, 3, 1, 4))?
            .contiguous()?;
        let q = (qkv.get(0)? / (hd as f64).sqrt())?;
        let (k, v) = (qkv.get(1)?, qkv.get(2)?);
        let mut scores = q.matmul(&k.t()?.contiguous()?)?;
        if let Some(mask) = mask {
            scores = scores.broadcast_add(mask)?;
        }
        let probs = candle_nn::ops::softmax(&scores, D::Minus1)?;
        let ctx = probs
            .matmul(&v.contiguous()?)?
            .transpose(1, 2)?
            .contiguous()?
            .reshape((b * t, h))?;
        let a = l.out.forward(&ctx)?.reshape((b, t, h))?;
        let x =
            candle_nn::ops::layer_norm_slow(&(x + a)?, &l.attn_norm.w, &l.attn_norm.b, self.eps)?;
        let y = l.up.forward(&x.reshape((b * t, h))?)?.gelu_erf()?;
        let f = l.down.forward(&y)?.reshape((b, t, h))?;
        Ok(candle_nn::ops::layer_norm_slow(
            &(x + f)?,
            &l.ffn_norm.w,
            &l.ffn_norm.b,
            self.eps,
        )?)
    }

    /// Label logits (batch, tokens, labels) for hidden states `x` (batch,
    /// tokens, hidden) after the base model's layer `from`.
    pub fn forward(&self, x: &Tensor, mask: Option<&Tensor>) -> Result<Tensor> {
        let mut x = x.clone();
        for l in &self.layers {
            x = self.layer(l, &x, mask)?;
        }
        let (b, t, h) = x.dims3()?;
        Ok(self
            .head
            .forward(&x.reshape((b * t, h))?)?
            .reshape((b, t, self.labels.len()))?)
    }

    /// The mean cross-entropy of `logits` against `targets` (batch,
    /// tokens; a label's index, or -1 for a token that doesn't count).
    pub fn loss(&self, logits: &Tensor, targets: &[Vec<i64>]) -> Result<Tensor> {
        let (b, t, n) = logits.dims3()?;
        let flat = logits.reshape((b * t, n))?;
        let mut rows = Vec::new();
        let mut want = Vec::new();
        for (i, row) in targets.iter().enumerate() {
            for (j, &label) in row.iter().enumerate().take(t) {
                if label >= 0 {
                    rows.push((i * t + j) as u32);
                    want.push(label as u32);
                }
            }
        }
        if rows.is_empty() {
            return Err(Error::from("a batch with nothing to learn"));
        }
        let rows = Tensor::from_vec(rows.clone(), rows.len(), &Device::Cpu)?;
        let picked = flat.index_select(&rows, 0)?;
        let want = Tensor::from_vec(want.clone(), want.len(), &Device::Cpu)?;
        Ok(candle_nn::loss::cross_entropy(&picked, &want)?)
    }

    /// Optimizers: the layers learn slowly (`layer_lr`), the new head
    /// fast (`head_lr`).
    pub fn optimizers(&self, layer_lr: f64, head_lr: f64) -> Result<Trainers> {
        let params = |lr| ParamsAdamW {
            lr,
            weight_decay: 0.01,
            ..ParamsAdamW::default()
        };
        Ok(Trainers {
            layers: AdamW::new(self.layer_vars(), params(layer_lr))?,
            head: AdamW::new(
                vec![self.head.w.clone(), self.head.b.clone()],
                params(head_lr),
            )?,
        })
    }

    /// Writes the labeller's body, for base model `base`.
    pub fn save<W: Write + Seek>(&self, w: &mut W, base: &str) -> Result<()> {
        let mut tensors: Vec<(String, QTensor)> = Vec::new();
        let q8 = |t: &Tensor| QTensor::quantize(t, GgmlDType::Q8_0);
        let f32 = |t: &Tensor| QTensor::quantize(t, GgmlDType::F32);
        for (i, l) in self.layers.iter().enumerate() {
            let at = format!("layers.{i}");
            for (name, d) in [
                ("attn.qkv", &l.qkv),
                ("attn.out", &l.out),
                ("ffn.up", &l.up),
                ("ffn.down", &l.down),
            ] {
                tensors.push((format!("{at}.{name}.weight"), q8(d.w.as_tensor())?));
                tensors.push((format!("{at}.{name}.bias"), f32(d.b.as_tensor())?));
            }
            for (name, n) in [("attn_norm", &l.attn_norm), ("ffn_norm", &l.ffn_norm)] {
                tensors.push((format!("{at}.{name}.weight"), f32(n.w.as_tensor())?));
                tensors.push((format!("{at}.{name}.bias"), f32(n.b.as_tensor())?));
            }
        }
        tensors.push(("head.weight".into(), q8(self.head.w.as_tensor())?));
        tensors.push(("head.bias".into(), f32(self.head.b.as_tensor())?));
        let hidden = self.head.w.as_tensor().dims()[1] as u32;
        let key = |k: &str| format!("{}{k}", crate::gguf::KEY);
        let meta: Vec<(String, Value)> = vec![
            (key("base"), Value::String(base.to_string())),
            (key("from"), Value::U32(self.from as u32)),
            (key("labels"), Value::String(self.labels.join(","))),
            (key("hidden"), Value::U32(hidden)),
            (key("heads"), Value::U32(self.heads as u32)),
            (key("eps"), Value::F32(self.eps)),
            (key("act"), Value::String("gelu".into())),
            (key("layers"), Value::U32(self.layers.len() as u32)),
        ];
        let meta: Vec<(&str, &Value)> = meta.iter().map(|(k, v)| (k.as_str(), v)).collect();
        let tensors: Vec<(&str, &QTensor)> = tensors.iter().map(|(k, v)| (k.as_str(), v)).collect();
        gguf_file::write(w, &meta, &tensors)?;
        Ok(())
    }
}

/// The two optimizers of a `Trainee`.
pub struct Trainers {
    layers: AdamW,
    head: AdamW,
}

impl Trainers {
    /// One step down the gradient of `loss`.
    pub fn step(&mut self, loss: &Tensor) -> Result<()> {
        let grads = loss.backward()?;
        self.layers.step(&grads)?;
        self.head.step(&grads)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use candle_core::quantized::gguf_file::{self, Value};
    use candle_core::quantized::{GgmlDType, QTensor};
    use candle_core::{Device, Tensor};

    use super::*;
    use crate::encoder::{Layer, Settings};
    use crate::labeller::Labeller;

    const H: usize = 64;

    /// A body of two random layers, with the settings a labeller needs.
    fn body() -> Cursor<Vec<u8>> {
        let dev = Device::Cpu;
        let rand = |shape: &[usize]| Tensor::randn(0f32, 0.2, shape, &dev).unwrap();
        let mut tensors: Vec<(String, QTensor)> = Vec::new();
        let mut put = |name: &str, t: Tensor| {
            tensors.push((
                name.to_string(),
                QTensor::quantize(&t, GgmlDType::F32).unwrap(),
            ));
        };
        for l in 0..2 {
            let at = |n: &str| format!("layers.{l}.{n}");
            put(&at("attn.qkv.weight"), rand(&[3 * H, H]));
            put(&at("attn.qkv.bias"), rand(&[3 * H]));
            put(&at("attn.out.weight"), rand(&[H, H]));
            put(&at("attn.out.bias"), rand(&[H]));
            put(&at("ffn.up.weight"), rand(&[2 * H, H]));
            put(&at("ffn.up.bias"), rand(&[2 * H]));
            put(&at("ffn.down.weight"), rand(&[H, 2 * H]));
            put(&at("ffn.down.bias"), rand(&[H]));
            for n in ["attn_norm", "ffn_norm"] {
                put(&at(&format!("{n}.weight")), (rand(&[H]) + 1.0).unwrap());
                put(&at(&format!("{n}.bias")), rand(&[H]));
            }
        }
        let settings = [
            ("raft5fs.hidden", Value::U32(H as u32)),
            ("raft5fs.layers", Value::U32(2)),
            ("raft5fs.heads", Value::U32(2)),
            ("raft5fs.eps", Value::F32(1e-12)),
            ("raft5fs.act", Value::String("gelu".into())),
        ];
        let meta: Vec<(&str, &Value)> = settings.iter().map(|(k, v)| (*k, v)).collect();
        let refs: Vec<(&str, &QTensor)> = tensors.iter().map(|(n, t)| (n.as_str(), t)).collect();
        let mut out = Cursor::new(Vec::new());
        gguf_file::write(&mut out, &meta, &refs).unwrap();
        out.set_position(0);
        out
    }

    fn max_diff(a: &Tensor, b: &Tensor) -> f32 {
        (a - b)
            .unwrap()
            .abs()
            .unwrap()
            .flatten_all()
            .unwrap()
            .max(0)
            .unwrap()
            .to_scalar::<f32>()
            .unwrap()
    }

    #[test]
    fn a_training_layer_computes_what_the_encoders_layer_does() {
        let mut r = body();
        let trainee = Trainee::from_base(&mut r, 1, vec!["O".into(), "B-X".into()]).unwrap();
        r.set_position(0);
        let index = Body::read(&mut r).unwrap();
        let s = Settings {
            hidden: H,
            layers: 2,
            heads: 2,
            positions: 0,
            position_offset: 0,
            token_types: false,
            eps: 1e-12,
            act: crate::encoder::Act::Gelu,
            vocab: 0,
        };
        let layer = Layer::load(&index, &mut r, "layers.1", &s, true).unwrap();
        let x = Tensor::randn(0f32, 1.0, (2, 5, H), &Device::Cpu).unwrap();
        // The second text is padded: its last two tokens are masked.
        let mask = Tensor::from_vec(
            vec![0f32, 0., 0., 0., 0., 0., 0., 0., -1e9, -1e9],
            (2, 1, 1, 5),
            &Device::Cpu,
        )
        .unwrap();
        let want = layer.forward(&x, Some(&mask)).unwrap();
        let got = trainee.layer(&trainee.layers[0], &x, Some(&mask)).unwrap();
        assert!(max_diff(&want, &got) < 1e-4, "{}", max_diff(&want, &got));
    }

    #[test]
    fn training_lowers_the_loss_and_the_saved_labeller_reads_back() {
        let mut r = body();
        let labels: Vec<String> = ["O", "B-X", "I-X"].map(String::from).to_vec();
        let trainee = Trainee::from_base(&mut r, 1, labels.clone()).unwrap();
        let x = Tensor::randn(0f32, 1.0, (4, 6, H), &Device::Cpu).unwrap();
        let targets: Vec<Vec<i64>> = (0..4)
            .map(|i| (0..6).map(|j| ((i + j) % 3) as i64).collect())
            .collect();
        let mut opt = trainee.optimizers(1e-3, 1e-2).unwrap();
        let first = trainee
            .loss(&trainee.forward(&x, None).unwrap(), &targets)
            .unwrap()
            .to_scalar::<f32>()
            .unwrap();
        for _ in 0..30 {
            let loss = trainee
                .loss(&trainee.forward(&x, None).unwrap(), &targets)
                .unwrap();
            opt.step(&loss).unwrap();
        }
        let last = trainee
            .loss(&trainee.forward(&x, None).unwrap(), &targets)
            .unwrap()
            .to_scalar::<f32>()
            .unwrap();
        assert!(last < first * 0.5, "{first} -> {last}");
        // Saved (Q8_0) and loaded as clients load it: about the same.
        let mut saved = Cursor::new(Vec::new());
        trainee.save(&mut saved, "tiny").unwrap();
        saved.set_position(0);
        let labeller = Labeller::load(&mut saved, "tiny", false).unwrap();
        assert_eq!(labeller.labels(), labels.as_slice());
        let want = candle_nn::ops::softmax(&trainee.forward(&x, None).unwrap(), D::Minus1).unwrap();
        let got = labeller.forward(&x, None).unwrap();
        assert!(max_diff(&want, &got) < 0.05, "{}", max_diff(&want, &got));
    }
}
