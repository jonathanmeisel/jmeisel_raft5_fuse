//! Trains the query labeller (raft5fs-embed's `Labeller`): a copy of the
//! pinned text model's top layers, from layer `FROM`, and a head that
//! labels each word of a query (raft5fs-search's `query::labels`).
//!
//!   cargo run -p raft5fs-eval --release --example build_query_data
//!   cargo run -p raft5fs-eval --release --example train_labeller
//!
//! - Each query's hidden states after layer `FROM` are computed once,
//!   with the model's f32 weights (as native clients run it), and kept.
//! - A word's label is learned at its first token; the rest, and the
//!   "query: " prefix, don't count.
//! - It trains for up to `EPOCHS` passes, and keeps the pass with the
//!   best span F1 on dev; then reports per-kind precision, recall and F1
//!   on test (templates training never saw), with the saved labeller run
//!   as clients run it (Q8_0, `Labeller`).
//! - Output: labeller.gguf in ~/.cache/raft5fs/labeller/, with its
//!   SHA-256 and size, to pin in search/data/models.json.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter};
use std::path::PathBuf;

use candle_core::{Device, Tensor};
use raft5fs_embed::train::Trainee;
use raft5fs_embed::{Labeller, MappedRows, Pooling, TextModel, TextOptions};
use raft5fs_search::query::labels::{KINDS, LABELS, span_kinds};
use raft5fs_search::vector::TEXT_MODEL;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// The base model's layers that the labeller shares.
const FROM: usize = 8;
const EPOCHS: usize = 6;
const BATCH: usize = 32;
const LAYER_LR: f64 = 3e-5;
const HEAD_LR: f64 = 1e-3;

#[derive(Deserialize)]
struct Line {
    words: Vec<String>,
    labels: Vec<String>,
}

/// A query ready to train on.
struct Example {
    /// Its hidden states after layer `FROM` (tokens × hidden).
    hidden: Vec<f32>,
    tokens: usize,
    /// Each token's label index, or -1 where none counts.
    targets: Vec<i64>,
    /// Each word's label index, for scoring spans.
    words: Vec<usize>,
    /// Each word's first token.
    firsts: Vec<usize>,
    /// The text the model read.
    text: String,
}

fn dir() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("raft5fs/labeller")
}

/// The pinned text model with f32 weights, and its body's path.
fn base_model() -> (TextModel, PathBuf) {
    let models = raft5fs_indexer::embed::cache_dir();
    raft5fs_indexer::manifest::model("text")
        .fetch(&models)
        .expect("the text model downloads");
    let m = raft5fs_indexer::manifest::model("text");
    let at = |role: &str| models.join(&m.file(role).local);
    let tokenizer = std::fs::read(at("tokenizer")).expect("the tokenizer");
    let rows = MappedRows::open(&at("table")).expect("the word table");
    let model = TextModel::load(
        &mut BufReader::new(File::open(at("body")).expect("the body")),
        &tokenizer,
        Box::new(rows),
        TextOptions {
            pooling: Pooling::Mean,
            max_tokens: 512,
            dense: true,
        },
    )
    .expect("the text model loads");
    (model, at("body"))
}

/// The examples of `name`.jsonl, with their hidden states, and how many
/// were left out (their words didn't line up with the tokens).
fn examples(model: &TextModel, name: &str) -> (Vec<Example>, usize) {
    let file = File::open(dir().join(format!("{name}.jsonl"))).expect("run build_query_data first");
    let mut out = Vec::new();
    let mut skipped = 0;
    for line in BufReader::new(file).lines() {
        let line: Line = serde_json::from_str(&line.unwrap()).unwrap();
        let text = format!("query: {}", line.words.join(" "));
        let (ids, hidden) = model.hidden_after(&text, FROM).unwrap();
        // The first word is "query:", which no label is for.
        let firsts: Vec<usize> = ids
            .iter()
            .enumerate()
            .filter(|(_, id)| model.starts_word(**id))
            .map(|(i, _)| i)
            .skip(1)
            .collect();
        if firsts.len() != line.words.len() {
            skipped += 1;
            continue;
        }
        let words: Vec<usize> = line
            .labels
            .iter()
            .map(|l| LABELS.iter().position(|x| x == l).expect("a known label"))
            .collect();
        let mut targets = vec![-1i64; ids.len()];
        for (w, &t) in firsts.iter().enumerate() {
            targets[t] = words[w] as i64;
        }
        out.push(Example {
            tokens: ids.len(),
            hidden: hidden.into_iter().flatten().collect(),
            targets,
            words,
            firsts,
            text,
        });
    }
    (out, skipped)
}

/// A batch's hidden states (batch, tokens, hidden), padded; its attention
/// mask; and its targets.
fn batch(items: &[&Example], hidden: usize) -> (Tensor, Option<Tensor>, Vec<Vec<i64>>) {
    let t = items.iter().map(|e| e.tokens).max().unwrap_or(1);
    let b = items.len();
    let mut x = vec![0f32; b * t * hidden];
    let mut keep = vec![0f32; b * t];
    let mut targets = Vec::with_capacity(b);
    for (i, e) in items.iter().enumerate() {
        x[i * t * hidden..i * t * hidden + e.hidden.len()].copy_from_slice(&e.hidden);
        for j in 0..e.tokens {
            keep[i * t + j] = 1.0;
        }
        let mut tg = e.targets.clone();
        tg.resize(t, -1);
        targets.push(tg);
    }
    let x = Tensor::from_vec(x, (b, t, hidden), &Device::Cpu).unwrap();
    let padded = items.iter().any(|e| e.tokens < t);
    let mask = padded.then(|| {
        let keep = Tensor::from_vec(keep, (b, 1, 1, t), &Device::Cpu).unwrap();
        ((keep.ones_like().unwrap() - keep).unwrap() * -1e9).unwrap()
    });
    (x, mask, targets)
}

/// The spans (kind, first word, last word) of word labels. An inside
/// label with no begin of its kind before it begins a span.
fn spans(labels: &[usize]) -> HashSet<(usize, usize, usize)> {
    let kinds = span_kinds();
    let mut out = HashSet::new();
    let mut open: Option<(usize, usize)> = None;
    for (w, &l) in labels.iter().enumerate() {
        let (kind, begins) = kinds[l];
        if let (Some((k, _)), Some(c)) = (open, kind)
            && c == k
            && !begins
        {
            continue;
        }
        if let Some((k, s)) = open.take() {
            out.insert((k, s, w - 1));
        }
        if let Some(k) = kind {
            open = Some((k, w));
        }
    }
    if let Some((k, s)) = open {
        out.insert((k, s, labels.len() - 1));
    }
    out
}

/// Adds one query's spans to per-kind (right, predicted, true) counts.
fn count(counts: &mut [(usize, usize, usize)], predicted: &[usize], gold: &[usize]) {
    let (p, g) = (spans(predicted), spans(gold));
    for s in &p {
        counts[s.0].1 += 1;
        if g.contains(s) {
            counts[s.0].0 += 1;
        }
    }
    for s in &g {
        counts[s.0].2 += 1;
    }
}

/// Per-kind span counts of the trainee over `set`.
fn score(trainee: &Trainee, set: &[Example], hidden: usize) -> Vec<(usize, usize, usize)> {
    let mut counts = vec![(0, 0, 0); KINDS.len()];
    for chunk in set.chunks(BATCH) {
        let items: Vec<&Example> = chunk.iter().collect();
        let (x, mask, _) = batch(&items, hidden);
        let logits = trainee.forward(&x, mask.as_ref()).unwrap();
        let best: Vec<Vec<u32>> = logits.argmax(2).unwrap().to_vec2().unwrap();
        for (e, row) in items.iter().zip(best) {
            let predicted: Vec<usize> = e.firsts.iter().map(|&t| row[t] as usize).collect();
            count(&mut counts, &predicted, &e.words);
        }
    }
    counts
}

fn f1(c: &[(usize, usize, usize)]) -> (f64, f64, f64) {
    let (t, p, g) = c
        .iter()
        .fold((0, 0, 0), |a, x| (a.0 + x.0, a.1 + x.1, a.2 + x.2));
    let precision = t as f64 / p.max(1) as f64;
    let recall = t as f64 / g.max(1) as f64;
    let f = 2.0 * precision * recall / (precision + recall).max(1e-9);
    (precision, recall, f)
}

fn main() {
    let (model, body) = base_model();
    let hidden = model.dims();
    let started = std::time::Instant::now();
    let (train, skipped) = examples(&model, "train");
    let (dev, _) = examples(&model, "dev");
    let (test, _) = examples(&model, "test");
    eprintln!(
        "{} train, {} dev, {} test queries ({skipped} left out), in {:.0?}",
        train.len(),
        dev.len(),
        test.len(),
        started.elapsed()
    );
    let labels: Vec<String> = LABELS.iter().map(|s| s.to_string()).collect();
    let trainee = Trainee::from_base(
        &mut BufReader::new(File::open(&body).unwrap()),
        FROM,
        labels,
    )
    .unwrap();
    let mut opt = trainee.optimizers(LAYER_LR, HEAD_LR).unwrap();
    let out = dir().join("labeller.gguf");
    let mut best = -1.0;
    let mut order: Vec<usize> = (0..train.len()).collect();
    let mut seed = 0x7472_6169_6e21_u64;
    for epoch in 0..EPOCHS {
        // Shuffled (Fisher-Yates, a fixed seed).
        for i in (1..order.len()).rev() {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            order.swap(i, (seed >> 33) as usize % (i + 1));
        }
        let mut total = 0.0;
        for (n, idx) in order.chunks(BATCH).enumerate() {
            let items: Vec<&Example> = idx.iter().map(|&i| &train[i]).collect();
            let (x, mask, targets) = batch(&items, hidden);
            let logits = trainee.forward(&x, mask.as_ref()).unwrap();
            let loss = trainee.loss(&logits, &targets).unwrap();
            total += loss.to_scalar::<f32>().unwrap();
            opt.step(&loss).unwrap();
            if n % 100 == 0 {
                eprintln!(
                    "epoch {epoch} batch {n}: loss {:.4} ({:.0?})",
                    total / (n + 1) as f32,
                    started.elapsed()
                );
            }
        }
        let (p, r, f) = f1(&score(&trainee, &dev, hidden));
        eprintln!("epoch {epoch}: dev precision {p:.3} recall {r:.3} F1 {f:.3}");
        if f > best {
            best = f;
            let mut w = BufWriter::new(File::create(&out).unwrap());
            trainee.save(&mut w, TEXT_MODEL).unwrap();
        } else {
            eprintln!("no better than the pass before: stopping");
            break;
        }
    }
    // The kept pass, as clients run it (Q8_0, `Labeller`), on test.
    let labeller = Labeller::load(
        &mut BufReader::new(File::open(&out).unwrap()),
        TEXT_MODEL,
        false,
    )
    .unwrap();
    let mut counts = vec![(0, 0, 0); KINDS.len()];
    for e in &test {
        let labelled = model.label(&labeller, &e.text).unwrap();
        let predicted: Vec<usize> = e
            .firsts
            .iter()
            .map(|&t| {
                let row = &labelled.scores[t];
                (0..row.len())
                    .max_by(|&a, &b| row[a].total_cmp(&row[b]))
                    .unwrap()
            })
            .collect();
        count(&mut counts, &predicted, &e.words);
    }
    println!("test, by kind (precision, recall, F1):");
    for (k, c) in KINDS.iter().zip(&counts) {
        let (p, r, f) = f1(std::slice::from_ref(c));
        println!("  {k:14} {p:.3} {r:.3} {f:.3}  ({} spans)", c.2);
    }
    let (p, r, f) = f1(&counts);
    println!("test, all: precision {p:.3} recall {r:.3} F1 {f:.3}; best dev F1 {best:.3}");
    let bytes = std::fs::read(&out).unwrap();
    let sha = Sha256::digest(&bytes);
    let hex: String = sha.iter().map(|b| format!("{b:02x}")).collect();
    println!("{}: {} bytes, sha256 {hex}", out.display(), bytes.len());
}
