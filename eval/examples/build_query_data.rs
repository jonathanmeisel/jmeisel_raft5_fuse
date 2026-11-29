//! Writes labelled queries for training the query labeller
//! (search/src/query, raft5fs-embed's `Labeller`): each a query and, for
//! each word, its label.
//!
//!   cargo run -p raft5fs-eval --release --example build_query_data
//!
//! - Templates (eval/data/labeller/templates.txt) mix literal words, which
//!   are labelled `O` (cue words and filler), with slots such as
//!   `{TYPE}` or `{DATE_TAKEN}`, filled from phrase banks
//!   (eval/data/labeller/banks.json), the places table (town, region and
//!   country names), and the corpus's photo captions (for `TEXT`).
//! - A slot's words get its label; the first word starts the span.
//! - Templates are split by number, so the dev and test sets use
//!   templates training never saw: they measure phrasings, not only new
//!   fillers.
//! - Output: train.jsonl, dev.jsonl and test.jsonl in
//!   ~/.cache/raft5fs/labeller/, one query a line:
//!   {"words": [...], "labels": [...]}.

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Deserialize)]
struct Banks(HashMap<String, Vec<String>>);

/// SplitMix64: the same queries every time.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn pick<'a>(&mut self, items: &'a [String]) -> &'a str {
        &items[(self.next() % items.len() as u64) as usize]
    }

    fn chance(&mut self, p: f64) -> bool {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64 <= p
    }
}

fn out_dir() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("raft5fs/labeller")
}

/// One part of a template: literal words, or a slot (`{KIND}` or
/// `{KIND:bank}`, filled from that bank, else the kind's own bank).
enum Part {
    Word(String),
    Slot { kind: String, bank: String },
}

fn parse_template(t: &str) -> Vec<Part> {
    t.split_whitespace()
        .map(
            |w| match w.strip_prefix('{').and_then(|w| w.strip_suffix('}')) {
                Some(slot) => {
                    let (kind, bank) = slot.split_once(':').unwrap_or((slot, slot));
                    Part::Slot {
                        kind: kind.to_string(),
                        bank: bank.to_lowercase(),
                    }
                }
                None => Part::Word(w.to_string()),
            },
        )
        .collect()
}

/// A query from `template`, as (word, label) pairs.
fn fill(
    rng: &mut Rng,
    template: &[Part],
    banks: &HashMap<String, Vec<String>>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for part in template {
        match part {
            Part::Word(w) => out.push((w.clone(), "O".to_string())),
            Part::Slot { kind, bank } => {
                let Some(items) = banks.get(bank) else {
                    panic!("no bank {bank}");
                };
                let phrase = rng.pick(items);
                debug_assert!(
                    kind == "O" || raft5fs_search::query::labels::KINDS.contains(&kind.as_str()),
                    "an unknown kind {kind}"
                );
                for (i, w) in phrase.split_whitespace().enumerate() {
                    let tag = if kind == "O" {
                        "O".to_string()
                    } else if i == 0 {
                        format!("B-{kind}")
                    } else {
                        format!("I-{kind}")
                    };
                    out.push((w.to_string(), tag));
                }
            }
        }
    }
    // People type in lower case, mostly; sometimes in capitals.
    if !rng.chance(0.15) {
        for (w, _) in &mut out {
            *w = w.to_lowercase();
        }
    }
    out
}

/// Whether caption `c` stops in the middle ("a macro shot of"): such
/// text would teach that a cue word ("from") belongs to the text.
fn ends_unfinished(c: &str) -> bool {
    const OPEN: &[&str] = &[
        "a", "an", "the", "of", "with", "by", "on", "and", "in", "at", "to", "from", "for", "its",
        "their", "his", "her", "two", "some",
    ];
    c.split_whitespace()
        .last()
        .is_none_or(|w| OPEN.contains(&w))
}

fn main() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/data/labeller");
    let banks: Banks = serde_json::from_str(
        &std::fs::read_to_string(format!("{root}/banks.json")).expect("banks.json"),
    )
    .expect("banks.json reads");
    let mut banks = banks.0;
    // Places: names from the places table, a few thousand of them.
    let mut rng = Rng(0x6c61_6265_6c6c_6572);
    let names = raft5fs_indexer::places().names();
    let mut towns: Vec<String> = Vec::new();
    for (i, n) in names.towns.iter().enumerate() {
        if i % 40 == 0 {
            towns.push(n.clone());
        }
    }
    banks.insert("town".into(), towns);
    banks.insert("region".into(), names.regions.clone());
    banks.insert("country".into(), names.countries.clone());
    let mut place: Vec<String> = Vec::new();
    for b in ["town", "region", "country", "place_alias"] {
        place.extend(banks.get(b).cloned().unwrap_or_default());
    }
    // Well-known places and countries come up often: they are what people
    // type most, and some are words too ("turkey", "nice").
    for _ in 0..10 {
        place.extend(names.countries.iter().cloned());
    }
    for _ in 0..20 {
        place.extend(banks["city"].iter().cloned());
    }
    banks.insert("place".into(), place.clone());
    banks.insert("near".into(), place);
    let possessive: Vec<String> = banks["person"].iter().map(|p| format!("{p}'s")).collect();
    banks.insert("person_s".into(), possessive);
    // Content: the bank's subjects, and the corpus's short photo captions.
    if let Ok(path) = raft5fs_eval::fetch()
        && let Ok(bytes) = std::fs::read(path)
        && let Ok(corpus) = raft5fs_eval::corpus::Corpus::decode(&bytes)
    {
        let text = banks.entry("text".into()).or_default();
        text.extend(
            corpus
                .queries
                .iter()
                .filter(|q| q.set == "xm-en-short")
                .map(|q| q.text.to_lowercase())
                .filter(|c| !ends_unfinished(c)),
        );
    }
    let templates: Vec<String> = std::fs::read_to_string(format!("{root}/templates.txt"))
        .expect("templates.txt")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect();
    let dir = out_dir();
    std::fs::create_dir_all(&dir).unwrap();
    let mut files: Vec<(std::fs::File, usize)> = ["train", "dev", "test"]
        .iter()
        .map(|n| {
            (
                std::fs::File::create(dir.join(format!("{n}.jsonl"))).unwrap(),
                0,
            )
        })
        .collect();
    // Every tenth template is for dev, every tenth after it for test.
    let per_template = 25_000 / templates.len().max(1) + 1;
    for (i, t) in templates.iter().enumerate() {
        let parts = parse_template(t);
        let split = match i % 10 {
            3 => 1,
            7 => 2,
            _ => 0,
        };
        for _ in 0..per_template {
            let q = fill(&mut rng, &parts, &banks);
            let (words, labels): (Vec<String>, Vec<String>) = q.into_iter().unzip();
            let line = serde_json::json!({ "words": words, "labels": labels });
            let (f, n) = &mut files[split];
            writeln!(f, "{line}").unwrap();
            *n += 1;
        }
    }
    for (name, (_, n)) in ["train", "dev", "test"].iter().zip(&files) {
        println!("{name}: {n} queries");
    }
    println!("in {}", dir.display());
}
