//! Compares the query labeller (with `query::labels::from_labels`) with
//! the rules (`query::parse`), on two sets:
//!
//! - data/parse.json: queries written beside the rules, with the filter
//!   and text each should give.
//! - The dev and test splits of build_query_data (templates training
//!   never saw). What each query should give is its true labels read by
//!   `from_labels`. The vocabulary holds every place, person, camera and
//!   volume the split's labels name, as an index of those files would.
//!
//!   cargo run -p raft5fs-eval --release --example compare_labeller [labeller.gguf]
//!
//! For each set and reader: the share of queries read exactly, wrong
//! terms over terms made, and missed terms over terms expected (as
//! `raft5fs-eval parse`). On the splits, words labelled O don't count in
//! the text, nor small words (`SMALL`) anywhere. The labeller's least
//! confidence (`minConfidence`) is swept on dev.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

use raft5fs_embed::{Labeller, MappedRows, Pooling, TextModel, TextOptions};
use raft5fs_eval::parse::{Report, Set, pinned, terms_of};
use raft5fs_search::filter::Filter;
use raft5fs_search::geo::Place;
use raft5fs_search::query::labels::{
    KINDS, LABELS, Labelled, from_labels, span_kinds, words_from_tokens,
};
use raft5fs_search::query::{Parsed, Vocabulary, parse};
use raft5fs_search::record::Meta;
use raft5fs_search::vector::TEXT_MODEL;
use serde::Deserialize;

/// Small words that don't count in the text: search embeds the text, so
/// they barely change what it finds.
const SMALL: &[&str] = &[
    "a", "an", "the", "of", "my", "our", "me", "i", "for", "at", "in", "on", "to", "with", "from",
    "by", "and", "or",
];

const SWEEP: &[f32] = &[0.0, 0.3, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95];

#[derive(Deserialize)]
struct Line {
    words: Vec<String>,
    labels: Vec<String>,
}

fn dir() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("raft5fs/labeller")
}

/// The pinned text model with f32 weights, as native clients run it.
fn base_model() -> TextModel {
    let models = raft5fs_indexer::embed::cache_dir();
    let m = raft5fs_indexer::manifest::model("text");
    m.fetch(&models).expect("the text model downloads");
    let at = |role: &str| models.join(&m.file(role).local);
    let tokenizer = std::fs::read(at("tokenizer")).expect("the tokenizer");
    let rows = MappedRows::open(&at("table")).expect("the word table");
    TextModel::load(
        &mut BufReader::new(File::open(at("body")).expect("the body")),
        &tokenizer,
        Box::new(rows),
        TextOptions {
            pooling: Pooling::Mean,
            max_tokens: 512,
            dense: true,
        },
    )
    .expect("the text model loads")
}

/// What the labeller says of each word of `query`.
fn label(model: &TextModel, labeller: &Labeller, query: &str) -> Option<Vec<Labelled>> {
    let out = model.label(labeller, &format!("query: {query}")).ok()?;
    words_from_tokens(query, &out.word_starts, &out.scores)
}

/// A split's queries, each with its true labels.
fn split(name: &str) -> Vec<Vec<Labelled>> {
    let file = File::open(dir().join(format!("{name}.jsonl"))).expect("run build_query_data first");
    BufReader::new(file)
        .lines()
        .map(|line| {
            let line: Line = serde_json::from_str(&line.unwrap()).unwrap();
            line.words
                .into_iter()
                .zip(&line.labels)
                .map(|(word, l)| Labelled {
                    word,
                    label: LABELS.iter().position(|x| x == l).expect("a known label"),
                    confidence: 1.0,
                })
                .collect()
        })
        .collect()
}

/// The words of `query`'s spans of kind `kind`.
fn spans_of_kind(query: &[Labelled], kind: &str) -> Vec<Vec<String>> {
    let kinds = span_kinds();
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut open = false;
    for w in query {
        let (k, begins) = kinds[w.label];
        let this = k.is_some_and(|k| KINDS[k] == kind);
        if this && open && !begins {
            out.last_mut().unwrap().push(w.word.to_lowercase());
        } else if this {
            out.push(vec![w.word.to_lowercase()]);
        }
        open = this;
    }
    out
}

/// A vocabulary with every name the split's labels give.
fn vocabulary(queries: &[Vec<Labelled>]) -> Vocabulary {
    let mut v = Vocabulary::default();
    let strip = |w: &[String], drop: &[&str]| -> String {
        w.iter()
            .filter(|x| !drop.contains(&x.as_str()))
            .cloned()
            .collect::<Vec<_>>()
            .join(" ")
    };
    for q in queries {
        for kind in ["PLACE", "NEAR"] {
            for s in spans_of_kind(q, kind) {
                let name = strip(&s, &["the", "my", "our"]);
                // Too short to tell from a word ("me" for Maine).
                if name.chars().count() < 3 {
                    continue;
                }
                let meta = Meta {
                    places: vec![Place {
                        town: Some(name),
                        region: None,
                        region_local: None,
                        country: None,
                        code: None,
                    }],
                    ..Meta::default()
                };
                v.add_located(&meta, Some((0, 0)));
            }
        }
        for s in spans_of_kind(q, "PERSON") {
            let n = s.join(" ");
            v.add_person(n.strip_suffix("'s").unwrap_or(&n));
        }
        for s in spans_of_kind(q, "CAMERA") {
            v.add_meta(&Meta {
                camera: strip(&s, &["my", "the", "a", "an", "old"]),
                ..Meta::default()
            });
        }
        for s in spans_of_kind(q, "VOLUME") {
            let n = strip(&s, &["the"]);
            v.add_volume(n.strip_suffix(" folder").unwrap_or(&n));
        }
    }
    v
}

/// Adds one query to `r`: what a reader gave against what it should
/// give, with words in `noise` not counting in the text.
fn add(r: &mut Report, query: &str, got: &Parsed, want: (&Filter, &str), noise: &BTreeSet<String>) {
    let (g, w) = (terms_of(&got.filter), terms_of(want.0));
    let text = |s: &str| -> Vec<String> {
        s.split_whitespace()
            .map(str::to_lowercase)
            .filter(|x| !noise.contains(x) && !SMALL.contains(&x.as_str()))
            .collect()
    };
    r.queries += 1;
    r.made += g.len();
    r.expected += w.len();
    r.wrong += g.difference(&w).count();
    r.missed += w.difference(&g).count();
    if g == w && text(&got.text) == text(want.1) {
        r.exact += 1;
    } else if r.misses.len() < 25 {
        let show = |t: &BTreeSet<String>, s: &str| {
            format!(
                "[{}] {s:?}",
                t.iter().cloned().collect::<Vec<_>>().join(" ")
            )
        };
        r.misses
            .push((query.to_string(), show(&g, &got.text), show(&w, want.1)));
    }
}

fn line(name: &str, r: &Report) {
    println!(
        "  {name:24} {:5.1}% exact; wrong {:4.1}% of {}; missed {:4.1}% of {}",
        100.0 * r.exact_share(),
        100.0 * r.wrong_share(),
        r.made,
        100.0 * r.missed_share(),
        r.expected
    );
}

/// The rules and the labeller (at each least confidence in `sure`) on a
/// split.
fn on_split(
    model: &TextModel,
    labeller: &Labeller,
    name: &str,
    now: u64,
    sure: &[f32],
) -> (Report, Vec<Report>) {
    let queries = split(name);
    let vocab = vocabulary(&queries);
    let mut rules = Report::default();
    let mut by_sure: Vec<Report> = sure.iter().map(|_| Report::default()).collect();
    for q in &queries {
        let text: String = q
            .iter()
            .map(|w| w.word.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let noise: BTreeSet<String> = q
            .iter()
            .filter(|w| span_kinds()[w.label].0.is_none())
            .map(|w| w.word.to_lowercase())
            .collect();
        let want = from_labels(q, &vocab, now, 0, 0.0);
        let want = (&want.filter, want.text.as_str());
        add(
            &mut rules,
            &text,
            &parse(&text, &vocab, now, 0),
            want,
            &noise,
        );
        let labelled = label(model, labeller, &text);
        for (r, &s) in by_sure.iter_mut().zip(sure) {
            let got = match &labelled {
                Some(words) => from_labels(words, &vocab, now, 0, s),
                None => parse(&text, &vocab, now, 0),
            };
            add(r, &text, &got, want, &noise);
        }
    }
    (rules, by_sure)
}

fn on_pinned(model: &TextModel, labeller: &Labeller, set: &Set, sure: f32) -> (Report, Report) {
    let vocab = set.vocabulary();
    let now = set.now_ms();
    let (mut rules, mut labels) = (Report::default(), Report::default());
    let none = BTreeSet::new();
    for case in &set.queries {
        let (want, rest) = Filter::parse_syntax(&case.filter, 0);
        assert!(rest.is_empty(), "{:?} is all terms", case.filter);
        let want = (&want, case.text.as_str());
        add(
            &mut rules,
            &case.query,
            &parse(&case.query, &vocab, now, 0),
            want,
            &none,
        );
        let got = match label(model, labeller, &case.query) {
            Some(words) => from_labels(&words, &vocab, now, 0, sure),
            None => parse(&case.query, &vocab, now, 0),
        };
        add(&mut labels, &case.query, &got, want, &none);
    }
    (rules, labels)
}

fn misses(r: &Report) {
    for (q, got, want) in &r.misses {
        println!("    {q:?}\n        got  {got}\n        want {want}");
    }
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| dir().join("labeller.gguf"));
    let model = base_model();
    let labeller = Labeller::load(
        &mut BufReader::new(File::open(&path).expect("a labeller file")),
        TEXT_MODEL,
        true,
    )
    .expect("the labeller loads");
    let set = pinned();
    let now = set.now_ms();

    println!("dev (least confidence swept):");
    let (rules, swept) = on_split(&model, &labeller, "dev", now, SWEEP);
    line("rules", &rules);
    for (s, r) in SWEEP.iter().zip(&swept) {
        line(&format!("labeller, sure >= {s}"), r);
    }
    // The least confidence with the most exact, of those whose wrong share
    // is at most the rules' (or 1%).
    let pick = SWEEP
        .iter()
        .zip(&swept)
        .filter(|(_, r)| r.wrong_share() <= rules.wrong_share().max(0.01))
        .max_by(|a, b| a.1.exact_share().total_cmp(&b.1.exact_share()))
        .map(|(s, _)| *s)
        .unwrap_or(0.9);
    println!("chosen least confidence: {pick}");

    println!("test:");
    let (rules, swept) = on_split(&model, &labeller, "test", now, &[pick]);
    line("rules", &rules);
    line("labeller", &swept[0]);
    println!("  some rules misses:");
    misses(&rules);
    println!("  some labeller misses:");
    misses(&swept[0]);

    println!("data/parse.json:");
    let (rules, labels) = on_pinned(&model, &labeller, &set, pick);
    line("rules", &rules);
    line("labeller", &labels);
    println!("  some labeller misses:");
    misses(&labels);
}
