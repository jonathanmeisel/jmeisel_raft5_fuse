//! How often the indexer's language check (raft5fs-embed's `language`)
//! keeps real text and lets made-up text through: the numbers its limits
//! were chosen by.
//!
//! - **Real text:** the test corpus's chunk previews (English, Spanish,
//!   German), whole and cut into 3-8 word lines, as OCR reads them; and
//!   any `SAMPLE_FILES` (colon-separated paths), chunked as the indexer
//!   does, read as prose or as code by their names.
//! - **Made-up text:** recovery codes, hashes, base64, UUIDs, OCR noise,
//!   random letters and badly misread text, the same each run.
//! - **Read from pictures** (`OCR_TEXT`, `OCR_NOTEXT`: folders of pictures
//!   with and without text): each line ocrs reads, with how sure it is,
//!   kept in `ocr.json` beside them. Reports the lines kept
//!   (`MIN_LINE_CONFIDENCE`), and the pictures whose kept text would be
//!   embedded. `SHOW_OCR` prints them.
//!
//! Usage: `language_check [corpus.bin]`

use raft5fs_embed::Tokenizer;
use raft5fs_embed::language::{Expect, Reading};
use raft5fs_eval::corpus::Corpus;
use raft5fs_indexer::embed::cache_dir;
use raft5fs_indexer::{manifest, ocr};
use raft5fs_search::extract::formats;
use raft5fs_search::filter::FileType;

/// A small, fixed random source, so each run makes the same noise.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick(&mut self, from: &str) -> char {
        let chars: Vec<char> = from.chars().collect();
        chars[self.below(chars.len())]
    }
    fn word(&mut self, from: &str, len: usize) -> String {
        (0..len).map(|_| self.pick(from)).collect()
    }
    /// `text` with a third of its letters dropped or swapped for others
    /// that look alike, as bad OCR reads it.
    fn misread(&mut self, text: &str) -> String {
        text.chars()
            .filter_map(|c| match self.below(9) {
                0 => None,
                1 | 2 => Some(self.pick("il1|rnmvwce.,")),
                _ => Some(c),
            })
            .collect()
    }
}

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const ALNUM: &str = "abcdefghijklmnopqrstuvwxyz0123456789";
const HEX: &str = "0123456789abcdef";
const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/// What OCR makes of edges, textures and small print.
const OCR: &str = "aeilnorstmwvxIlLTEFHN1|!.,-:;'\"_=~()[]/\\ ";

/// `n` made-up texts of each kind.
fn made_up(n: usize, real: &[String]) -> Vec<(&'static str, Vec<String>)> {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut kinds: Vec<(&'static str, Vec<String>)> = Vec::new();
    let mut add = |kind: &'static str, text: String| match kinds.iter_mut().find(|k| k.0 == kind) {
        Some(k) => k.1.push(text),
        None => kinds.push((kind, vec![text])),
    };
    for _ in 0..n {
        let codes: Vec<String> = (0..10)
            .map(|_| format!("{}-{}", rng.word(ALNUM, 5), rng.word(ALNUM, 5)))
            .collect();
        add("recovery codes", codes.join("\n"));
        let hashes: Vec<String> = (0..4).map(|_| rng.word(HEX, 64)).collect();
        add("hashes", hashes.join(" "));
        add("base64", rng.word(B64, 300));
        let uuids: Vec<String> = (0..8)
            .map(|_| {
                let parts: Vec<String> =
                    [8, 4, 4, 4, 12].iter().map(|&n| rng.word(HEX, n)).collect();
                parts.join("-")
            })
            .collect();
        add("uuids", uuids.join(" "));
        let noise: Vec<String> = (0..60)
            .map(|_| {
                let len = 1 + rng.below(4);
                rng.word(OCR, len)
            })
            .collect();
        add("ocr noise", noise.join(" "));
        let letters: Vec<String> = (0..50)
            .map(|_| {
                let len = 2 + rng.below(6);
                rng.word(LOWER, len)
            })
            .collect();
        add("random letters", letters.join(" "));
        let text = real[rng.below(real.len())].clone();
        add("misread text", rng.misread(&text));
    }
    kinds
}

/// 3-8 word lines of `real` (one from each tenth text), the same misread,
/// and lines of OCR noise.
fn lines(real: &[String]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut rng = Rng(7);
    let mut good = Vec::new();
    for text in real.iter().step_by(10) {
        let words: Vec<&str> = text.split_whitespace().collect();
        let n = 3 + rng.below(6);
        if words.len() > n {
            good.push(words[..n].join(" "));
        }
    }
    let misread = good.iter().map(|l| rng.misread(l)).collect();
    let noise = (0..2000)
        .map(|_| {
            let n = 3 + rng.below(6);
            let words: Vec<String> = (0..n)
                .map(|_| {
                    let len = 1 + rng.below(4);
                    rng.word(OCR, len)
                })
                .collect();
            words.join(" ")
        })
        .collect();
    (good, misread, noise)
}

fn pass_rate(tok: &Tokenizer, texts: &[String], expect: Expect) -> f64 {
    let pass = texts
        .iter()
        .filter(|t| Reading::of(tok, t).passes(expect))
        .count();
    100.0 * pass as f64 / texts.len().max(1) as f64
}

/// Each picture in `dir` and the lines read in it, with how sure the
/// model is of each: read once, and kept in `dir/ocr.json`.
fn read_pictures(dir: &std::path::Path) -> Vec<(String, Vec<(String, f32)>)> {
    let kept = dir.join("ocr.json");
    if let Ok(bytes) = std::fs::read(&kept) {
        return serde_json::from_slice(&bytes).expect("ocr.json");
    }
    let engine = ocr::engine().expect("the OCR models");
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("the pictures' folder")
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".jpg") || n.ends_with(".png"))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let Ok(img) = image::open(dir.join(&name)) else {
            continue;
        };
        let lines = ocr::lines(&engine, ocr::shrink(img))
            .into_iter()
            .filter(|l| l.text.trim().chars().count() > 1)
            .map(|l| (l.text, l.confidence))
            .collect();
        out.push((name, lines));
    }
    std::fs::write(&kept, serde_json::to_vec_pretty(&out).unwrap()).unwrap();
    out
}

/// How the pictures in folder `var` fare: lines kept, and pictures whose
/// kept text would be embedded, as a photo's (it reads as language, with
/// `PHOTO_TEXT_MIN_WORDS` words).
fn pictures(tok: &Tokenizer, what: &str, var: &str) {
    let Some(dir) = std::env::var_os(var) else {
        return;
    };
    let show = std::env::var_os("SHOW_OCR").is_some();
    let read = read_pictures(std::path::Path::new(&dir));
    let (mut lines, mut kept, mut some, mut embedded) = (0, 0, 0, 0);
    for (name, all) in &read {
        let text: Vec<&str> = all
            .iter()
            .filter(|(_, c)| *c >= ocr::MIN_LINE_CONFIDENCE)
            .map(|(t, _)| t.as_str())
            .collect();
        lines += all.len();
        kept += text.len();
        let text = text.join("\n");
        let words = text
            .split_whitespace()
            .filter(|w| w.chars().any(char::is_alphabetic))
            .count();
        let embeds =
            words >= ocr::PHOTO_TEXT_MIN_WORDS && Reading::of(tok, &text).passes(Expect::Prose);
        some += usize::from(!all.is_empty());
        embedded += usize::from(embeds);
        if show && !all.is_empty() {
            println!("    {name}: embedded {embeds}");
            for (t, c) in all {
                println!("      {c:.2} {t}");
            }
        }
    }
    println!(
        "  {what:<32} {:>6}  {some} read some text; lines kept {kept} of {lines}; {embedded} embedded",
        read.len()
    );
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| raft5fs_eval::fetch().expect("the test corpus"));
    let corpus = Corpus::decode(&std::fs::read(&path).expect("read the corpus")).expect("decode");
    let m = manifest::model("text");
    let dir = cache_dir();
    m.fetch(&dir).expect("the text model's files");
    let bytes = std::fs::read(dir.join(&m.file("tokenizer").local)).expect("the tokenizer");
    let tok = Tokenizer::read(&bytes).expect("a tokenizer");
    let both = |what: &str, texts: &[String]| {
        println!(
            "  {what:<32} {:>6}  prose {:6.2}%  code {:6.2}%",
            texts.len(),
            pass_rate(&tok, texts, Expect::Prose),
            pass_rate(&tok, texts, Expect::Code),
        )
    };

    let real: Vec<String> = corpus
        .records
        .iter()
        .flat_map(|r| r.chunks.iter().map(|c| c.preview.clone()))
        .filter(|p| p.split_whitespace().count() >= 8)
        .collect();
    println!("Passing (real text should, made-up text shouldn't):");
    both("real: chunk previews", &real);
    let (good, misread, noise) = lines(&real);
    both("real: 3-8 word lines", &good);
    both("made up: misread lines", &misread);
    both("made up: ocr noise lines", &noise);
    for (kind, texts) in made_up(200, &real) {
        both(&format!("made up: {kind}"), &texts);
    }
    pictures(&tok, "pictures with text", "OCR_TEXT");
    pictures(&tok, "pictures without text", "OCR_NOTEXT");
    if let Ok(files) = std::env::var("SAMPLE_FILES") {
        for path in files.split(':') {
            let text = std::fs::read_to_string(path).unwrap_or_default();
            let chunks: Vec<String> = raft5fs_search::text::chunks_with_text(&text)
                .into_iter()
                .map(|(_, t)| t)
                .collect();
            let code = formats::row_of(&formats::extension(path))
                .is_some_and(|r| r.file_type == FileType::Code);
            let expect = if code { Expect::Code } else { Expect::Prose };
            println!(
                "  {path}: {:.0}% of {} chunks pass, as {expect:?}",
                pass_rate(&tok, &chunks, expect),
                chunks.len()
            );
        }
    }
}
