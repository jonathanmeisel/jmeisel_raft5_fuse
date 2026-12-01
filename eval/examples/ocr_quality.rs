//! Whether photos with text read from them (OCR) hurt other searches, and
//! whether they are found by their text.
//!
//! Usage: `ocr_quality <sets dir> [volumes]`
//!
//! - **Pictures:** each picture in each folder of `<sets dir>` (receipts,
//!   forms, screenshots) becomes a photo record as the indexer writes one:
//!   its image vector, and the text ocrs reads in it under "Text in the
//!   picture:", embedded. Made once and kept beside the sets.
//! - **Queries** ("picture"): for each picture, four words of the longest
//!   line of its known text (not of what OCR read), answered by it.
//! - **Out:** the test corpus (with its GPS tracks) searched three ways:
//!   without the pictures; with them; with them but their text searched by
//!   keywords only (no vectors).

use std::path::{Path, PathBuf};

use raft5fs_eval::corpus::{Corpus, Query};
use raft5fs_eval::{run, split, table};
use raft5fs_indexer::clip::{self, Clip};
use raft5fs_indexer::embed::{self, TextModel, passage_prefix, query_prefix};
use raft5fs_indexer::manifest;
use raft5fs_search::extract::READER;
use raft5fs_search::record::{DocKind, Extra, Record, Stamp};
use raft5fs_search::text::chunks_with_text;
use raft5fs_search::vector::{CLIP_MODEL, TEXT_MODEL, quantize};
use raft5fs_search::view::MIN_MEANING_WORDS;

fn main() {
    let mut args = std::env::args().skip(1);
    let sets = PathBuf::from(args.next().expect("a sets folder"));
    let volumes: usize = args.next().map_or(1, |v| v.parse().expect("volumes"));
    let bytes = std::fs::read(raft5fs_eval::fetch().unwrap()).unwrap();
    let mut corpus = Corpus::decode(&bytes).unwrap();
    raft5fs_eval::tracks::add(&mut corpus, raft5fs_eval::tracks::load().unwrap());
    let pictures = pictures(&sets);
    eprintln!(
        "{} pictures, {} picture queries",
        pictures.records.len(),
        pictures.queries.len()
    );
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let base_queries = corpus.queries.clone();

    println!("\nwithout the pictures, {volumes} volume(s)");
    let results = run(&corpus, &split(&corpus.records, volumes), 50, threads);
    println!("{}", table(&results));

    let mut with = corpus.clone();
    raft5fs_eval::tracks::add(&mut with, pictures.clone());
    println!("\nwith the pictures (keywords and meaning), {volumes} volume(s)");
    let results = run(&with, &split(&with.records, volumes), 50, threads);
    println!("{}", table(&results));

    let mut words_only = corpus;
    let mut plain = pictures;
    for r in &mut plain.records {
        for c in &mut r.chunks {
            c.vector = None;
        }
        r.model = String::new();
    }
    raft5fs_eval::tracks::add(&mut words_only, plain);
    println!("\nwith the pictures, their text by keywords only, {volumes} volume(s)");
    let results = run(
        &words_only,
        &split(&words_only.records, volumes),
        50,
        threads,
    );
    println!("{}", table(&results));
    let _ = base_queries;
}

/// The pictures as records, with their queries: from the cache beside the
/// sets, else made now.
fn pictures(sets: &Path) -> Corpus {
    let cache = sets.join("pictures.bin");
    if let Ok(bytes) = std::fs::read(&cache)
        && let Ok(c) = Corpus::decode(&bytes)
    {
        return c;
    }
    manifest::model("text").fetch(&embed::cache_dir()).unwrap();
    manifest::model("clip").fetch(&clip::cache_dir()).unwrap();
    let text = TextModel::cached();
    let clip = Clip::cached();
    let engine = raft5fs_indexer::ocr::engine().unwrap();
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(sets)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    let mut records = Vec::new();
    let mut queries = Vec::new();
    for dir in dirs {
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("jpg" | "png")))
            .collect();
        files.sort();
        for p in files {
            let bytes = std::fs::read(&p).unwrap();
            let Some(v) = clip.image_now(&bytes, 1).unwrap() else {
                continue;
            };
            let img = image::load_from_memory(&bytes).unwrap();
            let read = raft5fs_indexer::ocr::read(&engine, raft5fs_indexer::ocr::shrink(img))
                .unwrap_or_default();
            let body = format!("{}\n{read}", raft5fs_indexer::ocr::PICTURE_TEXT);
            let ino = records.len() as u64 + 1;
            let mut chunks = Vec::new();
            for (mut chunk, t) in chunks_with_text(&body) {
                if chunk.len >= MIN_MEANING_WORDS {
                    let v = text
                        .embed_now(passage_prefix(), std::slice::from_ref(&t))
                        .unwrap()
                        .remove(0);
                    chunk.vector = Some(quantize(&v));
                }
                chunks.push(chunk);
            }
            records.push(Record {
                ino,
                at_ms: 1,
                stamp: Stamp {
                    mtime_ns: 1,
                    size: bytes.len() as u64,
                },
                path: format!("whatsapp/IMG-20240101-WA{ino:04}.jpg"),
                kind: DocKind::Photo,
                model: TEXT_MODEL.to_string(),
                chunks,
                extra: Extra {
                    reader: READER,
                    image: Some((CLIP_MODEL.to_string(), quantize(&v))),
                    ..Extra::default()
                },
            });
            let truth = std::fs::read_to_string(p.with_extension("txt")).unwrap();
            let line = truth
                .lines()
                .max_by_key(|l| l.split_whitespace().count())
                .unwrap_or("");
            let words: Vec<&str> = line.split_whitespace().take(4).collect();
            if words.len() < 2 {
                continue;
            }
            let q = words.join(" ");
            queries.push(Query {
                set: "picture".into(),
                vector: text
                    .embed_now(query_prefix(), std::slice::from_ref(&q))
                    .unwrap()
                    .remove(0),
                clip: clip.text_now(&q).unwrap(),
                text: q,
                relevant: vec![(ino, 2)],
            });
        }
    }
    let corpus = Corpus {
        text_model: TEXT_MODEL.to_string(),
        clip_model: CLIP_MODEL.to_string(),
        records,
        queries,
    };
    let _ = std::fs::write(&cache, corpus.encode());
    corpus
}
