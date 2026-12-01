//! Measures the "looks like text" score (raft5fs-indexer's `texty`): how
//! many pictures with text it picks, and how many ordinary photos.
//!
//! Usage: `texty <sets dir>`
//!
//! - **With text:** each picture in each folder of `<sets dir>` (receipts,
//!   forms, screenshots); their image vectors are made here.
//! - **Without text:** the test corpus's XM3600 photos, by their stored
//!   image vectors. A few of them show signs or labels, so a share of them
//!   picked is a bound, not all wrong.
//! - **Out:** for thresholds around the pinned one (`models.json`
//!   `models.clip.texty`), the share of each set picked and the share of
//!   ordinary photos picked.

use std::path::PathBuf;

use raft5fs_eval::corpus::Corpus;
use raft5fs_indexer::clip::{self, Clip};
use raft5fs_indexer::manifest;
use raft5fs_indexer::texty::Texty;
use raft5fs_search::record::DocKind;

fn main() {
    let sets = PathBuf::from(std::env::args().nth(1).expect("a sets folder"));
    manifest::model("clip").fetch(&clip::cache_dir()).unwrap();
    let clip = Clip::cached();
    let texty = Texty::new(&clip).unwrap();

    let corpus = Corpus::decode(&std::fs::read(raft5fs_eval::fetch().unwrap()).unwrap()).unwrap();
    let ordinary: Vec<f32> = corpus
        .records
        .iter()
        .filter(|r| r.kind == DocKind::Photo)
        .filter_map(|r| r.extra.image.as_ref())
        .filter(|(_, v)| !v.values.is_empty())
        .map(|(_, v)| {
            let x: Vec<f32> = v.values.iter().map(|&q| q as f32 * v.scale).collect();
            texty.score(&x)
        })
        .collect();

    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&sets)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    let mut scored: Vec<(String, Vec<f32>)> = Vec::new();
    for dir in dirs {
        let mut scores = Vec::new();
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if !matches!(p.extension().and_then(|e| e.to_str()), Some("jpg" | "png")) {
                continue;
            }
            if let Some(v) = clip.image_now(&std::fs::read(&p).unwrap(), 1).unwrap() {
                scores.push(texty.score(&v));
            }
        }
        scored.push((dir.file_name().unwrap().to_string_lossy().into(), scores));
    }

    let share = |s: &[f32], t: f32| s.iter().filter(|&&x| x >= t).count() as f64 / s.len() as f64;
    let pinned = texty.threshold();
    print!("{:>9}", "threshold");
    for (name, s) in &scored {
        print!(" {:>9}", format!("{name}({})", s.len()));
    }
    println!(" {:>9}", format!("photos({})", ordinary.len()));
    for step in -10..=10 {
        let t = pinned + step as f32 * 0.005;
        print!("{:>9.3}", t);
        for (_, s) in &scored {
            print!(" {:>9.3}", share(s, t));
        }
        println!(
            " {:>9.3}{}",
            share(&ordinary, t),
            if step == 0 { "  <- pinned" } else { "" }
        );
    }
}
