//! Compares two OCR engines on pictures with known text: `ocrs` (pure
//! Rust) and the `tesseract` program, if it is installed.
//!
//! Usage: `ocr_spike <sets dir> <ocrs models dir> [max side px]`
//!
//! - **Sets:** each folder in `<sets dir>` is a set; each picture in it
//!   (`.jpg`, `.png`) has its text in a `.txt` beside it.
//! - **Models:** `text-detection.onnx` and `text-recognition.onnx`.
//! - **Each picture** is shrunk to at most `max side` pixels (2000 by
//!   default) on its long side first, as the indexer will.
//! - **Out:** for each set and engine, the share of the known words found
//!   (recall), with and without accents, the share of the words read that
//!   are real (precision), and the time per picture.
//!
//! Words are lower case, split at anything not a letter or digit, and two
//! letters or more: what search would match.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use image::DynamicImage;
use image::imageops::FilterType;
use ocrs::{ImageSource, OcrEngine, OcrEngineParams};
use unicode_normalization::UnicodeNormalization;

fn main() {
    let mut args = std::env::args().skip(1);
    let sets = PathBuf::from(args.next().expect("a sets folder"));
    let models = PathBuf::from(args.next().expect("an ocrs models folder"));
    let max: u32 = args.next().map_or(2000, |s| s.parse().expect("a size"));

    let ocrs = OcrEngine::new(OcrEngineParams {
        detection_model: Some(rten::Model::load_file(models.join("text-detection.onnx")).unwrap()),
        recognition_model: Some(
            rten::Model::load_file(models.join("text-recognition.onnx")).unwrap(),
        ),
        ..Default::default()
    })
    .unwrap();
    let tesseract = Command::new("tesseract").arg("--version").output().is_ok();
    let tmp = std::env::temp_dir().join(format!("ocr-spike-{}.png", std::process::id()));

    let mut names: Vec<PathBuf> = std::fs::read_dir(&sets)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    names.sort();
    println!("max side {max} px; tesseract installed: {tesseract}");
    println!(
        "{:<10} {:<10} {:>4} {:>8} {:>10} {:>9} {:>9}",
        "set", "engine", "n", "recall", "no-accent", "precis.", "s/pic"
    );
    for set in names {
        let pics = pictures(&set);
        let mut o = Tally::default();
        let mut t = Tally::default();
        for (pic, truth) in &pics {
            // Some sets name PNG files .jpg: go by the bytes.
            let img = image::load_from_memory(&std::fs::read(pic).unwrap()).unwrap();
            let img = shrink(img, max);
            let start = Instant::now();
            let rgb = img.to_rgb8();
            let src = ImageSource::from_bytes(rgb.as_raw(), rgb.dimensions()).unwrap();
            let input = ocrs.prepare_input(src).unwrap();
            let text = ocrs.get_text(&input).unwrap_or_default();
            o.add(truth, &text, start.elapsed());
            if tesseract {
                img.save(&tmp).unwrap();
                let start = Instant::now();
                let out = Command::new("tesseract")
                    .arg(&tmp)
                    .arg("stdout")
                    .args(["-l", "eng+spa+deu"])
                    .output()
                    .unwrap();
                t.add(
                    truth,
                    &String::from_utf8_lossy(&out.stdout),
                    start.elapsed(),
                );
            }
        }
        let name = set.file_name().unwrap().to_string_lossy().to_string();
        o.print(&name, "ocrs");
        if tesseract {
            t.print(&name, "tesseract");
        }
    }
    let _ = std::fs::remove_file(&tmp);
}

/// Each picture in `dir` with its known text.
fn pictures(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut out: Vec<(PathBuf, String)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("jpg" | "png")))
        .map(|p| {
            let truth = std::fs::read_to_string(p.with_extension("txt")).unwrap();
            (p, truth)
        })
        .collect();
    out.sort();
    out
}

fn shrink(img: DynamicImage, max: u32) -> DynamicImage {
    if img.width().max(img.height()) <= max {
        return img;
    }
    img.resize(max, max, FilterType::Triangle)
}

/// The words search would match in `text`.
fn words(text: &str, fold: bool) -> HashMap<String, u32> {
    let text = if fold {
        text.nfd()
            .filter(|c| !unicode_normalization::char::is_combining_mark(*c))
            .collect::<String>()
    } else {
        text.to_string()
    };
    let mut out = HashMap::new();
    for w in text
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() >= 2)
    {
        *out.entry(w.to_string()).or_insert(0) += 1;
    }
    out
}

/// How many of `want`'s words `got` has, counting repeats.
fn common(want: &HashMap<String, u32>, got: &HashMap<String, u32>) -> u32 {
    want.iter()
        .map(|(w, n)| (*n).min(got.get(w).copied().unwrap_or(0)))
        .sum()
}

#[derive(Default)]
struct Tally {
    n: u32,
    truth: u32,
    found: u32,
    found_folded: u32,
    read: u32,
    real: u32,
    time: Duration,
}

impl Tally {
    fn add(&mut self, truth: &str, text: &str, time: Duration) {
        let want = words(truth, false);
        let got = words(text, false);
        let want_f = words(truth, true);
        let got_f = words(text, true);
        self.n += 1;
        self.truth += want.values().sum::<u32>();
        self.found += common(&want, &got);
        self.found_folded += common(&want_f, &got_f);
        self.read += got.values().sum::<u32>();
        self.real += common(&got, &want);
        self.time += time;
    }

    fn print(&self, set: &str, engine: &str) {
        let share = |a: u32, b: u32| if b == 0 { 0.0 } else { a as f64 / b as f64 };
        println!(
            "{:<10} {:<10} {:>4} {:>8.3} {:>10.3} {:>9.3} {:>9.2}",
            set,
            engine,
            self.n,
            share(self.found, self.truth),
            share(self.found_folded, self.truth),
            share(self.real, self.read),
            self.time.as_secs_f64() / self.n.max(1) as f64
        );
    }
}
