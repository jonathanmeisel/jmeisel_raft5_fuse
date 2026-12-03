//! What the RAW reader finds in real camera files: each file's preview
//! (its kind and size in pixels), the bytes read for it, and its EXIF
//! facts. For checking the reader against cameras' own layouts.
//!
//! Usage: `raw_samples [--out DIR] <file>...`. The files are read as the
//! indexer reads them: the head, then the ranges the reader asks for.
//! With `--out`, each preview is written to DIR to look at.

use std::io::{Read, Seek, SeekFrom};

use raft5fs_search::extract::reader::MAX_ROUNDS;
use raft5fs_search::extract::{Input, Reads, sniff};

/// A JPEG's size in pixels, from its frame header.
fn jpeg_size(b: &[u8]) -> Option<(u16, u16)> {
    let mut at = 2;
    while let Some(&[0xFF, marker, hi, lo]) = b.get(at..at + 4) {
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        if (0xC0..=0xCF).contains(&marker) && ![0xC4, 0xC8, 0xCC].contains(&marker) {
            let f = b.get(at + 5..at + 9)?;
            return Some((
                u16::from_be_bytes([f[2], f[3]]),
                u16::from_be_bytes([f[0], f[1]]),
            ));
        }
        at += 2 + len;
    }
    None
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let out = match args.iter().position(|a| a == "--out") {
        Some(i) => {
            let dir = args.remove(i + 1);
            args.remove(i);
            Some(dir)
        }
        None => None,
    };
    for path in args {
        let name = path.rsplit('/').next().unwrap_or(&path).to_string();
        let mut file = std::fs::File::open(&path).unwrap();
        let size = file.metadata().unwrap().len();
        let mut read = |at: u64, len: u64| {
            let mut b = vec![0; len.min(size.saturating_sub(at)) as usize];
            file.seek(SeekFrom::Start(at)).unwrap();
            file.read_exact(&mut b).unwrap();
            b
        };
        let format = sniff::detect(&name, &read(0, sniff::SNIFF_BYTES as u64));
        let reader = format.reader();
        let Reads::Ranges { head } = reader.reads() else {
            println!("{name}: {format:?}, not read in ranges");
            continue;
        };
        let mut got = Input::of_size(size);
        got.add(0, read(0, head.min(size)));
        let mut rounds = 1;
        for _ in 0..MAX_ROUNDS {
            let want = reader.more(&name, &got);
            if want.is_empty() {
                break;
            }
            rounds += 1;
            for (at, len) in want {
                got.add(at, read(at, len));
            }
        }
        println!(
            "{name}: {format:?}, {} MB, read {} KB in {rounds} rounds",
            size >> 20,
            got.read_len() >> 10
        );
        match reader.picture(&got) {
            Some(p) if p.starts_with(b"BM") => {
                let w = u32::from_le_bytes(p[18..22].try_into().unwrap());
                let h = u32::from_le_bytes(p[22..26].try_into().unwrap());
                println!("  picture: BMP thumbnail {w}x{h}");
            }
            Some(p) => {
                let orientation = raft5fs_search::extract::photo::photo_info(&p).orientation;
                let (w, h) = jpeg_size(&p).unwrap_or((0, 0));
                println!("  picture: JPEG {w}x{h}, orientation {orientation}");
                if let Some(dir) = &out {
                    std::fs::write(format!("{dir}/{name}.jpg"), &*p).unwrap();
                }
            }
            None => println!("  picture: none"),
        }
        match reader.extract(&name, &got, None) {
            Some(ex) => {
                let m = &ex.extra.meta;
                println!(
                    "  text: {:?}\n  when_ms {}, at {:?}, camera {:?}, size {}x{}",
                    ex.text, ex.extra.when_ms, ex.extra.at, m.camera, m.width, m.height
                );
            }
            None => println!("  extract: none"),
        }
    }
}
