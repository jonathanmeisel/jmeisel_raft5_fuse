//! GPS rides, runs, hikes and walks for the corpus, made up but realistic:
//! near-topic text that a photo query must not let crowd out photos, and
//! that a query for rides must still find (the `track` set).
//!
//! - Tracks are made the same way each time (a fixed seed): routes that
//!   wander from a start near one of `AREAS`, with points every 400 m, a
//!   rolling height for climb, an activity, a name and a date. Each is
//!   read as raft5fs reads a GPX file (`Track::extracted`, with the places
//!   table), so its text has its places, month, distance and climb.
//! - Their passages and queries are embedded with the pinned models, once,
//!   and kept in the cache (`tracks-<version>-<model>.bin`).
//! - `track` queries ask for an activity in a region ("bike rides in
//!   Vermont"); every track of that activity through that region counts.

use std::path::PathBuf;

use raft5fs_indexer::clip::{self, Clip};
use raft5fs_indexer::embed::{self, TextModel, passage_prefix, query_prefix};
use raft5fs_indexer::{manifest, places};
use raft5fs_search::extract::track::{Track, TrackKind};
use raft5fs_search::record::{Record, Stamp};
use raft5fs_search::text::chunks_with_text;
use raft5fs_search::vector::{CLIP_MODEL, TEXT_MODEL, quantize};
use raft5fs_search::view::MIN_MEANING_WORDS;

use crate::corpus::{Corpus, Query};

/// Changes when what this makes changes, so an old cache isn't used.
const VERSION: u32 = 1;

/// Where tracks start, and how many to make there: centres of towns
/// with roads and trails around them.
const AREAS: [(f64, f64); 16] = [
    (44.4759, -73.2121),  // Burlington, Vermont
    (44.5361, -72.0053),  // Lyndonville, Vermont
    (38.7223, -9.1393),   // Lisbon
    (40.4168, -3.7038),   // Madrid
    (41.3874, 2.1686),    // Barcelona
    (45.1885, 5.7245),    // Grenoble
    (47.3769, 8.5417),    // Zürich
    (48.1351, 11.5820),   // Munich
    (46.4983, 11.3548),   // Bolzano
    (51.4545, -2.5879),   // Bristol
    (42.3601, -71.0589),  // Boston
    (40.0150, -105.2705), // Boulder
    (37.7749, -122.4194), // San Francisco
    (-33.9249, 18.4241),  // Cape Town
    (64.1466, -21.9426),  // Reykjavik
    (-41.2865, 174.7762), // Wellington
];

/// Tracks made in each area.
const PER_AREA: usize = 25;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ride,
    Run,
    Hike,
    Walk,
}

impl Kind {
    const ALL: [Kind; 4] = [Kind::Ride, Kind::Run, Kind::Hike, Kind::Walk];

    /// As files say it.
    fn sport(self) -> &'static str {
        match self {
            Kind::Ride => "cycling",
            Kind::Run => "running",
            Kind::Hike => "hiking",
            Kind::Walk => "walking",
        }
    }

    /// Kilometres, shortest and longest.
    fn km(self) -> (f64, f64) {
        match self {
            Kind::Ride => (20.0, 110.0),
            Kind::Run => (5.0, 22.0),
            Kind::Hike => (6.0, 25.0),
            Kind::Walk => (2.0, 8.0),
        }
    }

    /// Kilometres an hour.
    fn speed(self) -> f64 {
        match self {
            Kind::Ride => 22.0,
            Kind::Run => 11.0,
            Kind::Hike => 4.0,
            Kind::Walk => 5.0,
        }
    }

    fn names(self) -> &'static [&'static str] {
        match self {
            Kind::Ride => &[
                "Morning ride",
                "Gravel loop",
                "Century training",
                "Lunch spin",
                "Hill repeats",
                "Valley road ride",
            ],
            Kind::Run => &[
                "Easy run",
                "Tempo run",
                "Long run",
                "Riverside run",
                "Track intervals",
            ],
            Kind::Hike => &[
                "Ridge hike",
                "Summit trail",
                "Waterfall hike",
                "Forest loop",
            ],
            Kind::Walk => &["Evening walk", "Dog walk", "Old town walk", "Park stroll"],
        }
    }

    /// How a query asks for it.
    fn asked(self) -> &'static [&'static str] {
        match self {
            Kind::Ride => &["bike rides in", "cycling routes in", "rides through"],
            Kind::Run => &["runs in", "running routes in"],
            Kind::Hike => &["hikes in", "hiking trails in"],
            Kind::Walk => &["walks in"],
        }
    }
}

/// A small deterministic generator (SplitMix64).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number in [0, 1).
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[(self.next() % items.len() as u64) as usize]
    }
}

fn haversine(a: (f64, f64), b: (f64, f64)) -> f64 {
    const R: f64 = 6_371_000.0;
    let (la1, la2) = (a.0.to_radians(), b.0.to_radians());
    let dla = la2 - la1;
    let dlo = (b.1 - a.1).to_radians();
    let h = (dla / 2.0).sin().powi(2) + la1.cos() * la2.cos() * (dlo / 2.0).sin().powi(2);
    2.0 * R * h.sqrt().asin()
}

/// "2024-06-12T09:15:00Z" at `ms`.
fn iso(ms: u64) -> String {
    let (y, m, d) = raft5fs_search::filter::civil_from_days((ms / 86_400_000) as i64);
    let s = (ms / 1000) % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        (s / 60) % 60,
        s % 60
    )
}

/// One made-up track near `(lat, lon)`.
fn track(rng: &mut Rng, kind: Kind, centre: (f64, f64)) -> Track {
    let (low, high) = kind.km();
    let km = low + (high - low) * rng.unit();
    let step = 400.0;
    let n = (km * 1000.0 / step) as usize;
    let mut at = (
        centre.0 + (rng.unit() - 0.5) * 0.2,
        centre.1 + (rng.unit() - 0.5) * 0.2,
    );
    let mut heading = rng.unit() * std::f64::consts::TAU;
    let hilly = 20.0 + 200.0 * rng.unit();
    let mut points = Vec::with_capacity(n + 1);
    for i in 0..=n {
        let ele =
            150.0 + hilly * ((i as f64) / 25.0).sin() + 0.3 * hilly * ((i as f64) / 7.0).sin();
        points.push((at.0, at.1, Some(ele)));
        // A loop: the route bends back on itself over its length.
        heading += std::f64::consts::TAU / n.max(1) as f64 + (rng.unit() - 0.5) * 0.3;
        let dlat = step / 111_000.0 * heading.cos();
        let dlon = step / (111_000.0 * at.0.to_radians().cos().max(0.1)) * heading.sin();
        at = (at.0 + dlat, at.1 + dlon);
    }
    let distance: f64 = points
        .windows(2)
        .map(|w| haversine((w[0].0, w[0].1), (w[1].0, w[1].1)))
        .sum();
    // Climb as raft5fs reads it: rises past 5 m of noise.
    let mut climb = 0.0;
    let mut base: Option<f64> = None;
    for e in points.iter().filter_map(|p| p.2) {
        match base {
            None => base = Some(e),
            Some(b) if e > b + 5.0 => {
                climb += e - b;
                base = Some(e);
            }
            Some(b) if e < b => base = Some(e),
            _ => {}
        }
    }
    let day = 18_993 + (rng.next() % 1_400) as i64; // 2022-01-01 onwards
    let start = (day as u64) * 86_400_000 + (6 + rng.next() % 12) * 3_600_000;
    let hours = distance / 1000.0 / kind.speed();
    let planned = rng.unit() < 0.2;
    Track {
        kind: if planned {
            TrackKind::Route
        } else {
            TrackKind::Recorded
        },
        texts: vec![rng.pick(kind.names()).to_string()],
        activity: Some(kind.sport().to_string()),
        start: (!planned).then(|| iso(start)),
        end: (!planned).then(|| iso(start + (hours * 3_600_000.0) as u64)),
        points,
        distance_m: distance,
        climb_m: climb,
    }
}

/// Text to embed: a record, its chunk, and the chunk's text.
type Pending = Vec<(usize, usize, String)>;

/// Tracks and `track` queries, numbered from 1, not yet embedded, and the
/// chunks to embed.
fn make() -> (Vec<Record>, Vec<Query>, Pending) {
    let places = places();
    let mut rng = Rng(0x7261_6674_3566_7374);
    let mut records = Vec::new();
    let mut pending = Vec::new();
    // (kind, region) of each track, for the queries.
    let mut seen: Vec<(Kind, Vec<String>)> = Vec::new();
    for (a, &centre) in AREAS.iter().enumerate() {
        for i in 0..PER_AREA {
            let kind = *rng.pick(&Kind::ALL);
            let t = track(&mut rng, kind, centre);
            let ex = t.extracted(Some(places));
            let regions: Vec<String> = ex
                .extra
                .meta
                .places
                .iter()
                .filter_map(|p| p.region.clone())
                .collect();
            let mut chunks = Vec::new();
            for (c, (chunk, text)) in chunks_with_text(&ex.text).into_iter().enumerate() {
                if chunk.len >= MIN_MEANING_WORDS {
                    pending.push((records.len(), c, text));
                }
                chunks.push(chunk);
            }
            records.push(Record {
                ino: records.len() as u64 + 1,
                at_ms: 1,
                stamp: Stamp {
                    mtime_ns: 1,
                    size: ex.text.len() as u64,
                },
                path: format!("tracks/area{a}/{}-{i}.gpx", kind.sport()),
                kind: ex.kind,
                model: TEXT_MODEL.to_string(),
                chunks,
                extra: ex.extra,
            });
            seen.push((kind, regions));
        }
    }
    // A query for each activity in each region that has three or more.
    let mut queries = Vec::new();
    let mut regions: Vec<String> = seen.iter().flat_map(|s| s.1.clone()).collect();
    regions.sort();
    regions.dedup();
    for region in &regions {
        for kind in Kind::ALL {
            let relevant: Vec<(u64, u8)> = seen
                .iter()
                .enumerate()
                .filter(|(_, s)| s.0 == kind && s.1.contains(region))
                .map(|(i, _)| (i as u64 + 1, 1))
                .collect();
            if relevant.len() < 3 {
                continue;
            }
            queries.push(Query {
                set: "track".to_string(),
                text: format!("{} {region}", rng.pick(kind.asked())),
                relevant,
                vector: Vec::new(),
                clip: Vec::new(),
            });
        }
    }
    (records, queries, pending)
}

fn cache_file() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(|| PathBuf::from("."));
    let model = TEXT_MODEL.replace(['/', '@'], "_");
    base.join("raft5fs/eval")
        .join(format!("tracks-{VERSION}-{model}.bin"))
}

/// The tracks and their queries, embedded: from the cache, else made
/// and embedded now (downloading the models if need be).
pub fn load() -> Result<Corpus, String> {
    let path = cache_file();
    if let Ok(bytes) = std::fs::read(&path)
        && let Ok(c) = Corpus::decode(&bytes)
    {
        return Ok(c);
    }
    eprintln!("making GPS tracks for the corpus (once)…");
    manifest::model("text")
        .fetch(&embed::cache_dir())
        .map_err(|e| e.to_string())?;
    manifest::model("clip")
        .fetch(&clip::cache_dir())
        .map_err(|e| e.to_string())?;
    let text = TextModel::cached();
    let clip = Clip::cached();
    let (mut records, mut queries, pending) = make();
    for batch in pending.chunks(256) {
        let texts: Vec<String> = batch.iter().map(|p| p.2.clone()).collect();
        let vectors = text.embed_now(passage_prefix(), &texts)?;
        for ((r, c, _), v) in batch.iter().zip(vectors) {
            records[*r].chunks[*c].vector = Some(quantize(&v));
        }
    }
    for q in &mut queries {
        q.vector = text
            .embed_now(query_prefix(), std::slice::from_ref(&q.text))?
            .remove(0);
        q.clip = clip.text_now(&q.text)?;
    }
    let corpus = Corpus {
        text_model: TEXT_MODEL.to_string(),
        clip_model: CLIP_MODEL.to_string(),
        records,
        queries,
    };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&path, corpus.encode());
    Ok(corpus)
}

/// Adds `tracks` to `corpus`, numbering their files after its own.
pub fn add(corpus: &mut Corpus, tracks: Corpus) {
    let base = corpus.records.iter().map(|r| r.ino).max().unwrap_or(0);
    for mut r in tracks.records {
        r.ino += base;
        corpus.records.push(r);
    }
    for mut q in tracks.queries {
        for rel in &mut q.relevant {
            rel.0 += base;
        }
        corpus.queries.push(q);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use raft5fs_search::record::DocKind;

    #[test]
    fn tracks_are_the_same_each_time_and_their_queries_have_answers() {
        let (records, queries, pending) = make();
        assert_eq!(records.len(), AREAS.len() * PER_AREA);
        assert!(records.iter().all(|r| r.kind == DocKind::Track));
        assert!(!pending.is_empty());
        assert!(queries.len() >= 20, "{} queries", queries.len());
        assert!(queries.iter().all(|q| q.relevant.len() >= 3));
        let again = make();
        assert_eq!(again.0, records);
        let with_places = records
            .iter()
            .filter(|r| !r.extra.meta.places.is_empty())
            .count();
        assert!(with_places * 10 >= records.len() * 9, "{with_places}");
    }
}
