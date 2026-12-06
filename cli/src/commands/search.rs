//! `raft5fs index` and `raft5fs search`.

use clap::Args;
use raft5fs_client::cli::Context;
use raft5fs_client::indexer::open::{self, Opened};
#[cfg(feature = "index")]
use raft5fs_client::indexer::{
    Embed, ImageEmbed, IndexerConfig, PassKind, PassStats, describe, index_claimed,
    indexable_volumes, new_id, survey,
};
use raft5fs_client::indexer::{MemoryCache, SegmentCache, cache_base, disk_cache};
use raft5fs_client::vault::Vault;
#[cfg(feature = "index")]
use raft5fs_indexer::clip::ImageEmbedder;
#[cfg(feature = "index")]
use raft5fs_indexer::embed::Embedder;
#[cfg(feature = "index")]
use raft5fs_indexer::{Native, native_tools};
use raft5fs_proto::errno;
#[cfg(feature = "index")]
use raft5fs_proto::types::size_text;
use raft5fs_search::filter::{FileType, Sort};
use raft5fs_search::index::Index;
#[cfg(feature = "index")]
use raft5fs_search::query::suggest;
use raft5fs_search::query::{self, Vocabulary};
use raft5fs_search::vector::{CLIP_MODEL, TEXT_MODEL as MODEL};
use raft5fs_search::view::QueryVector;
use std::sync::Arc;
use tokio::runtime::Runtime;

use super::{ConnectArgs, Outcome, log_in, runtime};

/// Indexes volumes for search now, in the foreground. Mounts, WebDAV
/// servers and the web app also index in the background. Only the
/// owner's switch (`raft5fs volume indexing`) stops a volume being
/// indexed.
#[derive(Args)]
#[command(verbatim_doc_comment)]
pub struct IndexArgs {
    /// Volumes to index, as your root shows them. By default, every
    /// volume you can write.
    pub volumes: Vec<String>,
    /// Walk the whole volume, not only what the activity log says changed.
    #[arg(long)]
    pub full: bool,
    /// Read everything and say how big the index would be. Stores nothing.
    #[arg(long, conflicts_with = "full")]
    pub dry_run: bool,
    /// Show how far indexing got in each volume. Changes nothing.
    #[arg(long, conflicts_with_all = ["full", "dry_run"])]
    pub status: bool,
    /// Check how much searching only the nearest clusters loses, on each
    /// volume's own vectors and file names. Changes nothing.
    #[arg(long, conflicts_with_all = ["full", "dry_run", "status"])]
    pub check_recall: bool,
    /// Show what the index holds for one file, as your root shows its
    /// path ("/photos/2024/IMG_0412.jpg"): the facts filters read, and what
    /// search matches it by. Changes nothing.
    #[arg(long, value_name = "PATH", conflicts_with_all = ["full", "dry_run", "status", "check_recall"])]
    pub show: Option<String>,
    /// List the photos that look like they hold text (screenshots,
    /// receipts, documents), which indexing reads the text of, judged by
    /// their stored image vectors. Changes nothing and downloads no photo.
    #[arg(long, conflicts_with_all = ["full", "dry_run", "status", "check_recall", "show"])]
    pub texty_report: bool,
    /// Don't read the text in pictures (OCR) on this device, for a slow
    /// machine: another device does. `RAFT5FS_OCR=off` does the same for
    /// mounts and WebDAV servers.
    #[arg(long)]
    pub no_ocr: bool,
}

#[derive(Args)]
#[command(verbatim_doc_comment)]
pub struct SearchArgs {
    /// What to look for: words, and filters such as `type:photo`,
    /// `place:PT`, `date:2024-06..2024-09`, `size:>10MB`, `by:alice` or
    /// `-type:pdf` (docs/user-guide/search.md lists them all).
    pub query: String,
    /// Leave out a filter the query was read as, by its id (as the
    /// `Filters:` line shows it). May be given more than once.
    #[arg(long = "without", value_name = "ID")]
    pub without: Vec<String>,
    /// Under each result, show how its score was made: its grade in each
    /// list (file names, keywords, meaning, what a photo shows), and for
    /// meaning and photos how far it stands above chance.
    #[arg(long)]
    pub explain: bool,
    /// Search only these volumes, as your root shows them, or one folder
    /// in a volume (`photos/2024`): that folder and what is under it. By
    /// default, every volume you can read that has an index.
    #[arg(long = "in", value_name = "VOLUME")]
    pub volumes: Vec<String>,
    /// How many results to show.
    #[arg(long, default_value_t = 20)]
    pub limit: usize,
    /// Read the query with the rules only, not the query labeller (to
    /// compare them).
    #[arg(long)]
    pub rules: bool,
}

/// The query's vectors: for meaning, if any volume has text vectors, and
/// for what photos show, if any has photos with image vectors.
#[cfg(feature = "index")]
fn query_vectors(
    runtime: &Runtime,
    views: &[&Index],
    query: &str,
) -> (Option<Vec<f32>>, Option<Vec<f32>>) {
    let text = if views.iter().any(|v| v.has_model(MODEL)) {
        match runtime.block_on(Embedder::cached().query(query)) {
            Ok(v) => Some(v),
            Err(e) => {
                eprintln!("warning: searching by words only: {e}");
                None
            }
        }
    } else {
        None
    };
    let image = if views.iter().any(|v| v.has_image_model(CLIP_MODEL)) {
        match runtime.block_on(ImageEmbedder::cached().query(query)) {
            Ok(v) => Some(v),
            Err(e) => {
                eprintln!("warning: photos not searched by what they show: {e}");
                None
            }
        }
    } else {
        None
    };
    (text, image)
}

/// A type the query's words may mean (`query::suggest`), when it names
/// none: "excel" may mean spreadsheets.
#[cfg(feature = "index")]
fn suggested_type(runtime: &Runtime, unknown: &[String]) -> Option<FileType> {
    let types = suggest::pinned()?;
    let words = suggest::candidates(unknown);
    if words.is_empty() {
        return None;
    }
    let embedder = Embedder::cached();
    let mut vectors = Vec::new();
    for w in &words {
        vectors.push((w.clone(), runtime.block_on(embedder.query(w)).ok()?));
    }
    suggest::suggest(types, &vectors)
}

#[cfg(not(feature = "index"))]
fn suggested_type(_: &Runtime, _: &[String]) -> Option<FileType> {
    None
}

/// What the query labeller says of `query`'s words, unless `rules`, or
/// there is none.
#[cfg(feature = "index")]
fn labelled_query(query: &str, rules: bool) -> Option<Vec<query::labels::Labelled>> {
    if rules {
        return None;
    }
    match Embedder::cached().0.label_query(query) {
        Ok(words) => words,
        Err(e) => {
            eprintln!("warning: the query is read by rules only: {e}");
            None
        }
    }
}

#[cfg(not(feature = "index"))]
fn labelled_query(_: &str, _: bool) -> Option<Vec<query::labels::Labelled>> {
    None
}

/// A build without the models: words, places and dates only.
#[cfg(not(feature = "index"))]
fn query_vectors(_: &Runtime, views: &[&Index], _: &str) -> (Option<Vec<f32>>, Option<Vec<f32>>) {
    if views
        .iter()
        .any(|v| v.has_model(MODEL) || v.has_image_model(CLIP_MODEL))
    {
        eprintln!("note: this build has no search models: searching by words only");
    }
    (None, None)
}

/// This machine's name, for the status that search shows.
#[cfg(feature = "index")]
pub fn device_name() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is valid for its whole length, and gethostname writes
    // at most that much.
    let ok = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0;
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    if ok && end > 0 {
        String::from_utf8_lossy(&buf[..end]).into_owned()
    } else {
        "this computer".into()
    }
}

/// About how long ago `ms` (milliseconds since the epoch) was.
#[cfg(feature = "index")]
fn ago(ms: u64) -> String {
    let secs = raft5fs_proto::clock::now_millis().saturating_sub(ms) / 1000;
    match secs {
        0..120 => format!("{secs}s ago"),
        120..7200 => format!("{}m ago", secs / 60),
        7200..172_800 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}

/// The volumes `names` names (as the root shows them), by label; or with
/// none, `all`.
fn chosen(
    runtime: &Runtime,
    vault: &Vault,
    names: &[String],
    all: impl FnOnce() -> Result<Vec<u64>, String>,
) -> Result<Vec<(String, u64)>, String> {
    let labels = runtime
        .block_on(vault.grant_paths())
        .map_err(|e| format!("cannot list what is shared with this account: {e}"))?;
    if names.is_empty() {
        return Ok(all()?
            .into_iter()
            .map(|ino| {
                (
                    labels.get(&ino).cloned().unwrap_or_else(|| ino.to_string()),
                    ino,
                )
            })
            .collect());
    }
    names
        .iter()
        .map(|name| {
            let name = name.trim_matches('/');
            labels
                .iter()
                .find(|(_, l)| l.trim_matches('/') == name)
                .map(|(&ino, l)| (l.clone(), ino))
                .ok_or_else(|| format!("{name} isn't in your root"))
        })
        .collect()
}

/// A build without the models (the `index` feature): other devices index.
#[cfg(not(feature = "index"))]
pub fn index(connect: &ConnectArgs, args: IndexArgs) -> Outcome {
    if let Some(path) = &args.show {
        return show(connect, path);
    }
    Err(
        "this build of raft5fs doesn't index (it has no search models): your other \
         devices index, and `raft5fs search` here searches by words, places and dates"
            .into(),
    )
}

#[cfg(feature = "index")]
pub fn index(connect: &ConnectArgs, args: IndexArgs) -> Outcome {
    if let Some(path) = &args.show {
        return show(connect, path);
    }
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    let volumes = chosen(&runtime, &vault, &args.volumes, || {
        runtime
            .block_on(indexable_volumes(&vault))
            .map_err(|e| format!("cannot list volumes to index: {e}"))
    })?;
    if volumes.is_empty() {
        println!("no volume to index: you can write none whose owner allows it");
        return Ok(0);
    }
    let mut failed = false;
    if args.status {
        for (label, ino) in volumes {
            match runtime.block_on(open_all(&vault, ino)) {
                Ok(parts) if parts.is_empty() => println!("{label}: not indexed yet"),
                Ok(parts) => {
                    let p = parts
                        .iter()
                        .map(|o| &o.progress)
                        .max_by_key(|p| p.updated_ms)
                        .expect("a partition");
                    let by = p
                        .updated_by
                        .as_ref()
                        .map(|(user, device)| format!(" by {user} on {device}"))
                        .unwrap_or_default();
                    let files: usize = parts.iter().map(|o| o.index.len()).sum();
                    let (photos, seen) = parts
                        .iter()
                        .map(|o| o.index.photos(CLIP_MODEL))
                        .fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
                    let pictures = if photos > 0 {
                        format!(", {photos} photos ({seen} searchable by what they show)")
                    } else {
                        String::new()
                    };
                    let split = if parts.len() > 1 {
                        format!(" in {} indexes (folders shared on their own)", parts.len())
                    } else {
                        String::new()
                    };
                    println!(
                        "{label}: {files} files{pictures}{split}; last indexed {}{by}",
                        ago(p.updated_ms)
                    );
                }
                Err(e) => {
                    println!("{label}: {e}");
                    failed = true;
                }
            }
        }
        return Ok(if failed { 2 } else { 0 });
    }
    if args.texty_report {
        let clip = raft5fs_indexer::clip::Clip::cached();
        let texty = raft5fs_indexer::texty::Texty::new(&clip)
            .map_err(|e| format!("cannot load the photo model: {e}"))?;
        for (label, ino) in volumes {
            match runtime.block_on(open_all(&vault, ino)) {
                Ok(parts) if parts.is_empty() => println!("{label}: not indexed yet"),
                Ok(parts) => {
                    let mut photos = 0;
                    let mut picked = Vec::new();
                    for o in &parts {
                        let vectors = runtime.block_on(open::photo_vectors(o, CLIP_MODEL));
                        photos += vectors.len();
                        for row in o.index.all_rows() {
                            if let Some(v) = vectors.get(&row.ino) {
                                let score = texty.score(v);
                                if score >= texty.threshold() {
                                    picked.push((score, row.path));
                                }
                            }
                        }
                    }
                    picked.sort_by(|a, b| b.0.total_cmp(&a.0));
                    let share = picked.len() as f64 * 100.0 / photos.max(1) as f64;
                    println!(
                        "{label}: {} of {photos} photos with image vectors look like they hold \
                         text ({share:.1}%):",
                        picked.len()
                    );
                    for (score, path) in picked {
                        println!("  {score:.3}  /{label}/{path}");
                    }
                }
                Err(e) => {
                    println!("{label}: {e}");
                    failed = true;
                }
            }
        }
        return Ok(if failed { 2 } else { 0 });
    }
    if args.check_recall {
        for (label, ino) in volumes {
            match runtime.block_on(open_volume(&vault, ino)) {
                Ok(None) => println!("{label}: not indexed yet"),
                Ok(Some(opened)) => {
                    let c = runtime.block_on(open::check_recall(&opened, 50));
                    let share = |r: Option<(f64, usize)>| match r {
                        Some((recall, n)) => format!("{recall:.3} over {n} queries"),
                        None => "nothing to check".into(),
                    };
                    println!("{label}:");
                    println!("  by meaning: result recall {}", share(c.text));
                    println!("  photos: result recall {}", share(c.photos));
                    println!(
                        "  by name: {} of {} files found in the first 10",
                        c.names.0, c.names.1
                    );
                    if let Some(note) = c.note {
                        println!("  ({note})");
                    }
                }
                Err(e) => {
                    println!("{label}: {e}");
                    failed = true;
                }
            }
        }
        return Ok(if failed { 2 } else { 0 });
    }
    if args.dry_run {
        for (label, ino) in volumes {
            let counted = runtime.block_on(survey(&vault, ino, &Native, &mut |_| {}));
            match counted {
                Ok(s) => {
                    println!("{label}:");
                    for (format, (files, bytes)) in &s.by_format {
                        println!("  {format}: {files} files, {}", size_text(*bytes));
                    }
                    // Each chunk's vector: a byte for each of the model's
                    // 384 dimensions, a scale, and their framing. Each photo's
                    // image vector (512), and its thumbnail (about 12 KB).
                    let vectors = s.chunks * (384 + 9);
                    let photos = s.by_format.get("photo").map_or(0, |p| p.0 as u64);
                    let pictures = photos * (512 + 9 + 12_000);
                    println!(
                        "  {} words of text in {} chunks, and {photos} photos; the index would \
                         be about {} ({} of it vectors, {} thumbnails)",
                        s.words,
                        s.chunks,
                        size_text(s.index_bytes + vectors + pictures),
                        size_text(vectors + photos * 521),
                        size_text(photos * 12_000)
                    );
                }
                Err(e) => {
                    println!("{label}: {e}");
                    failed = true;
                }
            }
        }
        return Ok(if failed { 2 } else { 0 });
    }
    let mut config = IndexerConfig {
        pace: std::time::Duration::ZERO,
        device: device_name(),
        cache_dir: cache_base(),
        ..IndexerConfig::default()
    };
    // The browser tests compact small volumes, to search generations.
    if let Some(n) = std::env::var("RAFT5FS_COMPACT_MIN")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        config.compact_min = n;
    }
    let kind = if args.full {
        PassKind::Full
    } else {
        PassKind::Auto
    };
    let id = new_id();
    let mut tools = native_tools();
    if args.no_ocr {
        tools.ocr = None;
    }
    for (label, ino) in volumes {
        // Ctrl-C stops the pass and gives up its claim, so other devices
        // needn't wait for it to run out. The next pass finishes the work.
        let mut told = |so_far: &PassStats| eprintln!("{label}: {}", describe(so_far));
        let done = runtime.block_on(async {
            tokio::select! {
                done = index_claimed(&vault, ino, id, &config, &tools, kind, &mut told) => Some(done),
                _ = tokio::signal::ctrl_c() => {
                    let _ = vault.remote().claim_index(ino, id, true).await;
                    None
                }
            }
        });
        let Some(done) = done else {
            println!("{label}: stopped; the next pass goes on from here");
            return Ok(130);
        };
        match done {
            Ok(stats) => {
                println!("{label}: {}", describe(&stats));
                for (path, e) in &stats.failed {
                    println!("  could not read {path}: {e}");
                }
                failed |= !stats.failed.is_empty();
            }
            Err(e) if e.errno == errno::EBUSY => println!("{label}: skipped: {e}"),
            Err(e) => {
                println!("{label}: {e}");
                failed = true;
            }
        }
    }
    Ok(if failed { 2 } else { 0 })
}

/// How a result's score was made, in one line: each list's grade times
/// its weight, and for meaning and photos the standard deviations above
/// the luck of the best unrelated file.
fn explain(score: f32, g: &raft5fs_search::rank::Grades) -> String {
    let r = raft5fs_search::rank::Ranking::default();
    let z = |e: Option<f32>| {
        e.map(|e| format!(" (z {e:+.2} above luck)"))
            .unwrap_or_default()
    };
    format!(
        "score {score:.3} = names {:.2}×{} + keywords {:.2}×{} + meaning {:.2}×{}{} + photo {:.2}×{}{}",
        g.path,
        r.weight_path,
        g.keyword,
        r.weight_keyword,
        g.meaning,
        r.weight_meaning,
        z(g.meaning_excess),
        g.photo,
        r.weight_photo,
        z(g.photo_excess),
    )
}

/// The volumes `--in` names, and the folder below a volume's top that it
/// names, if any: "photos/2024" is volume photos, within 2024. A search
/// has one such folder at most, so it must be the only `--in`.
fn in_folders(
    runtime: &Runtime,
    vault: &Vault,
    names: &[String],
) -> Result<(Vec<String>, Option<String>), String> {
    if names.iter().all(|n| !n.trim_matches('/').contains('/')) {
        return Ok((names.to_vec(), None));
    }
    let labels = runtime
        .block_on(vault.grant_paths())
        .map_err(|e| format!("cannot list what is shared with this account: {e}"))?;
    let mut volumes = Vec::new();
    let mut within = None;
    for name in names {
        let name = name.trim_matches('/');
        // The longest label it starts with: a group's volumes have a
        // slash in theirs ("CS101/alice").
        let label = labels
            .values()
            .map(|l| l.trim_matches('/'))
            .filter(|l| name == *l || name.starts_with(&format!("{l}/")))
            .max_by_key(|l| l.len())
            .ok_or_else(|| format!("{name} isn't in your root"))?;
        if let Some(rest) = name.strip_prefix(label).and_then(|r| r.strip_prefix('/')) {
            if names.len() > 1 {
                return Err("--in can name a folder inside a volume only alone".into());
            }
            within = Some(rest.to_string());
        }
        volumes.push(label.to_string());
    }
    Ok((volumes, within))
}

/// Whether the volume at `label` is volume or group `name`.
fn in_volume(label: &str, name: &str) -> bool {
    label.eq_ignore_ascii_case(name)
        || label
            .split_once('/')
            .is_some_and(|(group, _)| group.eq_ignore_ascii_case(name))
}

/// This machine's offset from UTC now, in milliseconds, for the days that
/// date filters name.
fn utc_offset_ms() -> i64 {
    #[cfg(unix)]
    {
        // SAFETY: `localtime_r` writes only into `tm`, which outlives it.
        unsafe {
            let now = libc::time(std::ptr::null_mut());
            let mut tm: libc::tm = std::mem::zeroed();
            if !libc::localtime_r(&now, &mut tm).is_null() {
                return tm.tm_gmtoff * 1000;
            }
        }
    }
    0
}

/// Prints what the index of the volume that `path` is in holds for the
/// file at `path`.
fn show(connect: &ConnectArgs, path: &str) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    let ino = runtime
        .block_on(vault.resolve(path))
        .map_err(|e| format!("{path}: {e}"))?;
    let labels = runtime
        .block_on(vault.grant_paths())
        .map_err(|e| format!("cannot list what is shared with this account: {e}"))?;
    // The volume: the longest label the path starts with.
    let trimmed = path.trim_matches('/');
    let (volume, label) = labels
        .iter()
        .filter(|(_, l)| {
            let l = l.trim_matches('/');
            trimmed.starts_with(&format!("{l}/"))
        })
        .max_by_key(|(_, l)| l.len())
        .map(|(&ino, l)| (ino, l.trim_matches('/').to_string()))
        .ok_or_else(|| format!("{path} isn't a file in one of your volumes"))?;
    let opened = match runtime.block_on(open_all(&vault, volume)) {
        Ok(o) if !o.is_empty() => o,
        Ok(_) => return Err(format!("{label} has no search index yet")),
        Err(e) => return Err(format!("cannot read the index of {label}: {e}")),
    };
    let Some(row) = opened.iter().find_map(|o| o.index.row(ino)) else {
        println!("{path}: not in the index yet (a native device's next pass indexes it)");
        return Ok(1);
    };
    for line in describe_row(&row) {
        println!("{line}");
    }
    Ok(0)
}

/// What the index holds for a file, as lines for people.
fn describe_row(r: &raft5fs_search::generation::Row) -> Vec<String> {
    use raft5fs_search::filter::{describe, utc_text};
    let mut out = vec![
        r.path.clone(),
        format!(
            "  Modified: {}; size {}",
            utc_text(r.stamp.mtime_ns / 1_000_000),
            raft5fs_proto::types::size_text(r.stamp.size)
        ),
    ];
    out.extend(
        describe(r)
            .into_iter()
            .map(|(label, value)| format!("  {label}: {value}")),
    );
    out
}

/// `volume`'s index, kept in this device's cache between runs.
async fn open_volume(
    vault: &Vault,
    volume: u64,
) -> Result<Option<Opened>, raft5fs_proto::types::FsError> {
    open_partition(vault, volume, "").await
}

/// The index at folder `root`, with `base` (its path below what is read)
/// before its paths.
async fn open_partition(
    vault: &Vault,
    root: u64,
    base: &str,
) -> Result<Option<Opened>, raft5fs_proto::types::FsError> {
    let cache: Arc<dyn SegmentCache> = cache_base()
        .and_then(|base| disk_cache(vault, &base))
        .unwrap_or_else(|| Arc::new(MemoryCache::default()));
    open::open_at(vault, root, base, cache, &mut |done, all| {
        if all > 64 << 20 && done < all {
            eprint!("\rdownloading the index: {}%", done * 100 / all.max(1));
        }
    })
    .await
}

/// Every index to read for what is shared at `top` (a volume, or a folder
/// in one): the one there and each partition below it.
async fn open_all(vault: &Vault, top: u64) -> Result<Vec<Opened>, raft5fs_proto::types::FsError> {
    let parts = open::partitions_at(vault, top).await?;
    let opened = futures_util::future::join_all(
        parts
            .iter()
            .map(|(root, base)| open_partition(vault, *root, base)),
    )
    .await;
    let mut out = Vec::new();
    for o in opened {
        match o {
            Ok(Some(o)) => out.push(o),
            Ok(None) => {}
            // A partition's folder gone since its parent listed it.
            Err(e) if e.errno == errno::ENOENT => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

pub fn search(connect: &ConnectArgs, args: SearchArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    let (names, within) = in_folders(&runtime, &vault, &args.volumes)?;
    let volumes = chosen(&runtime, &vault, &names, || {
        let (grants, _) = runtime
            .block_on(vault.remote().list_grants_covered())
            .map_err(|e| format!("cannot list what is shared with this account: {e}"))?;
        Ok(grants.into_iter().map(|g| g.ino).collect())
    })?;
    // Every volume's indexes at once (each partition's): a load mostly
    // waits on the servers.
    let opened = runtime.block_on(futures_util::future::join_all(
        volumes.iter().map(|(_, ino)| open_all(&vault, *ino)),
    ));
    let mut views = Vec::new();
    for ((label, _), opened) in volumes.iter().zip(opened) {
        let opened = match opened {
            Ok(o) => o,
            // One this account can't read.
            Err(e) if e.errno == errno::EACCES || e.errno == errno::EINVAL => continue,
            Err(e) => return Err(format!("cannot read the index of {label}: {e}")),
        };
        views.extend(opened.into_iter().map(|o| (label, o)));
    }
    if views.is_empty() {
        return Err("no volume here has a search index yet: run `raft5fs index`".into());
    }
    let mut vocabulary = Vocabulary::default();
    for (label, o) in &views {
        vocabulary.extend(&o.index.vocabulary());
        vocabulary.add_volume(label);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let parsed = match labelled_query(&args.query, args.rules) {
        Some(words) => query::labels::from_labels(
            &words,
            &vocabulary,
            now,
            utc_offset_ms(),
            raft5fs_search::vector::TEXT_LABELLER_MIN_CONFIDENCE,
        ),
        None => query::parse(&args.query, &vocabulary, now, utc_offset_ms()),
    };
    if !parsed.without.is_empty() {
        println!(
            "Not left out: {} (search can't leave things out by meaning yet, so it didn't search for it)",
            parsed.without.join(" ")
        );
    }
    let has_type = parsed
        .filter
        .terms
        .iter()
        .any(|t| matches!(t.clause.key(), "type" | "activity"));
    let unknown = parsed.unknown;
    let read = parsed.filter;
    let mut filter = read.without(&args.without);
    filter.within = within;
    let text = parsed.text;
    let named = filter.volumes();
    if !named.is_empty() {
        views.retain(|(label, _)| named.iter().any(|n| in_volume(label, n)));
    }
    // The order a query asked for ("newest pdfs"), shown with the terms.
    let order = read.sort.map(|s| match s {
        Sort::Newest => "sort:newest",
        Sort::Oldest => "sort:oldest",
    });
    if !read.terms.is_empty() || order.is_some() {
        let mut shown: Vec<String> = read
            .terms
            .iter()
            .map(|t| {
                let off = if args.without.contains(&t.id()) {
                    " (left out)"
                } else {
                    ""
                };
                format!("{}{off}", t.id())
            })
            .collect();
        shown.extend(order.map(str::to_string));
        println!("Filters: {}", shown.join(", "));
    }
    let indexes: Vec<&Index> = views.iter().map(|(_, o)| &o.index).collect();
    let (query_vector, image_vector) = if text.trim().is_empty() {
        (None, None)
    } else {
        query_vectors(&runtime, &indexes, &text)
    };
    // All the volumes are ranked as one (`view::search_many`).
    let vector = query_vector.as_deref().map(|values| QueryVector {
        model: MODEL,
        values,
    });
    let image = image_vector.as_deref().map(|values| QueryVector {
        model: CLIP_MODEL,
        values,
    });
    let opened: Vec<&Opened> = views.iter().map(|(_, o)| o).collect();
    let merged = runtime.block_on(open::search(
        &opened,
        &text,
        vector,
        image,
        args.limit,
        Some(&filter),
    ));
    if !has_type && let Some(t) = suggested_type(&runtime, &unknown) {
        println!("Suggested: type:{} (add it to the query)", t.name());
    }
    if merged.is_empty() {
        println!("nothing found");
        return Ok(1);
    }
    for (i, hit) in merged {
        let label = views[i].0;
        println!("/{label}/{}", hit.path);
        if !hit.preview.is_empty() {
            println!("    {}", hit.preview);
        }
        if args.explain
            && let Some(g) = &hit.grades
        {
            println!("    {}", explain(hit.score, g));
        }
    }
    Ok(0)
}
