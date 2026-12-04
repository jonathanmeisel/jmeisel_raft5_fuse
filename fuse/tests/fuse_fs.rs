//! End-to-end tests: a real single-node raft5 cluster, a real `Raft5Fs`
//! mounted through the kernel's FUSE interface, and plain `std::fs` calls
//! on the mountpoint. See `support` for how they connect.

mod support;

use support::assert_errno;

use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use raft5fs_core::{
    CHUNK_SIZE_KEY, DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, batch_bytes, chunk_prefix,
    dirent_prefix, resolve_chunk_size, tombstone_key,
};

/// Not a real test: the entry point that lets the harness run a filesystem
/// server as a separate process (see `support::TestServer`). Returns at
/// once in a normal run.
#[test]
fn server_process_mode() {
    support::serve_if_requested();
}

/// Bytes that depend on their position, so a chunk at the wrong offset (or
/// in the wrong order) fails clearly and does not match by luck. 251 is
/// prime, so it never divides a power-of-two chunk size, and the pattern
/// never lines up with a chunk boundary.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn ino_of(path: &std::path::Path) -> u64 {
    fs::metadata(path).expect("stat").ino()
}

/// Compares buffers and reports the first offset that differs. A plain
/// `assert_eq!` on multi-chunk buffers prints megabytes and hides the one
/// useful fact: where it went wrong.
#[track_caller]
fn assert_same_bytes(got: &[u8], want: &[u8]) {
    assert_eq!(got.len(), want.len(), "length mismatch");
    if let Some(at) = got.iter().zip(want).position(|(a, b)| a != b) {
        panic!(
            "bytes differ at offset {at}: got {:#04x}, want {:#04x}",
            got[at], want[at]
        );
    }
}

// ---------------------------------------------------------------- basics

#[test]
fn root_directory_starts_empty() {
    let h = support::setup();

    let entries: Vec<_> = fs::read_dir(h.path())
        .expect("read_dir on mountpoint")
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(entries.is_empty(), "expected no entries, got {entries:?}");
}

/// There are no owners (grants decide access), so a mount shows the local
/// user who made it as the owner of everything, and does not give anything
/// to anyone else.
#[test]
fn everything_seems_to_belong_to_the_mounting_user() {
    let h = support::setup();
    let f = h.path().join("f");
    fs::write(&f, b"x").unwrap();
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    for path in [h.root(), h.path(), f.as_path()] {
        let meta = fs::metadata(path).expect("stat");
        assert_eq!((meta.uid(), meta.gid()), (uid, gid), "{path:?}");
    }
    std::os::unix::fs::chown(&f, Some(uid), Some(gid)).unwrap();
    assert_errno(
        std::os::unix::fs::chown(&f, Some(uid + 1), None),
        libc::EPERM,
    );
}

#[test]
fn create_write_and_read_back_a_file() {
    let h = support::setup();
    let path = h.path().join("hello.txt");

    fs::write(&path, b"hello, raft5!").expect("write file");
    let contents = fs::read(&path).expect("read file back");
    assert_eq!(contents, b"hello, raft5!");

    let meta = fs::metadata(&path).expect("stat file");
    assert!(meta.is_file());
    assert_eq!(meta.len(), 13);
}

#[test]
fn a_new_file_shows_up_in_its_directory_listing() {
    let h = support::setup();
    fs::write(h.path().join("a.txt"), b"a").unwrap();
    fs::write(h.path().join("b.txt"), b"b").unwrap();

    let mut names: Vec<_> = fs::read_dir(h.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, vec!["a.txt".to_string(), "b.txt".to_string()]);
}

#[test]
fn mkdir_creates_a_visible_subdirectory() {
    let h = support::setup();
    let dir = h.path().join("subdir");
    fs::create_dir(&dir).expect("mkdir");

    let meta = fs::metadata(&dir).expect("stat subdir");
    assert!(meta.is_dir());

    let names: Vec<_> = fs::read_dir(h.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, vec!["subdir".to_string()]);
}

#[test]
fn nested_files_and_directories_round_trip() {
    let h = support::setup();
    let dir = h.path().join("nested");
    fs::create_dir(&dir).expect("mkdir nested");

    let file = dir.join("inner.txt");
    fs::write(&file, b"deep").expect("write nested file");
    assert_eq!(fs::read(&file).unwrap(), b"deep");

    let names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, vec!["inner.txt".to_string()]);
}

#[test]
fn dot_dot_resolves_to_the_parent_directory() {
    let h = support::setup();
    let dir = h.path().join("child");
    fs::create_dir(&dir).unwrap();

    let via_dotdot = fs::canonicalize(dir.join("..")).expect("canonicalize ..");
    let root = fs::canonicalize(h.path()).expect("canonicalize mountpoint");
    assert_eq!(via_dotdot, root);
}

#[test]
fn overwriting_with_a_shorter_value_truncates() {
    let h = support::setup();
    let path = h.path().join("shrink.txt");
    fs::write(&path, b"a longer first value").unwrap();
    fs::write(&path, b"short").unwrap();

    assert_eq!(fs::read(&path).unwrap(), b"short");
    assert_eq!(fs::metadata(&path).unwrap().len(), 5);
}

#[test]
fn unlink_removes_a_file() {
    let h = support::setup();
    let path = h.path().join("gone.txt");
    fs::write(&path, b"bye").unwrap();
    fs::remove_file(&path).unwrap();

    assert!(fs::metadata(&path).is_err());
    let entries: Vec<_> = fs::read_dir(h.path()).unwrap().collect();
    assert!(entries.is_empty());
}

#[test]
fn rmdir_fails_on_a_non_empty_directory_and_succeeds_once_empty() {
    let h = support::setup();
    let dir = h.path().join("occupied");
    fs::create_dir(&dir).unwrap();
    let file = dir.join("f.txt");
    fs::write(&file, b"x").unwrap();

    let err = fs::remove_dir(&dir).expect_err("rmdir on a non-empty dir should fail");
    assert_eq!(err.raw_os_error(), Some(libc::ENOTEMPTY));

    fs::remove_file(&file).unwrap();
    fs::remove_dir(&dir).expect("rmdir once empty should succeed");
}

#[test]
fn creating_a_file_that_already_exists_fails() {
    let h = support::setup();
    let path = h.path().join("dup.txt");
    fs::write(&path, b"first").unwrap();

    let err = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .expect_err("create_new on an existing file should fail");
    assert_eq!(err.raw_os_error(), Some(libc::EEXIST));
}

#[test]
fn setattr_can_change_permissions() {
    let h = support::setup();
    let path = h.path().join("perms.txt");
    fs::write(&path, b"x").unwrap();

    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&path, perms).expect("chmod");

    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

// --------------------------------------------------------------- listings

/// How many of `counts` the mount has seen: lookups, getattrs, listings.
fn seen(counts: &raft5fs_fuse::filesystem::OpCounts) -> (u64, u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (
        counts.lookups.load(Relaxed),
        counts.getattrs.load(Relaxed),
        counts.listings.load(Relaxed),
    )
}

/// Longer than the mount's attribute TTL: the kernel then forgets what it
/// knew of each entry from making it.
const PAST_TTL: std::time::Duration = std::time::Duration::from_millis(1100);

#[test]
fn a_long_listing_is_fetched_once() {
    use std::sync::atomic::Ordering::Relaxed;
    let h = support::setup();
    // The kernel reads a listing in pieces, the last one empty, so even a
    // short listing takes two requests.
    let long = "a-name-long-enough-that-fewer-fit-in-one-piece-of-a-listing";
    for n in 0..60 {
        fs::write(h.path().join(format!("{long}-{n:03}")), b"x").unwrap();
    }
    let reads = h.mount.counts.listing_reads.load(Relaxed);
    let (_, _, before) = seen(&h.mount.counts);
    let names = fs::read_dir(h.path()).unwrap().count();
    let (_, _, after) = seen(&h.mount.counts);
    assert_eq!(names, 60);
    let pieces = h.mount.counts.listing_reads.load(Relaxed) - reads;
    assert!(pieces >= 2, "read in {pieces} pieces");
    assert_eq!(after - before, 1);
}

#[test]
fn a_long_listing_needs_no_lookup_per_entry() {
    let h = support::setup();
    for n in 0..50 {
        fs::write(h.path().join(format!("f{n}")), vec![b'x'; n]).unwrap();
    }
    std::thread::sleep(PAST_TTL);
    let entries: Vec<_> = fs::read_dir(h.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let (lookups, getattrs, _) = seen(&h.mount.counts);
    // As `ls -l` does: a stat of each entry just listed.
    for path in &entries {
        let n: usize = path.file_name().unwrap().to_str().unwrap()[1..]
            .parse()
            .unwrap();
        assert_eq!(fs::symlink_metadata(path).unwrap().len(), n as u64);
    }
    assert_eq!(seen(&h.mount.counts).0, lookups, "no lookups");
    assert_eq!(seen(&h.mount.counts).1, getattrs, "no getattrs");
}

#[test]
fn a_directory_listed_again_shows_what_changed() {
    let h = support::setup();
    fs::write(h.path().join("a"), b"a").unwrap();
    assert_eq!(fs::read_dir(h.path()).unwrap().count(), 1);
    fs::write(h.path().join("b"), b"bb").unwrap();
    fs::remove_file(h.path().join("a")).unwrap();
    let listed: Vec<_> = fs::read_dir(h.path())
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (e.file_name(), e.metadata().unwrap().len())
        })
        .collect();
    assert_eq!(listed, [("b".into(), 2)]);
}

#[test]
fn a_file_being_written_lists_its_written_size() {
    let h = support::setup();
    let path = h.path().join("growing");
    let mut file = fs::File::create(&path).unwrap();
    file.write_all(&[7; 1000]).unwrap();
    // Still open: the bytes may be buffered in the mount, not stored.
    let listed = fs::read_dir(h.path())
        .unwrap()
        .map(|e| e.unwrap())
        .find(|e| e.file_name() == "growing")
        .unwrap();
    assert_eq!(listed.metadata().unwrap().len(), 1000);
    drop(file);
    assert_eq!(fs::metadata(&path).unwrap().len(), 1000);
}

// --------------------------------------------------------------- chunking

#[test]
fn multi_chunk_file_round_trips_byte_for_byte() {
    let h = support::setup();
    let c = h.chunk_size as usize;
    let path = h.path().join("big.bin");

    let data = pattern(c * 3 + c / 2);
    fs::write(&path, &data).expect("write multi-chunk file");

    assert_eq!(fs::metadata(&path).unwrap().len(), data.len() as u64);
    assert_same_bytes(&fs::read(&path).unwrap(), &data);
}

/// The rest of the suite uses a small chunk size for speed. This test uses
/// the real default, so the size a real mount gets is tested too, including
/// the blind whole-chunk write, which happens only when a write lines up
/// exactly with a chunk.
#[test]
fn the_default_chunk_size_handles_a_multi_megabyte_file() {
    let h = support::setup_with_chunk_size(DEFAULT_CHUNK_SIZE);
    let path = h.path().join("default-size.bin");

    let data = pattern(DEFAULT_CHUNK_SIZE as usize * 3 + 4096);
    fs::write(&path, &data).expect("write a multi-megabyte file");

    assert_eq!(fs::metadata(&path).unwrap().len(), data.len() as u64);
    assert_same_bytes(&fs::read(&path).unwrap(), &data);
}

/// A chunk this size fits in a transaction only because each chunk is
/// stored alone. An overwrite across a boundary rewrites two full chunks,
/// which together are more than one transaction can hold.
#[test]
fn the_max_chunk_size_survives_an_overwrite_across_a_boundary() {
    let h = support::setup_with_chunk_size(MAX_CHUNK_SIZE);
    let c = MAX_CHUNK_SIZE;
    let path = h.path().join("max-chunk.bin");

    let mut expected = pattern(c as usize * 2);
    fs::write(&path, &expected).unwrap();

    let patch = vec![0xCDu8; 4096];
    let at = c - 2048;
    let mut file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.seek(SeekFrom::Start(at)).unwrap();
    file.write_all(&patch).unwrap();
    drop(file);

    expected[at as usize..at as usize + patch.len()].copy_from_slice(&patch);
    assert_same_bytes(&fs::read(&path).unwrap(), &expected);
}

#[test]
fn overwrite_spanning_a_chunk_boundary() {
    let h = support::setup();
    let c = h.chunk_size;
    let path = h.path().join("spanning.bin");

    let mut expected = pattern(c as usize * 2);
    fs::write(&path, &expected).unwrap();

    let patch = vec![0xABu8; 200];
    let at = c - 100;
    let mut file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.seek(SeekFrom::Start(at)).unwrap();
    file.write_all(&patch).unwrap();
    drop(file);

    expected[at as usize..at as usize + patch.len()].copy_from_slice(&patch);
    assert_same_bytes(&fs::read(&path).unwrap(), &expected);
}

#[test]
fn exact_chunk_size_boundaries() {
    let h = support::setup();
    let c = h.chunk_size as usize;

    for len in [c - 1, c, c + 1, 2 * c - 1, 2 * c, 2 * c + 1] {
        let path = h.path().join(format!("len-{len}.bin"));
        let data = pattern(len);
        fs::write(&path, &data).unwrap();

        assert_eq!(fs::metadata(&path).unwrap().len(), len as u64, "len {len}");
        assert_same_bytes(&fs::read(&path).unwrap(), &data);
    }
}

#[test]
fn truncate_down_then_up_reads_zeros() {
    let h = support::setup();
    let c = h.chunk_size;
    let path = h.path().join("trunc.bin");

    fs::write(&path, vec![0xFFu8; c as usize * 2]).unwrap();

    let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(c / 2).unwrap();
    // Growing the file again must not bring back the bytes that were past
    // the new end. The boundary chunk must be cut, not only the recorded
    // size.
    file.set_len(c * 2).unwrap();
    drop(file);

    let got = fs::read(&path).unwrap();
    assert_eq!(got.len(), c as usize * 2);
    assert!(got[..c as usize / 2].iter().all(|&b| b == 0xFF));
    assert!(
        got[c as usize / 2..].iter().all(|&b| b == 0),
        "bytes past the truncation point came back"
    );
}

#[test]
fn truncate_to_exact_chunk_multiple_then_grow() {
    let h = support::setup();
    let c = h.chunk_size;
    let path = h.path().join("trunc-aligned.bin");

    fs::write(&path, vec![0xFFu8; c as usize * 3]).unwrap();

    let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(c).unwrap();
    file.set_len(c * 3).unwrap();
    drop(file);

    let got = fs::read(&path).unwrap();
    assert_eq!(got.len(), c as usize * 3);
    assert!(got[..c as usize].iter().all(|&b| b == 0xFF));
    assert!(got[c as usize..].iter().all(|&b| b == 0));
}

#[test]
fn sparse_write_far_past_eof() {
    let h = support::setup();
    let c = h.chunk_size;
    let path = h.path().join("sparse.bin");

    let at = c * 3 + 12345;
    let mut file = fs::File::create(&path).unwrap();
    file.seek(SeekFrom::Start(at)).unwrap();
    file.write_all(b"tail").unwrap();
    drop(file);

    assert_eq!(fs::metadata(&path).unwrap().len(), at + 4);

    let got = fs::read(&path).unwrap();
    assert!(
        got[..at as usize].iter().all(|&b| b == 0),
        "the hole should read as zeros"
    );
    assert_eq!(&got[at as usize..], b"tail");

    // The hole is absent, not stored: only the chunk that was written
    // should exist.
    let keys = h.keys_with_prefix(&chunk_prefix(ino_of(&path)));
    assert_eq!(keys.len(), 1, "a hole should not have been written out");
}

#[test]
fn unlink_leaves_no_chunk_keys() {
    let h = support::setup();
    let c = h.chunk_size as usize;
    let path = h.path().join("doomed.bin");

    fs::write(&path, pattern(c * 3)).unwrap();
    let ino = ino_of(&path);
    assert!(!h.keys_with_prefix(&chunk_prefix(ino)).is_empty());

    fs::remove_file(&path).unwrap();

    assert!(
        h.keys_with_prefix(&chunk_prefix(ino)).is_empty(),
        "unlink left chunks behind"
    );
    let mut attr_key = vec![0x01];
    attr_key.extend_from_slice(&ino.to_be_bytes());
    assert!(h.read_key(&attr_key).is_none(), "unlink left the attrs");
}

#[test]
fn truncating_overwrite_removes_tail_chunks() {
    let h = support::setup();
    let c = h.chunk_size as usize;
    let path = h.path().join("retruncated.bin");

    fs::write(&path, pattern(c * 3)).unwrap();
    let ino = ino_of(&path);

    // O_TRUNC, so this shrinks the file to 5 bytes, and everything after
    // chunk 0 should be removed.
    fs::write(&path, b"small").unwrap();

    assert_eq!(fs::read(&path).unwrap(), b"small");
    assert_eq!(fs::metadata(&path).unwrap().len(), 5);
    assert_eq!(h.keys_with_prefix(&chunk_prefix(ino)).len(), 1);
}

// ------------------------------------------------------------- chunk size

#[test]
fn a_fresh_store_adopts_the_requested_chunk_size() {
    let h = support::setup_with_chunk_size(32 * 1024);
    // Make sure the INIT handshake is complete before reading it back.
    let _ = fs::read_dir(h.path()).unwrap().count();

    let recorded = h.read_key(CHUNK_SIZE_KEY).expect("chunk size not recorded");
    assert_eq!(u64::from_be_bytes(recorded.try_into().unwrap()), 32 * 1024);
}

#[test]
fn an_existing_store_keeps_its_chunk_size() {
    let mut h = support::setup_with_chunk_size(32 * 1024);
    let path = h.path().join("carried-over.bin");
    let data = pattern(32 * 1024 * 3);
    fs::write(&path, &data).unwrap();

    // A mount that asks for a different size must not change the chunk
    // boundaries that the file was written with.
    h.remount(128 * 1024);

    let path = h.path().join("carried-over.bin");
    assert_same_bytes(&fs::read(&path).unwrap(), &data);
    let recorded = h.read_key(CHUNK_SIZE_KEY).unwrap();
    assert_eq!(u64::from_be_bytes(recorded.try_into().unwrap()), 32 * 1024);
}

#[test]
fn an_out_of_range_stored_chunk_size_is_refused() {
    let h = support::setup();
    let _ = fs::read_dir(h.path()).unwrap().count();

    // Bigger than a transaction can hold or the client can read back. Using
    // it would make chunks that nothing could store or fetch.
    h.write_key(CHUNK_SIZE_KEY, Some(&(MAX_CHUNK_SIZE * 2).to_be_bytes()));

    let err = h
        .runtime
        .block_on(resolve_chunk_size(&h.client, h.chunk_size))
        .expect_err("an unusable recorded chunk size should be refused");
    assert!(err.contains("unusable"), "unexpected message: {err}");
}

// ------------------------------------------------- write buffer / read cache

/// The inode of `name` in the mount's root, from `readdir`. Unlike `stat`,
/// this does not make the filesystem store buffered writes, so a test can
/// use it to look at the store while a file still has buffered writes.
fn ino_from_readdir(dir: &std::path::Path, name: &str) -> u64 {
    use std::os::unix::fs::DirEntryExt;
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .find(|e| e.file_name() == name)
        .unwrap_or_else(|| panic!("{name} not listed"))
        .ino()
}

#[test]
fn many_small_sequential_writes_round_trip() {
    let h = support::setup();
    let c = h.chunk_size as usize;
    let path = h.path().join("streamed.bin");
    let want = pattern(c * 3 + c / 2 + 123);

    let mut f = fs::File::create(&path).unwrap();
    for piece in want.chunks(4096) {
        f.write_all(piece).unwrap();
    }
    drop(f);

    assert_same_bytes(&fs::read(&path).unwrap(), &want);
}

#[test]
fn small_sequential_reads_round_trip() {
    use std::io::Read;
    let h = support::setup();
    let c = h.chunk_size as usize;
    let path = h.path().join("read_streamed.bin");
    let want = pattern(c * 2 + 777);
    fs::write(&path, &want).unwrap();

    let mut f = fs::File::open(&path).unwrap();
    let mut got = Vec::new();
    let mut piece = [0u8; 1000];
    loop {
        let n = f.read(&mut piece).unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&piece[..n]);
    }
    assert_same_bytes(&got, &want);
}

#[test]
fn buffered_writes_reach_the_store_on_fsync_and_close() {
    let h = support::setup();
    let path = h.path().join("buffered.bin");

    let mut f = fs::File::create(&path).unwrap();
    // Get the inode before the write, not after: `ino_from_readdir` costs
    // one round trip for each entry, and the data is "still buffered" only
    // for `AUTO_FLUSH_DELAY`. So only one fast key scan is between the
    // write and the assertion, not a whole readdir.
    let ino = ino_from_readdir(h.path(), "buffered.bin");
    f.write_all(&pattern(4096)).unwrap();
    assert!(
        h.keys_with_prefix(&chunk_prefix(ino)).is_empty(),
        "a small write should still be buffered"
    );

    f.sync_all().unwrap();
    assert_eq!(h.keys_with_prefix(&chunk_prefix(ino)).len(), 1);

    let more = vec![9u8; 100];
    f.write_all(&more).unwrap();
    drop(f);
    let mut want = pattern(4096);
    want.extend_from_slice(&more);
    assert_same_bytes(&fs::read(&path).unwrap(), &want);
}

/// Waits until `ino` has at least `want` chunk keys stored, and gives up
/// after `within`. A deadline, not a sleep, because storing happens in the
/// background, and a short deadline is how a test tells the size trigger
/// from the 500 ms timer.
fn await_chunk_keys(
    h: &support::Harness,
    ino: u64,
    want: usize,
    within: std::time::Duration,
    why: &str,
) {
    let deadline = std::time::Instant::now() + within;
    loop {
        let have = h.keys_with_prefix(&chunk_prefix(ino)).len();
        if have >= want {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{why}: {have} of {want} chunks stored after {within:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// A run that fills a batch is sent as soon as the `write` that completed
/// it returns. It is not left for the timer.
///
/// - It uses the smallest chunk size, so a batch is only 64 KiB. The
///   deadline must stay well below `AUTO_FLUSH_DELAY` for this to test the
///   size trigger, and a small batch commits well within it.
/// - It writes in chunk-sized pieces, so no single `write` is big enough to
///   skip the buffer.
#[test]
fn a_full_batch_is_stored_without_waiting_for_close() {
    let h = support::setup_with_chunk_size(MIN_CHUNK_SIZE);
    let batch = batch_bytes(MIN_CHUNK_SIZE) as usize;
    let chunks = batch / MIN_CHUNK_SIZE as usize;
    let path = h.path().join("filling.bin");

    let mut f = fs::File::create(&path).unwrap();
    for piece in pattern(batch).chunks(MIN_CHUNK_SIZE as usize) {
        f.write_all(piece).unwrap();
    }
    let ino = ino_from_readdir(h.path(), "filling.bin");

    await_chunk_keys(
        &h,
        ino,
        chunks,
        std::time::Duration::from_millis(400),
        "a filled batch should be stored without the timer",
    );
    drop(f);
}

/// A run too short to fill a batch, which the application never closes,
/// syncs, or reads, still reaches the store by itself. Without the
/// auto-flush timer, it would stay in memory until one of those happened.
///
/// Run alone, this tests only the timer, and fails without it. Run with
/// other tests, it does not, for this reason: the kernel sends a FUSE flush
/// on every `close` of a descriptor, including the copies that a child
/// process inherits. `fuser` forks and execs `fusermount3` to mount and
/// unmount. So when any other test starts or ends, the child's
/// close-on-exec sends a flush for every open file in every mount of this
/// process. That stores this buffer early, in a way that has nothing to do
/// with the timer. So with other tests running, this checks only the weaker
/// (still useful) claim in the first paragraph.
#[test]
fn an_idle_partial_batch_reaches_the_store_on_its_own() {
    let h = support::setup();
    let path = h.path().join("idle.bin");

    let mut f = fs::File::create(&path).unwrap();
    let ino = ino_from_readdir(h.path(), "idle.bin");
    f.write_all(&pattern(4096)).unwrap();
    assert!(
        h.keys_with_prefix(&chunk_prefix(ino)).is_empty(),
        "a write this small should not be stored before the timer fires"
    );

    await_chunk_keys(
        &h,
        ino,
        1,
        std::time::Duration::from_secs(10),
        "the timer should have stored an idle buffer",
    );
    drop(f);
}

/// Many chunks, several batches, written in small pieces. Tests the batch
/// splitting in `write_range`, and that the bytes are stored in order
/// across it.
#[test]
fn many_small_writes_across_several_batches_round_trip_in_order() {
    let h = support::setup();
    let c = h.chunk_size as usize;
    let path = h.path().join("multi-batch-small-writes.bin");

    let data = pattern(c * 24 + 123);
    let mut f = fs::File::create(&path).unwrap();
    for piece in data.chunks(c / 4) {
        f.write_all(piece).unwrap();
    }
    drop(f);

    assert_eq!(fs::metadata(&path).unwrap().len(), data.len() as u64);
    assert_same_bytes(&fs::read(&path).unwrap(), &data);
}

/// A read must see writes that are still buffered and not yet committed.
#[test]
fn reads_wait_for_buffered_writes() {
    let h = support::setup();
    let c = h.chunk_size as usize;
    let path = h.path().join("read-while-buffered.bin");

    let data = pattern(c * 6);
    let mut f = fs::File::create(&path).unwrap();
    f.write_all(&data).unwrap();
    // Still open: nothing is closed or synced.
    assert_same_bytes(&fs::read(&path).unwrap(), &data);
    drop(f);
}

/// Deleting a file with several batches of writes must not leave any
/// chunks: nothing could find a chunk stored after the delete's scan. Each
/// batch commits synchronously when `write_all` fills it. So when
/// `remove_file` runs, only the last, partial run is still buffered. The
/// rest is already committed, and must be removed like any other stored
/// data.
#[test]
fn unlinking_a_file_with_several_buffered_batches_leaves_nothing() {
    let h = support::setup();
    let path = h.path().join("doomed.bin");

    let mut f = fs::File::create(&path).unwrap();
    f.write_all(&pattern(batch_bytes(h.chunk_size) as usize * 3))
        .unwrap();
    let ino = ino_from_readdir(h.path(), "doomed.bin");
    fs::remove_file(&path).unwrap();
    drop(f);

    assert!(
        h.keys_with_prefix(&chunk_prefix(ino)).is_empty(),
        "chunks survived the unlink"
    );
}

#[test]
fn stat_sees_buffered_writes() {
    let h = support::setup();
    let path = h.path().join("sized.bin");

    let mut f = fs::File::create(&path).unwrap();
    f.write_all(&pattern(1000)).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().len(), 1000);
    f.write_all(&pattern(500)).unwrap();
    assert_eq!(f.metadata().unwrap().len(), 1500);
}

#[test]
fn reading_through_the_same_handle_sees_buffered_writes() {
    use std::io::Read;
    let h = support::setup();
    let path = h.path().join("readback.bin");

    let mut f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    f.write_all(b"hello buffered world").unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    let mut got = String::new();
    f.read_to_string(&mut got).unwrap();
    assert_eq!(got, "hello buffered world");
}

#[test]
fn truncating_a_file_with_buffered_writes() {
    let h = support::setup();
    let path = h.path().join("cut.bin");

    let f = {
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(&pattern(10_000)).unwrap();
        f
    };
    f.set_len(100).unwrap();
    drop(f);

    assert_same_bytes(&fs::read(&path).unwrap(), &pattern(100));
}

#[test]
fn unlinking_a_file_with_buffered_writes_leaves_nothing() {
    let h = support::setup();
    let path = h.path().join("dropped.bin");

    let mut f = fs::File::create(&path).unwrap();
    f.write_all(&pattern(5000)).unwrap();
    let ino = ino_from_readdir(h.path(), "dropped.bin");
    fs::remove_file(&path).unwrap();
    drop(f);

    assert!(h.keys_with_prefix(&chunk_prefix(ino)).is_empty());
    let mut attr_key = vec![0x01];
    attr_key.extend_from_slice(&ino.to_be_bytes());
    assert!(h.read_key(&attr_key).is_none());
}

#[test]
fn non_sequential_and_overlapping_writes_land_in_order() {
    let h = support::setup();
    let path = h.path().join("scattered.bin");

    let mut f = fs::File::create(&path).unwrap();
    f.write_all(b"aaaa").unwrap();
    f.seek(SeekFrom::Start(100)).unwrap();
    f.write_all(b"bbbb").unwrap();
    f.seek(SeekFrom::Start(2)).unwrap();
    f.write_all(b"cc").unwrap();
    f.seek(SeekFrom::Start(3)).unwrap();
    f.write_all(b"dd").unwrap();
    drop(f);

    let mut want = vec![0u8; 104];
    want[..4].copy_from_slice(b"aaaa");
    want[100..].copy_from_slice(b"bbbb");
    want[2..4].copy_from_slice(b"cc");
    want[3..5].copy_from_slice(b"dd");
    assert_same_bytes(&fs::read(&path).unwrap(), &want);
}

#[test]
fn a_write_straddling_a_chunk_boundary_through_the_buffer() {
    let h = support::setup();
    let c = h.chunk_size as usize;
    let path = h.path().join("straddle.bin");
    let want = pattern(c + 5000);

    let mut f = fs::File::create(&path).unwrap();
    f.write_all(&want[..c - 100]).unwrap();
    f.write_all(&want[c - 100..c + 200]).unwrap();
    f.write_all(&want[c + 200..]).unwrap();
    drop(f);

    assert_same_bytes(&fs::read(&path).unwrap(), &want);
}

#[test]
fn reads_see_writes_made_after_the_chunk_was_cached() {
    let h = support::setup();
    let c = h.chunk_size as usize;
    let path = h.path().join("fresh.bin");
    fs::write(&path, pattern(c * 2)).unwrap();

    // Fill the cache for both chunks.
    assert_same_bytes(&fs::read(&path).unwrap(), &pattern(c * 2));

    let mut want = pattern(c * 2);
    let mut f = fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.seek(SeekFrom::Start(c as u64 - 10)).unwrap();
    f.write_all(&[0xEE; 20]).unwrap();
    drop(f);
    want[c - 10..c + 10].fill(0xEE);
    assert_same_bytes(&fs::read(&path).unwrap(), &want);

    // A truncate then a grow must read zeros, not the old cached bytes.
    let f = fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.set_len(c as u64 + 5).unwrap();
    f.set_len(c as u64 * 2).unwrap();
    drop(f);
    want[c + 5..].fill(0);
    assert_same_bytes(&fs::read(&path).unwrap(), &want);
}

#[test]
fn buffered_data_survives_a_remount() {
    let mut h = support::setup();
    let c = h.chunk_size;
    let path = h.path().join("durable.bin");
    fs::write(&path, pattern(3000)).unwrap();

    h.remount(c);

    assert_same_bytes(
        &fs::read(h.path().join("durable.bin")).unwrap(),
        &pattern(3000),
    );
}

// ------------------------------------------------------- multiple mounts

/// A read cache that only one mount can see must not outlive the bytes it
/// holds. This mount cannot see another mount's write, so it must confirm a
/// hit against the store's seq before it uses it.
#[test]
fn another_mount_sees_an_overwrite_after_caching_the_old_bytes() {
    let h = support::setup();
    let other = h.second_mount();
    let c = h.chunk_size as usize;

    let mine = h.path().join("shared.bin");
    let theirs = other.path.join("shared.bin");

    let first = pattern(c * 2);
    fs::write(&mine, &first).unwrap();

    // The other mount reads the whole file, which caches every chunk.
    assert_same_bytes(&fs::read(&theirs).unwrap(), &first);

    // The same length, so the cached *size* does not change. Only the bytes
    // change, which is what a stale cache would get wrong.
    let second: Vec<u8> = first.iter().map(|b| !b).collect();
    fs::write(&mine, &second).unwrap();

    assert_same_bytes(&fs::read(&theirs).unwrap(), &second);
}

/// The same, for a chunk cached as a hole. Seq 0 is the store's "never
/// written" value, so it is the one version that a cached chunk can have
/// that was never given to anything.
#[test]
fn another_mount_sees_a_write_into_a_chunk_it_cached_as_a_hole() {
    let h = support::setup();
    let other = h.second_mount();
    let c = h.chunk_size;

    let mine = h.path().join("sparse.bin");
    let theirs = other.path.join("sparse.bin");

    // A size of three chunks, with none of them stored.
    fs::File::create(&mine).unwrap().set_len(c * 3).unwrap();
    assert_same_bytes(&fs::read(&theirs).unwrap(), &vec![0u8; c as usize * 3]);

    // Written from the other mount, inside the existing size.
    let patch = pattern(c as usize);
    let mut f = fs::OpenOptions::new().write(true).open(&mine).unwrap();
    f.seek(SeekFrom::Start(c * 2)).unwrap();
    f.write_all(&patch).unwrap();
    drop(f);

    let mut want = vec![0u8; c as usize * 3];
    want[c as usize * 2..].copy_from_slice(&patch);
    assert_same_bytes(&fs::read(&theirs).unwrap(), &want);
}

// ------------------------------------------------------- batched commits

/// A single write that covers more than one batch is split across
/// transactions. No bytes may be lost or repeated where they join.
#[test]
fn a_write_spanning_more_than_one_batch_round_trips() {
    let h = support::setup();
    let batch = batch_bytes(h.chunk_size) as usize;
    let path = h.path().join("multibatch.bin");

    let data = pattern(batch * 2 + batch / 3);
    fs::write(&path, &data).unwrap();

    assert_eq!(fs::metadata(&path).unwrap().len(), data.len() as u64);
    assert_same_bytes(&fs::read(&path).unwrap(), &data);
}

/// The same, not aligned at either end, so the first and last chunk of each
/// batch use the read-modify-write path in the transaction, not the
/// whole-chunk blind write.
#[test]
fn an_unaligned_write_spanning_batches_round_trips() {
    let h = support::setup();
    let c = h.chunk_size as usize;
    let batch = batch_bytes(h.chunk_size) as usize;
    let path = h.path().join("unaligned.bin");

    let mut expected = pattern(batch * 3);
    fs::write(&path, &expected).unwrap();

    let at = (c + c / 2) as u64;
    let patch: Vec<u8> = pattern(batch + c / 3).iter().map(|b| !b).collect();
    let mut f = fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.seek(SeekFrom::Start(at)).unwrap();
    f.write_all(&patch).unwrap();
    drop(f);

    expected[at as usize..at as usize + patch.len()].copy_from_slice(&patch);
    assert_same_bytes(&fs::read(&path).unwrap(), &expected);
}

/// At the smallest chunk size, the chunk-count limit keeps a batch inside
/// the server's transaction limit. The byte limit alone would allow a
/// thousand keys. The server refuses a transaction over the limit, so
/// writing several batches at all is the test.
#[test]
fn a_batch_never_exceeds_the_transaction_budget() {
    let h = support::setup_with_chunk_size(MIN_CHUNK_SIZE);
    let path = h.path().join("tiny-chunks.bin");

    let data = pattern(batch_bytes(MIN_CHUNK_SIZE) as usize * 6);
    fs::write(&path, &data).expect("no batch should be refused for size");

    assert_same_bytes(&fs::read(&path).unwrap(), &data);
}

/// An unmount within `AUTO_FLUSH_DELAY` must not lose buffered bytes. The
/// timer has not fired yet, so only `destroy`, which empties every buffer,
/// stores them. The file is left open on purpose, because closing it would
/// flush it and prove nothing.
#[test]
fn unmounting_before_the_timer_fires_loses_nothing() {
    let mut h = support::setup();
    let path = h.path().join("racing-unmount.bin");

    let mut f = fs::File::create(&path).unwrap();
    // Do everything slow before the write, so what follows stays well
    // inside `AUTO_FLUSH_DELAY`. Otherwise the timer could store the bytes,
    // and this would pass without `destroy` doing anything.
    let ino = ino_from_readdir(h.path(), "racing-unmount.bin");
    f.write_all(&pattern(4096)).unwrap();
    assert!(
        h.keys_with_prefix(&chunk_prefix(ino)).is_empty(),
        "the timer should not have run yet"
    );

    // Drops the old session, which unmounts and so runs `destroy`.
    h.remount(h.chunk_size);

    // Read from the store, not through a mount: the test is that the bytes
    // were stored, not that someone can see them.
    assert!(
        !h.keys_with_prefix(&chunk_prefix(ino)).is_empty(),
        "unmounting lost a buffered write the timer had not reached yet"
    );
    drop(f);
}

/// The reason for batching: one transaction writes every chunk of a batch,
/// so they all get the same sequence number, and the next batch gets a
/// different one. This test would catch a change back to one transaction
/// for each chunk. That change would still return the bytes correctly, so
/// every other test here would pass.
#[test]
fn the_chunks_of_one_batch_share_a_commit() {
    let h = support::setup();
    let batch = batch_bytes(h.chunk_size) as usize;
    let per_batch = batch / h.chunk_size as usize;
    assert!(
        per_batch > 1,
        "this test is meaningless unless a batch spans several chunks"
    );

    let path = h.path().join("batched.bin");
    fs::write(&path, pattern(batch * 2)).unwrap();
    let ino = ino_from_readdir(h.path(), "batched.bin");

    let seq_of = |index: u64| {
        let mut key = chunk_prefix(ino);
        key.extend_from_slice(&index.to_be_bytes());
        h.key_version(&key)
    };

    let first = seq_of(0);
    assert_ne!(first, 0, "chunk 0 should have been written");
    assert_eq!(
        seq_of(per_batch as u64 - 1),
        first,
        "the last chunk of a batch shares its commit with the first"
    );
    assert_ne!(
        seq_of(per_batch as u64),
        first,
        "the next batch is a separate commit"
    );
}

// ------------------------------------------------------------- deletion

/// One mount unlinks a file while another mount continues to commit writes
/// to it.
///
/// Deleting the chunks takes several transactions. Without the deletion
/// mark, a commit between them would store a chunk that the deletion's scan
/// has already passed. That chunk would leak, with nothing left to find it.
/// A writer that continues to commit could also stop the deletion's scans
/// from ever finishing.
///
/// The two mounts share no process state, so only the store can order them.
/// The writer has a deadline, so a regression fails and does not hang. With
/// the mark working, its writes are refused as soon as the unlink's first
/// step commits, long before the deadline.
#[test]
fn unlinking_from_one_mount_while_another_writes_leaks_no_chunks() {
    let h = support::setup_with_chunk_size(MIN_CHUNK_SIZE);
    let other = h.second_mount();
    let batch = batch_bytes(MIN_CHUNK_SIZE) as usize;
    // Enough chunks that the deletion's scan takes several transactions.
    let span = batch * 32;

    for round in 0..3 {
        let name = format!("contested-{round}.bin");
        let path = h.path().join(&name);
        fs::write(&path, pattern(span)).unwrap();
        let ino = ino_from_readdir(h.path(), &name);

        let writer = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut f = fs::OpenOptions::new().write(true).open(&path).unwrap();
            // A batch-sized write commits at once, so commits continue
            // until one is refused because the file is gone.
            let mut offset = 0u64;
            while std::time::Instant::now() < deadline {
                if f.seek(SeekFrom::Start(offset)).is_err() || f.write_all(&pattern(batch)).is_err()
                {
                    return true;
                }
                offset = (offset + batch as u64) % span as u64;
            }
            false
        });
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::remove_file(other.path.join(&name)).unwrap();
        let refused = writer.join().unwrap();

        assert!(
            refused,
            "round {round}: writes kept succeeding after the file was unlinked"
        );
        assert!(
            h.keys_with_prefix(&chunk_prefix(ino)).is_empty(),
            "round {round}: chunks outlived the unlink"
        );
        assert!(h.read_key(&tombstone_key(ino)).is_none());
    }
}

/// A deletion that stops after its first step (dirent removed, Entry
/// marked, tombstone written), as a crash would leave it. No name can reach
/// the inode, so only the tombstone says it exists. The next mount to start
/// must find it and finish the deletion.
#[test]
fn an_interrupted_deletion_is_finished_by_the_next_mount() {
    let mut h = support::setup();
    let name = "half-deleted.bin";
    let path = h.path().join(name);
    fs::write(&path, pattern(h.chunk_size as usize * 3)).unwrap();
    let ino = ino_from_readdir(h.path(), name);

    // The first step of an unlink, by hand. The link count is bytes 19..23
    // of the Entry record (after kind, perm, uid, gid, and size).
    let mut attr_key = vec![0x01];
    attr_key.extend_from_slice(&ino.to_be_bytes());
    let mut entry = h.read_key(&attr_key).unwrap();
    entry[19..23].copy_from_slice(&0u32.to_be_bytes());
    h.write_key(&attr_key, Some(&entry));
    let mut dirent = vec![0x03];
    dirent.extend_from_slice(&1u64.to_be_bytes());
    dirent.extend_from_slice(name.as_bytes());
    h.write_key(&dirent, None);
    h.write_key(&tombstone_key(ino), Some(&[1u8][..]));
    assert!(!h.keys_with_prefix(&chunk_prefix(ino)).is_empty());

    h.remount(h.chunk_size);
    // Any request waits for the mount's `init`, which is where it finishes
    // deletions.
    let _ = fs::read_dir(h.path()).unwrap().count();

    assert!(
        h.keys_with_prefix(&chunk_prefix(ino)).is_empty(),
        "the interrupted deletion's chunks were never removed"
    );
    assert!(h.read_key(&attr_key).is_none());
    assert!(h.read_key(&tombstone_key(ino)).is_none());
}

// ------------------------------------------------------- server failover

/// The mount's server stops during a write. Servers keep no write state
/// (unstored bytes are in the client's buffer), so the client sends the
/// write again to the other server, and nothing is lost. Writes are safe to
/// send again: a batch commits completely or not at all, and the same bytes
/// at the same offset store the same data twice.
#[test]
fn a_mount_fails_over_when_its_server_goes_away() {
    let mut h = support::setup();
    let batch = batch_bytes(h.chunk_size) as usize;
    let path = h.path().join("failover.bin");
    let data = pattern(batch * 6 + 123);
    let (before, after) = data.split_at(batch * 3 + 17);

    let mut f = fs::File::create(&path).unwrap();
    f.write_all(before).unwrap();

    // The mount starts on the first server. Stop it, and make sure it is
    // really gone and not still answering an open connection.
    let server = h.servers.remove(0);
    let gone = server.address.trim_start_matches("https://").to_string();
    drop(server);
    assert!(
        std::net::TcpStream::connect(&gone).is_err(),
        "the stopped server is still accepting connections"
    );

    f.write_all(after).unwrap();
    f.sync_all()
        .expect("fsync should succeed through the surviving server");
    drop(f);

    assert_eq!(fs::metadata(&path).unwrap().len(), data.len() as u64);
    assert_same_bytes(&fs::read(&path).unwrap(), &data);
}

/// Bytes that a `write` was told are written, and then lost when a later
/// commit with them fails, must show at `fsync`, even though the buffer is
/// empty by then. The failed commit took them out of the buffer, so without
/// the stored error, `fsync` would find no problem and report success over
/// lost data. The mount has only one server, so stopping it makes the
/// commit fail, not fail over.
#[test]
fn a_lost_acknowledged_write_is_reported_by_fsync() {
    let mut h = support::setup();
    let batch = batch_bytes(h.chunk_size) as usize;
    let lone =
        support::MountedFs::mount(&h.runtime, vec![h.servers[0].address.clone()]).in_volume();
    let path = lone.path.join("acknowledged.bin");
    let mut f = fs::File::create(&path).unwrap();

    // Stop the server before the writes, so they run one after the other
    // with nothing slow between them. Then the auto-flush timer (500 ms)
    // cannot store the first write before the second makes it fail.
    drop(h.servers.remove(0));

    // Only buffered, so it succeeds without reaching any server.
    f.write_all(&pattern(4096)).unwrap();
    // This crosses a batch boundary, so it also commits the bytes above,
    // and fails with no server to fail over to.
    assert!(
        f.write_all(&pattern(batch)).is_err(),
        "the commit should have failed with the server gone"
    );
    assert!(
        f.sync_all().is_err(),
        "fsync reported success over acknowledged bytes that were lost"
    );
    drop(f);
}

// ---------------------------------------------------------------- helpers

// ------------------------------------------------------- identity, tokens

fn connect_as(h: &support::Harness, user: &str, password: &str) -> Result<(), String> {
    let addresses: Vec<String> = h.servers.iter().map(|s| s.address.clone()).collect();
    let credentials = support::credentials_with(user, password);
    h.runtime
        .block_on(raft5fs_client::remote::Remote::connect(
            &addresses,
            credentials,
            Some(support::fs_tls()),
        ))
        .map(drop)
}

#[test]
fn a_wrong_password_is_refused() {
    let h = support::setup();
    h.add_user("alice");
    let refused = connect_as(&h, "alice", "alice").unwrap_err();
    assert!(refused.contains("login refused"), "{refused}");
    connect_as(&h, "alice", &support::password("alice")).unwrap();
}

/// Users reach the filesystem only through the servers. The store accepts
/// only clients with a client certificate, which users do not have...
#[test]
fn users_cannot_connect_to_the_store_at_all() {
    let h = support::setup();
    h.add_user("alice");
    h.runtime.block_on(async {
        let alice = raft5_client::Client::with_tls(
            [&h.cluster.client_address],
            support::store_tls_without_identity(),
        )
        .unwrap();
        let refused = alice
            .login("alice", &support::password("alice"))
            .await
            .unwrap_err();
        // Refused at the handshake, before any RPC. To the client, this
        // looks like a store that never answers.
        assert!(
            matches!(refused, raft5_client::Error::Unavailable(_)),
            "{refused}"
        );
    });
}

/// ...and even with a certificate and their own store account (which
/// filesystem users do not need), they cannot read the filesystem's keys,
/// or write them.
#[test]
fn users_cannot_reach_the_filesystems_keys_directly() {
    let h = support::setup();
    h.runtime
        .block_on(
            h.cluster
                .admin
                .create_user("alice", &support::password("alice"), false),
        )
        .unwrap();
    h.runtime.block_on(async {
        let alice =
            raft5_client::Client::with_tls([&h.cluster.client_address], support::store_tls())
                .unwrap();
        alice
            .login("alice", &support::password("alice"))
            .await
            .unwrap();
        assert!(
            alice
                .read(&[CHUNK_SIZE_KEY], raft5_client::Consistency::Stale)
                .await
                .is_err()
        );
        assert!(alice.write(CHUNK_SIZE_KEY, Some(b"x")).await.is_err());
    });
    // Still there and unchanged, as the service account sees it.
    assert_eq!(h.read_key(CHUNK_SIZE_KEY).unwrap().len(), 8);
}

/// A mount whose session stops being accepted logs in again by itself and
/// continues. Here the servers now sign with another key, as after a
/// rotation. An expiry looks the same.
#[test]
fn a_refused_session_is_renewed_by_logging_in_again() {
    let mut h = support::setup();
    let path = h.path().join("f");
    fs::write(&path, b"before").unwrap();

    h.restart_servers_with_key("another key, also at least 32 bytes");

    assert_eq!(fs::read(&path).unwrap(), b"before");
    fs::write(h.path().join("g"), b"after").unwrap();
    assert_eq!(fs::read(h.path().join("g")).unwrap(), b"after");
}

/// Servers keep nothing about open files, so a descriptor stays valid when
/// every server restarts under it.
#[test]
fn an_open_file_survives_its_servers_restarting() {
    let mut h = support::setup();
    let path = h.path().join("f");
    fs::write(&path, b"0123456789").unwrap();
    let mut f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();

    h.restart_servers_with_key(support::TOKEN_KEY);

    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(b"abc").unwrap();
    f.sync_all().unwrap();
    let mut got = String::new();
    f.seek(SeekFrom::Start(0)).unwrap();
    std::io::Read::read_to_string(&mut f, &mut got).unwrap();
    assert_eq!(got, "abc3456789");
}

/// Creating a file read-only and filling it through the descriptor that
/// created it is normal: `cp` does it for every read-only file.
#[test]
fn a_file_created_read_only_can_be_written_through_its_creating_descriptor() {
    use std::os::unix::fs::OpenOptionsExt;
    let h = support::setup();
    let path = h.path().join("ro");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o444)
        .open(&path)
        .unwrap();
    f.write_all(b"contents").unwrap();
    f.set_len(4).unwrap();
    drop(f);

    assert_eq!(fs::read(&path).unwrap(), b"cont");
    // The mode is kept and shown, but grants decide: this file is writable.
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o444);
    fs::OpenOptions::new().write(true).open(&path).unwrap();
}

// ----------------------------------------------------------------- rename

#[test]
fn rename_within_a_directory() {
    let h = support::setup();
    let (a, b) = (h.path().join("a"), h.path().join("b"));
    fs::write(&a, b"contents").unwrap();
    let ino = ino_of(&a);

    fs::rename(&a, &b).unwrap();

    assert!(!a.exists());
    assert_eq!(fs::read(&b).unwrap(), b"contents");
    assert_eq!(ino_of(&b), ino, "a rename keeps the inode");
    let names: Vec<_> = fs::read_dir(h.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["b"]);
}

#[test]
fn rename_across_directories_moves_files_and_whole_trees() {
    let h = support::setup();
    let p = h.path();
    fs::create_dir_all(p.join("src/tree/deep")).unwrap();
    fs::write(p.join("src/tree/deep/f"), b"deep").unwrap();
    fs::write(p.join("src/file"), b"file").unwrap();
    fs::create_dir(p.join("dst")).unwrap();

    fs::rename(p.join("src/file"), p.join("dst/file")).unwrap();
    fs::rename(p.join("src/tree"), p.join("dst/tree")).unwrap();

    assert_eq!(fs::read(p.join("dst/file")).unwrap(), b"file");
    assert_eq!(fs::read(p.join("dst/tree/deep/f")).unwrap(), b"deep");
    assert_eq!(fs::read_dir(p.join("src")).unwrap().count(), 0);
    // A new mount resolves the new paths from the store alone.
    let other = h.second_mount();
    assert_eq!(
        fs::read(other.path.join("dst/tree/deep/f")).unwrap(),
        b"deep"
    );
    assert!(!other.path.join("src/tree").exists());
}

#[test]
fn rename_over_a_file_replaces_it_and_frees_its_data() {
    let h = support::setup();
    let (a, b) = (h.path().join("a"), h.path().join("b"));
    fs::write(&a, b"new").unwrap();
    fs::write(&b, pattern(3 * h.chunk_size as usize)).unwrap();
    let old = ino_of(&b);
    assert!(!h.keys_with_prefix(&chunk_prefix(old)).is_empty());

    fs::rename(&a, &b).unwrap();

    assert_eq!(fs::read(&b).unwrap(), b"new");
    assert!(h.keys_with_prefix(&chunk_prefix(old)).is_empty());
    assert!(h.read_key(&tombstone_key(old)).is_none());
}

/// The data does not move: chunks are keyed by inode, so moving a large
/// file rewrites none of them.
#[test]
fn rename_copies_no_data() {
    let h = support::setup();
    let a = h.path().join("big");
    fs::write(&a, pattern(8 * h.chunk_size as usize)).unwrap();
    let ino = ino_of(&a);
    let chunks = h.keys_with_prefix(&chunk_prefix(ino));
    let before: Vec<u64> = chunks.iter().map(|k| h.key_version(k)).collect();
    fs::create_dir(h.path().join("d")).unwrap();

    fs::rename(&a, h.path().join("d/big")).unwrap();

    let after: Vec<u64> = chunks.iter().map(|k| h.key_version(k)).collect();
    assert_eq!(before, after);
    assert_same_bytes(
        &fs::read(h.path().join("d/big")).unwrap(),
        &pattern(8 * h.chunk_size as usize),
    );
}

#[test]
fn rename_over_a_directory_needs_it_empty_and_of_the_same_kind() {
    let h = support::setup();
    let p = h.path();
    fs::create_dir(p.join("d1")).unwrap();
    fs::write(p.join("d1/f"), b"x").unwrap();
    fs::create_dir(p.join("full")).unwrap();
    fs::write(p.join("full/f"), b"x").unwrap();
    fs::create_dir(p.join("empty")).unwrap();
    fs::write(p.join("file"), b"x").unwrap();

    assert_errno(fs::rename(p.join("d1"), p.join("full")), libc::ENOTEMPTY);
    assert_errno(fs::rename(p.join("d1"), p.join("file")), libc::ENOTDIR);
    assert_errno(fs::rename(p.join("file"), p.join("empty")), libc::EISDIR);
    let empty = ino_of(&p.join("empty"));
    fs::rename(p.join("d1"), p.join("empty")).unwrap();
    assert_eq!(fs::read(p.join("empty/f")).unwrap(), b"x");
    assert!(!p.join("d1").exists());
    assert!(h.read_key(&tombstone_key(empty)).is_none());
}

#[test]
fn a_directory_cannot_be_moved_into_itself() {
    let h = support::setup();
    let p = h.path();
    fs::create_dir_all(p.join("a/b/c")).unwrap();

    assert_errno(fs::rename(p.join("a"), p.join("a/b/c/a")), libc::EINVAL);
    assert_errno(fs::rename(p.join("a"), p.join("a/a")), libc::EINVAL);
    assert!(p.join("a/b/c").is_dir());
    // Moving one level up, out of itself, is allowed.
    fs::rename(p.join("a/b/c"), p.join("c")).unwrap();
    assert!(p.join("c").is_dir());
}

fn renameat2(from: &std::path::Path, to: &std::path::Path, flags: u32) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let from = std::ffi::CString::new(from.as_os_str().as_bytes()).unwrap();
    let to = std::ffi::CString::new(to.as_os_str().as_bytes()).unwrap();
    let r = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            flags,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[test]
fn rename_noreplace_refuses_an_existing_name_and_exchange_is_unsupported() {
    let h = support::setup();
    let (a, b, c) = (h.path().join("a"), h.path().join("b"), h.path().join("c"));
    fs::write(&a, b"a").unwrap();
    fs::write(&b, b"b").unwrap();

    assert_errno(renameat2(&a, &b, libc::RENAME_NOREPLACE), libc::EEXIST);
    assert_eq!(fs::read(&b).unwrap(), b"b");
    renameat2(&a, &c, libc::RENAME_NOREPLACE).unwrap();
    assert_errno(renameat2(&b, &c, libc::RENAME_EXCHANGE), libc::EINVAL);
}

#[test]
fn rmdir_and_a_concurrent_create_cannot_both_succeed() {
    let h = support::setup();
    let other = h.second_mount();
    for round in 0..20 {
        let dir = format!("d{round}");
        fs::create_dir(h.path().join(&dir)).unwrap();
        let ino = ino_of(&h.path().join(&dir));
        let barrier = std::sync::Barrier::new(2);
        let (removed, created) = std::thread::scope(|s| {
            let rm = s.spawn(|| {
                barrier.wait();
                fs::remove_dir(h.path().join(&dir)).is_ok()
            });
            let mk = s.spawn(|| {
                barrier.wait();
                fs::write(other.path.join(&dir).join("f"), b"x").is_ok()
            });
            (rm.join().unwrap(), mk.join().unwrap())
        });
        assert!(!(removed && created), "round {round}: both succeeded");
        if removed {
            assert!(
                h.keys_with_prefix(&dirent_prefix(ino)).is_empty(),
                "round {round}: a removed directory kept entries"
            );
        }
    }
}

/// Two renames that are each valid alone, but together would make a loop
/// (`a` into `b` and `b` into `a`) that nothing could reach. Exactly one
/// must succeed.
#[test]
fn opposite_renames_cannot_make_a_loop() {
    let h = support::setup();
    let other = h.second_mount();
    for round in 0..20 {
        let x = format!("x{round}");
        fs::create_dir_all(h.path().join(&x).join("a")).unwrap();
        fs::create_dir(h.path().join(&x).join("b")).unwrap();
        let barrier = std::sync::Barrier::new(2);
        let (ab, ba) = std::thread::scope(|s| {
            let ab = s.spawn(|| {
                barrier.wait();
                fs::rename(h.path().join(&x).join("a"), h.path().join(&x).join("b/a")).is_ok()
            });
            let ba = s.spawn(|| {
                barrier.wait();
                fs::rename(
                    other.path.join(&x).join("b"),
                    other.path.join(&x).join("a/b"),
                )
                .is_ok()
            });
            (ab.join().unwrap(), ba.join().unwrap())
        });
        assert!(ab != ba, "round {round}: a->b/a {ab}, b->a/b {ba}");
        // Whichever rename succeeded, both are still reachable from the
        // root.
        let fresh = h.second_mount();
        let base = fresh.path.join(&x);
        let reachable = if ab {
            base.join("b/a").is_dir()
        } else {
            base.join("a/b").is_dir()
        };
        assert!(
            reachable,
            "round {round}: the moved directory is unreachable"
        );
    }
}

#[test]
fn creating_and_removing_update_the_directorys_mtime() {
    let h = support::setup();
    let dir = h.path().join("d");
    fs::create_dir(&dir).unwrap();
    let mtime = |p: &std::path::Path| fs::metadata(p).unwrap().modified().unwrap();
    let t0 = mtime(&dir);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    fs::write(dir.join("f"), b"x").unwrap();
    let t1 = mtime(&dir);
    assert!(t1 > t0);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    fs::remove_file(dir.join("f")).unwrap();
    assert!(mtime(&dir) > t1);
}
