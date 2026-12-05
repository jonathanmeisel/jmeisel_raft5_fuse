//! The FUSE front end: turns kernel requests into calls to the session (see
//! `raft5fs_client::session`). The session holds everything that front ends
//! share: the write buffers, the virtual root, and `/.snapshot`. This
//! module keeps what belongs to the kernel's side: attributes in the
//! kernel's form, open flags and access masks, rename flags, and errnos.
//!
//! The filesystem has no owners: grants control access. A mount shows the
//! local user who made it as the owner of everything, and refuses to give
//! anything to anyone else.
//!
//! Listings: each open directory keeps the listing it fetched (`Listing`),
//! so the kernel's later pieces of one listing cost nothing. The kernel
//! reads them with `readdirplus`, so the attributes come with the names
//! and an `ls -l` makes no lookup per entry.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use fuser::{
    AccessFlags, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation,
    INodeNo, InitFlags, KernelConfig, LockOwner, OpenFlags, RenameFlags, ReplyAttr, ReplyCreate,
    ReplyData, ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs,
    ReplyWrite, Request, TimeOrNow, WriteFlags,
};
use raft5fs_client::pruner::PrunerConfig;
use raft5fs_client::remote::Credentials;
use raft5fs_client::session::{Session, SessionConfig};
use raft5fs_client::vault::KnownKeys;
use raft5fs_proto::types::{Attr, FsError, Kind, SetAttr, SetTime};
use tokio::runtime::Handle;
use tonic::transport::ClientTlsConfig;

const TTL: Duration = Duration::from_secs(1);

/// The block size that `statfs` counts in.
const BLOCK_SIZE: u32 = 4096;

fn errno(e: &FsError) -> Errno {
    // Not a kernel errno: the session retries on it, so it should never get
    // here.
    if e.errno == raft5fs_proto::errno::EKEYEXPIRED {
        return Errno::EIO;
    }
    Errno::from_i32(e.errno)
}

/// The access that an open with `flags` asks for, as an access(2) mask.
/// `O_TRUNC` needs write access, even on a read-only open.
fn open_mask(flags: OpenFlags) -> u32 {
    let mut mask = match flags.0 & libc::O_ACCMODE {
        libc::O_RDONLY => libc::R_OK,
        libc::O_WRONLY => libc::W_OK,
        _ => libc::R_OK | libc::W_OK,
    };
    if flags.0 & libc::O_TRUNC != 0 {
        mask |= libc::W_OK;
    }
    mask as u32
}

fn file_type(kind: Kind) -> FileType {
    match kind {
        Kind::Directory => FileType::Directory,
        Kind::File => FileType::RegularFile,
    }
}

fn set_time(t: TimeOrNow) -> SetTime {
    match t {
        TimeOrNow::Now => SetTime::Now,
        TimeOrNow::SpecificTime(t) => SetTime::At(t),
    }
}

/// Whether a rename with `flags` must not replace its target, or `None` if
/// it asks for something not supported. Only Linux has flags to give.
#[cfg(target_os = "linux")]
fn noreplace(flags: RenameFlags) -> Option<bool> {
    // Exchanging two names is not supported.
    (flags - RenameFlags::RENAME_NOREPLACE)
        .is_empty()
        .then(|| flags.contains(RenameFlags::RENAME_NOREPLACE))
}

#[cfg(not(target_os = "linux"))]
fn noreplace(flags: RenameFlags) -> Option<bool> {
    flags.is_empty().then_some(false)
}

/// How many of some kernel requests a mount has answered, for tests and
/// for finding where time goes.
#[derive(Debug, Default)]
pub struct OpCounts {
    pub lookups: AtomicU64,
    pub getattrs: AtomicU64,
    /// The kernel's requests for a piece of a listing.
    pub listing_reads: AtomicU64,
    /// Listings fetched from the session: one per open directory, unless
    /// it is read from the start again.
    pub listings: AtomicU64,
}

/// One entry of a kept listing, in the kernel's terms.
struct Listed {
    ino: u64,
    kind: Kind,
    name: OsString,
    /// `None` only for `..`, or in a listing made for `readdir`, which
    /// needs none.
    attr: Option<FileAttr>,
}

/// The listing an open directory fetched, kept until `releasedir`.
struct Listing {
    entries: Vec<Listed>,
    /// Whether every entry but `..` has its attributes.
    with_attrs: bool,
}

/// Stops a mount's session when the mount can't be unmounted, for
/// example because a program still has a file open there. `destroy` does
/// the same at a normal unmount.
pub struct Stopper(Arc<OnceLock<Arc<Session>>>);

impl Stopper {
    /// Stores buffered writes and gives up claims. Does nothing before
    /// `init` has opened the session.
    pub async fn stop(&self) {
        if let Some(session) = self.0.get() {
            session.shutdown().await;
        }
    }
}

pub struct Raft5Fs {
    rt: Handle,
    /// How `init` opens the session. `init` takes it.
    config: Option<SessionConfig>,
    /// Opened by `init`, before the kernel sends any other request. A
    /// `Stopper` shares it.
    session: Arc<OnceLock<Arc<Session>>>,
    /// The owner that everything shows: the local user who mounted it.
    uid: u32,
    gid: u32,
    /// Each open directory's listing, by its handle.
    listings: Mutex<HashMap<u64, Arc<Listing>>>,
    next_handle: AtomicU64,
    counts: Arc<OpCounts>,
}

impl Raft5Fs {
    pub fn new(servers: Vec<String>, credentials: Credentials, rt: Handle) -> Self {
        Self::with_config(SessionConfig::new(servers, credentials), rt)
    }

    /// A mount of the session that `config` opens.
    pub fn with_config(config: SessionConfig, rt: Handle) -> Self {
        Self {
            rt,
            config: Some(config),
            session: Arc::default(),
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            listings: Mutex::new(HashMap::new()),
            next_handle: AtomicU64::new(1),
            counts: Arc::default(),
        }
    }

    /// A handle that stops the session from outside the mount. Take it
    /// before mounting: the mount owns the filesystem after.
    pub fn stopper(&self) -> Stopper {
        Stopper(Arc::clone(&self.session))
    }

    /// The mount's request counts. Take them before mounting: the mount
    /// owns the filesystem after.
    pub fn counts(&self) -> Arc<OpCounts> {
        Arc::clone(&self.counts)
    }

    fn config(&mut self) -> &mut SessionConfig {
        self.config.as_mut().expect("configured before init")
    }

    /// Connects to the servers over TLS, as `tls` says.
    pub fn with_tls(mut self, tls: ClientTlsConfig) -> Self {
        self.config().tls = Some(tls);
        self
    }

    /// Pins public keys in `known`, not in memory. The pins also decide
    /// which grants this mount trusts enough to write under.
    pub fn with_known_keys(mut self, known: KnownKeys) -> Self {
        self.config().known_keys = Some(known);
        self
    }

    /// Prunes in the background while mounted, at the pace that `config`
    /// sets, what the servers say waits for a prune (see `pruner`).
    pub fn with_pruning(mut self, config: PrunerConfig) -> Self {
        self.config().prune = Some(config);
        self
    }

    /// Turns write buffering on or off (on by default).
    pub fn with_write_buffering(mut self, enabled: bool) -> Self {
        self.config().write_buffering = enabled;
        self
    }

    /// Caches up to `bytes` of decrypted file data (`DEFAULT_CACHE_BYTES`
    /// by default; 0 disables the cache).
    pub fn with_cache_size(mut self, bytes: usize) -> Self {
        self.config().cache_bytes = bytes;
        self
    }

    fn session(&self) -> &Arc<Session> {
        self.session
            .get()
            .expect("the kernel sends no request before init")
    }

    /// Runs `fut` to completion on this fuse thread. It blocks the thread
    /// for the round trips. That is acceptable, because `n_threads` > 1
    /// means that operations on other files do not wait behind it.
    fn block<F: std::future::Future>(&self, fut: F) -> F::Output {
        self.rt.block_on(fut)
    }

    fn to_file_attr(&self, a: &Attr) -> FileAttr {
        FileAttr {
            ino: INodeNo(a.ino),
            size: a.size,
            blocks: a.size.div_ceil(512),
            atime: a.atime,
            mtime: a.mtime,
            ctime: a.ctime,
            crtime: a.ctime,
            kind: file_type(a.kind),
            perm: a.perm,
            nlink: a.nlink,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    /// Directory `ino`'s listing for open handle `fh`, from `offset`.
    ///
    /// - At offset 0 it is fetched, and kept for the handle: so
    ///   `rewinddir` sees the directory as it is now.
    /// - At a later offset the kept one serves, unless it lacks the
    ///   attributes that `with_attrs` asks for.
    fn listing(
        &self,
        ino: u64,
        fh: FileHandle,
        offset: u64,
        with_attrs: bool,
    ) -> Result<Arc<Listing>, FsError> {
        self.counts.listing_reads.fetch_add(1, Ordering::Relaxed);
        if offset > 0
            && let Some(kept) = self.listings.lock().unwrap().get(&fh.0)
            && (kept.with_attrs || !with_attrs)
        {
            return Ok(Arc::clone(kept));
        }
        self.counts.listings.fetch_add(1, Ordering::Relaxed);
        let session = self.session();
        let items = if with_attrs {
            self.block(session.readdir_with_attrs(ino))?
        } else {
            self.block(session.readdir(ino))?
        };
        let listing = Arc::new(Listing {
            entries: items
                .into_iter()
                .map(|i| Listed {
                    ino: i.ino,
                    kind: i.kind,
                    attr: i.attr.map(|a| self.to_file_attr(&a)),
                    name: i.name,
                })
                .collect(),
            with_attrs,
        });
        self.listings
            .lock()
            .unwrap()
            .insert(fh.0, Arc::clone(&listing));
        Ok(listing)
    }

    /// Whether `uid`/`gid` would give something to a user other than the
    /// mount's user. That is not possible, because there are no owners to
    /// change. Asking for the mount's own user changes nothing, and is
    /// allowed.
    fn foreign_owner(&self, uid: Option<u32>, gid: Option<u32>) -> bool {
        uid.is_some_and(|u| u != self.uid) || gid.is_some_and(|g| g != self.gid)
    }

    fn reply_entry(&self, reply: ReplyEntry, attr: Result<Attr, FsError>) {
        match attr {
            Ok(attr) => reply.entry(&TTL, &self.to_file_attr(&attr), Generation(0)),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn reply_attr(&self, reply: ReplyAttr, attr: Result<Attr, FsError>) {
        match attr {
            Ok(attr) => reply.attr(&TTL, &self.to_file_attr(&attr)),
            Err(e) => reply.error(errno(&e)),
        }
    }
}

fn reply_empty(reply: ReplyEmpty, result: Result<(), FsError>) {
    match result {
        Ok(()) => reply.ok(),
        Err(e) => reply.error(errno(&e)),
    }
}

fn reply_opened(reply: ReplyOpen, result: Result<(), FsError>) {
    match result {
        Ok(()) => reply.opened(FileHandle(0), FopenFlags::empty()),
        Err(e) => reply.error(errno(&e)),
    }
}

impl Filesystem for Raft5Fs {
    /// Opens the session (connects, logs in, and opens the account's keys)
    /// before any other method runs. This is the only call with `&mut
    /// self`.
    fn init(&mut self, _req: &Request, kernel: &mut KernelConfig) -> std::io::Result<()> {
        // Listings with attributes. A kernel without them sends `readdir`,
        // which works too.
        let _ = kernel.add_capabilities(InitFlags::FUSE_DO_READDIRPLUS);
        let config = self.config.take().expect("init runs once");
        let session = self.block(Session::open(config)).map_err(|e| {
            eprintln!("{}", e.message);
            std::io::Error::from_raw_os_error(e.errno)
        })?;
        let _ = self.session.set(session);
        Ok(())
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        self.counts.lookups.fetch_add(1, Ordering::Relaxed);
        self.reply_entry(reply, self.block(self.session().lookup(parent.0, name)));
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        self.counts.getattrs.fetch_add(1, Ordering::Relaxed);
        self.reply_attr(reply, self.block(self.session().getattr(ino.0)));
    }

    #[allow(clippy::too_many_arguments)]
    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        if self.foreign_owner(uid, gid) {
            return reply.error(Errno::EPERM);
        }
        let changes = SetAttr {
            mode,
            size,
            atime: atime.map(set_time),
            mtime: mtime.map(set_time),
        };
        self.reply_attr(reply, self.block(self.session().setattr(ino.0, changes)));
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        reply: ReplyEntry,
    ) {
        let perm = (mode & !umask & 0o7777) as u16;
        self.reply_entry(
            reply,
            self.block(self.session().mkdir(parent.0, name, perm)),
        );
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        reply_empty(reply, self.block(self.session().rmdir(parent.0, name)));
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        reply_empty(reply, self.block(self.session().unlink(parent.0, name)));
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        reply: ReplyEmpty,
    ) {
        // The kernel expects `EINVAL` from a filesystem that does not
        // support what the flags ask for.
        let Some(noreplace) = noreplace(flags) else {
            return reply.error(Errno::EINVAL);
        };
        let renamed = self
            .session()
            .rename(parent.0, name, newparent.0, newname, noreplace);
        reply_empty(reply, self.block(renamed));
    }

    /// No handle is needed: nothing checks the mode, because grants decide.
    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        let perm = (mode & !umask & 0o7777) as u16;
        match self.block(self.session().create(parent.0, name, perm)) {
            Ok(attr) => reply.created(
                &TTL,
                &self.to_file_attr(&attr),
                Generation(0),
                FileHandle(0),
                FopenFlags::empty(),
            ),
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn open(&self, _req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        reply_opened(
            reply,
            self.block(self.session().open_file(ino.0, open_mask(flags))),
        );
    }

    /// Same as `open`, for `opendir(3)`, with a handle of its own for the
    /// listing it keeps.
    fn opendir(&self, _req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        match self.block(self.session().access(ino.0, open_mask(flags))) {
            Ok(()) => {
                let fh = self.next_handle.fetch_add(1, Ordering::Relaxed);
                reply.opened(FileHandle(fh), FopenFlags::empty());
            }
            Err(e) => reply.error(errno(&e)),
        }
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        self.listings.lock().unwrap().remove(&fh.0);
        reply.ok();
    }

    /// The mount does not use `default_permissions`, so the kernel checks
    /// nothing itself and asks here. This answer makes access(2), and so
    /// `test -w`, agree with what the servers allow.
    fn access(&self, _req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        reply_empty(
            reply,
            self.block(self.session().access(ino.0, mask.bits() as u32)),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        match self.block(self.session().read(ino.0, offset, size as usize)) {
            Ok(data) => reply.data(&data),
            Err(e) => reply.error(errno(&e)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        match self.block(self.session().write(ino.0, offset, data)) {
            Ok(n) => reply.written(n as u32),
            Err(e) => reply.error(errno(&e)),
        }
    }

    /// Called on every `close()` of a descriptor (see `Session::flush`).
    fn flush(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        reply_empty(reply, self.block(self.session().flush(ino.0)));
    }

    fn fsync(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        reply_empty(reply, self.block(self.session().fsync(ino.0)));
    }

    /// Best effort, because `close()` never sees what `release` returns.
    fn release(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        reply_empty(reply, self.block(self.session().release(ino.0)));
    }

    /// Unmount: nothing after this can store what is still buffered.
    fn destroy(&mut self) {
        if let Some(session) = self.session.get() {
            self.block(session.shutdown());
        }
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let stats = self.session().statfs();
        let blocks = stats.total_bytes / BLOCK_SIZE as u64;
        let free = stats.free_bytes / BLOCK_SIZE as u64;
        reply.statfs(
            blocks,
            free,
            free,
            0,
            0,
            BLOCK_SIZE,
            stats.name_max,
            BLOCK_SIZE,
        );
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let listing = match self.listing(ino.0, fh, offset, false) {
            Ok(listing) => listing,
            Err(e) => return reply.error(errno(&e)),
        };
        for (i, item) in listing.entries.iter().enumerate().skip(offset as usize) {
            if reply.add(
                INodeNo(item.ino),
                (i + 1) as u64,
                file_type(item.kind),
                &item.name,
            ) {
                break;
            }
        }
        reply.ok();
    }

    /// `readdir` with each entry's attributes, which the kernel keeps as
    /// if it had looked each one up.
    fn readdirplus(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectoryPlus,
    ) {
        let listing = match self.listing(ino.0, fh, offset, true) {
            Ok(listing) => listing,
            Err(e) => return reply.error(errno(&e)),
        };
        // The kernel ignores the attributes of `.` and `..`, but each entry
        // must have some: `..` gets the directory's own.
        let Some(own) = listing
            .entries
            .iter()
            .find(|e| e.name == ".")
            .and_then(|e| e.attr)
        else {
            return reply.error(Errno::EIO);
        };
        for (i, item) in listing.entries.iter().enumerate().skip(offset as usize) {
            if reply.add(
                INodeNo(item.ino),
                (i + 1) as u64,
                &item.name,
                &TTL,
                &item.attr.unwrap_or(own),
                Generation(0),
            ) {
                break;
            }
        }
        reply.ok();
    }
}
