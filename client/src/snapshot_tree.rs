//! The mount's `/.snapshot`: every snapshot of the filesystem, each one
//! readable as `/.snapshot/<name>/...`.
//!
//! - Under `<name>` is this account's root as it was when the snapshot was
//!   taken (its grants then, under their labels then), and below that the
//!   filesystem as it was.
//! - It is read through its own vault (`Vault::at_snapshot`), because a
//!   snapshot's keys are as they were then.
//! - The kernel needs one inode number for each file, but a snapshot's
//!   inodes have the same numbers as the live ones. So everything here gets
//!   its own number, from `SNAPSHOT_BASE` up, kept for the life of the
//!   mount. The live filesystem keeps the server's numbers, which are all
//!   below it.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use raft5fs_proto::errno;
use raft5fs_proto::types::{Attr, DirItem, FsError, Kind, Layout, SnapshotInfo};

use crate::vault::{Node, SNAPSHOT_DIR, VIRTUAL_ROOT, Vault, is_group};

/// access(2)'s bit for writing: 2 on every system (POSIX leaves the value
/// open, but Linux and the BSDs agree), and named here for builds without
/// `libc`.
const W_OK: u32 = 2;

/// The first inode number on the snapshots' side, for `/.snapshot` itself.
/// Every number below it belongs to the live filesystem.
pub const SNAPSHOT_BASE: u64 = 1 << 63;

/// Whether the kernel's inode `ino` belongs to the snapshots.
pub fn is_snapshot_ino(ino: u64) -> bool {
    ino >= SNAPSHOT_BASE
}

/// Whether `name` in the mount's root is the snapshots' directory.
pub fn is_snapshot_dir(name: &OsStr) -> bool {
    name == SNAPSHOT_DIR
}

/// The error for every change asked of a snapshot.
pub fn read_only() -> FsError {
    FsError::new(errno::EROFS, "a snapshot is read-only")
}

fn stale() -> FsError {
    FsError::new(errno::ENOENT, "that snapshot is gone")
}

/// One snapshot that this mount has opened.
struct Snap {
    name: String,
    created: SystemTime,
    vault: Arc<Vault>,
    /// The kernel's inode for `/.snapshot/<name>`.
    root: u64,
}

/// What one of the kernel's snapshot-side inodes means.
enum Target {
    /// `/.snapshot`.
    List,
    /// `/.snapshot/<name>`: the account's root as it was.
    Root(Arc<Snap>),
    /// An inode of the filesystem at a snapshot, by its own number.
    Node(Arc<Snap>, u64),
}

#[derive(Default)]
struct Inodes {
    /// The next inode number to give out.
    next: u64,
    /// The next cache space (see `ChunkCache`) to give out. 0 belongs to
    /// the live filesystem.
    next_space: u64,
    by_name: HashMap<String, Arc<Snap>>,
    targets: HashMap<u64, (Arc<Snap>, Option<u64>)>,
    /// The kernel's number for each snapshot inode, by root inode and the
    /// inode's own number.
    numbers: HashMap<(u64, u64), u64>,
}

pub struct SnapshotTree {
    /// The times that `/.snapshot` shows: the mount's.
    mounted_at: SystemTime,
    inodes: Mutex<Inodes>,
}

impl SnapshotTree {
    pub fn new(mounted_at: SystemTime) -> Self {
        Self {
            mounted_at,
            inodes: Mutex::new(Inodes {
                next: SNAPSHOT_BASE + 1,
                next_space: 1,
                ..Inodes::default()
            }),
        }
    }

    fn target(&self, ino: u64) -> Result<Target, FsError> {
        if ino == SNAPSHOT_BASE {
            return Ok(Target::List);
        }
        let inodes = self.inodes.lock().unwrap();
        match inodes.targets.get(&ino) {
            Some((snap, None)) => Ok(Target::Root(Arc::clone(snap))),
            Some((snap, Some(node))) => Ok(Target::Node(Arc::clone(snap), *node)),
            None => Err(stale()),
        }
    }

    /// The kernel's number for inode `node` of `snap`, given out the first
    /// time it is asked for.
    fn number(&self, snap: &Arc<Snap>, node: u64) -> u64 {
        let mut inodes = self.inodes.lock().unwrap();
        if let Some(&ino) = inodes.numbers.get(&(snap.root, node)) {
            return ino;
        }
        let ino = inodes.next;
        inodes.next += 1;
        inodes.numbers.insert((snap.root, node), ino);
        inodes.targets.insert(ino, (Arc::clone(snap), Some(node)));
        ino
    }

    /// Snapshot `name`, as the servers list it now.
    async fn open(&self, live: &Vault, name: &OsStr) -> Result<Arc<Snap>, FsError> {
        let name = name.to_str().ok_or_else(|| FsError::errno(errno::ENOENT))?;
        let listed = live.remote().list_snapshots().await?;
        let Some(info) = listed.into_iter().find(|s| s.name == name) else {
            self.inodes.lock().unwrap().by_name.remove(name);
            return Err(FsError::errno(errno::ENOENT));
        };
        Ok(self.snap(live, info))
    }

    /// The snapshot that `info` lists, opened the first time it is seen. It
    /// is opened again if it was removed and another snapshot was taken
    /// with its name, because that is a different snapshot.
    fn snap(&self, live: &Vault, info: SnapshotInfo) -> Arc<Snap> {
        let mut inodes = self.inodes.lock().unwrap();
        if let Some(snap) = inodes.by_name.get(&info.name)
            && snap.created == info.created
        {
            return Arc::clone(snap);
        }
        let name = info.name.clone();
        let space = inodes.next_space;
        inodes.next_space += 1;
        let root = inodes.next;
        inodes.next += 1;
        let snap = Arc::new(Snap {
            name: info.name,
            created: info.created,
            vault: Arc::new(live.at_snapshot(&name, space)),
            root,
        });
        inodes.by_name.insert(name, Arc::clone(&snap));
        inodes.targets.insert(root, (Arc::clone(&snap), None));
        snap
    }

    fn dir_attr(ino: u64, at: SystemTime) -> Attr {
        Attr {
            ino,
            kind: Kind::Directory,
            size: 0,
            perm: 0o555,
            nlink: 2,
            atime: at,
            mtime: at,
            ctime: at,
            layout: Layout::Inline,
        }
    }

    /// `node`'s attributes at `snap`, with the kernel's number for it and
    /// no write bits, because nothing here can be written.
    fn node_attr(&self, snap: &Arc<Snap>, mut attr: Attr) -> Attr {
        attr.ino = self.number(snap, attr.ino);
        attr.perm &= !0o222;
        attr
    }

    /// `/.snapshot`'s attributes, for a lookup of it in the root.
    pub fn list_attr(&self) -> Attr {
        Self::dir_attr(SNAPSHOT_BASE, self.mounted_at)
    }

    pub async fn getattr(&self, ino: u64) -> Result<Attr, FsError> {
        match self.target(ino)? {
            Target::List => Ok(self.list_attr()),
            Target::Root(snap) => Ok(Self::dir_attr(snap.root, snap.created)),
            Target::Node(snap, node) if is_group(node) => Ok(Self::dir_attr(ino, snap.created)),
            Target::Node(snap, node) => {
                let attr = snap.vault.remote().getattr(node).await?;
                Ok(self.node_attr(&snap, attr))
            }
        }
    }

    pub async fn lookup(&self, live: &Vault, parent: u64, name: &OsStr) -> Result<Attr, FsError> {
        match self.target(parent)? {
            Target::List => {
                let snap = self.open(live, name).await?;
                Ok(Self::dir_attr(snap.root, snap.created))
            }
            Target::Root(snap) => self.entry_attr(&snap, VIRTUAL_ROOT, name).await,
            Target::Node(snap, node) if is_group(node) => self.entry_attr(&snap, node, name).await,
            Target::Node(snap, node) => {
                let attr = snap.vault.lookup(node, name).await?;
                Ok(self.node_attr(&snap, attr))
            }
        }
    }

    /// What `name` in live directory `parent` was at the snapshot `info`
    /// lists, with this tree's number for it. `dir` is `parent`'s live key
    /// (see `Vault::adopt`), so the lookup is one round trip. For Versions,
    /// which looks in the same folder in every snapshot.
    pub async fn lookup_in(
        &self,
        live: &Vault,
        info: SnapshotInfo,
        parent: u64,
        dir: Arc<Node>,
        name: &OsStr,
    ) -> Result<Attr, FsError> {
        let snap = self.snap(live, info);
        snap.vault.adopt(parent, dir);
        let attr = snap.vault.lookup(parent, name).await?;
        Ok(self.node_attr(&snap, attr))
    }

    /// Directory `parent` (a live inode number) as it was at the snapshot
    /// `info` lists: each entry, without `.` and `..`, with this tree's
    /// number for it. `dir` is `parent`'s live key, as for `lookup_in`.
    /// The entries keep their own inode numbers.
    pub async fn listing_in(
        &self,
        live: &Vault,
        info: SnapshotInfo,
        parent: u64,
        dir: Arc<Node>,
    ) -> Result<Vec<(DirItem, u64)>, FsError> {
        let snap = self.snap(live, info);
        snap.vault.adopt(parent, dir);
        let items = snap.vault.readdir(parent).await?;
        Ok(items
            .into_iter()
            .filter(|i| !i.is_dot())
            .map(|i| {
                let number = self.number(&snap, i.ino);
                (i, number)
            })
            .collect())
    }

    /// The kernel's number for what `node`, a grant or group, shows in.
    fn shown_parent(&self, snap: &Arc<Snap>, node: u64) -> u64 {
        match snap.vault.root_parent(node) {
            VIRTUAL_ROOT => snap.root,
            parent => self.number(snap, parent),
        }
    }

    /// Adds what the snapshot's root or group `dir` shows to `items`.
    async fn add_entries(
        &self,
        snap: &Arc<Snap>,
        dir: u64,
        items: &mut Vec<DirItem>,
    ) -> Result<(), FsError> {
        for (name, node) in snap.vault.group_entries(dir).await? {
            items.push(DirItem {
                ino: self.number(snap, node),
                kind: Kind::Directory,
                name,
                sealed_name: Vec::new(),
                attr: None,
            });
        }
        Ok(())
    }

    /// What `name` shows as in the snapshot's root or group `dir`.
    async fn entry_attr(&self, snap: &Arc<Snap>, dir: u64, name: &OsStr) -> Result<Attr, FsError> {
        let node = snap.vault.group_lookup(dir, name).await?;
        if is_group(node) {
            return Ok(Self::dir_attr(self.number(snap, node), snap.created));
        }
        let attr = snap.vault.remote().getattr(node).await?;
        Ok(self.node_attr(snap, attr))
    }

    /// access(2): allows anything except writing.
    pub async fn access(&self, ino: u64, mask: u32) -> Result<(), FsError> {
        if mask & W_OK != 0 {
            return Err(read_only());
        }
        match self.target(ino)? {
            Target::List | Target::Root(_) => Ok(()),
            Target::Node(_, node) if is_group(node) => Ok(()),
            Target::Node(snap, node) => snap.vault.remote().access(node, mask).await,
        }
    }

    pub async fn read(&self, ino: u64, offset: u64, len: usize) -> Result<Vec<u8>, FsError> {
        match self.target(ino)? {
            Target::List | Target::Root(_) => Err(FsError::errno(errno::EISDIR)),
            Target::Node(_, node) if is_group(node) => Err(FsError::errno(errno::EISDIR)),
            Target::Node(snap, node) => snap.vault.read(node, offset, len).await,
        }
    }

    /// A directory's entries, including `.` and `..`, with the kernel's
    /// numbers. `root` is the kernel's number for the mount's root.
    pub async fn readdir(
        &self,
        live: &Vault,
        root: u64,
        ino: u64,
    ) -> Result<Vec<DirItem>, FsError> {
        let item = |ino, kind, name: &str| DirItem {
            ino,
            kind,
            name: name.into(),
            sealed_name: Vec::new(),
            attr: None,
        };
        match self.target(ino)? {
            Target::List => {
                let mut items = vec![
                    item(SNAPSHOT_BASE, Kind::Directory, "."),
                    item(root, Kind::Directory, ".."),
                ];
                for info in live.remote().list_snapshots().await? {
                    let snap = self.snap(live, info);
                    let mut listed = item(snap.root, Kind::Directory, &snap.name);
                    listed.attr = Some(Self::dir_attr(snap.root, snap.created));
                    items.push(listed);
                }
                Ok(items)
            }
            Target::Root(snap) => {
                let mut items = vec![
                    item(snap.root, Kind::Directory, "."),
                    item(SNAPSHOT_BASE, Kind::Directory, ".."),
                ];
                self.add_entries(&snap, VIRTUAL_ROOT, &mut items).await?;
                Ok(items)
            }
            Target::Node(snap, node) if is_group(node) => {
                let mut items = vec![
                    item(ino, Kind::Directory, "."),
                    item(self.shown_parent(&snap, node), Kind::Directory, ".."),
                ];
                self.add_entries(&snap, node, &mut items).await?;
                Ok(items)
            }
            Target::Node(snap, node) => {
                let mut items = snap.vault.readdir(node).await?;
                // A grant's `..` is where it shows, as in the live filesystem.
                let above_grant = snap.vault.is_grant_root(node);
                for item in &mut items {
                    if above_grant && item.name == ".." {
                        item.ino = self.shown_parent(&snap, node);
                        item.attr = None;
                    } else {
                        item.ino = self.number(&snap, item.ino);
                        item.attr = item.attr.map(|a| self.node_attr(&snap, a));
                    }
                }
                Ok(items)
            }
        }
    }
}
