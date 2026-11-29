//! A volume's partitions: its top folder, and each folder below it that
//! holds an index of its own, for the files under it but not under a
//! deeper one. A folder granted to someone is one, so that whoever it is
//! granted to can search it: each index is sealed with its own folder's
//! key, like every file there.
//!
//! - **The marker.** A folder is a partition when it holds `INDEX_DIR`.
//!   No one can make a folder by that name (the session refuses), so the
//!   marker is sure. The indexer makes one in each folder granted to
//!   someone; one stays when the grant is revoked.
//! - **Children.** Each partition's `INDEX_DIR` holds a `children` file:
//!   the partitions just below it, each as its folder's inode and its path
//!   below this partition's folder. Readers follow it down; a walk of the
//!   partition writes it again.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;

use raft5fs_proto::errno;
use raft5fs_proto::types::{FsError, Kind};
use raft5fs_search::INDEX_DIR;

use super::{read_all, replace};
use crate::vault::Vault;

/// The name of the file of a partition's children, in its `INDEX_DIR`.
pub const CHILDREN: &str = "children";

const MAGIC: &[u8; 4] = b"R5PC";
const FORMAT: u8 = 1;

/// A partition just below another: its folder's inode, and that folder's
/// path below the other's folder ("2024/lisbon").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Child {
    pub ino: u64,
    pub path: String,
}

pub fn encode_children(children: &[Child]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.push(FORMAT);
    out.extend_from_slice(&(children.len() as u32).to_le_bytes());
    for c in children {
        out.extend_from_slice(&c.ino.to_le_bytes());
        out.extend_from_slice(&(c.path.len() as u32).to_le_bytes());
        out.extend_from_slice(c.path.as_bytes());
    }
    out
}

pub fn decode_children(bytes: &[u8]) -> Result<Vec<Child>, FsError> {
    let bad = || FsError::new(errno::EIO, "a partition's children file is damaged");
    let mut at = 0usize;
    let mut take = |n: usize| -> Result<&[u8], FsError> {
        let s = bytes.get(at..at + n).ok_or_else(bad)?;
        at += n;
        Ok(s)
    };
    if take(4)? != MAGIC {
        return Err(bad());
    }
    if take(1)?[0] != FORMAT {
        return Err(FsError::new(
            errno::EIO,
            "a partition's children file is of a newer format",
        ));
    }
    let n = u32::from_le_bytes(take(4)?.try_into().map_err(|_| bad())?);
    let mut out = Vec::new();
    for _ in 0..n {
        let ino = u64::from_le_bytes(take(8)?.try_into().map_err(|_| bad())?);
        let len = u32::from_le_bytes(take(4)?.try_into().map_err(|_| bad())?) as usize;
        let path = String::from_utf8(take(len)?.to_vec()).map_err(|_| bad())?;
        out.push(Child { ino, path });
    }
    Ok(out)
}

/// The partitions just below the one at folder `root`, as its `children`
/// file says. None if it has no index, or no file yet.
pub async fn children_of(vault: &Vault, root: u64) -> Result<Vec<Child>, FsError> {
    let dir = match vault.lookup(root, OsStr::new(INDEX_DIR)).await {
        Ok(attr) => attr.ino,
        Err(e) if e.errno == errno::ENOENT => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    match vault.lookup(dir, OsStr::new(CHILDREN)).await {
        Ok(attr) => decode_children(&read_all(vault, attr.ino).await?),
        Err(e) if e.errno == errno::ENOENT => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Writes `children` as the partition's whose index folder is `dir`,
/// unless the file says that already.
pub async fn write_children(vault: &Vault, dir: u64, children: &[Child]) -> Result<(), FsError> {
    let bytes = encode_children(children);
    if let Ok(attr) = vault.lookup(dir, OsStr::new(CHILDREN)).await
        && read_all(vault, attr.ino)
            .await
            .is_ok_and(|old| old == bytes)
    {
        return Ok(());
    }
    replace(vault, dir, CHILDREN, &bytes).await
}

/// One partition of a volume to index: its folder, the partitions just
/// below it as known before its pass, and which of those are new (granted
/// since): the files under a new one leave this partition.
#[derive(Debug, Clone)]
pub struct Planned {
    pub root: u64,
    pub children: Vec<Child>,
    pub new: Vec<Child>,
}

/// Every partition root of `volume` known now: those its partitions'
/// `children` files list, down from the top, and the folders granted to
/// someone (each made a partition here). The top itself isn't included.
///
/// - A grant that only public links hold doesn't count: a link can't
///   search. Nor does a grant of a file.
/// - Needs write access to the volume, as indexing does.
pub async fn roots(vault: &Vault, volume: u64) -> Result<Roots, FsError> {
    let mut stored: HashMap<u64, Vec<Child>> = HashMap::new();
    let mut todo = vec![volume];
    while let Some(root) = todo.pop() {
        let children = children_of(vault, root).await?;
        for c in &children {
            if !stored.contains_key(&c.ino) && c.ino != volume {
                todo.push(c.ino);
            }
        }
        stored.insert(root, children);
    }
    let mut granted = Vec::new();
    for node in vault.remote().grants_under(volume).await? {
        if node.ino == volume || node.grantees.iter().all(|g| g.user.starts_with("link-")) {
            continue;
        }
        match vault.remote().getattr(node.ino).await {
            Ok(attr) if attr.kind == Kind::Directory => granted.push(node.path),
            Ok(_) => {}
            Err(e) if e.errno == errno::ENOENT => {}
            Err(e) => return Err(e),
        }
    }
    let mut all: HashSet<u64> = stored.values().flatten().map(|c| c.ino).collect();
    all.extend(granted.iter().filter_map(|p| p.last().copied()));
    all.remove(&volume);
    Ok(Roots {
        volume,
        stored,
        granted,
        all,
    })
}

/// What `roots` found.
pub struct Roots {
    volume: u64,
    /// Each partition's `children` file, by its root.
    stored: HashMap<u64, Vec<Child>>,
    /// The inodes from the top down to each granted folder.
    granted: Vec<Vec<u64>>,
    /// Every partition root but the top.
    pub all: HashSet<u64>,
}

impl Roots {
    /// The partition at `root`, to index next: its stored children, and
    /// the granted folders whose nearest partition above them is it.
    /// Makes each new one a partition (its `INDEX_DIR`).
    pub async fn plan(&self, vault: &Vault, root: u64) -> Result<Planned, FsError> {
        let mut children = self.stored.get(&root).cloned().unwrap_or_default();
        let mut new = Vec::new();
        for path in &self.granted {
            let Some((&ino, above)) = path.split_last() else {
                continue;
            };
            let parent = above
                .iter()
                .rev()
                .find(|i| **i == self.volume || self.all.contains(i))
                .copied();
            if parent != Some(root) || children.iter().any(|c| c.ino == ino) {
                continue;
            }
            let from = above.iter().position(|i| *i == root).unwrap_or(0);
            let Some(names) = names_along(vault, &path[from..]).await? else {
                continue;
            };
            make_partition(vault, ino).await?;
            let child = Child {
                ino,
                path: names.join("/"),
            };
            children.push(child.clone());
            new.push(child);
        }
        Ok(Planned {
            root,
            children,
            new,
        })
    }
}

/// The names from the first folder of `chain` down to its last, each in
/// the one before; `None` if one isn't there any more.
async fn names_along(vault: &Vault, chain: &[u64]) -> Result<Option<Vec<String>>, FsError> {
    let mut names = Vec::new();
    for pair in chain.windows(2) {
        let found = vault
            .children(pair[0])
            .await?
            .into_iter()
            .find(|i| i.ino == pair[1])
            .map(|i| String::from_utf8_lossy(raft5fs_proto::os_bytes::bytes(&i.name)).into_owned());
        let Some(name) = found else {
            return Ok(None);
        };
        names.push(name);
    }
    Ok(Some(names))
}

/// Makes folder `ino` a partition: gives it an `INDEX_DIR`.
async fn make_partition(vault: &Vault, ino: u64) -> Result<(), FsError> {
    match vault.mkdir(ino, OsStr::new(INDEX_DIR), 0o700).await {
        Ok(_) => Ok(()),
        Err(e) if e.errno == errno::EEXIST => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn children_round_trip() {
        let children = vec![
            Child {
                ino: 7,
                path: "2024/lisbon".into(),
            },
            Child {
                ino: u64::MAX,
                path: "a folder with spaces".into(),
            },
        ];
        let bytes = encode_children(&children);
        assert_eq!(decode_children(&bytes).unwrap(), children);
        assert_eq!(decode_children(&encode_children(&[])).unwrap(), vec![]);
        assert!(decode_children(&bytes[..bytes.len() - 1]).is_err());
        assert!(decode_children(b"nope").is_err());
    }
}
