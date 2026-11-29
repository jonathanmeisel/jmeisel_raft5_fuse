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

use std::ffi::OsStr;

use raft5fs_proto::errno;
use raft5fs_proto::types::FsError;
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
