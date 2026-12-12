mod chunk_cache;
// Profiles, terminals and config files: native front ends only.
#[cfg(not(target_arch = "wasm32"))]
pub mod cli;
pub mod deleted;
pub mod indexer;
mod paths;
pub mod pruner;
mod readahead;
pub mod remote;
mod rt;
pub mod session;
pub mod sharing;
mod snapshot_tree;
pub mod store;
mod timing;
pub mod vault;
pub mod versions;
pub mod write_buffer;

use sha2::{Digest, Sha256};

/// What comes before the filesystem's id in a CA certificate that names it.
const CA_NAME: &[u8] = b"raft5fs CA ";

/// A filesystem's id, from the DER of a CA certificate that its servers
/// chain to. Each device files pins and prune queues under it, and the web
/// app checks invitations against it.
///
/// - A certificate whose name is `raft5fs CA <id>` names the id. So the CA
///   can be replaced, and the id stays.
/// - For any other, it is a hash of the certificate.
///
/// Anyone can make a certificate that names any id. So a device that knows
/// the filesystem takes a new CA for it only from servers it already
/// trusts, or from its user (`cli::check_claimed_id`).
pub fn fs_id(ca_der: &[u8]) -> String {
    named_fs_id(ca_der).unwrap_or_else(|| short_hash(ca_der))
}

/// The filesystem's id that the CA certificate `ca_der` names, if it does.
/// The name is plain text in the DER, so this needs no certificate parser.
pub fn named_fs_id(ca_der: &[u8]) -> Option<String> {
    let at = ca_der.windows(CA_NAME.len()).position(|w| w == CA_NAME)? + CA_NAME.len();
    let id = std::str::from_utf8(ca_der.get(at..at + 16)?).ok()?;
    id.bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        .then(|| id.to_string())
}

/// The first 8 bytes of `bytes`' SHA-256, in hex.
pub(crate) fn short_hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ca_that_names_the_filesystem_keeps_its_id() {
        let old = b"\x30\x82some certificate, raft5fs CA\x30\x0a";
        let id = fs_id(old);
        assert_eq!(id, short_hash(old), "an unnamed one is hashed");
        let new = [b"\x30\x82another, raft5fs CA ", id.as_bytes(), b"\x30"].concat();
        assert_eq!(fs_id(&new), id);
        // A name that isn't an id is no id.
        for other in ["0123456789ABCDEF", "0123456789abcde", "of the Smiths    "] {
            let der = [CA_NAME, other.as_bytes()].concat();
            assert_eq!(named_fs_id(&der), None, "{other}");
        }
    }
}
