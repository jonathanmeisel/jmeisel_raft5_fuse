//! `raft5fs keys`: what the servers keep of one file's or folder's keys.
//! Versions and grants only, never a key itself.

use clap::Args;
use raft5fs_client::vault::Vault;
use raft5fs_crypto::node::NodeKeys;
use raft5fs_proto::errno;
use raft5fs_proto::types::{FsError, Grantee, Kind, LINK_PREFIX, PruneClaim};

use super::prune::{from_now, report};
use super::{ConnectArgs, Outcome, log_in, runtime};
use raft5fs_client::cli::Context;

#[derive(Args)]
pub struct KeysArgs {
    /// A file or folder, from the root, as a mount shows it.
    pub path: String,
    /// Also walk everything below it, and count what is still sealed under
    /// old keys (as `prune --dry-run` does). Changes nothing.
    #[arg(long)]
    pub deep: bool,
}

/// What `keys` shows of one node.
struct Shown {
    kind: Kind,
    ino: u64,
    record: NodeKeys,
    /// Its folder's key now.
    parent: Parent,
    /// The grant this account reaches it through: its label's node, and
    /// whether it can change things there.
    via: (u64, bool),
    /// Whether the servers list it as waiting for a re-seal, and any claim.
    listed: Option<Option<PruneClaim>>,
    /// Who it is shared with, if this account may see that.
    grantees: Result<Vec<Grantee>, String>,
}

/// What this account can see of a node's folder's key.
enum Parent {
    /// A volume: no folder's key wraps its key.
    None,
    /// Its current version.
    Now(u32),
    /// Above this account's grant, so out of sight.
    Hidden,
}

/// The lines `keys` prints for `s`.
fn lines(s: &Shown) -> Vec<String> {
    let r = &s.record;
    let mut out = vec![format!("inode {}, a {}", s.ino, kind_name(s.kind))];
    out.push(if r.has_history() {
        format!(
            "key: version {}; still keeps versions {} to {}, so it waits to be re-sealed",
            r.version,
            r.base(),
            r.version - 1
        )
    } else {
        format!("key: version {}; keeps no older versions", r.version)
    });
    out.push(match s.parent {
        Parent::None => "a volume: only grants give its key".into(),
        Parent::Hidden => format!(
            "wrapped under version {} of its folder's key, which is above your grant",
            r.parent_version
        ),
        Parent::Now(now) if r.is_stale(now) => format!(
            "wrapped under version {} of its folder's key, which is at {} now: it gets a new \
             key before anything new is sealed under it",
            r.parent_version, now
        ),
        Parent::Now(_) => format!(
            "wrapped under version {} of its folder's key, the current one",
            r.parent_version
        ),
    });
    out.push(format!(
        "reached through your grant of inode {}, {}",
        s.via.0,
        if s.via.1 { "can change" } else { "read-only" }
    ));
    match &s.listed {
        Some(Some(c)) => out.push(format!(
            "re-seal: claimed by {} (the claim ends in {})",
            c.user,
            from_now(c.expires_ms)
        )),
        Some(None) => out.push("re-seal: waiting, not claimed".into()),
        None if r.has_history() => {
            out.push("re-seal: not in the servers' list (it shows the first 200)".into())
        }
        None => {}
    }
    if s.kind == Kind::Directory {
        out.push(match &s.grantees {
            Ok(g) if g.is_empty() => "shared with: nobody, at this folder".into(),
            Ok(g) => format!(
                "shared with: {}",
                g.iter()
                    .map(|g| if g.user.starts_with(LINK_PREFIX) {
                        "a public link".to_string()
                    } else {
                        format!(
                            "{} ({})",
                            g.user,
                            if g.writable {
                                "can change"
                            } else {
                                "read-only"
                            }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Err(why) => format!("shared with: {why}"),
        });
    }
    out
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::File => "file",
        Kind::Directory => "folder",
    }
}

async fn shown(vault: &Vault, ino: u64) -> Result<Shown, FsError> {
    let remote = vault.remote();
    let kind = remote.getattr(ino).await?.kind;
    let path = remote.key_path(ino).await?;
    let decode = |(n, bytes): &(u64, Vec<u8>)| {
        NodeKeys::decode(bytes)
            .map_err(|e| FsError::new(errno::EIO, format!("inode {n}'s key record: {e}")))
    };
    let Some(own) = path.nodes.last() else {
        return Err(FsError::new(errno::EIO, "the servers sent no key record"));
    };
    let record = decode(own)?;
    let parent = match path.nodes.len() {
        _ if record.parent_version == 0 => Parent::None,
        0 | 1 => Parent::Hidden,
        n => Parent::Now(decode(&path.nodes[n - 2])?.version),
    };
    let listed = remote
        .list_unpruned()
        .await
        .ok()
        .and_then(|list| list.into_iter().find(|u| u.ino == ino))
        .map(|u| u.claim);
    let grantees = if kind == Kind::Directory && path.grant.writable {
        vault
            .grantees_with_links(ino)
            .await
            .map(|(g, _)| g)
            .map_err(|e| format!("can't be read: {e}"))
    } else {
        Err("only those who can change the folder see this".into())
    };
    Ok(Shown {
        kind,
        ino,
        record,
        parent,
        via: (path.grant.ino, path.grant.writable),
        listed,
        grantees,
    })
}

pub fn run(connect: &ConnectArgs, args: KeysArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    let failed = |e: FsError| format!("cannot show the keys of {}: {e}", args.path);
    let ino = runtime
        .block_on(vault.resolve(&args.path))
        .map_err(failed)?;
    let s = runtime.block_on(shown(&vault, ino)).map_err(failed)?;
    println!("{}", args.path);
    for line in lines(&s) {
        println!("  {line}");
    }
    if args.deep {
        let stats = runtime.block_on(vault.prune_tree(ino, true));
        report("  below it", &stats, true);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use raft5fs_crypto::Key;

    use super::*;

    fn shown(record: NodeKeys, parent: Parent) -> Shown {
        Shown {
            kind: Kind::Directory,
            ino: 7,
            record,
            parent,
            via: (3, true),
            listed: None,
            grantees: Ok(vec![
                Grantee {
                    user: "bob".into(),
                    public_key: Vec::new(),
                    writable: false,
                    ..Grantee::default()
                },
                Grantee {
                    user: format!("{LINK_PREFIX}x1"),
                    public_key: Vec::new(),
                    writable: false,
                    ..Grantee::default()
                },
            ]),
        }
    }

    #[test]
    fn a_rotated_folder_says_it_waits_and_who_has_it() {
        let parent = Key::random();
        let (record, key) = NodeKeys::create(7, Some((&parent, 2)));
        let (rotated, _) = record.rotate(7, &key, Some((&parent, 3))).unwrap();
        let mut s = shown(rotated, Parent::Now(3));
        s.listed = Some(Some(PruneClaim {
            user: "alice".into(),
            expires_ms: raft5fs_proto::clock::now_millis() + 90_000,
        }));
        let said = lines(&s);
        assert_eq!(
            said[1],
            "key: version 2; still keeps versions 1 to 1, so it waits to be re-sealed"
        );
        assert_eq!(
            said[2],
            "wrapped under version 3 of its folder's key, the current one"
        );
        assert!(said[4].starts_with("re-seal: claimed by alice"), "{said:?}");
        assert_eq!(said[5], "shared with: bob (read-only), a public link");
    }

    #[test]
    fn a_stale_child_and_a_volume_say_so() {
        let parent = Key::random();
        let (record, _) = NodeKeys::create(7, Some((&parent, 2)));
        assert!(lines(&shown(record.clone(), Parent::Now(3)))[2].contains("which is at 3 now"));
        assert!(lines(&shown(record.clone(), Parent::Hidden))[2].contains("above your grant"));
        let (volume, _) = NodeKeys::create(7, None);
        assert_eq!(
            lines(&shown(volume, Parent::None))[2],
            "a volume: only grants give its key"
        );
    }
}
