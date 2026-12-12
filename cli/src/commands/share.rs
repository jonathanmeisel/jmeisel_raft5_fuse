//! `raft5fs grant`, `revoke`, `grants`, `trust`, `forget-key`, and
//! `pending`. A path starts with an entry of the account's root (what a
//! mount shows at its top) and continues below it, for example
//! `photos/2024`.

use std::ffi::OsStr;

use clap::Args;
use raft5fs_crypto::identity::{PublicKey, fingerprint_words};
use raft5fs_crypto::pins::PinSource;

use super::{ConnectArgs, Outcome, log_in, runtime, show_fingerprint};
use raft5fs_client::cli::Context;
use raft5fs_client::vault::ShareTrust;

#[derive(Args)]
pub struct GrantArgs {
    /// The directory to share.
    pub path: String,
    /// The user to share it with. (Not `user`: that is the name of the
    /// global `--user`, which this would replace.)
    #[arg(value_name = "USER")]
    pub grantee: String,
    /// Read-only: their writes below it fail.
    #[arg(long)]
    pub ro: bool,
    /// Its label in their root (by default, the last part of the path). A /
    /// puts it in a group: CS101/assignments shows inside a CS101 folder.
    #[arg(long)]
    pub name: Option<String>,
    /// Their key's fingerprint, as they saw it when they enrolled (`raft5fs
    /// whoami` shows it), in words or hex. Needed the first time you share
    /// with them, unless you `trust` them first.
    #[arg(long)]
    pub fingerprint: Option<String>,
}

#[derive(Args)]
pub struct RevokeArgs {
    /// The directory.
    pub path: String,
    /// The user whose share to remove.
    #[arg(value_name = "USER")]
    pub grantee: String,
}

#[derive(Args)]
pub struct PathArg {
    /// The directory.
    pub path: String,
}

#[derive(Args)]
pub struct UserArg {
    /// The user.
    #[arg(value_name = "USER")]
    pub who: String,
}

#[derive(Args)]
pub struct TrustArgs {
    /// The user.
    #[arg(value_name = "USER")]
    pub who: String,
    /// Their key's fingerprint, as they read it to you: the 12 words (no
    /// quotes needed), or the hex.
    #[arg(required = true, num_args = 1..)]
    pub fingerprint: Vec<String>,
}

pub fn grant(connect: &ConnectArgs, args: GrantArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let label = args.name.clone().unwrap_or_else(|| {
        args.path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_string()
    });
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    let public_key = runtime
        .block_on(async {
            // A first share with a user: trust their key only if the
            // fingerprint matches, never only because the server says so.
            if vault.known_keys().pinned(&args.grantee).is_none() {
                let Some(expected) = &args.fingerprint else {
                    // Asked here so that a mistyped name says so. It doesn't
                    // show the key: the fingerprint must come from them.
                    vault.served_key(&args.grantee).await?;
                    return Err(raft5fs_proto::types::FsError::new(
                        libc::EPERM,
                        format!(
                            "{user}'s key isn't pinned yet. Ask {user} to read you their \
                             fingerprint (`raft5fs whoami` shows it to them), then share again \
                             with --fingerprint",
                            user = args.grantee,
                        ),
                    ));
                };
                vault.trust(&args.grantee, expected).await?;
            }
            let ino = vault.resolve(&args.path).await?;
            vault
                .grant(ino, &args.grantee, !args.ro, OsStr::new(&label))
                .await
        })
        .map_err(|e| format!("cannot share {}: {e}", args.path))?;
    println!(
        "shared {} with {} {} as {label:?}, sealed to their key:",
        args.path,
        args.grantee,
        if args.ro { "read-only" } else { "read-write" }
    );
    println!("{}", show_fingerprint(&public_key));
    Ok(0)
}

pub fn revoke(connect: &ConnectArgs, args: RevokeArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    runtime
        .block_on(async {
            let ino = vault.resolve(&args.path).await?;
            vault.revoke(ino, &args.grantee).await
        })
        .map_err(|e| {
            format!(
                "cannot revoke {}'s share of {}: {e}",
                args.grantee, args.path
            )
        })?;
    println!("revoked {}'s share of {}", args.grantee, args.path);
    println!(
        "Until it is pruned, what was written there before is still sealed under keys {} had. \
         Any running mount, WebDAV server or web app that can write it prunes it in the \
         background; `raft5fs prune` does it now, and `raft5fs prune --status` shows how it \
         is going.",
        args.grantee
    );
    Ok(0)
}

pub fn grants(connect: &ConnectArgs, args: PathArg) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    let (grantees, secrets) = runtime
        .block_on(async {
            let ino = vault.resolve(&args.path).await?;
            vault.grantees_with_links(ino).await
        })
        .map_err(|e| format!("cannot list the shares of {}: {e}", args.path))?;
    for g in grantees {
        let key = PublicKey::from_bytes(&g.public_key)
            .map(|k| fingerprint_words(&k))
            .unwrap_or_else(|_| "(no key)".to_string());
        let mode = if g.writable {
            "read-write"
        } else {
            "read-only"
        };
        if g.user.starts_with(raft5fs_proto::types::LINK_PREFIX) {
            let link = match (secrets.get(&g.user), &ctx.ca_id) {
                (Some(secret), Some(fs_id)) => {
                    super::link::fragment(fs_id, &g.user, secret.clone())
                }
                _ => "(revoke it like a user)".to_string(),
            };
            println!("{}\tpublic link\t{link}", g.user);
        } else {
            println!("{}\t{mode}\t{key}", g.user);
        }
    }
    Ok(0)
}

pub fn trust(connect: &ConnectArgs, args: TrustArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    let key = runtime
        .block_on(vault.trust(&args.who, &args.fingerprint.join(" ")))
        .map_err(|e| format!("cannot trust {}: {e}", args.who))?;
    println!("pinned {}'s key:", args.who);
    println!("{}", show_fingerprint(&key));
    println!(
        "what {} shares with you is writable now, mounts included",
        args.who
    );
    Ok(0)
}

#[derive(Args)]
pub struct IntroducerArgs {
    /// The person.
    #[arg(value_name = "USER")]
    pub who: String,
    pub switch: super::admin::Switch,
}

pub fn people(connect: &ConnectArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    let mut people: Vec<(String, PublicKey)> = vault
        .known_keys()
        .entries()
        .into_iter()
        .filter(|(user, _)| !user.starts_with(raft5fs_proto::types::LINK_PREFIX))
        .collect();
    people.sort();
    if people.is_empty() {
        println!("you trust nobody's key yet (raft5fs trust, or an invitation)");
    }
    let mut to_check = Vec::new();
    for (user, _) in people {
        let (how, introducer) = match vault.pin_details(&user) {
            Some(d) => (
                match d.source {
                    PinSource::Checked => "safety code checked".to_string(),
                    PinSource::Invited => "through an invitation".to_string(),
                    PinSource::Introduced { by } => format!("introduced by {by}"),
                    PinSource::Vouched => {
                        "new key, vouched for by their old one: check the safety code".to_string()
                    }
                },
                d.introducer,
            ),
            None => ("safety code checked".to_string(), false),
        };
        let mark = if introducer { "\tintroducer" } else { "" };
        println!("{user}\t{how}{mark}");
        if vault
            .pin_details(&user)
            .is_some_and(|d| d.source == PinSource::Vouched)
        {
            to_check.push(user);
        }
    }
    if !to_check.is_empty() {
        println!(
            "\nto check in person or on a call: {}. Compare safety codes \
             (raft5fs whoami on their side), then raft5fs trust <user> <code>.",
            to_check.join(", ")
        );
    }
    Ok(0)
}

pub fn introducer(connect: &ConnectArgs, args: IntroducerArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    let on = matches!(args.switch, super::admin::Switch::On);
    runtime
        .block_on(vault.set_introducer(&args.who, on))
        .map_err(|e| format!("cannot change {}: {e}", args.who))?;
    if on {
        println!("you now trust the keys that {} checks", args.who);
    } else {
        println!("you no longer take in keys that {} checks", args.who);
    }
    Ok(0)
}

pub fn forget_key(connect: &ConnectArgs, args: UserArg) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    // Logged in, so the account's other devices forget it too.
    let vault = log_in(&runtime, &ctx)?;
    runtime
        .block_on(vault.forget_key(&args.who))
        .map_err(|e| format!("cannot forget {}'s key: {e}", args.who))?;
    println!("forgot {}'s pinned key", args.who);
    Ok(0)
}

#[derive(Args)]
pub struct RelabelArgs {
    /// Where the share shows in your root now.
    pub path: String,
    /// What to show it as.
    pub label: String,
}

pub fn relabel(connect: &ConnectArgs, args: RelabelArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    runtime
        .block_on(async {
            let ino = vault.resolve(&args.path).await?;
            vault.relabel(ino, std::ffi::OsStr::new(&args.label)).await
        })
        .map_err(|e| format!("cannot show {} as {}: {e}", args.path, args.label))?;
    println!("{} now shows as {}", args.path, args.label);
    Ok(0)
}

pub fn reset_versions(connect: &ConnectArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    runtime
        .block_on(vault.reset_versions())
        .map_err(|e| format!("cannot reset this device's memory: {e}"))?;
    println!(
        "this device now accepts the versions the servers give; restart any mount of this account"
    );
    Ok(0)
}

pub fn pending(connect: &ConnectArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    let shares = runtime
        .block_on(vault.shares())
        .map_err(|e| format!("cannot list what is shared with you: {e}"))?;
    let mut any = false;
    for share in shares {
        let label = share.label.to_string_lossy();
        match share.trust {
            ShareTrust::Trusted => continue,
            ShareTrust::Untrusted { .. } => {
                println!(
                    "{label}: shared by {sender}, whose key isn't pinned, so it is read-only.\n  \
                     Ask {sender} to read you their fingerprint (`raft5fs whoami` shows it to \
                     them), then run: raft5fs trust {sender} <their twelve words>",
                    sender = share.sender,
                );
            }
            ShareTrust::Unreadable(e) => {
                println!(
                    "{label}: says it is from {}, but doesn't open: {e}",
                    share.sender
                );
            }
        }
        any = true;
    }
    if !any {
        println!("nothing pending: everything shared with you is from someone trusted");
    }
    Ok(0)
}
