//! `raft5fs reseal-grants`, `raft5fs rotate` and `raft5fs suite`: moving
//! what an account shares to post-quantum sealing.

use clap::Args;
use raft5fs_proto::errno;
use raft5fs_proto::types::{FsError, Kind, LINK_PREFIX};

use super::prune::report;
use super::{ConnectArgs, Outcome, log_in, runtime};
use raft5fs_client::cli::Context;
use raft5fs_client::pruner::{PrunerConfig, describe, new_holder, prune_claimed};
use raft5fs_client::vault::Vault;

/// Gives directories new keys, and seals everything in them again under
/// those keys: post-quantum keys that were never sealed the old way. Each
/// public link on them gets post-quantum keys too; its address stays the
/// same.
///
/// This takes as long as reading and writing all the data. If it stops, run
/// it again, or `raft5fs prune`: it goes on where it stopped. Mounts that
/// can write a directory also finish it in the background.
///
/// Run it after everyone who shares with you logged in once with an updated
/// raft5fs: grants to people whose keys are still the old kind stay the old
/// kind.
#[derive(Args)]
#[command(verbatim_doc_comment)]
pub struct RotateArgs {
    /// Directories to rotate. A directory inside a share must be rotated by
    /// someone who can write the folder above it.
    pub paths: Vec<String>,
    /// Every share this account can write that is not inside another of
    /// its shares.
    #[arg(long, conflicts_with = "paths")]
    pub all: bool,
}

/// The lowest suite this account makes or opens: 0 for the old sealing, 1
/// for post-quantum. Without a value, shows it and what still uses the old
/// suite.
///
/// Raising it to 1 refuses anything sealed the old way, on all this
/// account's devices, for good. Shares still sealed the old way stop
/// opening, so run it after the people who share with you ran
/// `raft5fs reseal-grants`.
#[derive(Args)]
#[command(verbatim_doc_comment)]
pub struct SuiteArgs {
    /// 1 to raise it.
    #[arg(value_parser = clap::value_parser!(u8).range(1..=1))]
    pub raise: Option<u8>,
    /// Raise it even if shares to this account would stop opening, or
    /// revocations in its folders would fail.
    #[arg(long, requires = "raise")]
    pub force: bool,
}

pub fn reseal_grants(connect: &ConnectArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    let stats = runtime
        .block_on(vault.reseal_grants())
        .map_err(|e| format!("cannot seal grants again: {e}"))?;
    println!(
        "sealed {} grants and {} labels again, post-quantum",
        stats.grants, stats.labels
    );
    if !stats.waiting.is_empty() {
        println!(
            "waiting for {} to log in once with an updated raft5fs; then run this again",
            stats.waiting.join(", ")
        );
    }
    for (what, e) in &stats.failed {
        println!("  not done: {what}: {e}");
    }
    Ok(if stats.failed.is_empty() { 0 } else { 2 })
}

/// The directories to rotate, by how they are shown.
fn tops(
    runtime: &tokio::runtime::Runtime,
    vault: &Vault,
    args: &RotateArgs,
) -> Result<Vec<(String, u64)>, String> {
    let mut tops = Vec::new();
    if args.all {
        let (_, covered) = runtime
            .block_on(vault.remote().list_grants_covered())
            .map_err(|e| format!("cannot list what is shared with this account: {e}"))?;
        for root in runtime
            .block_on(vault.grant_roots())
            .map_err(|e| format!("cannot list what is shared with this account: {e}"))?
        {
            let label = root.label.to_string_lossy().into_owned();
            if !root.writable {
                println!("{label}: skipped, shared read-only");
            } else if covered.contains(&root.ino) {
                println!("{label}: inside another of your shares, so rotated with it");
            } else {
                tops.push((label, root.ino));
            }
        }
        return Ok(tops);
    }
    if args.paths.is_empty() {
        return Err("give directories to rotate, or --all".into());
    }
    for path in &args.paths {
        let ino = runtime
            .block_on(async {
                let ino = vault.resolve(path).await?;
                if vault.remote().getattr(ino).await?.kind != Kind::Directory {
                    return Err(FsError::errno(libc::ENOTDIR));
                }
                Ok(ino)
            })
            .map_err(|e| format!("cannot rotate {path}: {e}"))?;
        tops.push((path.clone(), ino));
    }
    Ok(tops)
}

pub fn rotate(connect: &ConnectArgs, args: RotateArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    let tops = tops(&runtime, &vault, &args)?;
    let holder = new_holder();
    let config = PrunerConfig {
        pace: std::time::Duration::ZERO,
        ..PrunerConfig::default()
    };
    let mut incomplete = false;
    for (what, ino) in tops {
        let start = match runtime.block_on(vault.start_rotation(ino)) {
            Ok(start) => start,
            Err(e) => {
                println!("{what}: not rotated: {e}");
                incomplete = true;
                continue;
            }
        };
        if start.rotated {
            println!("{what}: new key; sealing all of it again");
        } else {
            println!("{what}: rotated before on this device; going on sealing it again");
        }
        if start.links > 0 {
            println!(
                "{what}: {} public links moved to post-quantum keys",
                start.links
            );
        }
        for (link, why) in &start.stuck_links {
            println!("{what}: public link {link} couldn't move ({why}); revoke it");
            incomplete = true;
        }
        if !start.old_kind.is_empty() {
            println!(
                "{what}: grants to {} stay sealed the old way, because their keys are the old \
                 kind. Run this again after they log in once with an updated raft5fs.",
                start.old_kind.join(", ")
            );
            incomplete = true;
        }
        let pruned = runtime.block_on(prune_claimed(&vault, ino, holder, &config, &mut |so_far| {
            eprint!("\r{what}: {}\x1b[K", describe(so_far))
        }));
        eprintln!();
        match pruned {
            Ok(stats) => {
                report(&what, &stats, false);
                incomplete |= !stats.skipped.is_empty();
            }
            Err(e) if e.errno == errno::EBUSY => {
                println!("{what}: being sealed again elsewhere: {e}");
            }
            Err(e) => {
                println!("{what}: {e}");
                incomplete = true;
            }
        }
    }
    if incomplete {
        println!("not all done: run this again, or raft5fs prune, to go on");
    }
    Ok(if incomplete { 2 } else { 0 })
}

pub fn suite(connect: &ConnectArgs, args: SuiteArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let runtime = runtime();
    let vault = log_in(&runtime, &ctx)?;
    let left = runtime
        .block_on(vault.legacy_left())
        .map_err(|e| format!("cannot check what uses the old suite: {e}"))?;
    if args.raise.is_none() {
        println!("lowest suite: {}", vault.floor());
    }
    if left.own_key {
        println!("this account's own keys are the old kind: log in with an updated raft5fs");
    }
    for (label, sender) in &left.grants {
        println!(
            "{label}: shared by {sender}, sealed the old way; they run raft5fs reseal-grants, \
             or raft5fs rotate"
        );
    }
    for label in &left.labels {
        println!(
            "{label}: its name is sealed the old way; raft5fs reseal-grants seals it again if \
             you trust who named it"
        );
    }
    for (label, user) in &left.grantees {
        if user.starts_with(LINK_PREFIX) {
            println!("{label}: public link {user} has old keys; raft5fs rotate moves it");
        } else {
            println!(
                "{label}: shared with {user}, whose keys are the old kind: they log in once \
                 with an updated raft5fs or the web app"
            );
        }
    }
    if !left.people.is_empty() {
        println!(
            "keys of the old kind, so nothing can be shared with them after this: {}",
            left.people.join(", ")
        );
    }
    if args.raise.is_none() {
        return Ok(0);
    }
    if left.blocks() && !args.force {
        return Err(
            "not raised: the shares above would stop opening, or could no longer be revoked \
             (--force raises it anyway)"
                .into(),
        );
    }
    runtime
        .block_on(vault.raise_floor())
        .map_err(|e| format!("cannot raise the lowest suite: {e}"))?;
    println!("lowest suite: 1; nothing sealed the old way is made or opened now");
    Ok(0)
}
