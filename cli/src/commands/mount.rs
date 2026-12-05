//! `raft5fs mount`.

use std::path::{Path, PathBuf};
use std::process::Command;

use clap::Args;
use fuser::{Config, MountOption};
use raft5fs_client::cli::Context;
use raft5fs_fuse::filesystem::{Raft5Fs, Stopper};
use tokio::signal::unix::{Signal, SignalKind, signal};

use super::{ConnectArgs, Outcome, SessionArgs, runtime};

#[derive(Args)]
pub struct MountArgs {
    /// Where to mount it. Only the local user who mounts it can use it,
    /// because everything done there is done as the account.
    pub mountpoint: PathBuf,
    #[command(flatten)]
    pub session: SessionArgs,
}

pub fn run(connect: &ConnectArgs, args: MountArgs) -> Outcome {
    let ctx = Context::resolve(&connect.overrides(), true)?;
    let config = args.session.config(&ctx)?;
    let runtime = runtime();
    // A mount whose process was killed stays behind, broken, and the
    // kernel refuses to mount over it. Nothing can be saved from it.
    if std::fs::metadata(&args.mountpoint)
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotConnected)
    {
        eprintln!(
            "{} was left by a mount that was killed; detaching it",
            args.mountpoint.display()
        );
        fusermount(&["-u", "-z"], &args.mountpoint);
    }
    let fs = Raft5Fs::with_config(config, runtime.handle().clone());
    let signals = {
        let _in_runtime = runtime.enter();
        let catch = |kind| signal(kind).map_err(|e| format!("cannot catch signals: {e}"));
        [
            catch(SignalKind::terminate())?,
            catch(SignalKind::interrupt())?,
            catch(SignalKind::hangup())?,
        ]
    };
    runtime.spawn(stop_on_signal(
        signals,
        args.mountpoint.clone(),
        fs.stopper(),
    ));

    let mut options = Config::default();
    // Use neither `default_permissions` nor `allow_other`. The servers
    // check every request against the mount's one identity, so a kernel
    // check of the local caller would only get in the way. Letting other
    // local users in would give them that identity.
    options.mount_options = vec![MountOption::FSName("raft5fs".to_string())];
    // Writes commit synchronously. `fuser` sends requests from a single
    // thread by default, so without this, one file's slow commit would stop
    // every other fuse request on the mount.
    options.n_threads = Some(8);

    // If the connection or the login failed, `init` already printed why.
    fuser::mount(fs, &args.mountpoint, &options)
        .map_err(|e| format!("cannot mount {}: {e}", args.mountpoint.display()))?;
    Ok(0)
}

/// Ends the mount cleanly on SIGTERM (systemd stops it, or the machine
/// shuts down), SIGINT (Ctrl-C) or SIGHUP (its terminal closes). Without
/// this, buffered writes would be lost, claims would be held until they
/// run out, and the mount point would be left broken.
///
/// - Unmount, as `fusermount3 -u` does. `destroy` then stores buffered
///   writes and gives up claims, and `mount` returns.
/// - If a program still has something open there, the unmount fails. Then
///   store and give up here, detach the mount, and exit.
/// - A second signal exits at once.
async fn stop_on_signal(mut signals: [Signal; 3], mountpoint: PathBuf, stopper: Stopper) {
    let [term, int, hup] = &mut signals;
    let mut next = async || {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
            _ = hup.recv() => {}
        }
    };
    next().await;
    eprintln!("stopping: storing what is buffered, then unmounting");
    tokio::spawn(async move {
        let unmounted = {
            let mountpoint = mountpoint.clone();
            tokio::task::spawn_blocking(move || fusermount(&["-u"], &mountpoint))
                .await
                .unwrap_or(false)
        };
        if unmounted {
            return;
        }
        eprintln!(
            "{} is busy; storing what is buffered, then detaching it",
            mountpoint.display()
        );
        stopper.stop().await;
        let _ = tokio::task::spawn_blocking(move || fusermount(&["-u", "-z"], &mountpoint)).await;
        std::process::exit(0);
    });
    next().await;
    eprintln!("stopped at once: buffered writes may be lost");
    std::process::exit(130);
}

/// Runs `fusermount3` (or the older `fusermount`) with `flags` on
/// `mountpoint`. Returns whether it succeeded.
fn fusermount(flags: &[&str], mountpoint: &Path) -> bool {
    for program in ["fusermount3", "fusermount"] {
        match Command::new(program).args(flags).arg(mountpoint).output() {
            Ok(out) => return out.status.success(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return false,
        }
    }
    false
}
