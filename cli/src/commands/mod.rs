//! The `raft5fs` command: mounting, accounts, sharing, and pruning, each a
//! subcommand. How to reach a filesystem comes from a profile (see `cli`),
//! and the command line can override any of it.

mod account;
mod admin;
mod folder;
mod history;
mod keys;
mod link;
#[cfg(feature = "fuse")]
mod mount;
mod profile;
mod prune;
mod search;
mod share;
mod upgrade;
mod volume;
#[cfg(feature = "webdav")]
mod webdav;

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use raft5fs_client::cli::{Context, Overrides, parse_size, password_from};
#[cfg(feature = "index")]
use raft5fs_client::indexer::IndexerConfig;
use raft5fs_client::pruner::PrunerConfig;
use raft5fs_client::remote::Remote;
use raft5fs_client::session::SessionConfig;
use raft5fs_client::vault::Vault;
#[cfg(feature = "index")]
use raft5fs_indexer::native_tools;
use tokio::runtime::Runtime;

#[derive(Parser)]
#[command(
    name = "raft5fs",
    version,
    about = "Mount, share and look after a raft5fs filesystem.",
    long_about = "Mount, share and look after a raft5fs filesystem.\n\n\
        Everything is encrypted on this machine: the servers never see a password, \
        a file's contents or a name. How to reach a filesystem comes from a profile \
        (~/.config/raft5fs/profiles/), which `enrol` makes; the options below \
        override it."
)]
pub struct Cli {
    #[command(flatten)]
    pub connect: ConnectArgs,
    #[command(subcommand)]
    pub command: Command,
}

/// How to reach the filesystem. These override the profile.
#[derive(Args, Debug, Clone, Default)]
pub struct ConnectArgs {
    /// The profile to use (by default, the only one).
    #[arg(long, global = true)]
    pub profile: Option<String>,
    /// The account.
    #[arg(long, global = true)]
    pub user: Option<String>,
    /// A filesystem server, as https://host:port. Can be given more than
    /// once: requests go to whichever server answers.
    #[arg(long = "server", global = true)]
    pub servers: Vec<String>,
    /// The CA certificate (PEM) that the servers' certificates chain to.
    #[arg(long, global = true)]
    pub ca: Option<PathBuf>,
    /// Check the servers' certificates against this name, not the host in
    /// each address.
    #[arg(long, global = true)]
    pub tls_server_name: Option<String>,
    /// Where other users' public keys are pinned (by default, one file for
    /// each filesystem, under ~/.config/raft5fs/filesystems/).
    #[arg(long, global = true)]
    pub known_keys: Option<PathBuf>,
    /// Connect to http:// servers without TLS. Only for temporary setups:
    /// anyone who sees a login can test password guesses against it, and
    /// act as the user.
    #[arg(long, global = true)]
    pub insecure_plaintext: bool,
}

impl ConnectArgs {
    fn overrides(&self) -> Overrides {
        Overrides {
            profile: self.profile.clone(),
            user: self.user.clone(),
            ca: self.ca.clone(),
            tls_server_name: self.tls_server_name.clone(),
            servers: self.servers.clone(),
            known_keys: self.known_keys.clone(),
            insecure_plaintext: self.insecure_plaintext,
        }
    }
}

#[derive(Subcommand)]
pub enum Command {
    /// Mount the filesystem in the foreground, as the profile's account.
    #[cfg(feature = "fuse")]
    Mount(mount::MountArgs),
    /// Serve the filesystem over WebDAV, on this machine only, in the
    /// foreground, as the profile's account.
    #[cfg(feature = "webdav")]
    Webdav(webdav::WebdavArgs),
    /// Set up an account from an invitation (or a bare enrolment code) and
    /// choose its password. Saves a profile for it.
    Enrol(account::EnrolArgs),
    /// Change the account's password. Everything shared with it stays
    /// readable.
    Passwd,
    /// Show the account's key fingerprint, for others to check when they
    /// share with it, and what it may do.
    Whoami,
    /// Manage users (with the admin capability): list, invite, change what
    /// they may do, let them enroll again, remove.
    #[command(subcommand)]
    Admin(admin::AdminCommand),
    /// Make or list public links: read-only access to a directory for
    /// anyone with the link.
    #[command(subcommand)]
    Link(link::LinkCommand),
    /// Show a folder's size, or cap it.
    #[command(subcommand)]
    Folder(folder::FolderCommand),
    /// Show who owns a volume, or give it to another user.
    #[command(subcommand)]
    Volume(volume::VolumeCommand),
    /// Share a directory, and everything below it, with a user.
    Grant(share::GrantArgs),
    /// Remove a user's share of a directory. Data written there after this
    /// is sealed under keys that they never had.
    Revoke(share::RevokeArgs),
    /// Show who a directory is shared with.
    Grants(share::PathArg),
    /// Pin a user's key after you check its fingerprint with them. This
    /// makes their shares writable here.
    Trust(share::TrustArgs),
    /// Forget a user's pinned key (for example, after they enrolled again).
    ForgetKey(share::UserArg),
    /// List the people whose keys you trust, and how each was checked.
    People,
    /// Trust (on) or stop trusting (off) the keys that a person checks: an
    /// introducer. You must have checked their key yourself.
    Introducer(share::IntroducerArgs),
    /// List what a file or folder was in each snapshot: where to find each
    /// version under .snapshot, and when it was edited.
    Versions(history::PathArgs),
    /// What changed in a folder and below it lately, and who changed it,
    /// newest first, as the servers keep it (a few days).
    Activity(history::ActivityArgs),
    /// Show a share as something else, in your root only. A / puts it in a
    /// group: CS101/assignments shows inside a CS101 folder.
    Relabel(share::RelabelArgs),
    /// After a real restore from a backup: forget the key versions and the
    /// trusted-key counter that this device remembers. Do not use this for
    /// any other reason: the servers could be rolling them back.
    ResetVersions,
    /// Show what users that are not trusted yet share with this account.
    Pending,
    /// Prune old key versions: what is queued, or the given directories.
    Prune(prune::PruneArgs),
    /// Show a file's or folder's key versions, whether it waits to be
    /// re-sealed, and who it is shared with. Shows no key itself.
    Keys(keys::KeysArgs),
    /// Seal the grants you made, and the names of the shares you have,
    /// again: post-quantum, to everyone whose keys are.
    ResealGrants,
    /// Give directories new post-quantum keys, and seal everything in them
    /// again.
    Rotate(upgrade::RotateArgs),
    /// Show or raise the lowest suite this account makes or opens.
    Suite(upgrade::SuiteArgs),
    /// Index volumes for search now, or show how far indexing got.
    Index(search::IndexArgs),
    /// Search the volumes you can read that have an index.
    Search(search::SearchArgs),
    /// List profiles, or show one.
    #[command(subcommand)]
    Profile(profile::ProfileCommand),
}

/// Runs the command line and returns the process's exit status.
pub fn run(cli: Cli) -> i32 {
    let result = match cli.command {
        #[cfg(feature = "fuse")]
        Command::Mount(args) => mount::run(&cli.connect, args),
        #[cfg(feature = "webdav")]
        Command::Webdav(args) => webdav::run(&cli.connect, args),
        Command::Enrol(args) => account::enrol(&cli.connect, args),
        Command::Passwd => account::passwd(&cli.connect),
        Command::Whoami => account::whoami(&cli.connect),
        Command::Admin(command) => admin::run(&cli.connect, command),
        Command::Link(command) => link::run(&cli.connect, command),
        Command::Folder(command) => folder::run(&cli.connect, command),
        Command::Volume(command) => volume::run(&cli.connect, command),
        Command::Grant(args) => share::grant(&cli.connect, args),
        Command::Revoke(args) => share::revoke(&cli.connect, args),
        Command::Grants(args) => share::grants(&cli.connect, args),
        Command::Trust(args) => share::trust(&cli.connect, args),
        Command::ForgetKey(args) => share::forget_key(&cli.connect, args),
        Command::People => share::people(&cli.connect),
        Command::Introducer(args) => share::introducer(&cli.connect, args),
        Command::Relabel(args) => share::relabel(&cli.connect, args),
        Command::Versions(args) => history::versions(&cli.connect, args),
        Command::Activity(args) => history::activity(&cli.connect, args),
        Command::ResetVersions => share::reset_versions(&cli.connect),
        Command::Pending => share::pending(&cli.connect),
        Command::Prune(args) => prune::run(&cli.connect, args),
        Command::Keys(args) => keys::run(&cli.connect, args),
        Command::ResealGrants => upgrade::reseal_grants(&cli.connect),
        Command::Rotate(args) => upgrade::rotate(&cli.connect, args),
        Command::Suite(args) => upgrade::suite(&cli.connect, args),
        Command::Index(args) => search::index(&cli.connect, args),
        Command::Search(args) => search::search(&cli.connect, args),
        Command::Profile(command) => profile::run(command),
    };
    match result {
        Ok(status) => status,
        Err(why) => {
            eprintln!("{why}");
            1
        }
    }
}

/// The result of a subcommand: an exit status, or why it failed.
type Outcome = Result<i32, String>;

/// A quota or a size limit, or none (`parse_limit`).
#[derive(Clone, Copy)]
pub struct SizeLimit(pub Option<u64>);

pub fn parse_size_limit(s: &str) -> Result<SizeLimit, String> {
    raft5fs_proto::types::parse_limit(s).map(SizeLimit)
}

/// How a mount or a WebDAV server runs its session.
#[derive(Args)]
pub struct SessionArgs {
    /// Memory to cache decrypted file data that this machine read or wrote:
    /// a byte count, or with a K or M suffix (default 64M; 0 disables).
    /// Every read still checks a cached chunk with a server, for a few
    /// bytes, so it is never stale.
    #[arg(long)]
    pub cache_size: Option<String>,
    /// Store every write at once. By default, small sequential writes are
    /// buffered until a batch fills, the file is closed, or fsync is
    /// called.
    #[arg(long)]
    pub no_write_buffer: bool,
    /// Do not prune, in the background while running, what the servers say
    /// waits for a prune that this account can write (see `raft5fs prune`).
    #[arg(long)]
    pub no_background_prune: bool,
    /// Do not index volumes for search in the background (see `raft5fs
    /// index`). On by default, except on Android.
    #[cfg(feature = "index")]
    #[arg(long, conflicts_with = "background_index")]
    pub no_background_index: bool,
    /// Index volumes for search in the background, where that is off by
    /// default (Android).
    #[cfg(feature = "index")]
    #[arg(long)]
    pub background_index: bool,
    /// A volume, as your root shows it, that this device does not index
    /// (others still may). Can be given more than once; adds to the
    /// profile's `index_skip`.
    #[cfg(feature = "index")]
    #[arg(long = "index-skip", value_name = "VOLUME")]
    pub index_skip: Vec<String>,
}

impl SessionArgs {
    /// The session that these settings open, as `ctx`'s account. Asks for
    /// the password, or reads it from RAFT5FS_PASSWORD.
    #[cfg_attr(not(any(feature = "fuse", feature = "webdav")), allow(dead_code))]
    fn config(&self, ctx: &Context) -> Result<SessionConfig, String> {
        let cache = self.cache_size.clone().or(ctx.cache_size.clone());
        let cache_bytes = cache.as_deref().map(parse_size).transpose()?;
        let known_keys = ctx.known_keys()?;
        let password = password_from("RAFT5FS_PASSWORD", &format!("password for {}: ", ctx.user))
            .map_err(|e| format!("cannot read a password: {e}"))?;
        let mut config = SessionConfig::new(ctx.servers.clone(), ctx.credentials(password));
        config.tls = runtime().block_on(ctx.lasting_tls());
        config.known_keys = Some(known_keys);
        config.write_buffering = !self.no_write_buffer;
        if let Some(bytes) = cache_bytes {
            config.cache_bytes = bytes;
        }
        if !self.no_background_prune {
            config.prune = Some(PrunerConfig::default());
        }
        // Indexing reads every file and is slow on a phone, so there it
        // waits to be asked for. A build without `index` doesn't index.
        #[cfg(feature = "index")]
        self.index_into(ctx, &mut config);
        Ok(config)
    }

    #[cfg(feature = "index")]
    fn index_into(&self, ctx: &Context, config: &mut SessionConfig) {
        let by_default = !cfg!(target_os = "android");
        if self.background_index || (by_default && !self.no_background_index) {
            let mut skip = ctx.index_skip.clone();
            skip.extend(self.index_skip.iter().cloned());
            let index = IndexerConfig {
                device: search::device_name(),
                skip,
                cache_dir: raft5fs_client::indexer::cache_base(),
                ..IndexerConfig::default()
            };
            config.index = Some((index, native_tools()));
        }
    }
}

fn runtime() -> Runtime {
    Runtime::new().expect("failed to start tokio runtime")
}

/// Logs in as `ctx`'s account (asks for the password, or reads it from
/// RAFT5FS_PASSWORD), and opens its keys with its pins.
fn log_in(runtime: &Runtime, ctx: &Context) -> Result<Vault, String> {
    let password = password_from("RAFT5FS_PASSWORD", &format!("password for {}: ", ctx.user))
        .map_err(|e| format!("cannot read a password: {e}"))?;
    log_in_with(runtime, ctx, password)
}

/// `log_in` with a password already in hand.
fn log_in_with(runtime: &Runtime, ctx: &Context, password: String) -> Result<Vault, String> {
    let remote = runtime
        .block_on(Remote::connect(
            &ctx.servers,
            ctx.credentials(password),
            ctx.tls.clone(),
        ))
        .map_err(|e| format!("cannot log in: {e}"))?;
    if let Err(e) = runtime.block_on(ctx.learn_cas(remote.cas())) {
        eprintln!("warning: {e}");
    }
    let vault = Vault::new(Arc::new(remote))
        .map_err(|e| e.to_string())?
        .with_known_keys(ctx.known_keys()?);
    // Trust what the account's other devices trust.
    match runtime.block_on(vault.sync_pins()) {
        Ok(()) => {
            if let Err(e) = runtime.block_on(vault.sign_labels()) {
                eprintln!("warning: names of shares not signed yet: {e}");
            }
        }
        Err(e) => eprintln!("warning: trusted keys not merged with the servers' copy: {e}"),
    }
    for warning in vault.trust_warnings() {
        eprintln!("warning: {warning}");
    }
    Ok(vault)
}

/// A key's fingerprint as people read it: words, then hex.
fn show_fingerprint(key: &raft5fs_crypto::identity::PublicKey) -> String {
    format!(
        "  {}\n  ({})",
        raft5fs_crypto::identity::fingerprint_words(key),
        raft5fs_crypto::identity::fingerprint(key)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn connection_options_go_anywhere_on_the_line() {
        let cli = Cli::try_parse_from([
            "raft5fs",
            "grant",
            "photos",
            "bob",
            "--profile",
            "work",
            "--server",
            "https://a",
            "--server",
            "https://b",
        ])
        .unwrap();
        assert_eq!(cli.connect.profile.as_deref(), Some("work"));
        assert_eq!(cli.connect.servers, ["https://a", "https://b"]);
        let cli =
            Cli::try_parse_from(["raft5fs", "trust", "bob", "abandon", "ability", "able"]).unwrap();
        let Command::Trust(args) = cli.command else {
            panic!("not trust");
        };
        assert_eq!(args.fingerprint.join(" "), "abandon ability able");
    }

    #[test]
    fn a_positional_user_is_never_taken_for_the_global_one() {
        for line in [
            ["raft5fs", "--user", "alice", "grant", "photos", "bob"],
            ["raft5fs", "grant", "photos", "bob", "--user", "alice"],
        ] {
            let cli = Cli::try_parse_from(line).unwrap();
            assert_eq!(cli.connect.user.as_deref(), Some("alice"));
            let Command::Grant(args) = cli.command else {
                panic!("not grant");
            };
            assert_eq!(args.grantee, "bob");
        }
        for line in [
            vec!["raft5fs", "--user", "alice", "revoke", "p", "bob"],
            vec!["raft5fs", "--user", "alice", "forget-key", "bob"],
            vec!["raft5fs", "--user", "alice", "trust", "bob", "w"],
            vec![
                "raft5fs", "--user", "alice", "admin", "invite", "bob", "--links",
            ],
        ] {
            let cli = Cli::try_parse_from(line).unwrap();
            assert_eq!(cli.connect.user.as_deref(), Some("alice"));
            let who = match cli.command {
                Command::Revoke(a) => a.grantee,
                Command::ForgetKey(a) => a.who,
                Command::Trust(a) => a.who,
                Command::Admin(admin::AdminCommand::Invite(a)) => a.name,
                _ => panic!("wrong command"),
            };
            assert_eq!(who, "bob");
        }
    }
}
