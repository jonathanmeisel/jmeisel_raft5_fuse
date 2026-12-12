//! What the `raft5fs` subcommands share: reading passwords, profiles, and
//! making everything needed to reach a filesystem from a command line and a
//! profile (`Context`).
//!
//! **Profiles.** `~/.config/raft5fs/profiles/<name>.toml` holds what would
//! otherwise be on every command line: the account, the servers, and the CA
//! certificate to trust for them. `raft5fs enrol` writes one. A command
//! uses the profile from `--profile`, or else the only profile there is.
//! Flags on the command line win over the profile.
//!
//! **Where trust is kept** comes from the user's own CA certificate, never
//! from a server. Pins of other users' keys (`KnownKeys`) are kept for each
//! filesystem, in `~/.config/raft5fs/filesystems/<id>/known_keys`, where the
//! id comes from the certificate (`crate::fs_id`). If a server could choose
//! a client's pin file, it could make the client start an empty one.
//!
//! **A new CA** reaches a profile from servers that it already trusts, and
//! only if it is for the same filesystem (`Context::learn_cas`).

use std::env;
use std::io::{BufRead, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use raft5fs_crypto::password::KdfParams;
use raft5fs_objstore::http::HttpConfig;
use raft5fs_proto::invite::{der_to_pem, pem_to_ders};
use raft5fs_proto::types::check_username;
use serde::{Deserialize, Serialize};
use tonic::transport::{Certificate, ClientTlsConfig};

use crate::remote::{Credentials, Remote};
use crate::vault::KnownKeys;

/// Reads a password from the terminal without echo, after it shows
/// `prompt`.
pub fn prompt_password(prompt: &str) -> std::io::Result<String> {
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    let fd = std::os::fd::AsRawFd::as_raw_fd(&tty);
    write!(&tty, "{prompt}")?;
    // SAFETY: `termios` is plain data, filled in by `tcgetattr` before use.
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    let echo_off = unsafe { libc::tcgetattr(fd, &mut saved) } == 0 && {
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) == 0 }
    };
    let mut line = String::new();
    let read = std::io::BufReader::new(&tty).read_line(&mut line);
    if echo_off {
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &saved) };
    }
    writeln!(&tty)?;
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// A password from the environment variable `var`, or else asked for on the
/// terminal with `prompt`.
pub fn password_from(var: &str, prompt: &str) -> std::io::Result<String> {
    match std::env::var(var) {
        Ok(password) => Ok(password),
        Err(_) => prompt_password(prompt),
    }
}

/// TLS settings that trust the CA certificate `pem`, and check the servers'
/// certificates against `server_name` if given.
pub fn tls_from_pem(pem: Vec<u8>, server_name: Option<&str>) -> ClientTlsConfig {
    let mut tls = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(pem));
    if let Some(name) = server_name {
        tls = tls.domain_name(name);
    }
    tls
}

/// A byte count, or a number with a K or M suffix.
pub fn parse_size(s: &str) -> Result<usize, String> {
    let (digits, unit) = match s.chars().last() {
        Some('K' | 'k') => (&s[..s.len() - 1], 1024),
        Some('M' | 'm') => (&s[..s.len() - 1], 1024 * 1024),
        _ => (s, 1),
    };
    digits
        .parse::<usize>()
        .map_err(|_| format!("not a size: {s}"))?
        .checked_mul(unit)
        .ok_or_else(|| format!("size too large: {s}"))
}

fn home_dir(var: &str, under_home: &str) -> PathBuf {
    env::var_os(var)
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(under_home)))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("raft5fs")
}

/// `~/.config/raft5fs` (or under `$XDG_CONFIG_HOME`): profiles and pins.
pub fn config_dir() -> PathBuf {
    home_dir("XDG_CONFIG_HOME", ".config")
}

/// `~/.local/state/raft5fs` (or under `$XDG_STATE_HOME`): prune queues.
pub fn state_dir() -> PathBuf {
    home_dir("XDG_STATE_HOME", ".local/state")
}

/// `$XDG_RUNTIME_DIR/raft5fs`, or `state_dir()` where there is none (as on
/// macOS): for files that last only as long as a running mount or server.
pub fn runtime_dir() -> PathBuf {
    env::var_os("XDG_RUNTIME_DIR")
        .map(|dir| PathBuf::from(dir).join("raft5fs"))
        .unwrap_or_else(|| state_dir().join("run"))
}

/// Makes `dir` and the directories above it, readable only by their owner.
pub fn make_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// Writes `contents` to a new `file`, readable only by its owner. Fails if
/// the file exists: nothing here overwrites what someone set up.
pub fn write_new_private(file: &Path, contents: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = file.parent() {
        make_private_dir(dir)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)?;
    f.write_all(contents)
}

/// Writes `contents` to `file`, readable only by its owner, in place of what
/// is there. A crash leaves either the old contents or the new.
fn replace_private(file: &Path, contents: &[u8]) -> std::io::Result<()> {
    let new = file.with_extension(format!("new-{}", std::process::id()));
    let _ = std::fs::remove_file(&new);
    write_new_private(&new, contents)?;
    std::fs::rename(&new, file)
}

/// The certificates (DER) in `pem`, a CA file as the user has it.
fn ca_certificates(pem: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let pem = std::str::from_utf8(pem).map_err(|_| "not a PEM certificate".to_string())?;
    pem_to_ders(pem)
}

/// The name of a filesystem here, from the CA certificates that its servers
/// chain to (`pem`, as the user has it). See `crate::fs_id`. Fails if they
/// are for different filesystems.
pub fn ca_id(pem: &[u8]) -> Result<String, String> {
    let cas = ca_certificates(pem)?;
    let id = crate::fs_id(&cas[0]);
    if cas.iter().any(|ca| crate::fs_id(ca) != id) {
        return Err("it holds the CAs of different filesystems".to_string());
    }
    Ok(id)
}

/// Checks `pem`, a CA that a new profile under `base` would trust. A
/// certificate can name any filesystem (`crate::fs_id`), and pins are kept
/// by that name. So if a profile here already has that filesystem, one of
/// them must trust the certificate too.
pub fn check_claimed_id(base: &Path, pem: &[u8]) -> Result<(), String> {
    let new = ca_certificates(pem)?;
    let Some(id) = new.iter().find_map(|ca| crate::named_fs_id(ca)) else {
        return Ok(());
    };
    let mut known_by = None;
    for name in Profile::list(base).map_err(|e| format!("cannot list profiles: {e}"))? {
        let Ok(Profile { ca: Some(path), .. }) = Profile::load(base, &name) else {
            continue;
        };
        let Some(have) = std::fs::read(&path)
            .ok()
            .and_then(|pem| ca_certificates(&pem).ok())
        else {
            continue;
        };
        if have.iter().any(|ca| crate::fs_id(ca) == id) {
            if new.iter().all(|ca| have.contains(ca)) {
                return Ok(());
            }
            known_by = Some(name);
        }
    }
    match known_by {
        None => Ok(()),
        Some(name) => Err(format!(
            "this says it is for the filesystem that profile {name} uses, but with a CA \
             certificate that {name} doesn't trust. If the filesystem has a new one, run \
             `raft5fs whoami --profile {name}` to learn it, then try again. If that doesn't \
             help, ask whoever runs the filesystem"
        )),
    }
}

/// The default place for pins of other users' keys, for the filesystem
/// whose CA has id `ca_id`, under config directory `base`.
pub fn default_known_keys(base: &Path, ca_id: &str) -> PathBuf {
    base.join("filesystems").join(ca_id).join("known_keys")
}

/// A profile: what a command would otherwise need on its command line.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// The account.
    pub user: String,
    /// The filesystem servers, `https://host:port`.
    pub servers: Vec<String>,
    /// The CA certificate (PEM) that the servers' certificates chain to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    /// Where pins are kept, if not in the default place for `ca`
    /// (`default_known_keys`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_keys: Option<PathBuf>,
    /// For `mount`: how much decrypted data to cache (see `parse_size`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_size: Option<String>,
    /// Connect to `http://` servers without TLS, for temporary setups only.
    /// Also allows an `http://` object store.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub insecure_plaintext: bool,
    /// A CA certificate (PEM) to trust for the object store that holds
    /// large files, in addition to the system's. Use this for a store
    /// behind a private CA, such as a MinIO deployment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_ca: Option<PathBuf>,
    /// For `mount` and `webdav`: volumes, as the root shows them, that this
    /// device does not index for search (others still may).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub index_skip: Vec<String>,
}

impl Profile {
    /// The path of profile `name` under config directory `base`.
    pub fn path(base: &Path, name: &str) -> PathBuf {
        base.join("profiles").join(format!("{name}.toml"))
    }

    /// The names of every profile under `base`, sorted.
    pub fn list(base: &Path) -> std::io::Result<Vec<String>> {
        let dir = base.join("profiles");
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut names = Vec::new();
        for entry in entries {
            let name = entry?.file_name();
            if let Some(name) = name.to_str().and_then(|n| n.strip_suffix(".toml")) {
                names.push(name.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn load(base: &Path, name: &str) -> Result<Self, String> {
        check_profile_name(name)?;
        let path = Self::path(base, name);
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read profile {name} ({}): {e}", path.display()))?;
        let profile: Self = toml::from_str(&text)
            .map_err(|e| format!("profile {name} ({}): {e}", path.display()))?;
        check_username(&profile.user).map_err(|e| format!("profile {name}: {}", e.message))?;
        Ok(profile)
    }

    /// Saves this as profile `name` under `base`. The profile must not
    /// exist yet.
    pub fn save_new(&self, base: &Path, name: &str) -> Result<PathBuf, String> {
        check_profile_name(name)?;
        let path = Self::path(base, name);
        let text = toml::to_string(self).map_err(|e| e.to_string())?;
        write_new_private(&path, text.as_bytes()).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!(
                    "there is already a profile {name} ({}); choose another name with --profile",
                    path.display()
                )
            } else {
                format!("cannot save profile {name} in {}: {e}", path.display())
            }
        })?;
        Ok(path)
    }
}

/// Saves `profile` as profile `name` under `base`, with its CA certificate
/// (`ca_pem`, if any) beside it as `profiles/<name>.ca.pem`. Neither may
/// exist yet: nothing is overwritten.
pub fn install_profile(
    base: &Path,
    name: &str,
    mut profile: Profile,
    ca_pem: Option<&[u8]>,
) -> Result<PathBuf, String> {
    check_profile_name(name)?;
    let profile_path = Profile::path(base, name);
    let ca_path = profile_ca_path(base, name);
    if profile_path.exists() || ca_path.exists() {
        return Err(format!(
            "there is already a profile {name} ({}); choose another name",
            profile_path.display()
        ));
    }
    if let Some(pem) = ca_pem {
        write_new_private(&ca_path, pem)
            .map_err(|e| format!("cannot save {}: {e}", ca_path.display()))?;
        profile.ca = Some(ca_path);
    }
    profile.save_new(base, name)
}

/// Makes profile `name` under `base` trust the CA certificates in `pem`
/// instead of its own. They must be for the same filesystem.
pub fn set_profile_ca(base: &Path, name: &str, pem: &[u8]) -> Result<(), String> {
    let path = Profile::load(base, name)?
        .ca
        .ok_or_else(|| format!("profile {name} has no CA certificate (plaintext)"))?;
    if path != profile_ca_path(base, name) {
        return Err(format!(
            "profile {name} uses {}, which raft5fs doesn't manage: replace that file yourself",
            path.display()
        ));
    }
    let io = |e| format!("cannot replace {}: {e}", path.display());
    let old = std::fs::read(&path).map_err(io)?;
    if ca_id(pem)? != ca_id(&old).map_err(|e| format!("{}: {e}", path.display()))? {
        return Err(format!(
            "that CA certificate is for another filesystem than profile {name}'s"
        ));
    }
    let pem: String = ca_certificates(pem)?
        .iter()
        .map(|ca| der_to_pem(ca))
        .collect();
    replace_private(&path, pem.as_bytes()).map_err(io)
}

/// Where profile `name` keeps its CA certificates.
pub fn profile_ca_path(base: &Path, name: &str) -> PathBuf {
    base.join("profiles").join(format!("{name}.ca.pem"))
}

/// Profile names follow the same rule as account names, because they become
/// file names.
fn check_profile_name(name: &str) -> Result<(), String> {
    check_username(name).map_err(|e| e.message.replace("username", "profile name"))
}

/// What a command line says about how to reach a filesystem. Anything not
/// given comes from the profile.
#[derive(Debug, Clone, Default)]
pub struct Overrides {
    pub profile: Option<String>,
    pub user: Option<String>,
    pub ca: Option<PathBuf>,
    pub tls_server_name: Option<String>,
    pub servers: Vec<String>,
    pub known_keys: Option<PathBuf>,
    pub insecure_plaintext: bool,
}

/// Everything needed to reach a filesystem as one account, from a command
/// line and a profile together.
#[derive(Debug, Clone)]
pub struct Context {
    /// The profile used, if one was.
    pub profile: Option<String>,
    pub user: String,
    pub servers: Vec<String>,
    pub tls: Option<ClientTlsConfig>,
    pub plaintext: bool,
    /// The filesystem's id (`ca_id`), if there is a CA.
    pub ca_id: Option<String>,
    /// The CA file that `tls` trusts.
    ca: Option<CaFile>,
    /// Where pins are kept. `None` keeps them in memory only.
    pub known_keys: Option<PathBuf>,
    pub cache_size: Option<String>,
    /// The object store's extra CA certificate, in PEM, if the profile
    /// names one.
    pub object_ca: Option<Vec<u8>>,
    /// Volumes this device does not index (`Profile::index_skip`).
    pub index_skip: Vec<String>,
}

/// The CA file that a `Context` trusts.
#[derive(Debug, Clone)]
struct CaFile {
    path: PathBuf,
    /// The certificates in it, in DER.
    cas: Vec<Vec<u8>>,
    server_name: Option<String>,
    /// Whether it is a profile's own file, which raft5fs wrote.
    ours: bool,
}

impl Context {
    /// Combines `o` with its profile: the profile in `o.profile`, or else
    /// the only profile there is (or, if there are several, the one named
    /// for `o.user`). `servers_needed` says whether the command talks to
    /// the servers at all.
    pub fn resolve(o: &Overrides, servers_needed: bool) -> Result<Self, String> {
        Self::resolve_in(&config_dir(), o, servers_needed)
    }

    /// `resolve`, with profiles and pins under config directory `base`.
    pub fn resolve_in(base: &Path, o: &Overrides, servers_needed: bool) -> Result<Self, String> {
        let names = Profile::list(base).map_err(|e| format!("cannot list profiles: {e}"))?;
        let chosen = match &o.profile {
            Some(name) => Some(name.clone()),
            None if names.len() == 1 => names.first().cloned(),
            None => o.user.as_ref().filter(|u| names.contains(u)).cloned(),
        };
        let profile = match &chosen {
            Some(name) => Profile::load(base, name)?,
            None => Profile::default(),
        };
        let user = o.user.clone().unwrap_or(profile.user);
        if user.is_empty() {
            return Err(match names.len() {
                0 => "which account? Give --user (or enrol, which makes a profile)".to_string(),
                _ => format!("which profile? Give --profile ({})", names.join(", ")),
            });
        }
        check_username(&user).map_err(|e| e.message)?;
        let servers = if o.servers.is_empty() {
            profile.servers
        } else {
            o.servers.clone()
        };
        let plaintext = o.insecure_plaintext || profile.insecure_plaintext;
        let ca = o.ca.clone().or(profile.ca);
        let server_name = o.tls_server_name.clone().or(profile.tls_server_name);
        if servers_needed && servers.is_empty() {
            return Err("which servers? Give --server (or use a profile)".to_string());
        }
        let (tls, ca_id, ca) = match &ca {
            Some(path) => {
                let pem = std::fs::read(path)
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                let id = ca_id(&pem).map_err(|e| format!("{}: {e}", path.display()))?;
                let file = CaFile {
                    path: path.clone(),
                    cas: ca_certificates(&pem)?,
                    ours: chosen
                        .as_ref()
                        .is_some_and(|name| *path == profile_ca_path(base, name)),
                    server_name: server_name.clone(),
                };
                let tls = tls_from_pem(pem, server_name.as_deref());
                (Some(tls), Some(id), Some(file))
            }
            None if server_name.is_some() => {
                return Err("--tls-server-name needs --ca".to_string());
            }
            None if servers_needed && !plaintext => {
                return Err(
                    "--ca is required (or --insecure-plaintext, for a throwaway setup)".to_string(),
                );
            }
            None => (None, None, None),
        };
        let known_keys = o
            .known_keys
            .clone()
            .or(profile.known_keys)
            .or_else(|| ca_id.as_deref().map(|id| default_known_keys(base, id)));
        Ok(Self {
            profile: chosen,
            user,
            servers,
            tls,
            plaintext,
            ca_id,
            ca,
            known_keys,
            cache_size: profile.cache_size,
            index_skip: profile.index_skip,
            object_ca: profile
                .object_ca
                .map(|path| {
                    std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))
                })
                .transpose()?,
        })
    }

    /// The pins, from their file. With no file (plaintext, without
    /// `--known-keys`), they are kept in memory only, and a message says
    /// so.
    pub fn known_keys(&self) -> Result<KnownKeys, String> {
        warn_of_legacy_pins();
        match &self.known_keys {
            Some(path) => KnownKeys::load(path.clone())
                .map_err(|e| format!("cannot read the known keys in {}: {e}", path.display())),
            None => {
                eprintln!(
                    "note: no CA and no --known-keys, so keys pinned now are forgotten \
                     when this ends"
                );
                Ok(KnownKeys::in_memory())
            }
        }
    }

    /// Takes over `served`, the CA certificates that the servers said to
    /// trust for them (`Remote::cas`). So when the filesystem moves to a new
    /// CA, its users do nothing. The servers sent the list over a connection
    /// that the profile's CA already vouches for.
    ///
    /// - Returns `None` if the profile trusts just these already.
    /// - They must be for the same filesystem, and a server must answer with
    ///   a certificate that they alone trust. Otherwise, nothing changes.
    /// - They replace the profile's CA file. This also drops a CA that the
    ///   filesystem no longer uses. Returns the new TLS settings.
    /// - A CA file that raft5fs didn't write stays. The error says what to do.
    pub async fn learn_cas(&self, served: &[Vec<u8>]) -> Result<Option<ClientTlsConfig>, String> {
        let (Some(file), Some(id)) = (&self.ca, &self.ca_id) else {
            return Ok(None);
        };
        if served.is_empty() || served == file.cas {
            return Ok(None);
        }
        if served.iter().any(|ca| crate::fs_id(ca) != *id) {
            return Err("the servers name a CA certificate of another filesystem".to_string());
        }
        if !file.ours {
            return Err(format!(
                "the filesystem is moving to a new CA certificate, so this will stop connecting: \
                 get the new one from whoever runs it, and put it in {}",
                file.path.display()
            ));
        }
        let pem: String = served.iter().map(|ca| der_to_pem(ca)).collect();
        let tls = tls_from_pem(pem.clone().into_bytes(), file.server_name.as_deref());
        Remote::served_cas(
            &self.servers,
            self.credentials(String::new()),
            Some(tls.clone()),
        )
        .await
        .map_err(|e| format!("the filesystem's new CA certificate doesn't work yet: {e}"))?;
        replace_private(&file.path, pem.as_bytes())
            .map_err(|e| format!("cannot replace {}: {e}", file.path.display()))?;
        eprintln!("learned the filesystem's new CA certificate from its servers");
        Ok(Some(tls))
    }

    /// The TLS settings for a session that runs for long: asks the servers
    /// for their CA certificates first, and learns them (`learn_cas`), so
    /// that the session outlives a change of CA. `tls` if that fails; the
    /// session's own connection then says why.
    pub async fn lasting_tls(&self) -> Option<ClientTlsConfig> {
        if self.ca.is_none() {
            return self.tls.clone();
        }
        let credentials = self.credentials(String::new());
        let served = Remote::served_cas(&self.servers, credentials, self.tls.clone())
            .await
            .unwrap_or_default();
        match self.learn_cas(&served).await {
            Ok(Some(tls)) => Some(tls),
            Ok(None) => self.tls.clone(),
            Err(e) => {
                eprintln!("warning: {e}");
                self.tls.clone()
            }
        }
    }

    /// The credentials to log in with, given the password.
    pub fn credentials(&self, password: String) -> Credentials {
        let mut credentials = Credentials::new(self.user.clone(), password);
        credentials.allow_plaintext = self.plaintext;
        credentials.min_kdf = KdfParams::DEFAULT;
        credentials.objects = HttpConfig {
            extra_roots_pem: self.object_ca.clone(),
            allow_plaintext: self.plaintext,
            ..HttpConfig::default()
        };
        credentials
    }
}

/// Warns if `config_dir()/known_keys` exists. Pins are kept for each
/// filesystem, so this file is not read. Its pins cannot be merged
/// automatically, because the file does not say which filesystem each pin
/// is for.
fn warn_of_legacy_pins() {
    let legacy = config_dir().join("known_keys");
    if legacy.exists() {
        eprintln!(
            "note: {} is no longer read. Pins are now kept per filesystem, in {}; \
             move the lines for this filesystem there, then remove it.",
            legacy.display(),
            config_dir().join("filesystems/<id>/known_keys").display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAECAwQ=\n-----END CERTIFICATE-----\n";

    #[test]
    fn the_ca_id_follows_the_certificate_not_its_layout() {
        let a = ca_id(PEM.as_bytes()).unwrap();
        assert_eq!(a.len(), 16);
        let relaid =
            "junk\n-----BEGIN CERTIFICATE-----\r\nAAEC\r\nAwQ=\r\n-----END CERTIFICATE-----";
        assert_eq!(ca_id(relaid.as_bytes()).unwrap(), a);
        let other = "-----BEGIN CERTIFICATE-----\nAAECAwU=\n-----END CERTIFICATE-----\n";
        assert_ne!(ca_id(other.as_bytes()).unwrap(), a);
        assert!(ca_id(b"nothing").is_err());
        assert!(
            default_known_keys(Path::new("/c"), &a)
                .ends_with(format!("filesystems/{a}/known_keys"))
        );
    }

    #[test]
    fn profiles_round_trip_and_refuse_unknown_fields() {
        let p = Profile {
            user: "alice".into(),
            servers: vec!["https://fs1:27060".into()],
            ca: Some("/home/alice/.config/raft5fs/profiles/alice.ca.pem".into()),
            ..Profile::default()
        };
        let text = toml::to_string(&p).unwrap();
        assert!(!text.contains("insecure_plaintext"));
        assert_eq!(toml::from_str::<Profile>(&text).unwrap(), p);
        assert!(toml::from_str::<Profile>(&format!("{text}\nsurprise = 1\n")).is_err());
        assert!(check_profile_name("../evil").is_err());
    }

    fn temp_base(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("raft5fs-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        base
    }

    #[test]
    fn a_command_line_and_a_profile_combine_flags_first() {
        let base = temp_base("resolve");
        let ca = base.join("ca.pem");
        write_new_private(&ca, PEM.as_bytes()).unwrap();
        let none = Overrides::default();
        // No profile: everything comes from flags, and the CA is required.
        assert!(Context::resolve_in(&base, &none, true).is_err());
        let flags = Overrides {
            user: Some("alice".into()),
            servers: vec!["https://fs1".into()],
            ..Overrides::default()
        };
        let err = Context::resolve_in(&base, &flags, true).unwrap_err();
        assert!(err.contains("--ca"), "{err}");

        let profile = Profile {
            user: "alice".into(),
            servers: vec!["https://fs1".into()],
            ca: Some(ca.clone()),
            ..Profile::default()
        };
        profile.save_new(&base, "alice").unwrap();
        assert!(
            profile.save_new(&base, "alice").is_err(),
            "never overwritten"
        );
        // The only profile is used without asking.
        let ctx = Context::resolve_in(&base, &none, true).unwrap();
        assert_eq!(
            (ctx.profile.as_deref(), ctx.user.as_str()),
            (Some("alice"), "alice")
        );
        let id = ca_id(PEM.as_bytes()).unwrap();
        assert_eq!(ctx.known_keys, Some(default_known_keys(&base, &id)));
        assert!(ctx.tls.is_some());
        // Flags win over the profile.
        let over = Overrides {
            servers: vec!["https://fs2".into()],
            known_keys: Some("/pins".into()),
            ..Overrides::default()
        };
        let ctx = Context::resolve_in(&base, &over, true).unwrap();
        assert_eq!(ctx.servers, ["https://fs2"]);
        assert_eq!(ctx.known_keys, Some("/pins".into()));

        // With two profiles, one must be chosen, by name or by the user's
        // name.
        Profile {
            user: "bob".into(),
            ..profile.clone()
        }
        .save_new(&base, "bob")
        .unwrap();
        let err = Context::resolve_in(&base, &none, true).unwrap_err();
        assert!(err.contains("alice, bob"), "{err}");
        let by_user = Overrides {
            user: Some("bob".into()),
            ..Overrides::default()
        };
        assert_eq!(
            Context::resolve_in(&base, &by_user, true)
                .unwrap()
                .profile
                .as_deref(),
            Some("bob")
        );
        let missing = Overrides {
            profile: Some("carol".into()),
            ..Overrides::default()
        };
        assert!(Context::resolve_in(&base, &missing, true).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn plaintext_needs_saying_and_keeps_pins_only_where_told() {
        let base = temp_base("plain");
        let o = Overrides {
            user: Some("alice".into()),
            servers: vec!["http://fs1".into()],
            insecure_plaintext: true,
            ..Overrides::default()
        };
        let ctx = Context::resolve_in(&base, &o, true).unwrap();
        assert!(ctx.tls.is_none() && ctx.plaintext);
        assert_eq!(ctx.known_keys, None);
        assert!(ctx.credentials("pw".into()).allow_plaintext);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn sizes_parse() {
        assert_eq!(parse_size("64M").unwrap(), 64 << 20);
        assert_eq!(parse_size("8k").unwrap(), 8192);
        assert_eq!(parse_size("100").unwrap(), 100);
        assert!(parse_size("lots").is_err());
    }
}
