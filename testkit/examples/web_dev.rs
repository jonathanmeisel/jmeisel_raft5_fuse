//! A filesystem on this machine for developing and testing the web app: a
//! store, a fake object store, and a server whose web port is plain HTTP.
//!
//! usage: cargo run -p raft5fs-testkit --example web_dev --
//!            [--origin URL] [--port N] [--out DIR] [--user NAME]... [--legacy-user NAME]...
//!
//! - `--origin`: the app's origin (default `http://localhost:5173`, Vite's).
//! - `--port`: the native port; the web port is the next one, and the
//!   object store the one after (default 27160).
//! - `--out`: where to write `config.json`, the app's config for this
//!   filesystem, and `invites.json`, an invitation for each user (default
//!   `webapp/config/local`).
//! - `--user`: a user to invite (default `alice` and `bob`).
//! - `--legacy-user`: a user enrolled already, with password
//!   `LEGACY_PASSWORD` and the keys of a client from before protocol 15.
//!   They trust each other. The first shares the folder `old-photos` with
//!   the rest, and makes a public link to it. `legacy.json` in `--out`
//!   holds each one's safety code (`words`), and the link (`link`).
//!
//! The port after the object store's is for tests, on this machine only. It
//! answers `GET /reissue/<user>` with a new invitation for an existing user,
//! as `raft5fs-server user add` would give an administrator, for tests where
//! someone enrolls again. `GET /snapshot/<name>` takes a snapshot, as the
//! snapshot timer does on a cluster. `GET /forge/<user>` swaps the user's
//! key for another, with a key change whose proof doesn't check, as a
//! server that lies would.
//!
//! It prints `ready` once everything serves, then serves until killed.
//! Nothing is kept: each run is a new, empty filesystem.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use raft5fs_client::remote::{Credentials, Remote};
use raft5fs_client::vault::Vault;
use raft5fs_core::{FsCore, accounts, snapshots};
use raft5fs_crypto::identity::{Identity, fingerprint_words};
use raft5fs_crypto::password::KdfParams;
use raft5fs_objstore::fake::FakeStore;
use raft5fs_proto::invite::Invite;
use raft5fs_proto::types::Caps;
use raft5fs_server::auth::{DEFAULT_SESSION_TTL, Signer};
use raft5fs_server::{FsService, InviteSettings, WebPort, parse_origin, serve, serve_web};
use raft5fs_testkit::{TEST_BUCKET, TOKEN_KEY, TestCluster, fs_ca_der, object_settings};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The production default, so files cross into object storage at 2 MiB
/// (the test grid's two chunks).
const CHUNK_SIZE: u64 = 1 << 20;

/// The password of every `--legacy-user`: the one that the web app's tests
/// use for everyone.
const LEGACY_PASSWORD: &str = "correct horse battery staple";

fn main() {
    let mut origin = "http://localhost:5173".to_string();
    let mut port: u16 = 27160;
    let mut out = PathBuf::from("webapp/config/local");
    let mut users = Vec::new();
    let mut legacy_users = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| panic!("{arg} needs a value"));
        match arg.as_str() {
            "--origin" => origin = value(),
            "--port" => port = value().parse().expect("--port takes a number"),
            "--out" => out = value().into(),
            "--user" => users.push(value()),
            "--legacy-user" => legacy_users.push(value()),
            _ => panic!("unknown option {arg}"),
        }
    }
    if users.is_empty() {
        users = vec!["alice".into(), "bob".into()];
    }

    let runtime = tokio::runtime::Runtime::new().expect("a Tokio runtime");
    let (_cluster, client) = TestCluster::start(&runtime);
    runtime.block_on(async {
        let objects = FakeStore::start_for(
            TEST_BUCKET,
            &format!("127.0.0.1:{}", port + 2),
            Some(&origin),
        )
        .await
        .expect("a fake object store");
        let settings = object_settings(objects.endpoint(), CHUNK_SIZE, true, |_| {});
        let core = FsCore::connect(client.clone(), CHUNK_SIZE, Some(settings))
            .await
            .expect("the filesystem opens");
        let signer = Signer::new(TOKEN_KEY.as_bytes(), DEFAULT_SESSION_TTL);
        let native_address = format!("http://127.0.0.1:{port}");
        let ca = fs_ca_der();
        let core = Arc::new(core);
        // Often, so folder sizes show soon while trying the app.
        tokio::spawn(Arc::clone(&core).run_tallies());
        tokio::spawn(Arc::clone(&core).run_measure(Duration::from_secs(20)));
        let fs = Arc::new(
            FsService::new(core, signer, Duration::ZERO).with_invites(Some(
                InviteSettings {
                    servers: vec![native_address.clone()],
                    tls_server_name: None,
                    cas: vec![ca.clone()],
                },
            )),
        );

        let native = TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("the native port");
        let web = TcpListener::bind(("127.0.0.1", port + 1))
            .await
            .expect("the web port");
        let web_address = format!("http://127.0.0.1:{}", port + 1);
        tokio::spawn(serve(Arc::clone(&fs), native, None, std::future::pending()));
        let web = WebPort {
            listener: web,
            tls: None,
            origin: parse_origin(&origin).expect("--origin"),
        };
        tokio::spawn(serve_web(fs, web, std::future::pending()));

        let mut invites = BTreeMap::new();
        for user in users {
            // Everything, so the app's invitations and public links can be
            // tried.
            let code = accounts::add(&client, &user, Caps::ADMIN | Caps::LINKS, Caps::NONE)
                .await
                .expect("an enrolment code");
            let invite = Invite {
                user: user.clone(),
                code,
                servers: vec![native_address.clone()],
                tls_server_name: None,
                ca: ca.clone(),
                introduction: None,
            };
            invites.insert(user, invite.encode());
        }
        std::fs::create_dir_all(&out).expect("--out");
        let config = format!(
            "{{\"filesystems\": [{{\n  \"name\": \"local\",\n  \"servers\": [\"{web_address}\"],\n  \
             \"objects\": \"{}\",\n  \"fsId\": \"{}\",\n  \"plaintext\": true\n}}]}}\n",
            objects.endpoint(),
            raft5fs_client::fs_id(&ca)
        );
        std::fs::write(out.join("config.json"), config).expect("config.json");
        let invites: Vec<String> = invites
            .iter()
            .map(|(user, line)| format!("  \"{user}\": \"{line}\""))
            .collect();
        std::fs::write(
            out.join("invites.json"),
            format!("{{\n{}\n}}\n", invites.join(",\n")),
        )
        .expect("invites.json");
        let legacy = legacy_accounts(&client, &native_address, &legacy_users).await;
        std::fs::write(out.join("legacy.json"), legacy).expect("legacy.json");
        let admin = TcpListener::bind(("127.0.0.1", port + 3))
            .await
            .expect("the reissue port");
        tokio::spawn(control(admin, client.clone(), native_address.clone(), ca.clone()));
        println!("ready");
        std::future::pending::<()>().await;
    });
}

/// Enrols `users` as a client from before protocol 15 does, and gives them
/// something old to move (see `--legacy-user`). Returns `legacy.json`.
async fn legacy_accounts(client: &raft5_client::Client, server: &str, users: &[String]) -> String {
    let servers = [server.to_string()];
    let credentials = |user: &str| Credentials {
        allow_plaintext: true,
        ..Credentials::new(user, LEGACY_PASSWORD)
    };
    let mut vaults = Vec::new();
    let mut words = Vec::new();
    for user in users {
        let code = accounts::add(client, user, Caps::ADMIN | Caps::LINKS, Caps::NONE)
            .await
            .expect("an enrolment code");
        let key =
            Remote::enrol_legacy(&servers, None, credentials(user), &code, KdfParams::DEFAULT)
                .await
                .expect("a legacy account");
        words.push(fingerprint_words(&key));
        let remote = Remote::open_without_upgrade(&servers, credentials(user), None)
            .await
            .expect("a legacy login");
        vaults.push(Vault::new(Arc::new(remote)).expect("a legacy vault"));
    }
    for (i, vault) in vaults.iter().enumerate() {
        for (j, user) in users.iter().enumerate().filter(|&(j, _)| j != i) {
            vault.trust(user, &words[j]).await.expect("trust");
        }
    }
    let mut link = String::new();
    if let Some(owner) = vaults.first() {
        let label = OsStr::new("old-photos");
        let folder = owner.create_volume(label, 0o755).await.expect("a volume");
        let file = owner
            .create(folder.ino, OsStr::new("note.txt"), 0o644)
            .await
            .expect("a file");
        owner
            .write(file.ino, 0, b"sealed the old way")
            .await
            .expect("a write");
        for user in &users[1..] {
            owner
                .grant(folder.ino, user, false, label)
                .await
                .expect("a grant");
        }
        let (user, secret) = owner
            .create_link(folder.ino, "/old-photos", label, None)
            .await
            .expect("a public link");
        link = raft5fs_proto::public_link::PublicLink {
            fs_id: raft5fs_client::fs_id(&fs_ca_der()),
            user,
            secret,
        }
        .encode();
    }
    let words: Vec<String> = users
        .iter()
        .zip(&words)
        .map(|(user, words)| format!("    \"{user}\": \"{words}\""))
        .collect();
    format!(
        "{{\n  \"words\": {{\n{}\n  }},\n  \"link\": \"{link}\"\n}}\n",
        words.join(",\n")
    )
}

/// Swaps `user`'s stored key for one that nobody proved, with a key change
/// that says otherwise. Only a server can write these records, and its own
/// calls refuse to, so this writes them as they are stored
/// (raft5fs-core's `accounts`).
async fn forge(client: &raft5_client::Client, user: &str) -> Result<(), String> {
    let text = |e: raft5_client::Error| e.to_string();
    let keys = accounts::get(client, user)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("no such user")?;
    let forged = Identity::generate().public_key().as_bytes().to_vec();
    let mut account = Vec::new();
    for field in [
        &keys.salt,
        &keys.kdf_params,
        &keys.verifier,
        &forged,
        &keys.wrapped_private_key,
    ] {
        raft5fs_wire::put_bytes(&mut account, field);
    }
    let mut change = Vec::new();
    for field in [&keys.public_key, &forged, &vec![7; 8000]] {
        raft5fs_wire::put_bytes(&mut change, field);
    }
    let key = |prefix: &[u8]| [prefix, user.as_bytes()].concat();
    client
        .write(&key(b"\x06x/"), Some(&change))
        .await
        .map_err(text)?;
    client
        .write(&key(b"\x06k/"), Some(&account))
        .await
        .map_err(text)?;
    Ok(())
}

/// Answers `GET /reissue/<user>` with a new invitation for `user`, whose
/// code replaces any earlier one, `GET /snapshot/<name>` by taking that
/// snapshot, and `GET /forge/<user>` by forging a key change (see the top of
/// this file).
async fn control(listener: TcpListener, client: raft5_client::Client, server: String, ca: Vec<u8>) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            continue;
        };
        let mut request = vec![0; 1024];
        let n = socket.read(&mut request).await.unwrap_or(0);
        let request = String::from_utf8_lossy(&request[..n]);
        let asked = |prefix: &str| {
            request
                .strip_prefix(prefix)
                .and_then(|rest| rest.split_whitespace().next())
                .map(str::to_string)
        };
        if let Some(name) = asked("GET /snapshot/") {
            let (status, body) = match snapshots::create(&client, Some(&name)).await {
                Ok(made) => ("200 OK", made.name),
                Err(e) => ("400 Bad Request", e),
            };
            let reply = format!(
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(reply.as_bytes()).await;
            continue;
        }
        if let Some(user) = asked("GET /forge/") {
            let (status, body) = match forge(&client, &user).await {
                Ok(()) => ("200 OK", String::new()),
                Err(e) => ("400 Bad Request", e),
            };
            let reply = format!(
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(reply.as_bytes()).await;
            continue;
        }
        let user = asked("GET /reissue/").unwrap_or_default();
        let user = user.as_str();
        let (status, body) = match accounts::issue_code(&client, user).await {
            Ok(code) => (
                "200 OK",
                Invite {
                    user: user.to_string(),
                    code,
                    servers: vec![server.clone()],
                    tls_server_name: None,
                    ca: ca.clone(),
                    introduction: None,
                }
                .encode(),
            ),
            Err(e) => ("400 Bad Request", e.to_string()),
        };
        let reply = format!(
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(reply.as_bytes()).await;
    }
}
