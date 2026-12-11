//! The move to post-quantum keys (protocol 15): legacy accounts upgrade on
//! login, others can follow the change, and the cluster's lowest suite
//! refuses what is legacy.

use std::ffi::OsStr;
use std::sync::Arc;

use raft5fs_client::remote::Remote;
use raft5fs_client::vault::{ShareTrust, Vault};
use raft5fs_core::accounts::{self, KeyUpgrade};
use raft5fs_crypto::identity::{
    ChangeProof, Identity, PublicKey, SUITE_HYBRID, check_key_change, fingerprint_words,
    sealed_suite,
};
use raft5fs_crypto::password::KdfParams;
use raft5fs_crypto::pins::PinSource;
use raft5fs_proto::errno as codes;
use raft5fs_proto::types::FsError;
use raft5fs_testkit::{
    Backend, TEST_CHUNK_SIZE, TESTER, connect, credentials, errno, fs_tls, vault,
};

#[test]
fn server_process_mode() {
    raft5fs_testkit::serve_if_requested();
}

/// Enrols `user` with a legacy key pair, as a client from before protocol
/// 15 does.
fn enrol_legacy(backend: &Backend, user: &str) -> Result<PublicKey, FsError> {
    let rt = &backend.runtime;
    let code = rt.block_on(accounts::issue_code(&backend.client, user))?;
    rt.block_on(Remote::enrol_legacy(
        &backend.addresses(),
        Some(fs_tls()),
        credentials(user),
        &code,
        KdfParams::TESTING,
    ))
}

/// A vault for `user`, logged in as a client from before protocol 15.
fn legacy_vault(backend: &Backend, user: &str) -> Vault {
    let remote = backend
        .runtime
        .block_on(Remote::open_without_upgrade(
            &backend.addresses(),
            credentials(user),
            Some(fs_tls()),
        ))
        .unwrap();
    Vault::new(Arc::new(remote)).unwrap()
}

fn key_of(vault: &Vault) -> PublicKey {
    vault.remote().identity().unwrap().public_key().clone()
}

#[test]
fn a_new_account_has_post_quantum_keys() {
    let backend = Backend::start(TEST_CHUNK_SIZE, false, true);
    let key = backend.enrol("bob");
    assert!(key.can_receive_hybrid() && key.can_sign() && key.can_prove_changes());
    assert!(!connect(&backend, "bob").identity().unwrap().is_legacy());
}

#[test]
fn a_legacy_account_upgrades_on_login_and_others_follow_it() {
    let backend = Backend::start(TEST_CHUNK_SIZE, false, true);
    let rt = &backend.runtime;
    let old = enrol_legacy(&backend, "dave").unwrap();
    assert!(old.is_legacy());
    backend.enrol("erin");
    let tester = vault(&backend, TESTER);
    let tester_key = key_of(&tester);

    // Before the upgrade: dave and the tester trust each other's keys, and
    // the tester shares a volume with dave, sealed in the legacy suite.
    let before = legacy_vault(&backend, "dave");
    assert_eq!(key_of(&before), old);
    rt.block_on(before.trust(TESTER, &fingerprint_words(&tester_key)))
        .unwrap();
    rt.block_on(tester.trust("dave", &fingerprint_words(&old)))
        .unwrap();
    let docs = rt
        .block_on(tester.create_volume(OsStr::new("docs"), 0o755))
        .unwrap()
        .ino;
    rt.block_on(tester.grant(docs, "dave", true, OsStr::new("docs")))
        .unwrap();
    rt.block_on(before.readdir(docs)).unwrap();

    // The first login with this client moves dave to post-quantum keys,
    // with the same X25519 key, and keeps his trusted keys.
    let after = vault(&backend, "dave");
    let new = key_of(&after);
    assert!(!new.is_legacy());
    assert_eq!(new.x25519(), old.x25519());
    rt.block_on(after.sync_pins()).unwrap();
    assert_eq!(after.known_keys().pinned(TESTER), Some(tester_key.clone()));
    // The legacy grant still opens: the X25519 key is the same.
    rt.block_on(after.readdir(docs)).unwrap();

    // Others see the change, and its proof checks: a vouch by the legacy
    // key.
    let (served, changes) = rt
        .block_on(tester.remote().public_key_with_changes("dave"))
        .unwrap();
    assert_eq!(served, new);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].old, old.as_bytes());
    assert_eq!(
        check_key_change("dave", &old, &new, &changes[0].proof).unwrap(),
        ChangeProof::Vouched
    );

    // The tester follows the change: the new key is pinned, as vouched.
    assert!(!rt.block_on(tester.key_changed("dave")).unwrap());
    assert_eq!(tester.known_keys().pinned("dave"), Some(new.clone()));
    assert_eq!(
        tester.pin_details("dave").unwrap().source,
        PinSource::Vouched
    );
    // Its other devices learn it from the trusted keys on the servers.
    let other = vault(&backend, TESTER);
    rt.block_on(other.sync_pins()).unwrap();
    assert_eq!(other.known_keys().pinned("dave"), Some(new.clone()));
    // Checking the safety code in person makes it checked again.
    rt.block_on(tester.trust("dave", &fingerprint_words(&new)))
        .unwrap();
    assert_eq!(
        tester.pin_details("dave").unwrap().source,
        PinSource::Checked
    );

    // Sharing the volume again accepts dave's place on its sealed list,
    // and new grants to him are hybrid.
    rt.block_on(tester.grant(docs, "erin", false, OsStr::new("docs")))
        .unwrap();
    let photos = rt
        .block_on(tester.create_volume(OsStr::new("photos"), 0o755))
        .unwrap()
        .ino;
    rt.block_on(tester.grant(photos, "dave", false, OsStr::new("photos")))
        .unwrap();
    let grants = rt.block_on(after.remote().list_grants()).unwrap();
    let grant = grants.iter().find(|g| g.ino == photos).unwrap();
    assert_eq!(sealed_suite(&grant.sealed_key), SUITE_HYBRID);
    rt.block_on(after.readdir(photos)).unwrap();

    // A grant from dave's new key opens for the tester as trusted.
    let mine = rt
        .block_on(after.create_volume(OsStr::new("mine"), 0o755))
        .unwrap()
        .ino;
    rt.block_on(after.grant(mine, TESTER, false, OsStr::new("from dave")))
        .unwrap();
    let fresh = vault(&backend, TESTER);
    rt.block_on(fresh.sync_pins()).unwrap();
    let shares = rt.block_on(fresh.shares()).unwrap();
    let share = shares.iter().find(|s| s.ino == mine).unwrap();
    assert!(
        matches!(share.trust, ShareTrust::Trusted),
        "{:?}",
        share.trust
    );

    // A second login changes nothing.
    assert_eq!(key_of(&vault(&backend, "dave")), new);
    let (_, changes) = rt
        .block_on(tester.remote().public_key_with_changes("dave"))
        .unwrap();
    assert_eq!(changes.len(), 1);
}

#[test]
fn the_servers_refuse_a_key_change_without_a_proof_that_checks() {
    let backend = Backend::start(TEST_CHUNK_SIZE, false, true);
    let rt = &backend.runtime;
    enrol_legacy(&backend, "erin").unwrap();
    let erin = rt
        .block_on(Remote::open_without_upgrade(
            &backend.addresses(),
            credentials("erin"),
            Some(fs_tls()),
        ))
        .unwrap();
    let auth = erin.unlock_keys().unwrap().auth;
    let mut keys = rt
        .block_on(accounts::get(&backend.client, "erin"))
        .unwrap()
        .unwrap();
    let other = Identity::generate();
    keys.public_key = other.public_key().as_bytes().to_vec();
    // A proof from another key pair, and no proof at all.
    let wrong = Identity::generate_legacy()
        .prove_key_change("erin", other.public_key())
        .unwrap();
    for proof in [wrong.as_slice(), &[1; 64]] {
        let upgrade = KeyUpgrade {
            proof,
            resealed_pins: &[],
            pins_version: 0,
        };
        let refused = rt.block_on(accounts::change_password(
            &backend.client,
            "erin",
            auth.as_ref(),
            &keys,
            Some(upgrade),
        ));
        assert_eq!(errno(refused), codes::EPERM);
    }
    assert_eq!(
        errno(rt.block_on(accounts::change_password(
            &backend.client,
            "erin",
            auth.as_ref(),
            &keys,
            None,
        ))),
        codes::EINVAL
    );
}

#[test]
fn the_lowest_suite_refuses_legacy_keys_and_grants() {
    let backend = Backend::start(TEST_CHUNK_SIZE, false, true);
    let rt = &backend.runtime;
    let frank = enrol_legacy(&backend, "frank").unwrap();
    let tester = vault(&backend, TESTER);
    let docs = rt
        .block_on(tester.create_volume(OsStr::new("docs"), 0o755))
        .unwrap()
        .ino;
    rt.block_on(tester.trust("frank", &fingerprint_words(&frank)))
        .unwrap();

    rt.block_on(accounts::set_min_suite(&backend.client, SUITE_HYBRID))
        .unwrap();
    assert_eq!(
        rt.block_on(accounts::min_suite(&backend.client)).unwrap(),
        SUITE_HYBRID
    );
    assert_eq!(errno(enrol_legacy(&backend, "gina")), codes::EPERM);
    // Frank still has a legacy key, so a grant to him is legacy.
    assert_eq!(
        errno(rt.block_on(tester.grant(docs, "frank", false, OsStr::new("docs")))),
        codes::EPERM
    );
    // Once frank logs in with this client, he has post-quantum keys too.
    let frank_now = key_of(&vault(&backend, "frank"));
    assert!(!frank_now.is_legacy());
    assert!(backend.enrol("hana").can_receive_hybrid());
}
