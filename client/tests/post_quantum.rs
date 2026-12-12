//! The move to post-quantum keys (protocol 15): legacy accounts upgrade on
//! login, others can follow the change, and the cluster's lowest suite
//! refuses what is legacy.

use std::ffi::OsStr;
use std::sync::Arc;

use raft5fs_client::remote::Remote;
use raft5fs_client::vault::{RotationStart, ShareTrust, Vault};
use raft5fs_core::accounts::{self, KeyUpgrade};
use raft5fs_crypto::identity::{
    ChangeProof, Identity, PublicKey, SUITE_HYBRID, SUITE_LEGACY, check_key_change,
    fingerprint_words, sealed_suite,
};
use raft5fs_crypto::node::NodeKeys;
use raft5fs_crypto::password::KdfParams;
use raft5fs_crypto::pins::PinSource;
use raft5fs_proto::errno as codes;
use raft5fs_proto::types::{Caps, FsError};
use raft5fs_testkit::{
    Backend, TEST_CHUNK_SIZE, TESTER, connect, credentials, credentials_with, errno, fs_tls,
    password, vault,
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

/// `ino`'s key record as the servers have it: its version and its oldest
/// kept version.
fn versions(vault: &Vault, rt: &tokio::runtime::Runtime, ino: u64) -> (u32, u32) {
    let path = rt.block_on(vault.remote().key_path(ino)).unwrap();
    let record = NodeKeys::decode(&path.nodes.last().unwrap().1).unwrap();
    (record.version, record.base())
}

/// Each grant of each node at or below `top`: its user and its suite.
fn grant_suites(vault: &Vault, rt: &tokio::runtime::Runtime, top: u64) -> Vec<(String, u8)> {
    let under = rt.block_on(vault.remote().grants_under(top)).unwrap();
    let mut out: Vec<(String, u8)> = under
        .into_iter()
        .flat_map(|n| n.grantees)
        .map(|g| (g.user, g.suite))
        .collect();
    out.sort();
    out
}

#[test]
fn old_shares_move_to_post_quantum_keys_and_the_floor_goes_up() {
    let backend = Backend::start(TEST_CHUNK_SIZE, false, true);
    let rt = &backend.runtime;
    let olive_old_key = enrol_legacy(&backend, "olive").unwrap();
    let pat_old_key = enrol_legacy(&backend, "pat").unwrap();
    rt.block_on(accounts::set_caps(
        &backend.client,
        "olive",
        Caps::LINKS,
        Caps::NONE,
    ))
    .unwrap();

    // Before the update: olive shares a volume with pat and through a
    // public link, all sealed in the legacy suite.
    let olive_before = legacy_vault(&backend, "olive");
    let pat_before = legacy_vault(&backend, "pat");
    rt.block_on(olive_before.trust("pat", &fingerprint_words(&pat_old_key)))
        .unwrap();
    rt.block_on(pat_before.trust("olive", &fingerprint_words(&olive_old_key)))
        .unwrap();
    let docs = rt
        .block_on(olive_before.create_volume(OsStr::new("docs"), 0o755))
        .unwrap()
        .ino;
    let inner = rt
        .block_on(olive_before.mkdir(docs, OsStr::new("inner"), 0o755))
        .unwrap()
        .ino;
    let file = rt
        .block_on(olive_before.create(inner, OsStr::new("f"), 0o644))
        .unwrap()
        .ino;
    rt.block_on(olive_before.write(file, 0, b"sealed the old way"))
        .unwrap();
    rt.block_on(olive_before.grant(docs, "pat", true, OsStr::new("from olive")))
        .unwrap();
    let (link, secret) = rt
        .block_on(olive_before.create_link(docs, "/docs", OsStr::new("Docs"), None))
        .unwrap();
    let link_key = rt.block_on(olive_before.served_key(&link)).unwrap();
    assert!(link_key.is_legacy());
    assert!(
        grant_suites(&olive_before, rt, docs)
            .iter()
            .all(|(_, suite)| *suite == SUITE_LEGACY)
    );
    let before = [docs, inner, file].map(|ino| versions(&olive_before, rt, ino).0);

    // Both log in with this client, so their keys move.
    let olive = vault(&backend, "olive");
    let pat = vault(&backend, "pat");
    rt.block_on(olive.sync_pins()).unwrap();
    rt.block_on(pat.sync_pins()).unwrap();
    assert!(!key_of(&pat).is_legacy());

    // Pat's grant and the label he sees can't go post-quantum yet: a
    // raised floor would lose his share.
    let left = rt.block_on(pat.legacy_left()).unwrap();
    assert_eq!(
        left.grants,
        [("from olive".to_string(), "olive".to_string())]
    );
    assert!(left.blocks());

    // Olive seals her grants again: pat's and her own. The link's waits
    // for the rotation, and nobody is waiting.
    let stats = rt.block_on(olive.reseal_grants()).unwrap();
    assert_eq!(stats.grants, 2, "{stats:?}");
    assert!(
        stats.waiting.is_empty() && stats.failed.is_empty(),
        "{stats:?}"
    );
    let suites = grant_suites(&olive, rt, docs);
    assert!(
        suites.contains(&("pat".to_string(), SUITE_HYBRID)),
        "{suites:?}"
    );
    assert!(suites.contains(&(link.clone(), SUITE_LEGACY)), "{suites:?}");
    // Pat seals his label again as his own; it stays the same.
    let stats = rt.block_on(pat.reseal_grants()).unwrap();
    assert_eq!((stats.grants, stats.labels), (0, 1), "{stats:?}");
    let left = rt.block_on(pat.legacy_left()).unwrap();
    assert!(left.grants.is_empty() && left.labels.is_empty(), "{left:?}");
    // The link still has old keys: with a raised floor, pat couldn't give
    // the folder a new key.
    assert_eq!(left.grantees, [("from olive".to_string(), link.clone())]);
    assert!(left.blocks() && !rt.block_on(pat.finish_upgrade()).unwrap());
    let pat_fresh = vault(&backend, "pat");
    let roots = rt.block_on(pat_fresh.root_entries()).unwrap();
    assert_eq!(roots, [(OsStr::new("from olive").to_owned(), docs)]);
    assert_eq!(
        rt.block_on(pat_fresh.read(file, 0, 100)).unwrap(),
        b"sealed the old way"
    );

    // Olive rotates the volume: the link moves to post-quantum keys, and
    // after the prune every node has a key that was never sealed the old
    // way, with no older versions kept.
    assert_eq!(
        rt.block_on(olive.start_rotation(docs)).unwrap(),
        RotationStart {
            rotated: true,
            links: 1,
            ..RotationStart::default()
        }
    );
    let stats = rt.block_on(olive.prune_tree(docs, false));
    assert!(stats.skipped.is_empty(), "{:?}", stats.skipped);
    for (ino, old) in [docs, inner, file].into_iter().zip(before) {
        let (version, base) = versions(&olive, rt, ino);
        assert!(
            version > old && version == base,
            "inode {ino}: {version} {base}"
        );
    }
    assert!(
        grant_suites(&olive, rt, docs)
            .iter()
            .all(|(_, suite)| *suite == SUITE_HYBRID)
    );
    let link_now = rt.block_on(olive.served_key(&link)).unwrap();
    assert!(!link_now.is_legacy());
    assert_eq!(link_now.x25519(), link_key.x25519());

    // The link's address still works, and everyone still reads the file.
    let visitor = rt
        .block_on(Remote::connect(
            &backend.addresses(),
            credentials_with(&link, &secret),
            Some(fs_tls()),
        ))
        .unwrap();
    let visitor = Vault::new(Arc::new(visitor)).unwrap();
    assert!(!visitor.remote().identity().unwrap().is_legacy());
    assert_eq!(
        rt.block_on(visitor.read(file, 0, 100)).unwrap(),
        b"sealed the old way"
    );
    for user in ["olive", "pat"] {
        let fresh = vault(&backend, user);
        assert_eq!(
            rt.block_on(fresh.read(file, 0, 100)).unwrap(),
            b"sealed the old way"
        );
    }
    // Another writer sees the link's new key through its proof.
    assert_eq!(rt.block_on(pat.grantees(docs)).unwrap().len(), 3);

    // Running it again on this device rotates nothing.
    assert_eq!(
        rt.block_on(olive.start_rotation(docs)).unwrap(),
        RotationStart {
            rotated: false,
            links: 0,
            ..RotationStart::default()
        }
    );
    assert_eq!(versions(&olive, rt, docs).0, versions(&olive, rt, docs).1);

    // Pat raises his floor: his other devices take it from his trusted
    // keys, and nothing sealed the old way opens for them.
    let left = rt.block_on(pat.legacy_left()).unwrap();
    assert!(left.is_empty(), "{left:?}");
    rt.block_on(pat.raise_floor()).unwrap();
    assert_eq!(pat.floor(), SUITE_HYBRID);
    let pat_other = vault(&backend, "pat");
    rt.block_on(pat_other.sync_pins()).unwrap();
    assert_eq!(pat_other.floor(), SUITE_HYBRID);
    assert_eq!(
        rt.block_on(pat_other.read(file, 0, 100)).unwrap(),
        b"sealed the old way"
    );
}

#[test]
fn only_a_writer_of_its_folder_can_rekey_a_link() {
    let backend = Backend::start(TEST_CHUNK_SIZE, false, true);
    let rt = &backend.runtime;
    backend.enrol("quinn");
    rt.block_on(accounts::set_caps(
        &backend.client,
        TESTER,
        Caps::LINKS,
        Caps::NONE,
    ))
    .unwrap();
    let tester_old = legacy_vault(&backend, TESTER);
    let docs = rt
        .block_on(tester_old.create_volume(OsStr::new("docs"), 0o755))
        .unwrap()
        .ino;
    let (link, secret) = rt
        .block_on(tester_old.create_link(docs, "/docs", OsStr::new("Docs"), None))
        .unwrap();
    rt.block_on(tester_old.grant(docs, "quinn", false, OsStr::new("docs")))
        .unwrap();
    // A reader who learns the secret can't, and nor can the link itself.
    let quinn = connect(&backend, "quinn");
    assert_eq!(
        errno(rt.block_on(quinn.rekey_link(&link, &secret))),
        codes::EROFS
    );
    let visitor = rt
        .block_on(Remote::connect(
            &backend.addresses(),
            credentials_with(&link, &secret),
            Some(fs_tls()),
        ))
        .unwrap();
    assert_ne!(
        rt.block_on(visitor.rekey_link(&link, &secret)).map(drop),
        Ok(())
    );
    // Only a link: not a person, even one with a legacy key.
    enrol_legacy(&backend, "rita").unwrap();
    assert_eq!(
        errno(rt.block_on(tester_old.remote().rekey_link("rita", &password("rita")))),
        codes::EINVAL
    );
    // The writer can, and a second time changes nothing.
    let tester = connect(&backend, TESTER);
    assert!(rt.block_on(tester.rekey_link(&link, &secret)).unwrap());
    assert!(!rt.block_on(tester.rekey_link(&link, &secret)).unwrap());
    assert!(!rt.block_on(tester.public_key(&link)).unwrap().is_legacy());
    let (_, changes) = rt.block_on(tester.public_key_with_changes(&link)).unwrap();
    assert_eq!(changes.len(), 1);
}

#[test]
fn a_rotation_says_whose_grants_stay_the_old_kind() {
    let backend = Backend::start(TEST_CHUNK_SIZE, false, true);
    let rt = &backend.runtime;
    let sam = enrol_legacy(&backend, "sam").unwrap();
    let tester = vault(&backend, TESTER);
    rt.block_on(tester.trust("sam", &fingerprint_words(&sam)))
        .unwrap();
    let docs = rt
        .block_on(tester.create_volume(OsStr::new("docs"), 0o755))
        .unwrap()
        .ino;
    rt.block_on(tester.grant(docs, "sam", false, OsStr::new("docs")))
        .unwrap();
    let start = rt.block_on(tester.start_rotation(docs)).unwrap();
    assert!(start.rotated);
    assert_eq!(start.old_kind, ["sam"]);
    // Sam hasn't logged in with an updated client, so his grant waits.
    let stats = rt.block_on(tester.reseal_grants()).unwrap();
    assert_eq!(stats.waiting, ["sam"]);
}

/// A snapshot keeps grants and labels as they were, so one from before the
/// move has legacy ones. It stays readable after the floor went up and a
/// rotation dropped the keys it was sealed under.
#[test]
fn a_snapshot_from_before_the_move_stays_readable() {
    let backend = Backend::start(TEST_CHUNK_SIZE, false, true);
    let rt = &backend.runtime;
    let olive_key = enrol_legacy(&backend, "olive").unwrap();
    let pat_key = enrol_legacy(&backend, "pat").unwrap();
    let olive = legacy_vault(&backend, "olive");
    let pat = legacy_vault(&backend, "pat");
    rt.block_on(olive.trust("pat", &fingerprint_words(&pat_key)))
        .unwrap();
    rt.block_on(pat.trust("olive", &fingerprint_words(&olive_key)))
        .unwrap();
    let docs = rt
        .block_on(olive.create_volume(OsStr::new("docs"), 0o755))
        .unwrap()
        .ino;
    let file = rt
        .block_on(olive.create(docs, OsStr::new("f"), 0o644))
        .unwrap()
        .ino;
    rt.block_on(olive.write(file, 0, b"then")).unwrap();
    rt.block_on(olive.grant(docs, "pat", false, OsStr::new("papers")))
        .unwrap();
    backend.snapshot("before");

    let olive = vault(&backend, "olive");
    let pat = vault(&backend, "pat");
    for v in [&olive, &pat] {
        rt.block_on(v.sync_pins()).unwrap();
    }
    assert!(rt.block_on(olive.start_rotation(docs)).unwrap().rotated);
    let stats = rt.block_on(olive.prune_tree(docs, false));
    assert!(stats.skipped.is_empty() && stats.dropped > 0, "{stats:?}");
    rt.block_on(olive.write(file, 0, b"now!")).unwrap();
    // A login each, until neither has anything old.
    rt.block_on(pat.finish_upgrade()).unwrap();
    assert!(rt.block_on(olive.finish_upgrade()).unwrap());
    assert!(rt.block_on(pat.finish_upgrade()).unwrap());

    for (who, v, label) in [("olive", &olive, "docs"), ("pat", &pat, "papers")] {
        assert_eq!(v.floor(), SUITE_HYBRID);
        let then = v.at_snapshot("before", 1);
        let roots = rt.block_on(then.grant_roots()).unwrap();
        let labels: Vec<_> = roots.iter().map(|r| r.label.to_str().unwrap()).collect();
        assert_eq!(labels, [label], "{who}");
        let ino = rt.block_on(then.resolve(&format!("{label}/f"))).unwrap();
        assert_eq!(rt.block_on(then.read(ino, 0, 10)).unwrap(), b"then");
        assert_eq!(rt.block_on(v.read(file, 0, 10)).unwrap(), b"now!", "{who}");
    }
    backend.drop_snapshot("before");
}

#[test]
fn an_app_finishes_the_move_once_nothing_old_is_left() {
    let backend = Backend::start(TEST_CHUNK_SIZE, false, true);
    let rt = &backend.runtime;
    let olive_key = enrol_legacy(&backend, "olive").unwrap();
    let pat_key = enrol_legacy(&backend, "pat").unwrap();
    let olive = legacy_vault(&backend, "olive");
    let pat = legacy_vault(&backend, "pat");
    rt.block_on(olive.trust("pat", &fingerprint_words(&pat_key)))
        .unwrap();
    rt.block_on(pat.trust("olive", &fingerprint_words(&olive_key)))
        .unwrap();
    let docs = rt
        .block_on(olive.create_volume(OsStr::new("docs"), 0o755))
        .unwrap()
        .ino;
    rt.block_on(olive.grant(docs, "pat", false, OsStr::new("docs")))
        .unwrap();
    // An old client's account can't finish.
    assert!(!rt.block_on(olive.finish_upgrade()).unwrap());

    // Olive moves first. Pat still has old keys, so her floor stays: she
    // must be able to revoke his grant.
    let olive = vault(&backend, "olive");
    rt.block_on(olive.sync_pins()).unwrap();
    assert!(!rt.block_on(olive.finish_upgrade()).unwrap());
    let left = rt.block_on(olive.legacy_left()).unwrap();
    assert_eq!(left.grantees, [("docs".to_string(), "pat".to_string())]);
    assert_eq!(left.people, ["pat"]);
    assert_eq!(olive.floor(), SUITE_LEGACY);

    // Pat moves, but his grant is still the old kind until olive's next
    // login seals it again. Then both finish.
    let pat = vault(&backend, "pat");
    rt.block_on(pat.sync_pins()).unwrap();
    assert!(!rt.block_on(pat.finish_upgrade()).unwrap());
    assert!(rt.block_on(olive.finish_upgrade()).unwrap());
    assert!(rt.block_on(pat.finish_upgrade()).unwrap());
    assert_eq!((olive.floor(), pat.floor()), (SUITE_HYBRID, SUITE_HYBRID));
    rt.block_on(vault(&backend, "pat").readdir(docs)).unwrap();
    rt.block_on(olive.revoke(docs, "pat")).unwrap();

    // A new account has nothing old. It can't share with someone who
    // hasn't moved, and the refusal says what they must do.
    backend.enrol("ida");
    let ida = vault(&backend, "ida");
    assert!(rt.block_on(ida.finish_upgrade()).unwrap());
    let sam = enrol_legacy(&backend, "sam").unwrap();
    rt.block_on(ida.trust("sam", &fingerprint_words(&sam)))
        .unwrap();
    let mine = rt
        .block_on(ida.create_volume(OsStr::new("mine"), 0o755))
        .unwrap()
        .ino;
    // A trusted person whose account is gone doesn't count.
    let tia = enrol_legacy(&backend, "tia").unwrap();
    rt.block_on(ida.trust("tia", &fingerprint_words(&tia)))
        .unwrap();
    rt.block_on(accounts::remove(&backend.client, "tia"))
        .unwrap();
    assert_eq!(rt.block_on(ida.legacy_left()).unwrap().people, ["sam"]);
    let refused = rt
        .block_on(ida.grant(mine, "sam", false, OsStr::new("mine")))
        .unwrap_err();
    assert_eq!(refused.errno, codes::EPERM);
    assert!(refused.message.contains("log in"), "{refused}");
    // Once he moves, it goes through.
    vault(&backend, "sam");
    rt.block_on(ida.grant(mine, "sam", false, OsStr::new("mine")))
        .unwrap();
}
