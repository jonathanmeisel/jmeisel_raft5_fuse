//! Tests encryption and access by grant end to end: enrolment, logins where
//! the password never reaches a server, password changes, and access by
//! grant (the virtual root, volumes, and what each user can and cannot
//! reach).

mod support;

use support::{assert_errno, assert_fs_errno, try_connect, vault_trusting_tester};

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

use raft5fs_client::remote::{Credentials, Remote};
use raft5fs_client::vault::Vault;
use raft5fs_core::{ENCRYPTED_KEY, NewNode, SealedMove, accounts, check_store};
use raft5fs_crypto::node::NodeKeys;
use raft5fs_crypto::password::KdfParams;

/// Not a real test: the entry point that lets the harness run a filesystem
/// server as a separate process (see `support::TestServer`). Returns at
/// once in a normal run.
#[test]
fn server_process_mode() {
    support::serve_if_requested();
}

fn ino(path: &Path) -> u64 {
    fs::metadata(path).unwrap().ino()
}

/// The names in a directory, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn enrol_with(
    h: &support::Harness,
    name: &str,
    code: &str,
    password: &str,
) -> Result<raft5fs_crypto::identity::PublicKey, raft5fs_core::FsError> {
    h.runtime.block_on(Remote::enrol(
        &h.addresses(),
        Some(support::fs_tls()),
        support::credentials_with(name, password),
        code,
        KdfParams::TESTING,
        None,
    ))
}

#[test]
fn an_enrolled_user_mounts_and_uses_the_filesystem() {
    let h = support::setup_root();
    fs::create_dir(h.path().join("vol")).unwrap();
    let f = h.path().join("vol/hello");
    fs::write(&f, b"world").unwrap();
    assert_eq!(fs::read(&f).unwrap(), b"world");
    let remote = try_connect(&h, support::TESTER, &support::password(support::TESTER)).unwrap();
    assert!(remote.identity().is_some(), "the login opened the key pair");
}

#[test]
fn a_wrong_password_and_an_unknown_user_are_refused_alike() {
    let h = support::setup_root();
    let wrong = try_connect(&h, support::TESTER, "not it").err().unwrap();
    let unknown = try_connect(&h, "nobody", "anything").err().unwrap();
    assert!(wrong.contains("login refused"), "{wrong}");
    assert_eq!(wrong, unknown);
}

#[test]
fn an_enrolment_code_works_once_and_only_for_its_user() {
    let h = support::setup_root();
    let code = h
        .runtime
        .block_on(accounts::issue_code(&h.client, "alice"))
        .unwrap();

    let wrong = enrol_with(&h, "alice", "00000000000000000000000000000000", "pw");
    assert_eq!(wrong.unwrap_err().errno, libc::EACCES);
    let someone_elses = enrol_with(&h, "bob", &code, "pw");
    assert_eq!(someone_elses.unwrap_err().errno, libc::EACCES);
    assert!(try_connect(&h, "alice", "pw").is_err(), "not enrolled yet");

    enrol_with(&h, "alice", &code, "pw").unwrap();
    try_connect(&h, "alice", "pw").unwrap();
    let again = enrol_with(&h, "alice", &code, "other");
    assert_eq!(
        again.unwrap_err().errno,
        libc::EACCES,
        "the code was used up"
    );
    try_connect(&h, "alice", "pw").unwrap();
}

#[test]
fn enrolling_again_drops_the_old_key_pairs_grants() {
    let h = support::setup_root();
    fs::create_dir(h.root().join("v")).unwrap();
    fs::write(h.root().join("v/f"), b"x").unwrap();
    h.add_user("alice");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(ino(&h.root().join("v")), "alice", true, OsStr::new("v")))
        .unwrap();
    let before = try_connect(&h, "alice", &support::password("alice")).unwrap();
    assert_eq!(h.runtime.block_on(before.list_grants()).unwrap().len(), 1);

    // A user who enrols with a new code gets a new key pair and nothing
    // else, not the right to delete or overwrite what they cannot read.
    h.enrol("alice");
    let after = try_connect(&h, "alice", &support::password("alice")).unwrap();
    assert!(h.runtime.block_on(after.list_grants()).unwrap().is_empty());
    let mut index = vec![0x09];
    index.extend_from_slice(b"alice\0");
    assert!(h.keys_with_prefix(&index).is_empty(), "her grants are gone");
    assert_eq!(fs::read(h.root().join("v/f")).unwrap(), b"x");
}

#[test]
fn a_login_refuses_weaker_key_stretching_than_it_accepts() {
    let h = support::setup_root();
    // Enrolled with `KdfParams::TESTING`, which Prelogin then gives out for
    // her, as a server that tries to weaken her `auth` would.
    h.add_user("alice");
    let credentials = Credentials::new("alice", support::password("alice"));
    let refused = h
        .runtime
        .block_on(Remote::connect(
            &h.addresses(),
            credentials,
            Some(support::fs_tls()),
        ))
        .map(drop)
        .unwrap_err();
    assert!(refused.contains("weaker key stretching"), "{refused}");
    try_connect(&h, "alice", &support::password("alice")).unwrap();
}

#[test]
fn a_password_change_keeps_the_key_pair() {
    let h = support::setup_root();
    h.add_user("alice");
    let old = support::password("alice");
    let remote = try_connect(&h, "alice", &old).unwrap();
    let key = remote.identity().unwrap().public_key().clone();

    h.runtime
        .block_on(remote.change_password("new password", KdfParams::TESTING))
        .unwrap();
    assert!(try_connect(&h, "alice", &old).is_err());
    let after = try_connect(&h, "alice", "new password").unwrap();
    assert_eq!(after.identity().unwrap().public_key(), &key);
}

#[test]
fn no_password_reaches_the_store() {
    let h = support::setup_root();
    let password = "correct horse battery staple";
    let code = h
        .runtime
        .block_on(accounts::issue_code(&h.client, "alice"))
        .unwrap();
    enrol_with(&h, "alice", &code, password).unwrap();
    try_connect(&h, "alice", password).unwrap();

    for key in h.keys_with_prefix(&[]) {
        let value = h.read_key(&key).unwrap_or_default();
        for bytes in [&key, &value] {
            assert!(
                !bytes
                    .windows(password.len())
                    .any(|w| w == password.as_bytes()),
                "the password is stored under {key:?}"
            );
        }
    }
}

#[test]
fn a_mount_logs_in_again_without_its_password() {
    let mut h = support::setup_root();
    fs::create_dir(h.path().join("vol")).unwrap();
    fs::write(h.path().join("vol/before"), b"x").unwrap();
    // Every session that the mount has is now refused, so its next request
    // logs in again, from the `auth` it kept. The password is long gone.
    h.restart_servers_with_key("another key, also at least 32 bytes");
    fs::write(h.path().join("vol/after"), b"y").unwrap();
    assert_eq!(fs::read(h.path().join("vol/before")).unwrap(), b"x");
}

#[test]
fn a_store_from_an_older_raft5fs_is_refused() {
    let h = support::setup_root();
    let check = || h.runtime.block_on(check_store(&h.client));
    check().unwrap();
    // Store format records this version refuses: unencrypted (0), a format
    // whose grants, names, and grantee lists are not sealed as this version
    // seals them (1), and no record at all.
    for old in [Some(&[0u8][..]), Some(&[1u8][..]), None] {
        h.write_key(ENCRYPTED_KEY, old);
        assert!(check().unwrap_err().contains("older raft5fs"), "{old:?}");
    }
}

#[test]
fn removing_a_user_cuts_them_off_and_drops_their_grants() {
    let h = support::setup_root();
    fs::create_dir(h.root().join("v")).unwrap();
    fs::write(h.root().join("v/f"), b"x").unwrap();
    h.add_user("alice");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(ino(&h.root().join("v")), "alice", false, OsStr::new("v")))
        .unwrap();
    let alice = h.mount_as("alice");
    assert_eq!(fs::read(alice.path.join("v/f")).unwrap(), b"x");

    assert!(
        h.runtime
            .block_on(accounts::remove(&h.client, "alice"))
            .unwrap()
    );
    // Her mount's next request is refused, and so is a new login.
    assert!(fs::read(alice.path.join("v/f")).is_err());
    assert!(try_connect(&h, "alice", &support::password("alice")).is_err());
    let mut index = vec![0x09];
    index.extend_from_slice(b"alice\0");
    assert!(h.keys_with_prefix(&index).is_empty(), "her grants are gone");
}

// ----------------------------------------------------------------- grants

#[test]
fn the_root_lists_grants_and_mkdir_there_makes_a_volume() {
    let h = support::setup_root();
    let root = h.path();
    assert!(names(root).is_empty(), "a new account has nothing granted");

    fs::create_dir(root.join("docs")).unwrap();
    fs::write(root.join("docs/a"), b"x").unwrap();
    assert_eq!(names(root), ["docs"]);
    assert_eq!(fs::read(root.join("docs/a")).unwrap(), b"x");

    // Only volumes can be in the root.
    assert_errno(fs::write(root.join("loose"), b"x"), libc::EPERM);
    assert_errno(fs::rename(root.join("docs/a"), root.join("a")), libc::EPERM);
    assert_errno(fs::create_dir(root.join("docs")), libc::EEXIST);

    assert_errno(fs::remove_dir(root.join("docs")), libc::ENOTEMPTY);
    fs::remove_file(root.join("docs/a")).unwrap();
    fs::remove_dir(root.join("docs")).unwrap();
    assert!(names(root).is_empty());
}

#[test]
fn nothing_ungranted_is_reachable() {
    let h = support::setup_root();
    fs::create_dir(h.path().join("mine")).unwrap();
    fs::write(h.path().join("mine/secret"), b"x").unwrap();
    let volume = ino(&h.path().join("mine"));
    let file = ino(&h.path().join("mine/secret"));

    h.add_user("alice");
    let alice = h.mount_as("alice");
    assert!(names(&alice.path).is_empty());

    // Directly to the servers, with the inode numbers: still nothing.
    let remote = try_connect(&h, "alice", &support::password("alice")).unwrap();
    let run = |f| h.runtime.block_on(f);
    assert_fs_errno(run(remote.getattr(volume)), libc::EACCES);
    assert_fs_errno(run(remote.getattr(file)), libc::EACCES);
    assert_fs_errno(h.runtime.block_on(remote.readdir(volume)), libc::EACCES);
    assert_fs_errno(
        h.runtime
            .block_on(remote.lookup(volume, OsStr::new("secret"))),
        libc::EACCES,
    );
    assert_fs_errno(h.runtime.block_on(remote.access(file, 4)), libc::EACCES);
    assert_fs_errno(h.runtime.block_on(remote.key_path(file)), libc::EACCES);
    // The real root belongs to no one, not even the volumes' owners.
    assert_fs_errno(run(remote.getattr(1)), libc::EACCES);
    assert_fs_errno(h.runtime.block_on(remote.readdir(1)), libc::EACCES);
    let tester = try_connect(&h, support::TESTER, &support::password(support::TESTER)).unwrap();
    assert_fs_errno(h.runtime.block_on(tester.readdir(1)), libc::EACCES);

    // alice cannot make anything there either, with or without keys.
    let alices = Vault::new(Arc::new(remote)).unwrap();
    assert_fs_errno(
        h.runtime
            .block_on(alices.create(volume, OsStr::new("planted"), 0o644)),
        libc::EACCES,
    );
}

#[test]
fn a_read_only_grant_shows_its_directory_and_nothing_above() {
    let h = support::setup_root();
    let team = h.path().join("team");
    fs::create_dir_all(team.join("shared/deeper")).unwrap();
    fs::write(team.join("shared/notes"), b"agenda").unwrap();
    fs::write(team.join("private"), b"x").unwrap();
    h.add_user("alice");

    let mine = vault_trusting_tester(&h, support::TESTER);
    let shared = ino(&team.join("shared"));
    h.runtime
        .block_on(mine.grant(shared, "alice", false, OsStr::new("from-tester")))
        .unwrap();

    let alice = h.mount_as("alice");
    let granted = alice.path.join("from-tester");
    assert_eq!(names(&alice.path), ["from-tester"]);
    assert_eq!(names(&granted), ["deeper", "notes"]);
    assert_eq!(fs::read(granted.join("notes")).unwrap(), b"agenda");
    assert_eq!(ino(&granted.join("..")), 1, "above the grant is the root");

    assert_errno(fs::write(granted.join("notes"), b"defaced"), libc::EROFS);
    assert_errno(fs::write(granted.join("new"), b"x"), libc::EROFS);
    assert_errno(fs::create_dir(granted.join("dir")), libc::EROFS);
    assert_errno(fs::remove_file(granted.join("notes")), libc::EROFS);

    let remote = try_connect(&h, "alice", &support::password("alice")).unwrap();
    assert_fs_errno(h.runtime.block_on(remote.getattr(ino(&team))), libc::EACCES);
    assert_fs_errno(
        h.runtime
            .block_on(remote.getattr(ino(&team.join("private")))),
        libc::EACCES,
    );
}

#[test]
fn a_writable_grant_shares_both_ways() {
    let h = support::setup_root();
    let team = h.path().join("team");
    fs::create_dir(&team).unwrap();
    h.add_user("alice");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(ino(&team), "alice", true, OsStr::new("team")))
        .unwrap();

    let alice = h.mount_as("alice");
    fs::create_dir(alice.path.join("team/from-alice")).unwrap();
    fs::write(alice.path.join("team/from-alice/hello"), b"hi").unwrap();
    assert_eq!(fs::read(team.join("from-alice/hello")).unwrap(), b"hi");

    // Keys that alice made unwrap for the volume's owner, from the start.
    let fresh = vault_trusting_tester(&h, support::TESTER);
    let hers = ino(&team.join("from-alice/hello"));
    let theirs = vault_trusting_tester(&h, "alice");
    let a = h.runtime.block_on(fresh.node(hers)).unwrap();
    let b = h.runtime.block_on(theirs.node(hers)).unwrap();
    assert_eq!(a.key, b.key);
}

#[test]
fn a_moved_node_gets_a_new_key_under_its_new_parent() {
    let h = support::setup_root();
    let v = h.path().join("v");
    fs::create_dir_all(v.join("a/sub")).unwrap();
    fs::create_dir(v.join("b")).unwrap();
    fs::write(v.join("a/f"), b"x").unwrap();
    let f = ino(&v.join("a/f"));
    let sub = ino(&v.join("a/sub"));
    let before = vault_trusting_tester(&h, support::TESTER);
    let f_key = h.runtime.block_on(before.node(f)).unwrap().key.clone();
    let sub_key = h.runtime.block_on(before.node(sub)).unwrap().key.clone();

    let a_key = h
        .runtime
        .block_on(before.node(ino(&v.join("a"))))
        .unwrap()
        .key
        .clone();

    fs::rename(v.join("a/f"), v.join("b/f")).unwrap();
    fs::rename(v.join("a/sub"), v.join("b/sub")).unwrap();

    // Only b is shared, so alice reaches them only through their new
    // parent's key. That works only if the move wrapped them again.
    h.add_user("alice");
    h.runtime
        .block_on(before.grant(ino(&v.join("b")), "alice", false, OsStr::new("b")))
        .unwrap();
    let alices = vault_trusting_tester(&h, "alice");
    let (f_now, sub_now) = (
        h.runtime.block_on(alices.node(f)).unwrap(),
        h.runtime.block_on(alices.node(sub)).unwrap(),
    );
    // New keys: a user who had a's key (and so f's and sub's old keys) has
    // nothing that opens what is written to them from now on.
    assert_ne!(f_now.key, f_key);
    assert_ne!(sub_now.key, sub_key);
    assert!(record(&h, f).open(f, &a_key).is_err());
    assert!(record(&h, f).name_key(f, &f_key).is_err());
    // Data written before is still readable, through the history.
    assert_eq!(f_now.record.older(f, &f_now.key, 1).unwrap(), f_key);
    let alice = h.mount_as("alice");
    assert_eq!(fs::read(alice.path.join("b/f")).unwrap(), b"x");
}

#[test]
fn a_create_must_bring_a_reserved_inode_and_a_fitting_key_record() {
    let h = support::setup_root();
    fs::create_dir(h.path().join("v")).unwrap();
    let v = ino(&h.path().join("v"));
    let mine = vault_trusting_tester(&h, support::TESTER);
    let remote = mine.remote();
    let parent = h.runtime.block_on(mine.node(v)).unwrap();
    // A create as an honest client would send it, but for `ino`, with a key
    // record that claims `parent_version`.
    let create = |name: &str, ino: u64, parent_version: u32| {
        let (record, _) = NodeKeys::create(ino, Some((&parent.key, parent_version)));
        let tag = parent.tag(OsStr::new(name));
        let new = NewNode {
            ino,
            keys: record.encode(),
            sealed_name: parent.seal(v, ino, &tag, OsStr::new(name)),
        };
        h.runtime.block_on(remote.create(v, &tag, 0o644, &new))
    };
    let version = parent.record.version;

    // No inode reserved, no key record.
    let tag = parent.tag(OsStr::new("bare"));
    let bare = NewNode {
        ino: 0,
        keys: Vec::new(),
        sealed_name: parent.seal(v, 0, &tag, OsStr::new("bare")),
    };
    let bare = h.runtime.block_on(remote.create(v, &tag, 0o644, &bare));
    assert_fs_errno(bare, libc::EACCES);
    assert_fs_errno(create("unreserved", 1_000_000, version), libc::EACCES);

    // A reserved inode, but a record that claims the wrong parent version:
    // what a client with an old key sends. It is told to fetch the key
    // again.
    let reserved = h.runtime.block_on(remote.allocate_inode()).unwrap();
    assert_fs_errno(
        create("wrong-version", reserved, version + 1),
        libc::EKEYEXPIRED,
    );
    create("right", reserved, version).unwrap();

    // Another user's reservation does not work either.
    h.add_user("alice");
    let alice = try_connect(&h, "alice", &support::password("alice")).unwrap();
    let hers = h.runtime.block_on(alice.allocate_inode()).unwrap();
    assert_fs_errno(create("hers", hers, version), libc::EACCES);
}

#[test]
fn removing_a_volume_removes_its_grants_and_keys() {
    let h = support::setup_root();
    fs::create_dir(h.path().join("gone")).unwrap();
    let volume = ino(&h.path().join("gone"));
    h.add_user("alice");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(volume, "alice", false, OsStr::new("gone")))
        .unwrap();
    let alice = h.mount_as("alice");
    assert_eq!(names(&alice.path), ["gone"]);

    fs::remove_dir(h.path().join("gone")).unwrap();
    assert!(names(&alice.path).is_empty());
    let mut keys_of_it = vec![0x08];
    keys_of_it.extend_from_slice(&volume.to_be_bytes());
    assert_eq!(h.read_key(&keys_of_it), None);
    let mut grants_of_it = vec![0x07];
    grants_of_it.extend_from_slice(&volume.to_be_bytes());
    assert!(h.keys_with_prefix(&grants_of_it).is_empty());
}

#[test]
fn every_inode_has_a_key_record() {
    let h = support::setup_root();
    let v = h.path().join("v");
    fs::create_dir_all(v.join("d")).unwrap();
    fs::write(v.join("d/f"), b"x").unwrap();
    for path in [v.clone(), v.join("d"), v.join("d/f")] {
        let mut key = vec![0x08];
        key.extend_from_slice(&ino(&path).to_be_bytes());
        let record = h
            .read_key(&key)
            .unwrap_or_else(|| panic!("no key record for {path:?}"));
        assert_eq!(NodeKeys::decode(&record).unwrap().version, 1);
    }
}

// ------------------------------------------------------------------ names

/// Asserts that `marker` is in no key or value in the store.
#[track_caller]
fn assert_nowhere_in_store(h: &support::Harness, marker: &[u8]) {
    for key in h.keys_with_prefix(&[]) {
        let value = h.read_key(&key).unwrap_or_default();
        for bytes in [&key, &value] {
            assert!(
                !bytes.windows(marker.len()).any(|w| w == marker),
                "{:?} is stored under {key:?}",
                String::from_utf8_lossy(marker)
            );
        }
    }
}

#[test]
fn no_name_reaches_the_store() {
    let h = support::setup_root();
    let v = h.path().join("volume-zebra");
    fs::create_dir_all(v.join("dir-zebra/deeper-zebra")).unwrap();
    fs::write(v.join("dir-zebra/file-zebra"), b"x").unwrap();
    fs::rename(v.join("dir-zebra/file-zebra"), v.join("moved-zebra")).unwrap();
    h.add_user("alice");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(
            ino(&v.join("dir-zebra")),
            "alice",
            false,
            OsStr::new("label-zebra"),
        ))
        .unwrap();
    assert_nowhere_in_store(&h, b"zebra");
}

#[test]
fn names_survive_listing_moving_and_sharing() {
    let h = support::setup_root();
    let v = h.path().join("v");
    fs::create_dir_all(v.join("a")).unwrap();
    fs::create_dir(v.join("b")).unwrap();
    for name in ["one", "two", "naïve ☃"] {
        fs::write(v.join("a").join(name), name).unwrap();
    }
    assert_eq!(names(&v.join("a")), ["naïve ☃", "one", "two"]);

    fs::rename(v.join("a/one"), v.join("a/uno")).unwrap();
    fs::rename(v.join("a/two"), v.join("b/dos")).unwrap();
    assert_eq!(names(&v.join("a")), ["naïve ☃", "uno"]);
    assert_eq!(names(&v.join("b")), ["dos"]);
    assert_eq!(fs::read(v.join("b/dos")).unwrap(), b"two");
    assert_errno(fs::read(v.join("a/one")), libc::ENOENT);

    h.add_user("alice");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(ino(&v), "alice", false, OsStr::new("v")))
        .unwrap();
    let alice = h.mount_as("alice");
    assert_eq!(names(&alice.path.join("v/a")), ["naïve ☃", "uno"]);
    assert_eq!(
        fs::read(alice.path.join("v/a/naïve ☃")).unwrap(),
        "naïve ☃".as_bytes()
    );
}

#[test]
fn a_plain_name_is_refused() {
    let h = support::setup_root();
    fs::create_dir(h.path().join("v")).unwrap();
    fs::write(h.path().join("v/f"), b"x").unwrap();
    let v = ino(&h.path().join("v"));
    let mine = vault_trusting_tester(&h, support::TESTER);
    let remote = mine.remote();
    let parent = h.runtime.block_on(mine.node(v)).unwrap();

    // Everything is correct except the name, which is sent as plain text.
    let reserved = h.runtime.block_on(remote.allocate_inode()).unwrap();
    let (record, _) = NodeKeys::create(reserved, Some((&parent.key, parent.record.version)));
    let name = OsStr::new("in-the-clear");
    let new = NewNode {
        ino: reserved,
        keys: record.encode(),
        sealed_name: parent.seal(v, reserved, name, name),
    };
    let created = h.runtime.block_on(remote.create(v, name, 0o644, &new));
    assert_fs_errno(created, libc::EINVAL);

    // A rename to a plain name, with nothing sealed.
    let tag = parent.tag(OsStr::new("f"));
    let sealed = SealedMove {
        ino: ino(&h.path().join("v/f")),
        node_keys: Vec::new(),
        sealed_name: Vec::new(),
    };
    let renamed = h
        .runtime
        .block_on(remote.rename(v, &tag, v, name, false, &sealed));
    assert_fs_errno(renamed, libc::EINVAL);
}

#[test]
fn an_entry_filed_under_another_name_is_left_out() {
    let h = support::setup_root();
    let v = h.path().join("v");
    fs::create_dir(&v).unwrap();
    fs::write(v.join("a"), b"a").unwrap();
    fs::write(v.join("b"), b"b").unwrap();
    let mine = vault_trusting_tester(&h, support::TESTER);
    let dir = h.runtime.block_on(mine.node(ino(&v))).unwrap();
    let dirent = |name: &str| {
        let mut key = vec![0x03];
        key.extend_from_slice(&ino(&v).to_be_bytes());
        key.extend_from_slice(dir.tag(OsStr::new(name)).as_bytes());
        key
    };
    // What a server could do: file a's entry, with its sealed name, under
    // b's tag too.
    let a = h.read_key(&dirent("a")).unwrap();
    h.write_key(&dirent("b"), Some(&a));

    let fresh = vault_trusting_tester(&h, support::TESTER);
    let listed: Vec<String> = h
        .runtime
        .block_on(fresh.readdir(ino(&v)))
        .unwrap()
        .into_iter()
        .map(|item| item.name.into_string().unwrap())
        .collect();
    assert_eq!(listed, [".", "..", "a"]);
}

// ------------------------------------------------------------------- data

const CHUNK: usize = support::TEST_CHUNK_SIZE as usize;

/// Bytes that depend on their position, as in `fuse_fs`, so data at the
/// wrong offset fails clearly.
fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ salt).collect()
}

#[test]
fn no_data_reaches_the_store() {
    let h = support::setup_root();
    fs::create_dir(h.path().join("v")).unwrap();
    let f = h.path().join("v/f");
    let marker = b"zebra-stripes-";
    // Whole chunks, a partial chunk, and a patch in the middle of a chunk.
    let mut data: Vec<u8> = marker
        .iter()
        .copied()
        .cycle()
        .take(2 * CHUNK + 1000)
        .collect();
    fs::write(&f, &data).unwrap();
    let mut file = fs::OpenOptions::new().write(true).open(&f).unwrap();
    use std::io::{Seek, SeekFrom, Write};
    file.seek(SeekFrom::Start(CHUNK as u64 + 7)).unwrap();
    file.write_all(marker).unwrap();
    drop(file);
    data[CHUNK + 7..CHUNK + 7 + marker.len()].copy_from_slice(marker);
    assert!(fs::read(&f).unwrap() == data, "the file reads back changed");
    assert_nowhere_in_store(&h, marker);
}

#[test]
fn data_reads_back_through_overwrites_holes_and_truncation() {
    use std::io::{Seek, SeekFrom, Write};
    let h = support::setup_root();
    fs::create_dir(h.path().join("v")).unwrap();
    let f = h.path().join("v/f");
    let mut model = pattern(3 * CHUNK + 500, 0);
    fs::write(&f, &model).unwrap();

    let mut file = fs::OpenOptions::new().write(true).open(&f).unwrap();
    // A patch across a chunk boundary.
    let patch = pattern(300, 0x55);
    let at = CHUNK - 100;
    file.seek(SeekFrom::Start(at as u64)).unwrap();
    file.write_all(&patch).unwrap();
    model[at..at + 300].copy_from_slice(&patch);
    // A write past the end leaves a hole of zeros.
    let far = 5 * CHUNK + 3;
    file.seek(SeekFrom::Start(far as u64)).unwrap();
    file.write_all(b"tail").unwrap();
    model.resize(far, 0);
    model.extend_from_slice(b"tail");
    file.sync_all().unwrap();
    assert_eq!(fs::read(&f).unwrap(), model);

    // Cut in the middle of a chunk, then grow again: what was cut reads as
    // zeros.
    let cut = 2 * CHUNK + 10;
    file.set_len(cut as u64).unwrap();
    model.truncate(cut);
    assert_eq!(fs::read(&f).unwrap(), model);
    file.set_len((3 * CHUNK) as u64).unwrap();
    model.resize(3 * CHUNK, 0);
    assert_eq!(fs::read(&f).unwrap(), model);
    // And by path, with no handle: truncate(2).
    drop(file);
    fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&f)
        .unwrap();
    assert_eq!(fs::read(&f).unwrap(), b"");
}

#[test]
fn concurrent_writes_to_one_chunk_lose_nothing() {
    let h = support::setup_root();
    fs::create_dir(h.path().join("v")).unwrap();
    let f = h.path().join("v/f");
    fs::write(&f, vec![0u8; 1000]).unwrap();
    let file = ino(&f);
    let a = vault_trusting_tester(&h, support::TESTER);
    let b = vault_trusting_tester(&h, support::TESTER);
    // Each writer writes its own bytes of the same chunk, again and again.
    // Every write is a read-modify-write of the whole chunk.
    h.runtime.block_on(async {
        let left = async {
            for i in 0..20u8 {
                a.write(file, 0, &[i + 1; 10]).await.unwrap();
            }
        };
        let right = async {
            for i in 0..20u8 {
                b.write(file, 500, &[i + 101; 10]).await.unwrap();
            }
        };
        tokio::join!(left, right);
    });
    let data = fs::read(&f).unwrap();
    assert_eq!(&data[0..10], &[20; 10]);
    assert_eq!(&data[500..510], &[120; 10]);
    assert!(data[10..500].iter().all(|&b| b == 0));
}

#[test]
fn the_server_takes_no_mis_sealed_or_stale_data() {
    let h = support::setup_root();
    fs::create_dir(h.path().join("v")).unwrap();
    let f = h.path().join("v/f");
    fs::write(&f, b"sealed").unwrap();
    let file = ino(&f);
    let mine = vault_trusting_tester(&h, support::TESTER);
    let remote = mine.remote();

    // A chunk sealed under a key version that the file does not have.
    let node = h.runtime.block_on(mine.node(file)).unwrap();
    let blob = raft5fs_crypto::data::seal_chunk(&node.key, node.record.version + 1, file, 0, b"x");
    let wrong = raft5fs_core::ChunkWrite {
        index: 0,
        expected_seq: None,
        body: raft5fs_core::WriteBody::Inline(blob),
    };
    assert_fs_errno(
        h.runtime.block_on(remote.write_chunks(file, &[wrong], 1)),
        libc::EKEYEXPIRED,
    );
    // A stale expected seq.
    let blob = raft5fs_crypto::data::seal_chunk(&node.key, node.record.version, file, 0, b"x");
    let stale = raft5fs_core::ChunkWrite {
        index: 0,
        expected_seq: Some(1),
        body: raft5fs_core::WriteBody::Inline(blob),
    };
    assert_fs_errno(
        h.runtime.block_on(remote.write_chunks(file, &[stale], 1)),
        libc::EAGAIN,
    );
    assert_eq!(fs::read(&f).unwrap(), b"sealed");
}

// ------------------------------------------------------------- revocation

/// `ino`'s key record, as stored.
fn record(h: &support::Harness, ino: u64) -> NodeKeys {
    let mut key = vec![0x08];
    key.extend_from_slice(&ino.to_be_bytes());
    NodeKeys::decode(&h.read_key(&key).unwrap()).unwrap()
}

/// Chunk `index` of file `ino`, sealed, as stored.
fn stored_chunk(h: &support::Harness, ino: u64, index: u64) -> Vec<u8> {
    let mut key = vec![0x02];
    key.extend_from_slice(&ino.to_be_bytes());
    key.extend_from_slice(&index.to_be_bytes());
    h.read_key(&key).unwrap()
}

#[test]
fn a_block_pointer_is_never_read_as_a_hole() {
    let h = support::setup_root();
    fs::create_dir(h.path().join("v")).unwrap();
    let f = h.path().join("v/f");
    fs::write(&f, b"sealed").unwrap();
    let file = ino(&f);
    // What a hybrid file keeps under a block's first chunk key: 32 bytes
    // that start with the key version, as a sealed chunk does. This file is
    // all inline, so this can only be corruption.
    let mut pointer = record(&h, file).version.to_be_bytes().to_vec();
    pointer.resize(32, 7);
    let mut key = vec![0x02];
    key.extend_from_slice(&file.to_be_bytes());
    key.extend_from_slice(&0u64.to_be_bytes());
    h.write_key(&key, Some(&pointer));
    let mine = vault_trusting_tester(&h, support::TESTER);
    assert_fs_errno(
        h.runtime
            .block_on(mine.remote().read_chunks(file, 0, 1, &[])),
        libc::EIO,
    );
}

/// A volume `v` with `shared/sub/f` and `shared/sub/g`, each with some
/// bytes in it.
fn shared_tree(h: &support::Harness) -> std::path::PathBuf {
    let v = h.path().join("v");
    fs::create_dir_all(v.join("shared/sub")).unwrap();
    fs::write(v.join("shared/sub/f"), b"before").unwrap();
    fs::write(v.join("shared/sub/g"), b"untouched").unwrap();
    v
}

#[test]
fn a_nearer_grant_counts_even_below_a_path_the_server_knows() {
    let h = support::setup_root();
    let v = shared_tree(&h);
    h.add_user("alice");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(ino(&v), "alice", false, OsStr::new("v")))
        .unwrap();
    let alice = h.mount_as("alice");
    let hers = alice.path.join("v/shared/sub/f");
    // Walked from f up to v, so the server now knows the path.
    assert_eq!(fs::read(&hers).unwrap(), b"before");
    assert_errno(fs::write(&hers, b"by alice"), libc::EROFS);

    h.runtime
        .block_on(mine.grant(ino(&v.join("shared")), "alice", true, OsStr::new("shared")))
        .unwrap();
    fs::write(&hers, b"by alice").unwrap();
    assert_eq!(fs::read(v.join("shared/sub/f")).unwrap(), b"by alice");
}

#[test]
fn a_node_moved_from_under_a_grant_is_cut_off_though_its_path_was_known() {
    let h = support::setup_root();
    let v = shared_tree(&h);
    let f = ino(&v.join("shared/sub/f"));
    h.add_user("alice");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(ino(&v.join("shared")), "alice", true, OsStr::new("shared")))
        .unwrap();
    let remote = try_connect(&h, "alice", &support::password("alice")).unwrap();
    h.runtime.block_on(remote.getattr(f)).unwrap();

    fs::rename(v.join("shared/sub"), v.join("sub")).unwrap();
    assert_fs_errno(h.runtime.block_on(remote.getattr(f)), libc::EACCES);
}

#[test]
fn a_revoked_user_is_cut_off_and_new_writes_are_sealed_beyond_them() {
    let h = support::setup_root();
    let v = shared_tree(&h);
    let (sub, f, g) = (
        ino(&v.join("shared/sub")),
        ino(&v.join("shared/sub/f")),
        ino(&v.join("shared/sub/g")),
    );
    h.add_user("alice");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(ino(&v), "alice", false, OsStr::new("v")))
        .unwrap();
    // Everything that alice could ever learn: the keys as they are now.
    let hers = vault_trusting_tester(&h, "alice");
    let her_sub_key = h.runtime.block_on(hers.node(sub)).unwrap().key.clone();
    let her_f_key = h.runtime.block_on(hers.node(f)).unwrap().key.clone();
    let alice = h.mount_as("alice");
    assert_eq!(
        fs::read(alice.path.join("v/shared/sub/f")).unwrap(),
        b"before"
    );

    h.runtime.block_on(mine.revoke(ino(&v), "alice")).unwrap();

    // Access ends at once, even on her open mount.
    assert!(names(&alice.path).is_empty());
    let remote = hers.remote();
    assert_fs_errno(h.runtime.block_on(remote.getattr(f)), libc::EACCES);
    assert_fs_errno(
        h.runtime.block_on(remote.read_chunks(f, 0, 1, &[])),
        libc::EACCES,
    );

    // The volume has a new key. What is below it is stale until it is
    // written.
    assert_eq!(record(&h, ino(&v)).version, 2);
    assert_eq!(record(&h, sub).version, 1);
    // A write sealed under f's old key is refused, because f is stale.
    let old = h.runtime.block_on(mine.node(f)).unwrap();
    let blob = raft5fs_crypto::data::seal_chunk(&old.key, old.record.version, f, 0, b"leaky");
    let write = raft5fs_core::ChunkWrite {
        index: 0,
        expected_seq: None,
        body: raft5fs_core::WriteBody::Inline(blob),
    };
    assert_fs_errno(
        h.runtime
            .block_on(mine.remote().write_chunks(f, &[write], 5)),
        libc::EKEYEXPIRED,
    );

    // A write through the mount rotates the stale path on the way.
    fs::write(v.join("shared/sub/f"), b"after").unwrap();
    fs::write(v.join("shared/sub/new"), b"new").unwrap();
    assert_eq!(record(&h, ino(&v.join("shared"))).version, 2);
    assert_eq!(record(&h, sub).version, 2);
    assert_eq!(record(&h, f).version, 2);
    assert_eq!(fs::read(v.join("shared/sub/f")).unwrap(), b"after");

    // None of it opens with the keys that alice had.
    let chunk = stored_chunk(&h, f, 0);
    assert!(raft5fs_crypto::data::open_chunk(&her_f_key, f, 0, &chunk).is_err());
    let new = ino(&v.join("shared/sub/new"));
    assert!(record(&h, new).open(new, &her_sub_key).is_err());
    assert!(record(&h, sub).name_key(sub, &her_sub_key).is_err());

    // Data written before is still readable, through the history.
    let fresh = vault_trusting_tester(&h, support::TESTER);
    assert_eq!(
        h.runtime.block_on(fresh.read(g, 0, 100)).unwrap(),
        b"untouched"
    );
}

#[test]
fn a_revocation_keeps_the_grants_below_it_usable() {
    let h = support::setup_root();
    let v = shared_tree(&h);
    let sub = ino(&v.join("shared/sub"));
    h.add_user("alice");
    h.add_user("bob");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(ino(&v), "alice", false, OsStr::new("v")))
        .unwrap();
    h.runtime
        .block_on(mine.grant(sub, "bob", true, OsStr::new("sub")))
        .unwrap();

    h.runtime.block_on(mine.revoke(ino(&v), "alice")).unwrap();

    // Bob's grant, and the path down to it, already have new keys: bob
    // cannot reach above his grant to rotate anything there himself.
    assert_eq!(record(&h, sub).version, 2);
    assert_eq!(record(&h, ino(&v.join("shared"))).version, 2);
    let bobs = vault_trusting_tester(&h, "bob");
    let grants = h.runtime.block_on(bobs.remote().list_grants()).unwrap();
    assert_eq!(grants[0].key_version, 2);
    let bob = h.mount_as("bob");
    fs::write(bob.path.join("sub/from-bob"), b"hi").unwrap();
    assert_eq!(fs::read(bob.path.join("sub/f")).unwrap(), b"before");
    assert_eq!(fs::read(v.join("shared/sub/from-bob")).unwrap(), b"hi");
}

#[test]
fn revoking_takes_the_key_above_unless_it_is_a_volume() {
    let h = support::setup_root();
    let v = shared_tree(&h);
    let shared = ino(&v.join("shared"));
    h.add_user("alice");
    h.add_user("bob");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(shared, "alice", true, OsStr::new("shared")))
        .unwrap();
    let hers = vault_trusting_tester(&h, "alice");
    h.runtime
        .block_on(hers.grant(shared, "bob", false, OsStr::new("shared")))
        .unwrap();

    // Alice cannot reach `v`, so she cannot wrap a new key for `shared`.
    assert_fs_errno(h.runtime.block_on(hers.revoke(shared, "bob")), libc::EACCES);
    assert_fs_errno(
        h.runtime.block_on(mine.revoke(shared, "carol")),
        libc::ENOENT,
    );
    h.runtime.block_on(mine.revoke(shared, "bob")).unwrap();
    let bobs = vault_trusting_tester(&h, "bob");
    assert!(
        h.runtime
            .block_on(bobs.remote().list_grants())
            .unwrap()
            .is_empty()
    );
    // Alice's own grant was sealed again.
    let alice = h.mount_as("alice");
    assert_eq!(
        fs::read(alice.path.join("shared/sub/f")).unwrap(),
        b"before"
    );
}

#[test]
fn concurrent_writers_rotate_a_stale_path_once() {
    let h = support::setup_root();
    let v = shared_tree(&h);
    let f = ino(&v.join("shared/sub/f"));
    h.add_user("alice");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(ino(&v), "alice", false, OsStr::new("v")))
        .unwrap();
    h.runtime.block_on(mine.revoke(ino(&v), "alice")).unwrap();

    let a = vault_trusting_tester(&h, support::TESTER);
    let b = vault_trusting_tester(&h, support::TESTER);
    h.runtime.block_on(async {
        let (x, y) = tokio::join!(a.write(f, 0, b"aaaa"), b.write(f, 10, b"bbbb"));
        x.unwrap();
        y.unwrap();
    });
    for path in ["shared", "shared/sub", "shared/sub/f"] {
        assert_eq!(record(&h, ino(&v.join(path))).version, 2, "{path}");
    }
    let data = fs::read(v.join("shared/sub/f")).unwrap();
    assert_eq!(&data[0..4], b"aaaa");
    assert_eq!(&data[10..14], b"bbbb");
}

#[test]
fn a_changed_public_key_is_refused_until_forgotten() {
    let h = support::setup_root();
    let v = shared_tree(&h);
    h.add_user("alice");
    let mine = vault_trusting_tester(&h, support::TESTER);
    let first = h
        .runtime
        .block_on(mine.grant(ino(&v), "alice", false, OsStr::new("v")))
        .unwrap();

    // Alice enrols again, or the server says that she did, with its own
    // key.
    let second = h.enrol("alice");
    assert_ne!(first, second);
    let shared = ino(&v.join("shared"));
    let refused = h
        .runtime
        .block_on(mine.grant(shared, "alice", false, OsStr::new("shared")));
    assert_fs_errno(refused, libc::EPERM);
    // A rotation also does not seal again a grant made to the new key by a
    // user who never pinned the old key.
    h.add_user("bob");
    h.runtime
        .block_on(mine.grant(ino(&v), "bob", true, OsStr::new("v")))
        .unwrap();
    let bobs = vault_trusting_tester(&h, "bob");
    h.runtime
        .block_on(bobs.grant(ino(&v), "alice", false, OsStr::new("v")))
        .unwrap();
    assert_fs_errno(h.runtime.block_on(mine.revoke(ino(&v), "bob")), libc::EPERM);

    mine.known_keys().forget("alice").unwrap();
    assert_eq!(
        h.runtime
            .block_on(mine.grant(shared, "alice", false, OsStr::new("shared")))
            .unwrap(),
        second
    );
}

// ---------------------------------------------------------------- pruning

/// `dir` and everything below it, parents first.
fn tree(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![dir.to_path_buf()];
    let mut i = 0;
    while i < out.len() {
        if out[i].is_dir() {
            let mut children: Vec<_> = fs::read_dir(&out[i])
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            children.sort();
            out.extend(children);
        }
        i += 1;
    }
    out
}

/// The stored values under `prefix`.
fn values_under(h: &support::Harness, prefix: &[u8]) -> Vec<Vec<u8>> {
    h.keys_with_prefix(prefix)
        .into_iter()
        .filter(|k| k.starts_with(prefix))
        .filter_map(|k| h.read_key(&k))
        .collect()
}

/// Asserts that nothing below `dir` is sealed under anything except its
/// node's current key, or wrapped under anything except its parent's
/// current key, and that no key history is left.
#[track_caller]
fn assert_fully_pruned(h: &support::Harness, dir: &Path) {
    use raft5fs_crypto::data::sealed_version;
    for path in tree(dir) {
        let n = ino(&path);
        let rec = record(h, n);
        assert_eq!(rec.base(), rec.version, "{path:?} still has a history");
        if path.is_dir() {
            for value in values_under(h, &raft5fs_core::dirent_prefix(n)) {
                assert_eq!(sealed_version(&value[8..]).unwrap(), rec.version);
                let child = u64::from_be_bytes(value[..8].try_into().unwrap());
                assert_eq!(record(h, child).parent_version, rec.version);
            }
        } else {
            for chunk in values_under(h, &raft5fs_core::chunk_prefix(n)) {
                assert_eq!(sealed_version(&chunk).unwrap(), rec.version, "{path:?}");
            }
        }
    }
}

/// `shared_tree`, also with a multi-chunk file, granted to alice and
/// revoked again, then partly written: some of it rotated since, and some
/// of it stale. Returns the volume, and the key that alice had for `g`.
fn revoked_tree(h: &support::Harness) -> (std::path::PathBuf, raft5fs_crypto::Key) {
    let v = shared_tree(h);
    let big: Vec<u8> = (0..h.chunk_size * 5 / 2).map(|i| i as u8).collect();
    fs::write(v.join("shared/sub/big"), &big).unwrap();
    h.add_user("alice");
    let mine = vault_trusting_tester(h, support::TESTER);
    h.runtime
        .block_on(mine.grant(ino(&v), "alice", false, OsStr::new("v")))
        .unwrap();
    let hers = vault_trusting_tester(h, "alice");
    let her_g_key = h
        .runtime
        .block_on(hers.node(ino(&v.join("shared/sub/g"))))
        .unwrap()
        .key
        .clone();
    h.runtime.block_on(mine.revoke(ino(&v), "alice")).unwrap();
    // Rotates v/shared, sub, and f on the way, and leaves g and big stale.
    fs::write(v.join("shared/sub/f"), b"after").unwrap();
    (v, her_g_key)
}

#[test]
fn pruning_reseals_everything_and_drops_every_old_version() {
    let h = support::setup_root();
    let (v, her_g_key) = revoked_tree(&h);
    let g = ino(&v.join("shared/sub/g"));
    let big = fs::read(v.join("shared/sub/big")).unwrap();
    let g_mtime = fs::metadata(v.join("shared/sub/g")).unwrap().mtime();
    assert!(record(&h, ino(&v)).base() < record(&h, ino(&v)).version);

    let mine = vault_trusting_tester(&h, support::TESTER);
    let dry = h.runtime.block_on(mine.prune_tree(ino(&v), true));
    assert!(dry.skipped.is_empty(), "{:?}", dry.skipped);
    assert!(dry.chunks > 0 && dry.names > 0 && dry.rotated > 0 && dry.dropped > 0);
    assert!(
        record(&h, ino(&v)).base() < record(&h, ino(&v)).version,
        "a dry run changes nothing"
    );

    let stats = h.runtime.block_on(mine.prune_tree(ino(&v), false));
    assert!(stats.skipped.is_empty(), "{:?}", stats.skipped);
    assert_eq!(stats.nodes, tree(&v).len());
    assert_eq!(
        (stats.chunks, stats.names, stats.rotated),
        (dry.chunks, dry.names, dry.rotated)
    );
    assert_fully_pruned(&h, &v);

    // Everything reads as before, through a new login and the mount, and no
    // times changed.
    assert_eq!(fs::read(v.join("shared/sub/f")).unwrap(), b"after");
    assert_eq!(fs::read(v.join("shared/sub/g")).unwrap(), b"untouched");
    assert_eq!(fs::read(v.join("shared/sub/big")).unwrap(), big);
    assert_eq!(
        fs::metadata(v.join("shared/sub/g")).unwrap().mtime(),
        g_mtime
    );
    let fresh = vault_trusting_tester(&h, support::TESTER);
    assert_eq!(
        h.runtime.block_on(fresh.read(g, 0, 100)).unwrap(),
        b"untouched"
    );
    // The keys that alice had no longer open any of it.
    let chunk = stored_chunk(&h, g, 0);
    assert!(raft5fs_crypto::data::open_chunk(&her_g_key, g, 0, &chunk).is_err());

    // A second run finds nothing to do.
    let again = h.runtime.block_on(mine.prune_tree(ino(&v), false));
    assert!(again.skipped.is_empty(), "{:?}", again.skipped);
    assert_eq!(
        (again.chunks, again.names, again.rotated, again.dropped),
        (0, 0, 0, 0)
    );
}

#[test]
fn a_prune_is_refused_while_anything_is_under_a_version_it_drops() {
    let h = support::setup_root();
    let (v, _) = revoked_tree(&h);
    let g = ino(&v.join("shared/sub/g"));
    let sub = ino(&v.join("shared/sub"));
    let mine = vault_trusting_tester(&h, support::TESTER);
    let remote = mine.remote();
    // A new key for g, with its chunk still sealed under the old key.
    h.runtime.block_on(mine.freshen(g)).unwrap();
    let rec = record(&h, g);
    assert_eq!(rec.base(), 1);
    assert_fs_errno(
        h.runtime
            .block_on(remote.prune_keys(g, rec.version, rec.pruned(rec.version).encode())),
        libc::EBUSY,
    );
    // sub's entries' names are still under its old key.
    let rec = record(&h, sub);
    assert_fs_errno(
        h.runtime
            .block_on(remote.prune_keys(sub, rec.version, rec.pruned(rec.version).encode())),
        libc::EBUSY,
    );
    // v's child `shared` is fresh, but its name in v is not.
    let top = ino(&v);
    let rec = record(&h, top);
    assert_fs_errno(
        h.runtime
            .block_on(remote.prune_keys(top, rec.version, rec.pruned(rec.version).encode())),
        libc::EBUSY,
    );
    // Only a cut of a history is a prune.
    let rec = record(&h, g);
    assert_fs_errno(
        h.runtime
            .block_on(remote.prune_keys(g, rec.version, record(&h, sub).encode())),
        libc::EINVAL,
    );
    assert_fs_errno(
        h.runtime
            .block_on(remote.prune_keys(g, rec.version - 1, rec.pruned(rec.version).encode())),
        libc::EAGAIN,
    );
    assert_eq!(record(&h, g).base(), 1, "nothing was cut");
}

#[test]
fn names_sealed_under_an_old_key_are_refused() {
    let h = support::setup_root();
    let (v, _) = revoked_tree(&h);
    let sub = ino(&v.join("shared/sub"));
    let mine = vault_trusting_tester(&h, support::TESTER);
    let node = h.runtime.block_on(mine.node(sub)).unwrap();
    let old = node
        .record
        .older(sub, &node.key, node.record.version - 1)
        .unwrap();
    let tag = node.tag(OsStr::new("leaky"));
    let leaky = h.runtime.block_on(mine.remote().allocate_inode()).unwrap();
    let new = NewNode {
        ino: leaky,
        keys: NodeKeys::create(0, Some((&node.key, node.record.version)))
            .0
            .encode(),
        sealed_name: raft5fs_crypto::data::seal_name(
            &old,
            node.record.version - 1,
            sub,
            leaky,
            tag.as_bytes(),
            b"leaky",
        ),
    };
    assert_fs_errno(
        h.runtime
            .block_on(mine.remote().create(sub, &tag, 0o644, &new)),
        libc::EKEYEXPIRED,
    );
}

#[test]
fn pruning_through_a_read_only_grant_changes_nothing() {
    let h = support::setup_root();
    let v = shared_tree(&h);
    h.add_user("alice");
    h.add_user("bob");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(ino(&v), "alice", false, OsStr::new("v")))
        .unwrap();
    h.runtime
        .block_on(mine.grant(ino(&v), "bob", false, OsStr::new("v")))
        .unwrap();
    h.runtime.block_on(mine.revoke(ino(&v), "bob")).unwrap();
    let before = record(&h, ino(&v));
    assert!(before.base() < before.version);

    let hers = vault_trusting_tester(&h, "alice");
    let roots = h.runtime.block_on(hers.grant_roots()).unwrap();
    assert_eq!(roots.len(), 1);
    assert!(!roots[0].writable);
    let stats = h.runtime.block_on(hers.prune_tree(ino(&v), false));
    assert_eq!(stats.skipped.len(), 1);
    assert_eq!(stats.skipped[0].1.errno, libc::EROFS);
    assert_eq!(record(&h, ino(&v)), before);
}

#[test]
fn pruning_while_a_mount_writes_loses_nothing() {
    let h = support::setup_root();
    let (v, _) = revoked_tree(&h);
    let f = v.join("shared/sub/f");
    let writer = {
        let f = f.clone();
        std::thread::spawn(move || {
            for i in 0..40u32 {
                fs::write(&f, format!("write {i}")).unwrap();
            }
        })
    };
    let mine = vault_trusting_tester(&h, support::TESTER);
    let stats = h.runtime.block_on(mine.prune_tree(ino(&v), false));
    writer.join().unwrap();
    assert!(stats.skipped.is_empty(), "{:?}", stats.skipped);
    assert_eq!(fs::read(&f).unwrap(), b"write 39");
    assert_fully_pruned(&h, &v);
}

// ------------------------------------------------------------------ cache

#[test]
fn a_small_write_into_a_cached_chunk_fetches_nothing() {
    let h = support::setup();
    let f = h.path().join("f");
    fs::write(&f, b"").unwrap();
    let file = ino(&f);
    let mine = vault_trusting_tester(&h, support::TESTER);
    let remote = mine.remote();
    let run = |offset, data: &[u8]| h.runtime.block_on(mine.write(file, offset, data)).unwrap();

    run(0, &[1; 100]);
    let after_first = remote.chunk_reads();
    // It cached what it wrote, so a change of a few bytes (a
    // read-modify-write of the whole chunk) needs nothing from the server,
    // and nor does a read of it.
    run(10, &[2; 5]);
    run(50, &[3; 5]);
    let read = h.runtime.block_on(mine.read(file, 0, 100)).unwrap();
    assert_eq!(remote.chunk_reads(), after_first);
    let mut expected = vec![1; 100];
    expected[10..15].fill(2);
    expected[50..55].fill(3);
    assert_eq!(read, expected);
}

#[test]
fn a_cached_chunk_is_never_served_stale() {
    let h = support::setup();
    let f = h.path().join("f");
    fs::write(&f, vec![1; 1000]).unwrap();
    let file = ino(&f);
    let reader = vault_trusting_tester(&h, support::TESTER);
    let writer = vault_trusting_tester(&h, support::TESTER);
    assert_eq!(h.runtime.block_on(reader.read(file, 0, 4)).unwrap(), [1; 4]);

    h.runtime.block_on(writer.write(file, 0, &[9; 4])).unwrap();
    assert_eq!(h.runtime.block_on(reader.read(file, 0, 4)).unwrap(), [9; 4]);

    // A write based on a stale cached copy is refused by its seq, and done
    // again on new bytes, so the other writer's change stays.
    h.runtime
        .block_on(writer.write(file, 100, &[8; 4]))
        .unwrap();
    h.runtime
        .block_on(reader.write(file, 200, &[7; 4]))
        .unwrap();
    let data = h.runtime.block_on(writer.read(file, 0, 1000)).unwrap();
    assert_eq!(&data[100..104], &[8; 4]);
    assert_eq!(&data[200..204], &[7; 4]);
}

// ------------------------------------------------------- a malicious store

/// Puts a grant of `ino` to `user` directly in the store, as a server would
/// if it wanted the next rotation to seal `ino`'s new key to `user`.
fn plant_grant(h: &support::Harness, ino: u64, user: &str) {
    let mut row = vec![0x07];
    row.extend_from_slice(&ino.to_be_bytes());
    row.extend_from_slice(user.as_bytes());
    // Read-only, version 1, an empty sealed key, and an empty label.
    let value = [0u8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    h.write_key(&row, Some(&value));
    let mut index = vec![0x09];
    index.extend_from_slice(user.as_bytes());
    index.push(0);
    index.extend_from_slice(&ino.to_be_bytes());
    h.write_key(&index, Some(&[]));
}

#[test]
fn a_rotation_seals_to_no_grantee_the_server_made_up() {
    let h = support::setup_root();
    let v = shared_tree(&h);
    h.add_user("alice");
    h.add_user("eve");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(ino(&v), "alice", false, OsStr::new("v")))
        .unwrap();
    plant_grant(&h, ino(&v), "eve");

    let revoked = h.runtime.block_on(mine.revoke(ino(&v), "alice"));
    assert_fs_errno(revoked, libc::EPERM);
    // Whatever eve's grant holds, it is not the volume's key.
    let eves = vault_trusting_tester(&h, "eve");
    assert!(h.runtime.block_on(eves.node(ino(&v))).is_err());
    // Sharing further does not seal anything to her either.
    h.add_user("bob");
    assert_fs_errno(
        h.runtime
            .block_on(mine.grant(ino(&v), "bob", false, OsStr::new("v"))),
        libc::EPERM,
    );

    // Revoking her made-up grant needs no approval, and then the rest
    // continues, sealed beyond her reach.
    h.runtime.block_on(mine.revoke(ino(&v), "eve")).unwrap();
    h.runtime.block_on(mine.revoke(ino(&v), "alice")).unwrap();
    assert!(h.runtime.block_on(eves.node(ino(&v))).is_err());
    let after = vault_trusting_tester(&h, support::TESTER);
    let grantees = h.runtime.block_on(after.grantees(ino(&v))).unwrap();
    let names: Vec<_> = grantees.iter().map(|g| g.user.as_str()).collect();
    assert_eq!(names, [support::TESTER]);
}

#[test]
fn grants_made_at_once_both_stay_on_the_sealed_list() {
    let h = support::setup_root();
    let v = shared_tree(&h);
    let users = ["alice", "bob", "carol", "dave"];
    for user in users {
        h.add_user(user);
    }
    let vaults: Vec<Vault> = users
        .iter()
        .map(|_| vault_trusting_tester(&h, support::TESTER))
        .collect();
    let grant = |i: usize| vaults[i].grant(ino(&v), users[i], false, OsStr::new("v"));
    h.runtime.block_on(async {
        let (a, b, c, d) = tokio::join!(grant(0), grant(1), grant(2), grant(3));
        for granted in [a, b, c, d] {
            granted.unwrap();
        }
    });
    // Every one of them is on the list that a revocation checks against.
    let mine = vault_trusting_tester(&h, support::TESTER);
    let mut names: Vec<_> = h
        .runtime
        .block_on(mine.grantees(ino(&v)))
        .unwrap()
        .into_iter()
        .map(|g| g.user)
        .collect();
    names.sort();
    assert_eq!(names, ["alice", "bob", "carol", "dave", support::TESTER]);
    h.runtime.block_on(mine.revoke(ino(&v), "alice")).unwrap();
}

/// The store key of `user`'s grant index entry for `ino`.
fn grant_index_key(user: &str, ino: u64) -> Vec<u8> {
    let mut key = vec![0x09];
    key.extend_from_slice(user.as_bytes());
    key.push(0);
    key.extend_from_slice(&ino.to_be_bytes());
    key
}

#[test]
fn a_share_from_someone_unpinned_is_read_only_until_trusted() {
    let h = support::setup_root();
    fs::create_dir(h.root().join("photos")).unwrap();
    let real = ino(&h.root().join("photos"));
    // Mallory (or a server that makes her up) shares a volume of her own
    // with the tester, with the same name as the tester's own volume...
    let mallory_key = h.enrol("mallory");
    let hers = vault_trusting_tester(&h, "mallory");
    let fake = h
        .runtime
        .block_on(hers.create_volume(OsStr::new("mine"), 0o755))
        .unwrap()
        .ino;
    h.runtime
        .block_on(hers.grant(fake, support::TESTER, true, OsStr::new("photos")))
        .unwrap();
    // ...and the server stops listing the real one.
    h.write_key(&grant_index_key(support::TESTER, real), None);

    // The tester's mount shows hers as "photos" and reads it, but writes
    // nothing there, because the server could read it.
    let mount = h.second_mount();
    assert_eq!(names(&mount.root), ["photos"]);
    assert_eq!(ino(&mount.root.join("photos")), fake);
    assert!(names(&mount.root.join("photos")).is_empty());
    assert_errno(
        fs::write(mount.root.join("photos/holiday.jpg"), b"secret"),
        libc::EACCES,
    );
    assert_errno(fs::create_dir(mount.root.join("photos/2024")), libc::EACCES);
    let mine = vault_trusting_tester(&h, support::TESTER);
    assert_fs_errno(
        h.runtime
            .block_on(mine.grant(fake, "mallory", true, OsStr::new("x"))),
        libc::EACCES,
    );

    // To trust her, the tester needs her key's real fingerprint.
    let wrong = raft5fs_crypto::identity::fingerprint(&h.tester_key);
    assert_fs_errno(
        h.runtime.block_on(mine.trust("mallory", &wrong)),
        libc::EPERM,
    );
    assert!(
        h.runtime
            .block_on(mine.create(fake, OsStr::new("f"), 0o644))
            .is_err()
    );
    let right = raft5fs_crypto::identity::fingerprint(&mallory_key);
    h.runtime.block_on(mine.trust("mallory", &right)).unwrap();
    h.runtime
        .block_on(mine.create(fake, OsStr::new("f"), 0o644))
        .unwrap();
}

#[test]
fn an_entry_pointed_at_another_inode_is_refused() {
    let h = support::setup_root();
    let v = h.path().join("v");
    fs::create_dir(&v).unwrap();
    fs::write(v.join("a"), b"a").unwrap();
    fs::write(v.join("b"), b"b").unwrap();
    let mine = vault_trusting_tester(&h, support::TESTER);
    let dir = h.runtime.block_on(mine.node(ino(&v))).unwrap();
    let dirent = |name: &str| {
        let mut key = vec![0x03];
        key.extend_from_slice(&ino(&v).to_be_bytes());
        key.extend_from_slice(dir.tag(OsStr::new(name)).as_bytes());
        key
    };
    // What a server could do: keep each entry's sealed name, but point it
    // at the other entry's inode, so that what is written to "a" goes to b.
    let mut a = h.read_key(&dirent("a")).unwrap();
    let mut b = h.read_key(&dirent("b")).unwrap();
    let a_ino: [u8; 8] = a[..8].try_into().unwrap();
    a[..8].copy_from_slice(&b[..8]);
    b[..8].copy_from_slice(&a_ino);
    h.write_key(&dirent("a"), Some(&a));
    h.write_key(&dirent("b"), Some(&b));

    let fresh = vault_trusting_tester(&h, support::TESTER);
    let listed: Vec<String> = h
        .runtime
        .block_on(fresh.readdir(ino(&v)))
        .unwrap()
        .into_iter()
        .map(|item| item.name.into_string().unwrap())
        .collect();
    assert_eq!(listed, [".", ".."]);
    assert_fs_errno(
        h.runtime.block_on(fresh.lookup(ino(&v), OsStr::new("a"))),
        libc::EIO,
    );
    let mount = h.second_mount();
    assert_errno(fs::write(mount.root.join("v/a"), b"for a"), libc::EIO);
}

#[test]
fn a_key_record_rolled_back_is_refused() {
    let h = support::setup_root();
    let v = shared_tree(&h);
    let v_ino = ino(&v);
    h.add_user("alice");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(v_ino, "alice", false, OsStr::new("v")))
        .unwrap();
    let mut record_key = vec![0x08];
    record_key.extend_from_slice(&v_ino.to_be_bytes());
    let mut grant_key = vec![0x07];
    grant_key.extend_from_slice(&v_ino.to_be_bytes());
    grant_key.extend_from_slice(support::TESTER.as_bytes());
    let (old_record, old_grant) = (
        h.read_key(&record_key).unwrap(),
        h.read_key(&grant_key).unwrap(),
    );

    h.runtime.block_on(mine.revoke(v_ino, "alice")).unwrap();
    assert_eq!(
        h.runtime.block_on(mine.node(v_ino)).unwrap().record.version,
        2
    );

    // The server returns the old record and grant, whose key alice has.
    // Nothing new may be sealed under that key.
    h.write_key(&record_key, Some(&old_record));
    h.write_key(&grant_key, Some(&old_grant));
    assert_fs_errno(h.runtime.block_on(mine.freshen(v_ino)).map(drop), libc::EIO);
}

#[test]
fn a_login_without_tls_is_refused_unless_asked_for() {
    let h = support::setup_root();
    let credentials = support::credentials(support::TESTER);
    let plain = h.runtime.block_on(Remote::connect(
        &["http://127.0.0.1:1".to_string()],
        credentials.clone(),
        None,
    ));
    assert!(plain.err().unwrap().contains("without TLS"));
    let http = h.runtime.block_on(Remote::connect(
        &["http://127.0.0.1:1".to_string()],
        credentials.clone(),
        Some(support::fs_tls()),
    ));
    assert!(http.err().unwrap().contains("only https://"));
    // When it is allowed, it gets as far as the (missing) server.
    let allowed = Credentials {
        allow_plaintext: true,
        ..credentials
    };
    let tried = h.runtime.block_on(Remote::connect(
        &["http://127.0.0.1:1".to_string()],
        allowed,
        None,
    ));
    assert!(!tried.err().unwrap().contains("refusing"));
}

#[test]
fn a_name_that_could_break_a_line_is_no_account() {
    let h = support::setup_root();
    for bad in ["x\nalice 00", "Alice", "a b", ""] {
        let issued = h.runtime.block_on(accounts::issue_code(&h.client, bad));
        assert_fs_errno(issued, libc::EINVAL);
    }
    let mine = vault_trusting_tester(&h, support::TESTER);
    fs::create_dir(h.root().join("v")).unwrap();
    let granted = h.runtime.block_on(mine.grant(
        ino(&h.root().join("v")),
        "x\nalice 00",
        false,
        OsStr::new("v"),
    ));
    assert_fs_errno(granted, libc::EINVAL);
}

// ------------------------------------------------- shares and the pruner

#[test]
fn shares_say_whose_they_are_and_whether_trusted() {
    use raft5fs_client::vault::ShareTrust;
    let h = support::setup_root();
    let v = shared_tree(&h);
    h.add_user("alice");
    let mallory_key = h.enrol("mallory");
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(ino(&v), "alice", false, OsStr::new("from-tester")))
        .unwrap();
    let hers = vault_trusting_tester(&h, "mallory");
    let fake = h
        .runtime
        .block_on(hers.create_volume(OsStr::new("m"), 0o755))
        .unwrap()
        .ino;
    h.runtime
        .block_on(hers.grant(fake, "alice", true, OsStr::new("from-mallory")))
        .unwrap();

    let alices = vault_trusting_tester(&h, "alice");
    let shares = h.runtime.block_on(alices.shares()).unwrap();
    let by_label = |label: &str| {
        shares
            .iter()
            .find(|s| s.label == label)
            .unwrap_or_else(|| panic!("no share {label}"))
    };
    let tester = by_label("from-tester");
    assert_eq!(tester.sender, support::TESTER);
    assert!(matches!(tester.trust, ShareTrust::Trusted));
    let mallory = by_label("from-mallory");
    assert_eq!((mallory.sender.as_str(), mallory.ino), ("mallory", fake));
    match &mallory.trust {
        ShareTrust::Untrusted { key } => assert_eq!(*key, mallory_key),
        other => panic!("{other:?}"),
    }
    // Trusting her, by the words that she would read out, changes that.
    let words = raft5fs_crypto::identity::fingerprint_words(&mallory_key);
    h.runtime.block_on(alices.trust("mallory", &words)).unwrap();
    let shares = h.runtime.block_on(alices.shares()).unwrap();
    assert!(
        shares
            .iter()
            .all(|s| matches!(s.trust, ShareTrust::Trusted))
    );
}

/// What waits for a prune that `user` can write, as the servers list it.
fn waiting(h: &support::Harness, user: &str) -> Vec<u64> {
    let v = vault_trusting_tester(h, user);
    let listed = h.runtime.block_on(v.remote().list_unpruned()).unwrap();
    listed.into_iter().map(|u| u.ino).collect()
}

#[test]
fn a_mount_prunes_what_waits_in_the_background() {
    let h = support::setup_root();
    let (v, _) = revoked_tree(&h);
    let f = v.join("shared/sub/f");
    // The revoke left the tree waiting, with no queue to add it to.
    assert!(waiting(&h, support::TESTER).contains(&ino(&v)));
    let _mount = h.pruning_mount();
    // Writes through the first mount continue in the meantime.
    let writer = {
        let f = f.clone();
        std::thread::spawn(move || {
            for i in 0..40u32 {
                fs::write(&f, format!("write {i}")).unwrap();
            }
        })
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let left = waiting(&h, support::TESTER);
        if left.is_empty() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "still waiting: {left:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    writer.join().unwrap();
    assert_eq!(fs::read(&f).unwrap(), b"write 39");
    assert_fully_pruned(&h, &v);
}

#[test]
fn only_writers_see_or_claim_a_prune() {
    let h = support::setup_root();
    let v = shared_tree(&h);
    h.add_user("alice");
    h.add_user("bob");
    let mine = vault_trusting_tester(&h, support::TESTER);
    for user in ["alice", "bob"] {
        h.runtime
            .block_on(mine.grant(ino(&v), user, false, OsStr::new("v")))
            .unwrap();
    }
    h.runtime.block_on(mine.revoke(ino(&v), "bob")).unwrap();

    // Alice can only read it: it isn't hers to see waiting, or to claim.
    assert!(waiting(&h, "alice").is_empty());
    let hers = vault_trusting_tester(&h, "alice");
    let claim = h.runtime.block_on(hers.remote().claim_prune(
        ino(&v),
        raft5fs_client::pruner::new_holder(),
        false,
    ));
    assert!(claim.is_err());

    // The tester can, which leaves nothing waiting.
    assert!(waiting(&h, support::TESTER).contains(&ino(&v)));
    let stats = h
        .runtime
        .block_on(raft5fs_client::pruner::prune_claimed(
            &mine,
            ino(&v),
            raft5fs_client::pruner::new_holder(),
            &raft5fs_client::pruner::PrunerConfig::default(),
            &mut |_| {},
        ))
        .unwrap();
    assert!(stats.skipped.is_empty(), "{:?}", stats.skipped);
    assert!(waiting(&h, support::TESTER).is_empty());
    assert_fully_pruned(&h, &v);
}

/// access(2) as a file manager asks it, for every file it shows.
#[test]
fn access_is_answered_here_as_the_servers_would() {
    const R: u32 = 4;
    const W: u32 = 2;
    const X: u32 = 1;
    let h = support::setup_root();
    let team = h.path().join("team");
    fs::create_dir_all(team.join("open/inner")).unwrap();
    fs::create_dir_all(team.join("closed")).unwrap();
    fs::write(team.join("open/a"), b"a").unwrap();
    fs::write(team.join("closed/b"), b"b").unwrap();
    h.add_user("alice");
    let (open, closed) = (ino(&team.join("open")), ino(&team.join("closed")));
    let (a, b, inner) = (
        ino(&team.join("open/a")),
        ino(&team.join("closed/b")),
        ino(&team.join("open/inner")),
    );
    let mine = vault_trusting_tester(&h, support::TESTER);
    h.runtime
        .block_on(mine.grant(open, "alice", true, OsStr::new("open")))
        .unwrap();
    h.runtime
        .block_on(mine.grant(closed, "alice", false, OsStr::new("closed")))
        .unwrap();

    let alices = vault_trusting_tester(&h, "alice");
    assert!(alices.access_here(a, R).is_none(), "nothing is kept yet");
    h.runtime.block_on(alices.readdir(open)).unwrap();
    h.runtime.block_on(alices.readdir(closed)).unwrap();

    // Listing the folders is enough: no request for any of these.
    let before = alices.remote().requests();
    let allowed = [
        (a, R),
        (a, W),
        (a, R | W),
        (a, X),
        (open, W),
        (inner, X),
        (b, R),
        (b, 0),
    ];
    for (ino, mask) in allowed {
        assert!(
            matches!(alices.access_here(ino, mask), Some(Ok(()))),
            "inode {ino}, mask {mask}"
        );
    }
    // A write under a read-only grant is for the servers to decide.
    assert!(alices.access_here(b, W).is_none());
    assert_eq!(alices.remote().requests(), before);

    // The servers give the same answers.
    for (ino, mask) in allowed {
        h.runtime
            .block_on(alices.remote().access(ino, mask))
            .unwrap();
    }
    assert_fs_errno(
        h.runtime.block_on(alices.remote().access(b, W)),
        libc::EROFS,
    );
    // A writable grant higher up allows it. Asking the servers finds that.
    h.runtime
        .block_on(mine.grant(ino(&team), "alice", true, OsStr::new("team")))
        .unwrap();
    assert!(alices.access_here(b, W).is_none());
    h.runtime.block_on(alices.remote().access(b, W)).unwrap();

    // Through a mount: the same answers.
    let mount = h.mount_as("alice");
    let can = |path: &Path, mask: i32| {
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        match unsafe { libc::access(path.as_ptr(), mask) } {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error().raw_os_error()),
        }
    };
    // The shares inside "team" show only there.
    let team = mount.path.join("team");
    assert_eq!(names(&team.join("open")), ["a", "inner"]);
    assert_eq!(can(&team.join("open/a"), libc::R_OK | libc::W_OK), Ok(()));
    assert_eq!(can(&team.join("closed/b"), libc::R_OK), Ok(()));
    assert_eq!(can(&team.join("closed/b"), libc::W_OK), Ok(()));
}

/// Under a share from someone not trusted yet, nothing is written, so
/// access(2) says so, until the sender is trusted.
#[test]
fn access_refuses_writes_under_an_untrusted_share_until_trusted() {
    const W: u32 = 2;
    let h = support::setup_root();
    h.add_user("alice");
    let mallory_key = h.enrol("mallory");
    let hers = vault_trusting_tester(&h, "mallory");
    let volume = h
        .runtime
        .block_on(hers.create_volume(OsStr::new("hers"), 0o755))
        .unwrap()
        .ino;
    let file = h
        .runtime
        .block_on(hers.create(volume, OsStr::new("f"), 0o644))
        .unwrap()
        .ino;
    h.runtime
        .block_on(hers.grant(volume, "alice", true, OsStr::new("from-mallory")))
        .unwrap();

    let alices = vault_trusting_tester(&h, "alice");
    h.runtime.block_on(alices.readdir(volume)).unwrap();
    assert!(matches!(alices.access_here(file, 4), Some(Ok(()))));
    assert!(matches!(
        alices.access_here(file, W),
        Some(Err(e)) if e.errno == libc::EACCES
    ));
    let right = raft5fs_crypto::identity::fingerprint(&mallory_key);
    h.runtime.block_on(alices.trust("mallory", &right)).unwrap();
    assert!(
        alices.access_here(file, W).is_none(),
        "the servers decide now"
    );
}
