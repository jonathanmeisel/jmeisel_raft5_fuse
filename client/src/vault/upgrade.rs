//! Moving what this account shares to post-quantum sealing, once its own
//! keys moved (`Remote::upgrade_keys`).
//!
//! - `reseal_grants` seals again, in the strongest suite, the grants this
//!   account made and the labels of the grants made to it. It is quick, but
//!   keys sealed the old way stay in old snapshots and backups.
//! - `start_rotation` gives a tree new keys, so that a prune
//!   (`Vault::prune_tree`) seals all of it under keys that were never
//!   sealed the old way. It also moves the tree's public links to
//!   post-quantum keys.
//! - `raise_floor` stops this account, on all its devices, from making or
//!   opening anything sealed the old way. `legacy_left` says what would
//!   stop working.
//!
//! Introductions are not sealed again: their recipients take them in at
//! their next login, and the floor refuses old ones after that.

use super::*;
use raft5fs_crypto::identity::{SUITE_HYBRID, SUITE_LEGACY, label_suite, sealed_suite};

/// What `reseal_grants` did.
#[derive(Debug, Default)]
pub struct ResealStats {
    /// Grants sealed again in the strongest suite.
    pub grants: usize,
    /// Labels of grants to this account sealed again.
    pub labels: usize,
    /// Users whose grants stay as they are until they log in once with a
    /// client that moves their keys.
    pub waiting: Vec<String>,
    /// What could not be sealed again, and why.
    pub failed: Vec<(String, FsError)>,
}

/// What `start_rotation` did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RotationStart {
    /// Whether the tree's top got a new key now. False if an earlier run on
    /// this device gave it the key it has: only its prune may be left.
    pub rotated: bool,
    /// Public links moved to post-quantum keys.
    pub links: usize,
    /// Public links that could not move, and why (an expired link can't
    /// log in). Revoke them.
    pub stuck_links: Vec<(String, String)>,
    /// Users whose grants in the tree stay sealed the old way, because
    /// their keys are the old kind. Whoever breaks X25519 opens those
    /// grants, new keys included, so run it again once they move.
    pub old_kind: Vec<String>,
}

/// What still uses the old suite, for `raise_floor`.
#[derive(Debug, Default)]
pub struct LegacyLeft {
    /// This account's own key pair is the old kind.
    pub own_key: bool,
    /// Grants to this account sealed the old way: their label and sender.
    /// They stop opening.
    pub grants: Vec<(String, String)>,
    /// Labels of grants to this account sealed the old way. They show by
    /// inode number.
    pub labels: Vec<String>,
    /// Trusted people whose keys are the old kind. Nothing can be shared
    /// with them.
    pub people: Vec<String>,
    /// Shares of this account's that hold a grant to someone, or to a
    /// public link, whose keys are the old kind: the share's label and the
    /// user. A new key can't be sealed to them, so a revocation there would
    /// fail.
    pub grantees: Vec<(String, String)>,
}

impl LegacyLeft {
    /// Whether raising the floor would lose access to anything, or break
    /// revocations.
    pub fn blocks(&self) -> bool {
        self.own_key || !self.grants.is_empty() || !self.grantees.is_empty()
    }

    /// Whether nothing uses the old suite.
    pub fn is_empty(&self) -> bool {
        !self.blocks() && self.labels.is_empty() && self.people.is_empty()
    }
}

impl Vault {
    /// Seals again, in the strongest suite, every grant that this account
    /// made in the trees it can write, and the label of every grant made to
    /// it.
    ///
    /// - A grant keeps its key version and its label (which only its
    ///   grantee reads). Its grantee's key must be post-quantum, else the
    ///   grant waits.
    /// - A label is sealed again as this account's own, if this account
    ///   made it or checked who made it. Others stay as they are.
    ///
    /// Two devices at the same time do the same work, and the servers keep
    /// one: each change is checked against the one before.
    pub async fn reseal_grants(&self) -> Result<ResealStats, FsError> {
        if self.identity.is_legacy() {
            return Err(FsError::new(
                errno::EPERM,
                "this account's keys aren't post-quantum yet: log in with an updated raft5fs",
            ));
        }
        let me = self.remote.username().to_string();
        let mut stats = ResealStats::default();
        let (grants, covered) = self.remote.list_grants_covered().await?;
        let mut seen = HashSet::new();
        for grant in grants
            .iter()
            .filter(|g| g.writable && !covered.contains(&g.ino))
        {
            for node in self.remote.grants_under(grant.ino).await? {
                for grantee in &node.grantees {
                    if grantee.sender != me
                        || grantee.suite != SUITE_LEGACY
                        || grantee.public_key.is_empty()
                        || !seen.insert((node.ino, grantee.user.clone()))
                    {
                        continue;
                    }
                    if PublicKey::from_bytes(&grantee.public_key).is_ok_and(|k| k.is_legacy()) {
                        // A link moves to post-quantum keys in a rotation.
                        if !grantee.user.starts_with(LINK_PREFIX)
                            && !stats.waiting.contains(&grantee.user)
                        {
                            stats.waiting.push(grantee.user.clone());
                        }
                        continue;
                    }
                    match self.reseal_grant(node.ino, &grantee.user).await {
                        Ok(()) => stats.grants += 1,
                        Err(e) => stats
                            .failed
                            .push((format!("{}'s grant of inode {}", grantee.user, node.ino), e)),
                    }
                }
            }
        }
        for grant in &grants {
            if grant.sealed_label.is_empty() || label_suite(&grant.sealed_label) != SUITE_LEGACY {
                continue;
            }
            let Some((text, LabelSource::Me | LabelSource::Checked)) = self.read_label(grant).await
            else {
                continue;
            };
            let sealed = seal_signed_label(
                &self.identity,
                &me,
                self.identity.public_key(),
                grant.ino,
                &text,
            )
            .map_err(unsealable(&me))?;
            match self.remote.set_grant_label(grant.ino, sealed).await {
                Ok(()) => stats.labels += 1,
                Err(e) => stats
                    .failed
                    .push((format!("the label of inode {}", grant.ino), e)),
            }
        }
        if stats.labels > 0 {
            self.read_roots().await?;
        }
        Ok(stats)
    }

    /// Seals `user`'s grant of `ino` again to their key as the sealed
    /// grantee list has it (followed through their key changes), at the
    /// current key version, keeping its label. The sealed list gets their
    /// new keys too.
    async fn reseal_grant(&self, ino: u64, user: &str) -> Result<(), FsError> {
        let mut expired_once = false;
        for _ in 0..CHANGE_RETRIES {
            let node = self.fresh_node(ino).await?;
            let Some(granted) = self
                .remote
                .grants_under(ino)
                .await?
                .into_iter()
                .find(|n| n.ino == ino)
            else {
                return Ok(());
            };
            if newer_key(&node, &granted) {
                self.forget_all();
                continue;
            }
            let entries = self.checked_grantees(&node, ino, &granted).await?;
            let Some(entry) = entries.get(user) else {
                return Ok(());
            };
            let version = node.record.version;
            let sealed_key = seal_grant(
                &self.identity,
                self.remote.username(),
                &entry.public_key,
                ino,
                version,
                &node.key,
            )
            .map_err(unsealable(user))?;
            let kept: Vec<GranteeEntry> = entries.values().cloned().collect();
            let grant = Grant {
                ino,
                writable: entry.writable,
                key_version: version,
                sealed_key,
                sealed_label: Vec::new(),
            };
            let sealed_grantees = seal_grantees(&node.key, version, ino, &kept);
            let listed = kept.iter().map(|e| e.user.clone()).collect();
            match self
                .remote
                .grant(user, grant, sealed_grantees, granted.grantees_seq, listed)
                .await
            {
                Err(e) if expired(&e) && !expired_once => {
                    expired_once = true;
                    self.freshen(ino).await?;
                }
                Err(e) if changed(&e) => {}
                other => return other,
            }
        }
        Err(FsError::new(
            errno::EAGAIN,
            format!("inode {ino}'s grantees kept changing"),
        ))
    }

    /// Starts moving tree `top` to keys that were never sealed the old
    /// way. A prune of `top` (`prune_tree`) then finishes it: it gives
    /// every node below a new key, and seals all data again.
    ///
    /// Steps:
    ///
    /// - Move each public link on the tree to post-quantum keys, from the
    ///   secret in the sealed grantee list (`Remote::rekey_link`).
    /// - Give `top` a new key, sealed again to each grantee down to each
    ///   grant below (`rotate_from`).
    ///
    /// Edge cases:
    ///
    /// - If an earlier run on this device gave `top` its current key, and
    ///   every grant in the tree is post-quantum or goes to someone whose
    ///   key is not, the rotation is not done again. Another device can't
    ///   tell, so it rotates again, which is safe.
    /// - `EACCES` if `top` is inside a folder this account can't write:
    ///   its new key must be wrapped under that folder's key.
    pub async fn start_rotation(&self, top: u64) -> Result<RotationStart, FsError> {
        if self.identity.is_legacy() {
            return Err(FsError::new(
                errno::EPERM,
                "this account's keys aren't post-quantum yet: log in with an updated raft5fs",
            ));
        }
        let mut start = RotationStart::default();
        for node in self.remote.grants_under(top).await? {
            if !node
                .grantees
                .iter()
                .any(|g| g.user.starts_with(LINK_PREFIX))
            {
                continue;
            }
            let (_, secrets) = self.grantees_with_links(node.ino).await?;
            for (user, secret) in secrets {
                match self.remote.rekey_link(&user, &secret).await {
                    Ok(moved) => start.links += usize::from(moved),
                    Err(e) => start.stuck_links.push((user, e.message)),
                }
            }
        }
        let under = self.remote.grants_under(top).await?;
        let old_kind_left = under.iter().flat_map(|n| &n.grantees).any(|g| {
            g.suite == SUITE_LEGACY
                && PublicKey::from_bytes(&g.public_key).is_ok_and(|k| !k.is_legacy())
        });
        self.forget_all();
        let version = self.node(top).await?.record.version;
        if !old_kind_left && self.rotated_here().get(&top) == Some(&version) {
            start.old_kind = self.old_kind_in(top).await?;
            return Ok(start);
        }
        for _ in 0..ROTATION_ROUNDS {
            self.freshen(top).await?;
            let path = self.remote.key_path(top).await?;
            let parent = match path.nodes.len() {
                0 | 1 => None,
                n => Some(self.node(path.nodes[n - 2].0).await?),
            };
            match self.rotate_from(top, parent.as_deref(), None).await {
                Err(e) if changed(&e) => continue,
                Err(e) if e.errno == errno::EACCES && parent.is_none() => {
                    return Err(FsError::new(
                        errno::EACCES,
                        format!(
                            "inode {top} is inside a folder that this account can't reach, \
                             whose key must wrap its new one: someone who can write that \
                             folder rotates it ({})",
                            e.message
                        ),
                    ));
                }
                Err(e) => return Err(e),
                Ok(()) => {
                    let version = self.node(top).await?.record.version;
                    if let Err(e) = self.note_rotated(top, version) {
                        eprintln!("cannot note the rotation of inode {top} here: {e}");
                    }
                    start.rotated = true;
                    start.old_kind = self.old_kind_in(top).await?;
                    return Ok(start);
                }
            }
        }
        Err(FsError::new(
            errno::EAGAIN,
            format!("inode {top}'s keys kept changing under this rotation"),
        ))
    }

    /// The users with a grant at or below `top` sealed the old way.
    async fn old_kind_in(&self, top: u64) -> Result<Vec<String>, FsError> {
        let mut users: Vec<String> = self
            .remote
            .grants_under(top)
            .await?
            .into_iter()
            .flat_map(|n| n.grantees)
            .filter(|g| g.suite == SUITE_LEGACY && !g.public_key.is_empty())
            .map(|g| g.user)
            .collect();
        users.sort();
        users.dedup();
        Ok(users)
    }

    fn rotated_name(&self) -> String {
        format!("{}.rotated.{}", self.known.name, self.remote.username())
    }

    /// The key version that each rotation on this device gave its tree's
    /// top, by inode: lines of "inode version".
    fn rotated_here(&self) -> HashMap<u64, u32> {
        let text = match self.known.store.load(&self.rotated_name()) {
            Ok(data) => data.unwrap_or_default(),
            Err(e) => {
                eprintln!("cannot read the rotations done here: {e}");
                Vec::new()
            }
        };
        String::from_utf8_lossy(&text)
            .lines()
            .filter_map(|line| {
                let (ino, version) = line.split_once(' ')?;
                Some((ino.parse().ok()?, version.parse().ok()?))
            })
            .collect()
    }

    fn note_rotated(&self, top: u64, version: u32) -> std::io::Result<()> {
        let name = self.rotated_name();
        let store = &*self.known.store;
        store.exclusive(&name, &mut || {
            let mut all = self.rotated_here();
            all.insert(top, version);
            let mut lines: Vec<String> = all.iter().map(|(i, v)| format!("{i} {v}\n")).collect();
            lines.sort();
            store.save(&name, lines.concat().as_bytes())
        })
    }

    /// What still uses the old suite, which a raised floor would refuse.
    /// Follows trusted people to their new keys first.
    pub async fn legacy_left(&self) -> Result<LegacyLeft, FsError> {
        let mut left = LegacyLeft {
            own_key: self.identity.is_legacy(),
            ..LegacyLeft::default()
        };
        let (grants, covered) = self.remote.list_grants_covered().await?;
        for grant in grants {
            let label = self.root_label(&grant).await.to_string_lossy().into_owned();
            if grant.writable && !covered.contains(&grant.ino) {
                let mut users: Vec<String> = self
                    .remote
                    .grants_under(grant.ino)
                    .await?
                    .into_iter()
                    .flat_map(|n| n.grantees)
                    .filter(|g| PublicKey::from_bytes(&g.public_key).is_ok_and(|k| k.is_legacy()))
                    .map(|g| g.user)
                    .collect();
                users.sort();
                users.dedup();
                left.grantees
                    .extend(users.into_iter().map(|user| (label.clone(), user)));
            }
            if sealed_suite(&grant.sealed_key) == SUITE_LEGACY {
                let sender = grant_sender(&grant.sealed_key).unwrap_or("?").to_string();
                left.grants.push((label, sender));
            } else if !grant.sealed_label.is_empty()
                && label_suite(&grant.sealed_label) == SUITE_LEGACY
            {
                left.labels.push(label);
            }
        }
        for (user, key) in self.known.entries() {
            if user.starts_with(LINK_PREFIX) || !key.is_legacy() {
                continue;
            }
            // They may have moved since this account last looked.
            match self.follow_key(&user).await {
                Ok(Some(new)) if !new.is_legacy() => {}
                Ok(_) => left.people.push(user),
                // Their account was removed.
                Err(e) if e.errno == errno::ENOENT => {}
                Err(e) => return Err(e),
            }
        }
        left.people.sort();
        Ok(left)
    }

    /// Stops this account, on all its devices, from making or opening
    /// anything sealed the old way. It can't be lowered again: a server
    /// could use that to bring the old way back. `EPERM` for an account
    /// whose own keys are the old kind.
    pub async fn raise_floor(&self) -> Result<(), FsError> {
        if self.identity.is_legacy() {
            return Err(FsError::new(
                errno::EPERM,
                "this account's keys aren't post-quantum yet: log in with an updated raft5fs",
            ));
        }
        self.identity.set_floor(SUITE_HYBRID);
        self.merge_pins(false, &[], &[]).await?;
        self.forget_all();
        Ok(())
    }

    /// Finishes the move to post-quantum sealing as far as it goes without
    /// rotating: seals again what `reseal_grants` can, then raises the floor
    /// if nothing at all uses the old suite. Returns whether the floor is up.
    ///
    /// For an app to run after each login, so people who never use the
    /// command line finish too. Does nothing for a public link, or on
    /// servers before protocol 15.
    pub async fn finish_upgrade(&self) -> Result<bool, FsError> {
        if self.floor() >= SUITE_HYBRID {
            return Ok(true);
        }
        if self.identity.is_legacy()
            || self.remote.protocol() < since::POST_QUANTUM
            || self.remote.username().starts_with(LINK_PREFIX)
        {
            return Ok(false);
        }
        self.reseal_grants().await?;
        if !self.legacy_left().await?.is_empty() {
            return Ok(false);
        }
        self.raise_floor().await?;
        Ok(true)
    }

    /// The lowest suite this account makes or opens.
    pub fn floor(&self) -> u8 {
        self.identity.floor()
    }
}
