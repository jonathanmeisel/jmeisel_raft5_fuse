//! Users' key pairs, and what is sealed between them: grants (node keys
//! sealed to a user), labels (the names grants show as) and introductions.
//!
//! A user's private keys are random, not derived from the password. So a
//! password change only wraps them again (`wrap`), and what is already
//! sealed to the user stays valid.
//!
//! Each item is sealed in one of two suites (see `pq`):
//!
//! - **Legacy**: an authenticated X25519 box from the sender's key pair to
//!   the recipient's, then XChaCha20-Poly1305.
//! - **Hybrid**: X25519 and ML-KEM-768 for secrecy, signed with ML-DSA-65.
//!
//! An item is hybrid when both ends have post-quantum keys. The account's
//! floor (`Identity::set_floor`) stops it making or opening legacy items.
//!
//! For a grant:
//!
//! - The granter's name is in clear text near the start, so the grantee
//!   knows which public key opens it.
//! - The granter's name is also inside, with the grantee's public key and
//!   the inode. So the server cannot show an item as from another user, to
//!   another user, or for another inode.
//!
//! A grant is only as safe as the grantee's trust in the sender's public
//! key. A malicious server can make up a user and grant from it, but it
//! cannot show that grant as from a user the grantee has pinned.
//!
//! Each format's first byte says its suite. A legacy grant or introduction
//! starts with its sender name's length (a `u32`, so a zero byte); a hybrid
//! one with `SUITE_HYBRID`. Labels have tags of their own.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use crypto_box::aead::{Aead, AeadCore};
use crypto_box::{ChaChaBox, SecretKey};
use rand_core::OsRng;

pub use crate::pq::{ChangeProof, PublicKey, SUITE_HYBRID, SUITE_LEGACY, check_key_change};
use crate::pq::{ML_KEM_CIPHERTEXT_LEN, PqSecret, Recipient, Sender, X25519_LEN};
use crate::{Error, KEY_LEN, Key, Reader, aad, open, put_bytes, seal};

/// The length of a legacy public key: X25519 alone.
pub const LEGACY_KEY_LEN: usize = X25519_LEN;

/// A user's key pair: X25519, and, unless it is a legacy one, the
/// post-quantum keys (`pq`).
pub struct Identity {
    secret: SecretKey,
    pq: Option<Arc<PqSecret>>,
    public: PublicKey,
    /// Shared with the identities that `for_snapshots` makes.
    floor: Arc<AtomicU8>,
    /// Whether it opens legacy grants and labels below the floor
    /// (`for_snapshots`).
    past: bool,
}

/// The first byte of a wrapped hybrid identity's plaintext. A legacy one is
/// the X25519 secret alone, 32 bytes.
const WRAPPED_HYBRID: u8 = 1;

impl Identity {
    /// A new identity, with post-quantum keys.
    pub fn generate() -> Self {
        Self::legacy_from(SecretKey::generate(&mut OsRng)).upgraded()
    }

    /// A new legacy identity: X25519 alone, for servers that can't keep
    /// post-quantum keys.
    pub fn generate_legacy() -> Self {
        Self::legacy_from(SecretKey::generate(&mut OsRng))
    }

    fn legacy_from(secret: SecretKey) -> Self {
        let public = PublicKey::legacy(secret.public_key().to_bytes());
        Self {
            secret,
            pq: None,
            public,
            floor: Arc::new(AtomicU8::new(SUITE_LEGACY)),
            past: false,
        }
    }

    /// This identity for reading snapshots: it opens grants and labels of
    /// any suite, whatever the floor. A snapshot from before the floor went
    /// up holds legacy ones, and they can't be sealed again.
    ///
    /// This gives nothing away. Nothing is ever sealed under a key from a
    /// snapshot, so a false grant there can only show false contents. In
    /// everything else, the floor holds.
    pub fn for_snapshots(&self) -> Self {
        Self {
            secret: self.secret.clone(),
            pq: self.pq.clone(),
            public: self.public.clone(),
            floor: Arc::clone(&self.floor),
            past: true,
        }
    }

    /// This identity with new post-quantum keys and the same X25519 key.
    /// Keeping X25519 costs nothing: hybrid items need ML-KEM as well, and
    /// legacy items sealed to the old key still open.
    pub fn upgraded(&self) -> Self {
        let pq = PqSecret::generate();
        let x25519 = self.secret.public_key().to_bytes();
        Self {
            secret: self.secret.clone(),
            public: pq.public(x25519),
            pq: Some(Arc::new(pq)),
            floor: Arc::new(AtomicU8::new(self.floor())),
            past: false,
        }
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Whether this is a legacy identity: X25519 alone.
    pub fn is_legacy(&self) -> bool {
        self.pq.is_none()
    }

    /// The lowest suite this identity makes or opens.
    pub fn floor(&self) -> u8 {
        self.floor.load(Ordering::Relaxed)
    }

    /// Sets the lowest suite this identity makes or opens, from the
    /// account's pins. A legacy identity can't go above `SUITE_LEGACY`.
    pub fn set_floor(&self, floor: u8) {
        let floor = if self.is_legacy() {
            SUITE_LEGACY
        } else {
            floor
        };
        self.floor.store(floor, Ordering::Relaxed);
    }

    /// Proves, with this identity's keys, that `user`'s key is now `new`
    /// (see `pq::check_key_change`).
    pub fn prove_key_change(&self, user: &str, new: &PublicKey) -> Result<Vec<u8>, Error> {
        let secret = zeroize::Zeroizing::new(self.secret.to_bytes());
        crate::pq::prove_key_change(&secret, self.pq.as_deref(), user, &self.public, new)
    }

    /// A key for `purpose` that only this key pair gives, for what the
    /// account keeps sealed to itself (see `pins`, `local`). A hybrid
    /// identity's comes from its own root, not from X25519.
    pub(crate) fn derive_key(&self, purpose: &str) -> Key {
        let root = zeroize::Zeroizing::new(match &self.pq {
            Some(pq) => *pq.root.as_bytes(),
            None => self.secret.to_bytes(),
        });
        let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(None, root.as_ref());
        let mut key = [0; KEY_LEN];
        hkdf.expand(format!("raft5fs/{purpose}").as_bytes(), &mut key)
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        Key::from_bytes(key)
    }

    /// Seals the private keys under `kek`, for the server to keep. The
    /// result is bound to `user`, so the server cannot give one account's
    /// private key to another account.
    pub fn wrap(&self, kek: &Key, user: &str) -> Vec<u8> {
        let x25519 = zeroize::Zeroizing::new(self.secret.to_bytes());
        let mut plain = zeroize::Zeroizing::new(Vec::new());
        if let Some(pq) = &self.pq {
            plain.push(WRAPPED_HYBRID);
            plain.extend_from_slice(x25519.as_ref());
            plain.extend_from_slice(&pq.to_bytes());
        } else {
            plain.extend_from_slice(x25519.as_ref());
        }
        seal(kek, &aad("identity", &[user.as_bytes()]), &plain)
    }

    pub fn unwrap(kek: &Key, user: &str, wrapped: &[u8]) -> Result<Self, Error> {
        let what = "the account's private key";
        let bytes = zeroize::Zeroizing::new(open(
            kek,
            &aad("identity", &[user.as_bytes()]),
            wrapped,
            what,
        )?);
        if bytes.len() == X25519_LEN {
            let secret: [u8; X25519_LEN] = bytes.as_slice().try_into().unwrap();
            return Ok(Self::legacy_from(SecretKey::from_bytes(secret)));
        }
        let mut r = Reader::new(&bytes, what);
        if r.take(1)?[0] != WRAPPED_HYBRID {
            return Err(Error(what));
        }
        let secret: [u8; X25519_LEN] = r.take(X25519_LEN)?.try_into().unwrap();
        let pq = PqSecret::from_bytes(r.rest())?;
        let secret = SecretKey::from_bytes(secret);
        Ok(Self {
            public: pq.public(secret.public_key().to_bytes()),
            secret,
            pq: Some(Arc::new(pq)),
            floor: Arc::new(AtomicU8::new(SUITE_LEGACY)),
            past: false,
        })
    }

    /// The suite to seal from this identity to `recipient` with.
    fn suite_to(&self, recipient: &PublicKey) -> Result<u8, Error> {
        if self.pq.is_some() && recipient.can_receive_hybrid() {
            Ok(SUITE_HYBRID)
        } else if self.floor() >= SUITE_HYBRID {
            Err(Error("a recipient without post-quantum keys"))
        } else {
            Ok(SUITE_LEGACY)
        }
    }

    /// Fails if this identity no longer opens legacy items.
    fn accept_legacy(&self, what: &'static str) -> Result<(), Error> {
        if self.floor() >= SUITE_HYBRID {
            Err(Error(what))
        } else {
            Ok(())
        }
    }

    /// `accept_legacy` for grants and labels, which a snapshot's identity
    /// always opens (`for_snapshots`).
    fn accept_legacy_unless_past(&self, what: &'static str) -> Result<(), Error> {
        if self.past {
            Ok(())
        } else {
            self.accept_legacy(what)
        }
    }

    fn sender(&self) -> Result<(zeroize::Zeroizing<[u8; X25519_LEN]>, &PqSecret), Error> {
        let pq = self.pq.as_deref().ok_or(Error("a legacy identity"))?;
        Ok((zeroize::Zeroizing::new(self.secret.to_bytes()), pq))
    }

    fn seal_signed(
        &self,
        recipient: &PublicKey,
        domain: &[u8],
        header: &[u8],
        plain: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let (x25519, pq) = self.sender()?;
        crate::pq::seal_signed(
            &Sender {
                x25519: &x25519,
                sig: &pq.sig,
                public: &self.public,
            },
            recipient,
            domain,
            header,
            plain,
        )
    }

    fn open_signed(
        &self,
        sender: &PublicKey,
        domain: &[u8],
        header_len: usize,
        sealed: &[u8],
        what: &'static str,
    ) -> Result<Vec<u8>, Error> {
        let (x25519, pq) = self.sender().map_err(|_| Error(what))?;
        crate::pq::open_signed(
            &Recipient {
                x25519: &x25519,
                kem: &pq.kem,
                public: &self.public,
            },
            sender,
            domain,
            header_len,
            sealed,
            what,
        )
    }

    /// Opens a legacy box from the holder of `sender`'s X25519 key. The
    /// caller checks the floor first.
    fn open_box(
        &self,
        sender: &PublicKey,
        nonce: &[u8],
        boxed: &[u8],
        what: &'static str,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
        Ok(zeroize::Zeroizing::new(
            ChaChaBox::new(
                &crypto_box::PublicKey::from_bytes(*sender.x25519()),
                &self.secret,
            )
            .decrypt(nonce.into(), boxed)
            .map_err(|_| Error(what))?,
        ))
    }

    /// Opens a grant of `ino` made to this identity by the holder of
    /// `sender_key`. The grant names its sender (`grant_sender`).
    ///
    /// Returns the node's key and the key version that the grant holds.
    /// Fails unless `sender_key` made the grant, for this identity, of
    /// `ino`.
    pub fn open_grant(
        &self,
        sender_key: &PublicKey,
        ino: u64,
        sealed: &[u8],
    ) -> Result<(u32, Key), Error> {
        let what = "a grant";
        let (suite, sender, body) = split_sender(sealed, what)?;
        let plain = match suite {
            SUITE_LEGACY => {
                let mut r = Reader::new(body, what);
                let nonce = r.take(NONCE_LEN)?;
                self.accept_legacy_unless_past(what)?;
                self.open_box(sender_key, nonce, r.rest(), what)?
            }
            _ => zeroize::Zeroizing::new(self.open_signed(
                sender_key,
                GRANT_DOMAIN,
                sealed.len() - body.len(),
                sealed,
                what,
            )?),
        };
        let mut r = Reader::new(&plain, what);
        if r.take(GRANT_DOMAIN.len())? != GRANT_DOMAIN
            || r.bytes()? != sender.as_bytes()
            || !self.is_recipient(suite, &mut r)?
            || r.take(8)? != ino.to_be_bytes()
        {
            return Err(Error(what));
        }
        let version = r.u32()?;
        let key = Key::from_slice(r.take(KEY_LEN)?)?;
        r.finish()?;
        Ok((version, key))
    }

    /// Reads the recipient that a plaintext names, and says whether it is
    /// this identity: its X25519 key in a legacy item, the digest of its
    /// bundle in a hybrid one.
    fn is_recipient(&self, suite: u8, r: &mut Reader<'_>) -> Result<bool, Error> {
        Ok(match suite {
            SUITE_LEGACY => r.take(X25519_LEN)? == self.public.x25519(),
            _ => r.take(32)? == self.public.digest(),
        })
    }

    /// Opens a label of `ino` that `seal_signed_label` sealed, with the key
    /// of the user that `label_signer` names.
    pub fn open_signed_label(
        &self,
        signer_key: &PublicKey,
        ino: u64,
        sealed: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let what = "a grant's name";
        let (&tag, rest) = sealed.split_first().ok_or(Error(what))?;
        let mut r = Reader::new(rest, what);
        let signer = r.bytes()?;
        let (suite, plain) = match tag {
            SIGNED_LABEL => {
                self.accept_legacy_unless_past(what)?;
                let nonce = r.take(NONCE_LEN)?;
                (
                    SUITE_LEGACY,
                    self.open_box(signer_key, nonce, r.rest(), what)?,
                )
            }
            SIGNED_LABEL_HYBRID => {
                let header_len = sealed.len() - r.rest().len();
                let plain = self.open_signed(signer_key, LABEL_DOMAIN, header_len, sealed, what)?;
                (SUITE_HYBRID, zeroize::Zeroizing::new(plain))
            }
            _ => return Err(Error(what)),
        };
        let mut r = Reader::new(&plain, what);
        if r.take(LABEL_DOMAIN.len())? != LABEL_DOMAIN
            || r.bytes()? != signer
            || !self.is_recipient(suite, &mut r)?
            || r.take(8)? != ino.to_be_bytes()
        {
            return Err(Error(what));
        }
        Ok(r.rest().to_vec())
    }

    /// Opens a label sealed with `seal_label`, which anyone could have made.
    pub fn open_label(&self, ino: u64, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let what = "a grant's name";
        // A legacy label is an anonymous box, whose first byte is random:
        // it can be the hybrid tag too. So a hybrid label that doesn't open
        // is tried as a legacy one.
        let hybrid = match (sealed.first(), &self.pq) {
            (Some(&UNSIGNED_LABEL_HYBRID), Some(pq)) => {
                let x25519 = zeroize::Zeroizing::new(self.secret.to_bytes());
                crate::pq::open_anonymous(
                    &Recipient {
                        x25519: &x25519,
                        kem: &pq.kem,
                        public: &self.public,
                    },
                    LABEL_DOMAIN,
                    1,
                    sealed,
                    what,
                )
                .ok()
            }
            _ => None,
        };
        let plain = match hybrid {
            Some(plain) => plain,
            None => {
                self.accept_legacy_unless_past(what)?;
                self.secret.unseal(sealed).map_err(|_| Error(what))?
            }
        };
        let mut r = Reader::new(&plain, what);
        if r.take(8)? != ino.to_be_bytes() {
            return Err(Error(what));
        }
        Ok(r.rest().to_vec())
    }

    /// Opens an introduction that `seal_introduction` sealed to this
    /// identity, with the key of the user that `introducer_of` names.
    pub fn open_introduction(
        &self,
        introducer_key: &PublicKey,
        sealed: &[u8],
    ) -> Result<Introduced, Error> {
        let what = "an introduction";
        let (suite, introducer, body) = split_sender(sealed, what)?;
        let plain = match suite {
            SUITE_LEGACY => {
                let mut r = Reader::new(body, what);
                let nonce = r.take(NONCE_LEN)?;
                self.accept_legacy(what)?;
                self.open_box(introducer_key, nonce, r.rest(), what)?
            }
            _ => zeroize::Zeroizing::new(self.open_signed(
                introducer_key,
                INTRODUCTION_DOMAIN,
                sealed.len() - body.len(),
                sealed,
                what,
            )?),
        };
        let mut r = Reader::new(&plain, what);
        if r.take(INTRODUCTION_DOMAIN.len())? != INTRODUCTION_DOMAIN
            || r.bytes()? != introducer.as_bytes()
            || !self.is_recipient(suite, &mut r)?
        {
            return Err(Error(what));
        }
        let subject = std::str::from_utf8(r.bytes()?)
            .map_err(|_| Error(what))?
            .to_string();
        let key_bytes = |r: &mut Reader<'_>| -> Result<PublicKey, Error> {
            let bytes = match suite {
                SUITE_LEGACY => r.take(X25519_LEN)?,
                _ => r.bytes()?,
            };
            PublicKey::from_bytes(bytes).map_err(|_| Error(what))
        };
        let key = key_bytes(&mut r)?;
        let replaces = match r.take(1)?[0] {
            0 => None,
            1 => Some(key_bytes(&mut r)?),
            _ => return Err(Error(what)),
        };
        r.finish()?;
        Ok(Introduced {
            subject,
            key,
            replaces,
        })
    }
}

/// Splits a grant or an introduction into its suite, its sender's name,
/// and what follows the name.
fn split_sender<'a>(
    sealed: &'a [u8],
    what: &'static str,
) -> Result<(u8, &'a str, &'a [u8]), Error> {
    let (suite, rest) = match sealed.first() {
        // A legacy item starts with the name's length, a u32 under 2^24.
        Some(0) => (SUITE_LEGACY, sealed),
        Some(&SUITE_HYBRID) => (SUITE_HYBRID, &sealed[1..]),
        _ => return Err(Error(what)),
    };
    let mut r = Reader::new(rest, what);
    let name = std::str::from_utf8(r.bytes()?).map_err(|_| Error(what))?;
    Ok((suite, name, r.rest()))
}

const NONCE_LEN: usize = 24;
const GRANT_DOMAIN: &[u8] = b"raft5fs/grant";
const LABEL_DOMAIN: &[u8] = b"raft5fs/label";
const INTRODUCTION_DOMAIN: &[u8] = b"raft5fs/introduce";
/// The first byte of a legacy signed label. A legacy unsigned one starts
/// with a random key, so it can start with this too: it then doesn't open
/// as signed.
const SIGNED_LABEL: u8 = 0xA5;
/// The first byte of a hybrid signed label.
const SIGNED_LABEL_HYBRID: u8 = 0xA6;
/// The first byte of a hybrid unsigned label.
const UNSIGNED_LABEL_HYBRID: u8 = 0xA7;

/// A legacy authenticated box from `sender` to `recipient`'s X25519 key.
fn legacy_box(sender: &Identity, recipient: &PublicKey, plain: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let nonce = ChaChaBox::generate_nonce(&mut OsRng);
    let boxed = ChaChaBox::new(
        &crypto_box::PublicKey::from_bytes(*recipient.x25519()),
        &sender.secret,
    )
    .encrypt(&nonce, plain)
    .expect("sealing in-memory data can't fail");
    (nonce.to_vec(), boxed)
}

/// What a hybrid item names its recipient by; a legacy one, by X25519 key.
fn put_recipient(plain: &mut Vec<u8>, suite: u8, recipient: &PublicKey) {
    match suite {
        SUITE_LEGACY => plain.extend_from_slice(recipient.x25519()),
        _ => plain.extend_from_slice(&recipient.digest()),
    }
}

/// Seals `ino`'s key at `version` from `sender` (whose account is
/// `sender_name`) to the holder of `public_key`. See the module doc.
pub fn seal_grant(
    sender: &Identity,
    sender_name: &str,
    public_key: &PublicKey,
    ino: u64,
    version: u32,
    key: &Key,
) -> Result<Vec<u8>, Error> {
    let suite = sender.suite_to(public_key)?;
    let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(128));
    plain.extend_from_slice(GRANT_DOMAIN);
    put_bytes(&mut plain, sender_name.as_bytes());
    put_recipient(&mut plain, suite, public_key);
    plain.extend_from_slice(&ino.to_be_bytes());
    plain.extend_from_slice(&version.to_be_bytes());
    plain.extend_from_slice(key.as_bytes());
    seal_from(sender, sender_name, suite, public_key, GRANT_DOMAIN, &plain)
}

/// A grant or an introduction: the suite byte (hybrid only), the sender's
/// name, then the sealed `plain`.
fn seal_from(
    sender: &Identity,
    sender_name: &str,
    suite: u8,
    recipient: &PublicKey,
    domain: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    match suite {
        SUITE_LEGACY => {
            let (nonce, boxed) = legacy_box(sender, recipient, plain);
            let mut out = Vec::with_capacity(4 + sender_name.len() + NONCE_LEN + boxed.len());
            put_bytes(&mut out, sender_name.as_bytes());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&boxed);
            Ok(out)
        }
        _ => {
            let mut header = vec![SUITE_HYBRID];
            put_bytes(&mut header, sender_name.as_bytes());
            sender.seal_signed(recipient, domain, &header, plain)
        }
    }
}

/// The account that a grant says it comes from: the name to get the public
/// key that opens it. This is not proven until `open_grant` succeeds.
pub fn grant_sender(sealed: &[u8]) -> Result<&str, Error> {
    split_sender(sealed, "a grant's sender").map(|(_, name, _)| name)
}

/// The suite that a grant or an introduction was sealed in.
pub fn sealed_suite(sealed: &[u8]) -> u8 {
    match sealed.first() {
        Some(&SUITE_HYBRID) => SUITE_HYBRID,
        _ => SUITE_LEGACY,
    }
}

/// The suite that a label was sealed in.
///
/// A legacy unsigned label starts with a random byte, which can be a hybrid
/// tag. A hybrid label is always longer than its ML-KEM ciphertext, and a
/// legacy one is only with a very long name.
pub fn label_suite(sealed: &[u8]) -> u8 {
    match sealed.first() {
        Some(&SIGNED_LABEL_HYBRID | &UNSIGNED_LABEL_HYBRID)
            if sealed.len() > ML_KEM_CIPHERTEXT_LEN =>
        {
            SUITE_HYBRID
        }
        _ => SUITE_LEGACY,
    }
}

/// The name a grant of `ino` shows as, sealed to `public_key` by `signer`, so
/// that the servers can't replace it with a name of their own. A signer can be
/// the grantee, who re-seals a label once they have checked it.
pub fn seal_signed_label(
    signer: &Identity,
    signer_name: &str,
    public_key: &PublicKey,
    ino: u64,
    name: &[u8],
) -> Result<Vec<u8>, Error> {
    let suite = signer.suite_to(public_key)?;
    let mut plain = LABEL_DOMAIN.to_vec();
    put_bytes(&mut plain, signer_name.as_bytes());
    put_recipient(&mut plain, suite, public_key);
    plain.extend_from_slice(&ino.to_be_bytes());
    plain.extend_from_slice(name);
    match suite {
        SUITE_LEGACY => {
            let (nonce, boxed) = legacy_box(signer, public_key, &plain);
            let mut out = vec![SIGNED_LABEL];
            put_bytes(&mut out, signer_name.as_bytes());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&boxed);
            Ok(out)
        }
        _ => {
            let mut header = vec![SIGNED_LABEL_HYBRID];
            put_bytes(&mut header, signer_name.as_bytes());
            signer.seal_signed(public_key, LABEL_DOMAIN, &header, &plain)
        }
    }
}

/// What an introduction says: `subject`'s key is `key`. With `replaces`,
/// the introducer checked that `key` replaces that older key of theirs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Introduced {
    pub subject: String,
    pub key: PublicKey,
    pub replaces: Option<PublicKey>,
}

/// Seals, from `introducer` (whose account is `introducer_name`) to the
/// holder of `recipient_key`, that `what.subject`'s key is `what.key`.
///
/// Only the recipient can open it, and only with the introducer's key, so
/// the servers can't make or change one. The recipient trusts it only if
/// they trust the introducer to check keys (see `pins`).
///
/// A legacy introduction can only name legacy keys: it fails for a bundle.
pub fn seal_introduction(
    introducer: &Identity,
    introducer_name: &str,
    recipient_key: &PublicKey,
    what: &Introduced,
) -> Result<Vec<u8>, Error> {
    let suite = introducer.suite_to(recipient_key)?;
    let mut plain = INTRODUCTION_DOMAIN.to_vec();
    put_bytes(&mut plain, introducer_name.as_bytes());
    put_recipient(&mut plain, suite, recipient_key);
    put_bytes(&mut plain, what.subject.as_bytes());
    let put_key = |plain: &mut Vec<u8>, key: &PublicKey| -> Result<(), Error> {
        match suite {
            SUITE_LEGACY if key.is_legacy() => plain.extend_from_slice(key.as_bytes()),
            SUITE_LEGACY => return Err(Error("a legacy introduction of a post-quantum key")),
            _ => put_bytes(plain, key.as_bytes()),
        }
        Ok(())
    };
    put_key(&mut plain, &what.key)?;
    match &what.replaces {
        Some(old) => {
            plain.push(1);
            put_key(&mut plain, old)?;
        }
        None => plain.push(0),
    }
    seal_from(
        introducer,
        introducer_name,
        suite,
        recipient_key,
        INTRODUCTION_DOMAIN,
        &plain,
    )
}

/// Who an introduction claims to be from. This is only a claim until
/// `open_introduction` opens it with their key.
pub fn introducer_of(sealed: &[u8]) -> Result<&str, Error> {
    split_sender(sealed, "an introduction's sender").map(|(_, name, _)| name)
}

/// Who a signed label claims to be from, or `None` if it isn't one. This is
/// only a claim until `open_signed_label` opens the label with their key.
pub fn label_signer(sealed: &[u8]) -> Option<&str> {
    let (&(SIGNED_LABEL | SIGNED_LABEL_HYBRID), rest) = sealed.split_first()? else {
        return None;
    };
    std::str::from_utf8(Reader::new(rest, "a label's signer").bytes().ok()?).ok()
}

/// Seals a name for the holder of `public_key`, tied to `ino`. Anyone could
/// have made one, the servers too. So this is for what only names something to
/// its own maker, such as a public link's note. A grant's label needs
/// `seal_signed_label`.
pub fn seal_label(public_key: &PublicKey, ino: u64, name: &[u8]) -> Result<Vec<u8>, Error> {
    let mut plain = ino.to_be_bytes().to_vec();
    plain.extend_from_slice(name);
    if public_key.can_receive_hybrid() {
        crate::pq::seal_anonymous(public_key, LABEL_DOMAIN, &[UNSIGNED_LABEL_HYBRID], &plain)
    } else {
        Ok(crypto_box::PublicKey::from_bytes(*public_key.x25519())
            .seal(&mut OsRng, &plain)
            .expect("sealing in-memory data can't fail"))
    }
}

/// How many words `fingerprint_words` gives for a key.
pub const FINGERPRINT_WORDS: usize = 12;

/// A public key's fingerprint as words, for people to read to each other on
/// another channel. It is the first 132 bits of the SHA-256 of the key's
/// encoding (every key in its bundle), 11 bits for each word from the
/// BIP-39 English list. That is a little more than the 128 bits of the hex
/// form, and much easier to compare by phone.
pub fn fingerprint_words(public_key: &PublicKey) -> String {
    let digest = public_key.digest();
    (0..FINGERPRINT_WORDS)
        .map(|i| crate::wordlist::WORDS[bits_at(&digest, i * 11, 11) as usize])
        .collect::<Vec<_>>()
        .join(" ")
}

/// Reads `n` bits of `bytes` from bit `start`, most significant bit first.
fn bits_at(bytes: &[u8], start: usize, n: usize) -> u32 {
    (start..start + n).fold(0, |acc, bit| {
        (acc << 1) | u32::from((bytes[bit / 8] >> (7 - bit % 8)) & 1)
    })
}

/// How far along `written` is towards a fingerprint, for someone still typing
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FingerprintProgress {
    /// How many words so far.
    pub words: usize,
    /// The words that aren't in the word list.
    pub unknown: Vec<String>,
    /// Whether it is in a whole form, so `fingerprint_matches` can compare it.
    pub complete: bool,
}

fn fingerprint_parts(lower: &str) -> Vec<&str> {
    lower
        .split(|c: char| c.is_whitespace() || c == '-' || c == ',')
        .filter(|w| !w.is_empty())
        .collect()
}

fn is_fingerprint_hex(parts: &[&str]) -> bool {
    let hex: String = parts.concat();
    hex.len() == 32 && hex.chars().all(|c| c.is_ascii_hexdigit())
}

/// Says how far along `written` is. A word still being typed that only
/// starts a real word doesn't count as unknown.
pub fn fingerprint_progress(written: &str) -> FingerprintProgress {
    let lower = written.to_ascii_lowercase();
    let parts = fingerprint_parts(&lower);
    if is_fingerprint_hex(&parts) {
        return FingerprintProgress {
            words: 0,
            unknown: Vec::new(),
            complete: true,
        };
    }
    let known = |word: &str| crate::wordlist::WORDS.contains(&word);
    let typing = |word: &str| crate::wordlist::WORDS.iter().any(|w| w.starts_with(word));
    let finished = written.ends_with(|c: char| c.is_whitespace() || c == '-' || c == ',');
    let unknown: Vec<String> = parts
        .iter()
        .enumerate()
        .filter(|(i, word)| {
            let last = *i + 1 == parts.len();
            !known(word) && (finished || !last || !typing(word))
        })
        .map(|(_, word)| word.to_string())
        .collect();
    FingerprintProgress {
        words: parts.len(),
        complete: parts.len() == FINGERPRINT_WORDS && parts.iter().all(|w| known(w)),
        unknown,
    }
}

/// Whether `written` is `public_key`'s fingerprint, in either form:
/// `fingerprint`'s 32 hex digits, or `fingerprint_words`' 12 words. Case,
/// spaces, and hyphens do not matter.
///
/// Text in neither form returns an error, not a mismatch, so a typo is not
/// taken as a different key.
pub fn fingerprint_matches(public_key: &PublicKey, written: &str) -> Result<bool, String> {
    let lower = written.to_ascii_lowercase();
    let words = fingerprint_parts(&lower);
    let digest = public_key.digest();
    let hex: String = words.concat();
    if hex.len() == 32 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        let theirs = (0..16)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        return Ok(theirs == digest[..16]);
    }
    if words.len() != FINGERPRINT_WORDS {
        return Err(format!(
            "a fingerprint is {FINGERPRINT_WORDS} words, or 32 hex digits"
        ));
    }
    let mut matches = true;
    for (i, word) in words.iter().enumerate() {
        let Some(index) = crate::wordlist::WORDS.iter().position(|w| w == word) else {
            return Err(format!("{word:?} isn't a fingerprint word"));
        };
        matches &= index as u32 == bits_at(&digest, i * 11, 11);
    }
    Ok(matches)
}

/// A short digest of a public key, for people to compare on another
/// channel: `ab12 cd34 ...`, the first 16 bytes of SHA-256 in groups of
/// two. `fingerprint_words` gives an easier form.
pub fn fingerprint(public_key: &PublicKey) -> String {
    let digest = public_key.digest();
    digest[..16]
        .chunks(2)
        .map(|pair| format!("{:02x}{:02x}", pair[0], pair[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ways to make the identities a test runs with: legacy ones, and ones
    /// with post-quantum keys.
    fn kinds() -> [fn() -> Identity; 2] {
        [Identity::generate_legacy, Identity::generate]
    }

    /// `sealed` with its sender's name `from` changed to `to`.
    fn renamed(sealed: &[u8], from: &str, to: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let start = usize::from(sealed[0] == SUITE_HYBRID);
        out.extend_from_slice(&sealed[..start]);
        put_bytes(&mut out, to.as_bytes());
        out.extend_from_slice(&sealed[start + 4 + from.len()..]);
        out
    }

    #[test]
    fn fingerprint_progress_follows_someone_typing() {
        let code = fingerprint_words(Identity::generate().public_key());
        let words: Vec<&str> = code.split(' ').collect();

        let empty = fingerprint_progress("");
        assert_eq!((empty.words, empty.complete), (0, false));

        // The word being typed isn't wrong yet, if it starts a real word.
        let typing = format!("{} {}", words[0], &words[1][..2]);
        let progress = fingerprint_progress(&typing);
        assert_eq!(progress.words, 2);
        assert!(progress.unknown.is_empty(), "{:?}", progress.unknown);

        // Once something follows it, or if no word starts that way, it is.
        assert_eq!(fingerprint_progress("zzz").unknown, ["zzz"]);
        assert_eq!(fingerprint_progress("aband ").unknown, ["aband"]);

        let whole = fingerprint_progress(&code);
        assert!(whole.complete && whole.unknown.is_empty());
        assert_eq!(whole.words, FINGERPRINT_WORDS);
        assert!(fingerprint_progress(&code.to_uppercase().replace(' ', "-")).complete);
        assert!(fingerprint_progress("0123456789abcdef0123456789ABCDEF").complete);
    }

    #[test]
    fn a_wrapped_identity_opens_only_with_its_kek_and_user() {
        for make in kinds() {
            let id = make();
            let kek = Key::random();
            let wrapped = id.wrap(&kek, "alice");
            let back = Identity::unwrap(&kek, "alice", &wrapped).unwrap();
            assert_eq!(back.public_key(), id.public_key());
            assert_eq!(back.is_legacy(), id.is_legacy());
            assert!(Identity::unwrap(&Key::random(), "alice", &wrapped).is_err());
            assert!(Identity::unwrap(&kek, "bob", &wrapped).is_err());
        }
    }

    #[test]
    fn an_upgraded_identity_keeps_its_x25519_key_and_old_items() {
        let (old, carol) = (Identity::generate_legacy(), Identity::generate_legacy());
        let key = Key::random();
        let grant = seal_grant(&carol, "carol", old.public_key(), 42, 3, &key).unwrap();
        let new = old.upgraded();
        assert!(!new.is_legacy() && new.public_key().can_receive_hybrid());
        assert_eq!(new.public_key().x25519(), old.public_key().x25519());
        assert_ne!(new.public_key(), old.public_key());
        assert_eq!(
            new.open_grant(carol.public_key(), 42, &grant).unwrap(),
            (3, key)
        );
        // The keys for what the account seals to itself change with the
        // new root. So the old key must open those items to seal them again.
        assert_ne!(
            new.derive_key("pins").as_bytes(),
            old.derive_key("pins").as_bytes()
        );
    }

    #[test]
    fn a_grant_opens_for_its_grantee_inode_and_sender_only() {
        for make in kinds() {
            let (alice, bob, carol) = (make(), make(), make());
            let key = Key::random();
            let grant = seal_grant(&carol, "carol", alice.public_key(), 42, 3, &key).unwrap();
            assert_eq!(
                sealed_suite(&grant),
                carol.suite_to(alice.public_key()).unwrap()
            );
            assert_eq!(grant_sender(&grant).unwrap(), "carol");
            let (version, opened) = alice.open_grant(carol.public_key(), 42, &grant).unwrap();
            assert_eq!((version, opened), (3, key));
            assert!(bob.open_grant(carol.public_key(), 42, &grant).is_err());
            assert!(alice.open_grant(carol.public_key(), 43, &grant).is_err());
            assert!(
                alice.open_grant(bob.public_key(), 42, &grant).is_err(),
                "only its real sender's key opens it"
            );
        }
    }

    #[test]
    fn a_grant_cant_be_relabelled_or_reflected() {
        for make in kinds() {
            let (alice, carol) = (make(), make());
            let key = Key::random();
            let grant = seal_grant(&carol, "carol", alice.public_key(), 42, 3, &key).unwrap();
            let relabelled = renamed(&grant, "carol", "dave");
            assert!(
                alice
                    .open_grant(carol.public_key(), 42, &relabelled)
                    .is_err()
            );
            // In the legacy suite, carol and alice share one box key in both
            // directions. So a grant from alice to carol would open for
            // alice as "from carol", but the box names its sender and
            // grantee inside.
            let back = seal_grant(&alice, "alice", carol.public_key(), 42, 3, &key).unwrap();
            let reflected = renamed(&back, "alice", "carol");
            assert!(
                alice
                    .open_grant(carol.public_key(), 42, &reflected)
                    .is_err()
            );
            assert!(alice.open_grant(carol.public_key(), 42, &back).is_err());
        }
    }

    #[test]
    fn a_hybrid_grant_is_signed_by_its_sender() {
        let (alice, carol, eve) = (
            Identity::generate(),
            Identity::generate(),
            Identity::generate(),
        );
        let key = Key::random();
        let grant = seal_grant(&carol, "carol", alice.public_key(), 42, 3, &key).unwrap();
        assert_eq!(sealed_suite(&grant), SUITE_HYBRID);
        // Eve knows alice's public key, so she can seal to her, but she
        // can't sign as carol.
        let forged = seal_grant(&eve, "carol", alice.public_key(), 42, 3, &key).unwrap();
        assert!(alice.open_grant(carol.public_key(), 42, &forged).is_err());
        let mut tampered = grant.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(alice.open_grant(carol.public_key(), 42, &tampered).is_err());
    }

    #[test]
    fn mixed_identities_use_the_legacy_suite_until_the_floor_forbids_it() {
        let (new, old) = (Identity::generate(), Identity::generate_legacy());
        let key = Key::random();
        let to_old = seal_grant(&new, "new", old.public_key(), 1, 1, &key).unwrap();
        let to_new = seal_grant(&old, "old", new.public_key(), 1, 1, &key).unwrap();
        assert_eq!(sealed_suite(&to_old), SUITE_LEGACY);
        assert_eq!(sealed_suite(&to_new), SUITE_LEGACY);
        assert_eq!(
            old.open_grant(new.public_key(), 1, &to_old).unwrap(),
            (1, key.clone())
        );
        assert_eq!(
            new.open_grant(old.public_key(), 1, &to_new).unwrap(),
            (1, key.clone())
        );

        new.set_floor(SUITE_HYBRID);
        assert_eq!(new.floor(), SUITE_HYBRID);
        assert!(new.open_grant(old.public_key(), 1, &to_new).is_err());
        assert!(seal_grant(&new, "new", old.public_key(), 1, 1, &key).is_err());
        let label = seal_label(new.public_key(), 1, b"x").unwrap();
        assert_eq!(new.open_label(1, &label).unwrap(), b"x");

        // A legacy identity has no other suite to go up to.
        old.set_floor(SUITE_HYBRID);
        assert_eq!(old.floor(), SUITE_LEGACY);
    }

    #[test]
    fn a_label_opens_for_its_grantee_and_inode_only() {
        for make in kinds() {
            let alice = make();
            let label = seal_label(alice.public_key(), 7, b"photos").unwrap();
            let suite = u8::from(!alice.is_legacy());
            assert_eq!(label_suite(&label), suite);
            assert_eq!(alice.open_label(7, &label).unwrap(), b"photos");
            assert!(alice.open_label(8, &label).is_err());
            assert!(make().open_label(7, &label).is_err());
        }
    }

    #[test]
    fn a_legacy_label_that_starts_like_a_hybrid_one_still_opens() {
        let new = Identity::generate_legacy().upgraded();
        let legacy = PublicKey::legacy(*new.public_key().x25519());
        let label = std::iter::repeat_with(|| seal_label(&legacy, 7, b"photos").unwrap())
            .find(|label| label[0] == UNSIGNED_LABEL_HYBRID)
            .unwrap();
        assert_eq!(new.open_label(7, &label).unwrap(), b"photos");
        assert_eq!(label_suite(&label), SUITE_LEGACY);
    }

    #[test]
    fn a_snapshots_identity_opens_legacy_grants_and_labels_but_nothing_else() {
        let old = Identity::generate_legacy();
        let new = old.upgraded();
        let carol = Identity::generate_legacy();
        let key = Key::random();
        let grant = seal_grant(&carol, "carol", old.public_key(), 1, 1, &key).unwrap();
        let label = seal_signed_label(&carol, "carol", old.public_key(), 1, b"x").unwrap();
        let what = Introduced {
            subject: "dave".into(),
            key: old.public_key().clone(),
            replaces: None,
        };
        let intro = seal_introduction(&carol, "carol", old.public_key(), &what).unwrap();

        let past = new.for_snapshots();
        new.set_floor(SUITE_HYBRID);
        assert_eq!(past.floor(), SUITE_HYBRID, "the floor is shared");
        assert!(new.open_grant(carol.public_key(), 1, &grant).is_err());
        assert_eq!(
            past.open_grant(carol.public_key(), 1, &grant).unwrap(),
            (1, key.clone())
        );
        assert_eq!(
            past.open_signed_label(carol.public_key(), 1, &label)
                .unwrap(),
            b"x"
        );
        assert!(past.open_introduction(carol.public_key(), &intro).is_err());
        assert!(seal_grant(&past, "me", carol.public_key(), 1, 1, &key).is_err());
    }

    #[test]
    fn an_introduction_opens_only_with_its_introducers_key() {
        for make in kinds() {
            let (alice, bob, eve) = (make(), make(), make());
            let what = Introduced {
                subject: "carol".into(),
                key: make().public_key().clone(),
                replaces: Some(make().public_key().clone()),
            };
            let sealed = seal_introduction(&alice, "alice", bob.public_key(), &what).unwrap();
            assert_eq!(introducer_of(&sealed).unwrap(), "alice");
            assert_eq!(
                bob.open_introduction(alice.public_key(), &sealed).unwrap(),
                what
            );
            // Not with another introducer's key, and not for another recipient.
            assert!(bob.open_introduction(eve.public_key(), &sealed).is_err());
            assert!(eve.open_introduction(alice.public_key(), &sealed).is_err());
            // Eve can't make one that claims to be alice's.
            let forged = seal_introduction(&eve, "alice", bob.public_key(), &what).unwrap();
            assert!(bob.open_introduction(alice.public_key(), &forged).is_err());
            // Nor rename the introducer in front of a real one.
            let renamed = renamed(&sealed, "alice", "alicf");
            assert!(bob.open_introduction(alice.public_key(), &renamed).is_err());
            let mut tampered = sealed.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(
                bob.open_introduction(alice.public_key(), &tampered)
                    .is_err()
            );
        }
    }

    #[test]
    fn a_legacy_introduction_cant_name_a_post_quantum_key() {
        let (alice, bob) = (Identity::generate(), Identity::generate_legacy());
        let what = Introduced {
            subject: "carol".into(),
            key: Identity::generate().public_key().clone(),
            replaces: None,
        };
        assert!(seal_introduction(&alice, "alice", bob.public_key(), &what).is_err());
    }

    #[test]
    fn a_signed_label_opens_only_with_its_signers_key() {
        for make in kinds() {
            let (alice, bob, eve) = (make(), make(), make());
            let label = seal_signed_label(&bob, "bob", alice.public_key(), 7, b"photos").unwrap();
            assert_eq!(label_signer(&label), Some("bob"));
            assert_eq!(label_suite(&label), u8::from(!alice.is_legacy()));
            assert_eq!(
                alice
                    .open_signed_label(bob.public_key(), 7, &label)
                    .unwrap(),
                b"photos"
            );
            assert!(
                alice
                    .open_signed_label(bob.public_key(), 8, &label)
                    .is_err()
            );
            assert!(
                alice
                    .open_signed_label(eve.public_key(), 7, &label)
                    .is_err()
            );
            assert!(eve.open_signed_label(bob.public_key(), 7, &label).is_err());

            // Eve can't make one that claims to be bob's.
            let forged = seal_signed_label(&eve, "bob", alice.public_key(), 7, b"bills").unwrap();
            assert!(
                alice
                    .open_signed_label(bob.public_key(), 7, &forged)
                    .is_err()
            );

            // A grantee can seal their own, which holds whatever the sharer
            // does later.
            let mine =
                seal_signed_label(&alice, "alice", alice.public_key(), 7, b"photos").unwrap();
            assert_eq!(
                alice
                    .open_signed_label(alice.public_key(), 7, &mine)
                    .unwrap(),
                b"photos"
            );

            // An unsigned label isn't taken for a signed one.
            let plain = seal_label(alice.public_key(), 7, b"photos").unwrap();
            assert!(
                alice
                    .open_signed_label(bob.public_key(), 7, &plain)
                    .is_err()
            );
        }
    }

    #[test]
    fn a_key_change_proof_from_an_identity_checks() {
        let old = Identity::generate_legacy();
        let new = old.upgraded();
        let proof = old.prove_key_change("alice", new.public_key()).unwrap();
        assert_eq!(
            check_key_change("alice", old.public_key(), new.public_key(), &proof).unwrap(),
            ChangeProof::Vouched
        );
        let newer = Identity::generate();
        let proof = new.prove_key_change("alice", newer.public_key()).unwrap();
        assert_eq!(
            check_key_change("alice", new.public_key(), newer.public_key(), &proof).unwrap(),
            ChangeProof::KeyChangeKey
        );
        assert!(check_key_change("bob", new.public_key(), newer.public_key(), &proof).is_err());
    }

    #[test]
    fn the_word_list_is_the_bip39_one() {
        use crate::wordlist::WORDS;
        assert_eq!((WORDS[0], WORDS[2047]), ("abandon", "zoo"));
        assert!(WORDS.windows(2).all(|w| w[0] < w[1]), "sorted, no repeats");
        let mut prefixes: Vec<&str> = WORDS.iter().map(|w| &w[..w.len().min(4)]).collect();
        prefixes.dedup();
        assert_eq!(prefixes.len(), 2048, "no two share four letters");
    }

    #[test]
    fn a_fingerprint_matches_in_either_form_and_only_its_key() {
        let a = Identity::generate().public_key().clone();
        let b = Identity::generate().public_key().clone();
        let words = fingerprint_words(&a);
        assert_eq!(words.split(' ').count(), FINGERPRINT_WORDS);
        assert_eq!(fingerprint_words(&a), words, "stable");
        assert!(fingerprint_matches(&a, &words).unwrap());
        assert!(fingerprint_matches(&a, &words.to_uppercase().replace(' ', "-")).unwrap());
        assert!(fingerprint_matches(&a, &fingerprint(&a)).unwrap());
        assert!(fingerprint_matches(&a, &fingerprint(&a).replace(' ', "")).unwrap());
        assert!(!fingerprint_matches(&b, &words).unwrap());
        assert!(!fingerprint_matches(&b, &fingerprint(&a)).unwrap());
        // One word changed to another real word is a mismatch, not a match.
        let mut one_off: Vec<&str> = words.split(' ').collect();
        one_off[11] = if one_off[11] == "zoo" {
            "abandon"
        } else {
            "zoo"
        };
        assert!(!fingerprint_matches(&a, &one_off.join(" ")).unwrap());
        // Text in neither form is an error, so a typo is not read as
        // another key.
        assert!(fingerprint_matches(&a, "not a fingerprint").is_err());
        let typo = words.replacen(one_off[0], "zzzz", 1);
        assert!(fingerprint_matches(&a, &typo).is_err());
        assert!(fingerprint_matches(&a, &fingerprint(&a)[..20]).is_err());
    }

    #[test]
    fn fingerprints_are_stable_and_distinct() {
        let a = Identity::generate().public_key().clone();
        let b = Identity::generate().public_key().clone();
        assert_eq!(fingerprint(&a), fingerprint(&a));
        assert_ne!(fingerprint(&a), fingerprint(&b));
        assert_eq!(fingerprint(&a).len(), 8 * 4 + 7);
        // A legacy key's fingerprint is the SHA-256 of its 32 bytes, so
        // the fingerprints people already compared stay the same.
        use sha2::Digest;
        let legacy = Identity::generate_legacy().public_key().clone();
        let digest = sha2::Sha256::digest(legacy.as_bytes());
        let start = format!("{:02x}{:02x} ", digest[0], digest[1]);
        assert!(fingerprint(&legacy).starts_with(&start));
    }
}
