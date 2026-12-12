//! Backup encryption: the store's backup file, sealed so that only the
//! holder of an operator key pair can read it.
//!
//! - Each backup has its own random data key. The data key is sealed to
//!   the operator's public key (X25519 and ML-KEM-768; X25519 alone for an
//!   older key), from no one, so the servers that take backups can seal but
//!   never open one.
//! - The backup file is cut into parts. Each part is sealed under the data
//!   key, bound to the backup's name, its index, and whether it is the
//!   last. So a part does not open in another place or another backup,
//!   and a cut-short file does not open as whole.

use crypto_box::SecretKey;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::pq::{
    KemSecret, PublicKey, Recipient, X25519_LEN, open_anonymous, seal_anonymous, x25519_public,
};
use crate::{Error, KEY_LEN, Key, aad, open, seal};

const KEM_SEED_LEN: usize = 64;
/// The length of a hybrid key pair's `to_bytes`.
const HYBRID_SECRET_LEN: usize = X25519_LEN + KEM_SEED_LEN;

/// What a sealed data key is, so a seal for something else can't pass for
/// one.
const DATA_KEY_DOMAIN: &[u8] = b"raft5fs/backup-key-1";
/// Starts a data key sealed with X25519 and ML-KEM.
const DATA_KEY_HYBRID: &[u8] = &[1];
/// The length of a data key sealed with X25519 alone: an ephemeral key, a
/// tag and the key. It has no header, so its length is what tells it apart.
const LEGACY_DATA_KEY_LEN: usize = X25519_LEN + 16 + KEY_LEN;

/// The operator's key pair. Only the public key goes on the servers.
///
/// - A new pair is hybrid: X25519 and ML-KEM-768. Someone has to break both
///   to open a backup.
/// - A legacy pair is X25519 alone. It still opens the backups sealed to it.
pub struct BackupKeyPair {
    x25519: Zeroizing<[u8; X25519_LEN]>,
    /// The ML-KEM key, with the seed it is made from. `None` for a legacy
    /// pair.
    kem: Option<(Zeroizing<[u8; KEM_SEED_LEN]>, KemSecret)>,
    public: PublicKey,
}

impl BackupKeyPair {
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0; HYBRID_SECRET_LEN]);
        OsRng.fill_bytes(bytes.as_mut());
        Self::from_bytes(bytes.as_ref()).expect("a fresh key pair reads back")
    }

    /// Reads what `to_bytes` gives: 32 bytes are a legacy pair, 96 a hybrid
    /// one.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != X25519_LEN && bytes.len() != HYBRID_SECRET_LEN {
            return Err(Error("a backup key"));
        }
        let (x25519, seed) = bytes.split_at(X25519_LEN);
        let x25519: Zeroizing<[u8; X25519_LEN]> = Zeroizing::new(x25519.try_into().unwrap());
        let x25519_public = x25519_public(&x25519);
        if seed.is_empty() {
            return Ok(Self {
                x25519,
                kem: None,
                public: PublicKey::legacy(x25519_public),
            });
        }
        let seed: Zeroizing<[u8; KEM_SEED_LEN]> = Zeroizing::new(seed.try_into().unwrap());
        let kem = KemSecret::from_seed(ml_kem::Seed::from(*seed));
        let public = PublicKey::build(
            x25519_public,
            Some(kem.encapsulation_key().clone()),
            None,
            None,
        );
        Ok(Self {
            x25519,
            kem: Some((seed, kem)),
            public,
        })
    }

    /// The private key, to store offline.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(HYBRID_SECRET_LEN));
        out.extend_from_slice(self.x25519.as_ref());
        if let Some((seed, _)) = &self.kem {
            out.extend_from_slice(seed.as_ref());
        }
        out
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Opens a data key that `seal_data_key` sealed to this key pair. Fails
    /// for one sealed to the other kind of key.
    pub fn open_data_key(&self, sealed: &[u8]) -> Result<Key, Error> {
        let what = "a backup's data key";
        let plain = match (&self.kem, is_legacy_data_key(sealed)) {
            (None, true) => SecretKey::from_bytes(*self.x25519)
                .unseal(sealed)
                .map_err(|_| Error(what))?,
            (Some((_, kem)), false) if sealed.starts_with(DATA_KEY_HYBRID) => open_anonymous(
                &Recipient {
                    x25519: &self.x25519,
                    kem,
                    public: &self.public,
                },
                DATA_KEY_DOMAIN,
                DATA_KEY_HYBRID.len(),
                sealed,
                what,
            )?,
            _ => return Err(Error(what)),
        };
        Key::from_slice(&Zeroizing::new(plain)).map_err(|_| Error(what))
    }
}

/// Seals a backup's data key to the operator's `public_key`, with ML-KEM if
/// the key has it.
pub fn seal_data_key(public_key: &PublicKey, key: &Key) -> Result<Vec<u8>, Error> {
    if public_key.can_receive_hybrid() {
        return seal_anonymous(public_key, DATA_KEY_DOMAIN, DATA_KEY_HYBRID, key.as_bytes());
    }
    crypto_box::PublicKey::from_bytes(*public_key.x25519())
        .seal(&mut OsRng, key.as_bytes())
        .map_err(|_| Error("a backup public key"))
}

/// Whether a sealed data key was sealed with X25519 alone.
pub fn is_legacy_data_key(sealed: &[u8]) -> bool {
    sealed.len() == LEGACY_DATA_KEY_LEN
}

fn part_aad(name: &str, index: u32, last: bool) -> Vec<u8> {
    aad(
        "backup-part",
        &[name.as_bytes(), &index.to_be_bytes(), &[last as u8]],
    )
}

/// Seals part `index` of backup `name`. `last` marks the final part.
pub fn seal_part(key: &Key, name: &str, index: u32, last: bool, plain: &[u8]) -> Vec<u8> {
    seal(key, &part_aad(name, index, last), plain)
}

pub fn open_part(
    key: &Key,
    name: &str,
    index: u32,
    last: bool,
    sealed: &[u8],
) -> Result<Vec<u8>, Error> {
    open(key, &part_aad(name, index, last), sealed, "a backup part")
}

/// The SHA-256 of a stored part, to find a part damaged at rest before
/// trying to open it.
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key pair of X25519 alone.
    fn legacy_pair() -> BackupKeyPair {
        BackupKeyPair::from_bytes(Key::random().as_bytes()).unwrap()
    }

    #[test]
    fn parts_round_trip() {
        let pair = BackupKeyPair::generate();
        let key = Key::random();
        let sealed_key = seal_data_key(pair.public_key(), &key).unwrap();
        let opened = pair.open_data_key(&sealed_key).unwrap();
        assert_eq!(opened, key);

        let part = seal_part(&key, "nightly", 3, true, b"store contents");
        assert_eq!(
            open_part(&opened, "nightly", 3, true, &part).unwrap(),
            b"store contents"
        );
    }

    #[test]
    fn a_part_opens_only_in_its_place() {
        let key = Key::random();
        let part = seal_part(&key, "nightly", 3, false, b"data");
        assert!(open_part(&key, "nightly", 4, false, &part).is_err());
        assert!(open_part(&key, "weekly", 3, false, &part).is_err());
        assert!(open_part(&key, "nightly", 3, true, &part).is_err());
        assert!(open_part(&Key::random(), "nightly", 3, false, &part).is_err());
    }

    #[test]
    fn only_the_operator_opens_the_data_key() {
        for (pair, other) in [
            (BackupKeyPair::generate(), BackupKeyPair::generate()),
            (legacy_pair(), legacy_pair()),
        ] {
            let key = Key::random();
            let mut sealed = seal_data_key(pair.public_key(), &key).unwrap();
            assert!(other.open_data_key(&sealed).is_err());
            let restored = BackupKeyPair::from_bytes(&pair.to_bytes()).unwrap();
            assert_eq!(restored.public_key(), pair.public_key());
            assert_eq!(restored.open_data_key(&sealed).unwrap(), key);
            *sealed.last_mut().unwrap() ^= 1;
            assert!(pair.open_data_key(&sealed).is_err());
        }
        assert!(BackupKeyPair::from_bytes(&[7; 33]).is_err());
    }

    /// Breaking X25519 gives away the X25519 half of a hybrid pair. That
    /// half alone opens nothing sealed to the pair.
    #[test]
    fn the_x25519_half_alone_opens_no_hybrid_data_key() {
        let pair = BackupKeyPair::generate();
        let sealed = seal_data_key(pair.public_key(), &Key::random()).unwrap();
        assert!(!is_legacy_data_key(&sealed));
        let half = BackupKeyPair::from_bytes(&pair.to_bytes()[..X25519_LEN]).unwrap();
        assert!(half.open_data_key(&sealed).is_err());
        let mut guess = pair.to_bytes();
        guess[X25519_LEN] ^= 1;
        let guess = BackupKeyPair::from_bytes(&guess).unwrap();
        assert!(guess.open_data_key(&sealed).is_err());
    }

    /// A data key sealed by an earlier version to an earlier version's key
    /// pair. Old backups must stay readable.
    #[test]
    fn an_old_backups_data_key_still_opens() {
        let secret = SecretKey::generate(&mut OsRng);
        let key = Key::random();
        let sealed = secret
            .public_key()
            .seal(&mut OsRng, key.as_bytes())
            .unwrap();
        assert!(is_legacy_data_key(&sealed));
        let pair = BackupKeyPair::from_bytes(&secret.to_bytes()).unwrap();
        assert_eq!(pair.public_key().as_bytes(), secret.public_key().as_bytes());
        assert_eq!(pair.open_data_key(&sealed).unwrap(), key);
        // A new pair can't open it, so the old one must be kept.
        assert!(BackupKeyPair::generate().open_data_key(&sealed).is_err());
    }
}
