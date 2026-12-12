//! Post-quantum keys, and the hybrid seal that uses them.
//!
//! An account's public key is a **key bundle**: a list of keys, each with
//! its algorithm. Its encoding is what the servers keep and what a
//! fingerprint covers.
//!
//! - Exactly 32 bytes is a legacy key: X25519 alone.
//! - Anything else is `BUNDLE_VERSION`, then entries of `[algorithm u8]
//!   [length u16][key]`, in rising algorithm order. Entries with an
//!   algorithm this code doesn't know are kept (the fingerprint covers
//!   them) but not used, so a client can still seal to a bundle that a
//!   newer client made.
//!
//! **Suites** say how a sealed item was made. Each sealed format starts
//! with a byte that tells them apart (see `identity`).
//!
//! - `SUITE_LEGACY`: an X25519 box. Proof of the sender and secrecy both
//!   rest on X25519 alone.
//! - `SUITE_HYBRID`: X25519 and ML-KEM-768 for secrecy, ML-DSA-65 for
//!   proof of the sender. Secrecy holds if either X25519 or ML-KEM holds.
//!   Proof holds if ML-DSA holds; the static X25519 exchange in the key
//!   also proves the sender while X25519 holds.
//!
//! An account's **floor** is the lowest suite it accepts. Once it is
//! `SUITE_HYBRID`, the account neither makes nor opens legacy items, so a
//! server can't make it fall back to X25519 alone.
//!
//! **Key changes.** A new bundle is proved by the old one: with its
//! SLH-DSA key (hash-based, so it holds even if both elliptic curves and
//! lattices fall), or, for a legacy key that has none, with an XEdDSA
//! signature by its X25519 key. The second proves only as much as X25519
//! does, so clients mark such keys for checking in person.

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::{Scalar, clamp_integer};
use ml_dsa::{EncodedVerifyingKey, Keypair, MlDsa65};
use ml_kem::MlKem768;
use ml_kem::kem::{Decapsulate, KeyExport};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256, Sha512};
use slh_dsa::Sha2_128s;
use zeroize::Zeroizing;

use crate::{Error, KEY_LEN, Key, Reader, open, put_bytes, seal};

/// Legacy: X25519 boxes.
pub const SUITE_LEGACY: u8 = 0;
/// X25519 + ML-KEM-768 for secrecy, ML-DSA-65 for proof of the sender.
pub const SUITE_HYBRID: u8 = 1;

const BUNDLE_VERSION: u8 = 1;
const ALG_X25519: u8 = 1;
const ALG_ML_KEM_768: u8 = 2;
const ALG_ML_DSA_65: u8 = 3;
const ALG_SLH_DSA_128S: u8 = 4;

pub(crate) const X25519_LEN: usize = 32;
const ML_KEM_KEY_LEN: usize = 1184;
pub(crate) const ML_KEM_CIPHERTEXT_LEN: usize = 1088;
const ML_DSA_KEY_LEN: usize = 1952;
const ML_DSA_SIGNATURE_LEN: usize = 3309;
const SLH_DSA_KEY_LEN: usize = 32;
const SLH_DSA_SIGNATURE_LEN: usize = 7856;
const XEDDSA_SIGNATURE_LEN: usize = 64;

type KemPublic = ml_kem::EncapsulationKey<MlKem768>;
pub(crate) type KemSecret = ml_kem::DecapsulationKey<MlKem768>;
type SigPublic = ml_dsa::VerifyingKey<MlDsa65>;
pub(crate) type SigSecret = ml_dsa::SigningKey<MlDsa65>;
type ChangePublic = slh_dsa::VerifyingKey<Sha2_128s>;
type ChangeSecret = slh_dsa::SigningKey<Sha2_128s>;

/// An account's public key bundle. Two are equal when their encodings
/// are.
#[derive(Clone)]
pub struct PublicKey {
    bytes: Vec<u8>,
    x25519: [u8; X25519_LEN],
    kem: Option<Box<KemPublic>>,
    sig: Option<Box<SigPublic>>,
    change: Option<Box<ChangePublic>>,
}

impl PublicKey {
    /// A legacy key: X25519 alone.
    pub fn legacy(x25519: [u8; X25519_LEN]) -> Self {
        Self {
            bytes: x25519.to_vec(),
            x25519,
            kem: None,
            sig: None,
            change: None,
        }
    }

    /// Reads a bundle in the encoding `as_bytes` gives. Fails on a bundle
    /// with no X25519 key, a key of the wrong length, entries out of
    /// order, or an ML-KEM key that isn't valid.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let what = "a public key";
        if bytes.len() == X25519_LEN {
            return Ok(Self::legacy(bytes.try_into().unwrap()));
        }
        let mut r = Reader::new(bytes, what);
        if r.take(1)?[0] != BUNDLE_VERSION {
            return Err(Error(what));
        }
        let mut key = Self::legacy([0; X25519_LEN]);
        let mut have_x25519 = false;
        let mut last = 0u8;
        while !r.is_empty() {
            let alg = r.take(1)?[0];
            if alg <= last {
                return Err(Error(what));
            }
            last = alg;
            let len = u16::from_be_bytes(r.take(2)?.try_into().unwrap()) as usize;
            let body = r.take(len)?;
            let want = match alg {
                ALG_X25519 => X25519_LEN,
                ALG_ML_KEM_768 => ML_KEM_KEY_LEN,
                ALG_ML_DSA_65 => ML_DSA_KEY_LEN,
                ALG_SLH_DSA_128S => SLH_DSA_KEY_LEN,
                _ => len,
            };
            if len != want {
                return Err(Error(what));
            }
            match alg {
                ALG_X25519 => {
                    key.x25519 = body.try_into().map_err(|_| Error(what))?;
                    have_x25519 = true;
                }
                ALG_ML_KEM_768 => {
                    let encoded =
                        ml_kem::kem::Key::<KemPublic>::try_from(body).map_err(|_| Error(what))?;
                    key.kem = Some(Box::new(KemPublic::new(&encoded).map_err(|_| Error(what))?));
                }
                ALG_ML_DSA_65 => {
                    let encoded =
                        EncodedVerifyingKey::<MlDsa65>::try_from(body).map_err(|_| Error(what))?;
                    key.sig = Some(Box::new(SigPublic::decode(&encoded)));
                }
                ALG_SLH_DSA_128S => {
                    key.change = Some(Box::new(
                        ChangePublic::try_from(body).map_err(|_| Error(what))?,
                    ));
                }
                _ => {}
            }
        }
        if !have_x25519 {
            return Err(Error(what));
        }
        key.bytes = bytes.to_vec();
        Ok(key)
    }

    pub(crate) fn build(
        x25519: [u8; X25519_LEN],
        kem: Option<KemPublic>,
        sig: Option<SigPublic>,
        change: Option<ChangePublic>,
    ) -> Self {
        let mut bytes = vec![BUNDLE_VERSION];
        let mut entry = |alg: u8, body: &[u8]| {
            bytes.push(alg);
            bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
            bytes.extend_from_slice(body);
        };
        entry(ALG_X25519, &x25519);
        if let Some(kem) = &kem {
            entry(ALG_ML_KEM_768, &kem.to_bytes());
        }
        if let Some(sig) = &sig {
            entry(ALG_ML_DSA_65, &sig.encode());
        }
        if let Some(change) = &change {
            entry(ALG_SLH_DSA_128S, &change.to_bytes());
        }
        Self {
            bytes,
            x25519,
            kem: kem.map(Box::new),
            sig: sig.map(Box::new),
            change: change.map(Box::new),
        }
    }

    /// The encoding: what the servers keep, and what a fingerprint covers.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn x25519(&self) -> &[u8; X25519_LEN] {
        &self.x25519
    }

    /// Whether this is a legacy key: X25519 alone.
    pub fn is_legacy(&self) -> bool {
        self.bytes.len() == X25519_LEN
    }

    /// Whether items can be sealed to this key with `SUITE_HYBRID`.
    pub fn can_receive_hybrid(&self) -> bool {
        self.kem.is_some()
    }

    /// Whether this key can prove what it sealed with `SUITE_HYBRID`.
    pub fn can_sign(&self) -> bool {
        self.sig.is_some()
    }

    /// Whether this key has a key-change key (SLH-DSA).
    pub fn can_prove_changes(&self) -> bool {
        self.change.is_some()
    }

    /// SHA-256 of the encoding.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.bytes).into()
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for PublicKey {}

impl std::hash::Hash for PublicKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

/// Keys sort by their encoding, so lists of them have one order.
impl PartialOrd for PublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PublicKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.bytes.cmp(&other.bytes)
    }
}

impl TryFrom<&[u8]> for PublicKey {
    type Error = Error;
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<Vec<u8>> for PublicKey {
    type Error = Error;
    fn try_from(bytes: Vec<u8>) -> Result<Self, Error> {
        Self::from_bytes(&bytes)
    }
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({})", crate::identity::fingerprint(self))
    }
}

/// An account's post-quantum secrets, and the root its own keys come
/// from. Each key is kept as its seed, from which the key is made again.
pub(crate) struct PqSecret {
    /// The root of the keys the account seals things to itself with
    /// (`Identity::derive_key`).
    pub(crate) root: Key,
    kem_seed: Zeroizing<[u8; 64]>,
    pub(crate) kem: KemSecret,
    sig_seed: Zeroizing<[u8; 32]>,
    pub(crate) sig: SigSecret,
    change: ChangeSecret,
}

/// The length of `PqSecret::to_bytes`.
pub(crate) const PQ_SECRET_LEN: usize = KEY_LEN + 64 + 32 + 64;

impl PqSecret {
    pub(crate) fn generate() -> Self {
        let mut bytes = Zeroizing::new([0; PQ_SECRET_LEN]);
        OsRng.fill_bytes(bytes.as_mut());
        // An SLH-DSA key is three 16-byte seeds and its tree's root, made
        // from them. Make the root once here, and keep it with the seeds.
        let change = ChangeSecret::slh_keygen_internal(
            &bytes[KEY_LEN + 96..KEY_LEN + 112],
            &bytes[KEY_LEN + 112..KEY_LEN + 128],
            &bytes[KEY_LEN + 128..KEY_LEN + 144],
        );
        bytes[KEY_LEN + 96..].copy_from_slice(&change.to_bytes());
        Self::from_bytes(bytes.as_ref()).expect("a fresh secret reads back")
    }

    pub(crate) fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(PQ_SECRET_LEN));
        out.extend_from_slice(self.root.as_bytes());
        out.extend_from_slice(self.kem_seed.as_ref());
        out.extend_from_slice(self.sig_seed.as_ref());
        out.extend_from_slice(&self.change.to_bytes());
        out
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let what = "the account's private key";
        if bytes.len() != PQ_SECRET_LEN {
            return Err(Error(what));
        }
        let root = Key::from_slice(&bytes[..KEY_LEN])?;
        let kem_seed: Zeroizing<[u8; 64]> =
            Zeroizing::new(bytes[KEY_LEN..KEY_LEN + 64].try_into().unwrap());
        let sig_seed: Zeroizing<[u8; 32]> =
            Zeroizing::new(bytes[KEY_LEN + 64..KEY_LEN + 96].try_into().unwrap());
        let kem = KemSecret::from_seed(ml_kem::Seed::from(*kem_seed));
        let sig = SigSecret::from_seed(&ml_dsa::B32::from(*sig_seed));
        let change = ChangeSecret::try_from(&bytes[KEY_LEN + 96..]).map_err(|_| Error(what))?;
        Ok(Self {
            root,
            kem_seed,
            kem,
            sig_seed,
            sig,
            change,
        })
    }

    /// The public bundle of these secrets with `x25519`.
    pub(crate) fn public(&self, x25519: [u8; X25519_LEN]) -> PublicKey {
        PublicKey::build(
            x25519,
            Some(self.kem.encapsulation_key().clone()),
            Some(self.sig.verifying_key()),
            Some(self.change.as_ref().clone()),
        )
    }
}

/// The X25519 exchange of `secret` with `public`. Fails for a public key
/// of low order, whose result anyone could know.
pub(crate) fn x25519(
    secret: &[u8; X25519_LEN],
    public: &[u8; X25519_LEN],
) -> Result<[u8; 32], Error> {
    let shared = MontgomeryPoint(*public).mul_clamped(*secret).to_bytes();
    if shared == [0; 32] {
        return Err(Error("a public key"));
    }
    Ok(shared)
}

pub(crate) fn x25519_public(secret: &[u8; X25519_LEN]) -> [u8; X25519_LEN] {
    MontgomeryPoint::mul_base_clamped(*secret).to_bytes()
}

/// The key of one hybrid seal, from every shared secret, bound to both
/// ends' keys and to what travelled in the clear.
fn hybrid_key(
    secrets: &[&[u8]],
    domain: &[u8],
    sender: Option<&PublicKey>,
    recipient: &PublicKey,
    ephemeral: &[u8; X25519_LEN],
    ciphertext: &[u8],
) -> Key {
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    for secret in secrets {
        ikm.extend_from_slice(secret);
    }
    let mut info = Vec::with_capacity(domain.len() + 32 * 3 + ciphertext.len());
    put_bytes(&mut info, domain);
    info.extend_from_slice(&sender.map_or([0; 32], PublicKey::digest));
    info.extend_from_slice(&recipient.digest());
    info.extend_from_slice(ephemeral);
    info.extend_from_slice(ciphertext);
    let hkdf = hkdf::Hkdf::<Sha256>::new(Some(b"raft5fs/hybrid-1"), &ikm);
    let mut key = [0; KEY_LEN];
    hkdf.expand(&info, &mut key)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    Key::from_bytes(key)
}

/// The X25519 and ML-KEM shared secrets of one seal.
type Shared = (Zeroizing<[u8; 32]>, Zeroizing<Vec<u8>>);

/// The ephemeral X25519 key, ML-KEM ciphertext and their shared secrets for
/// one seal to `recipient`.
fn encapsulate(recipient: &PublicKey) -> Result<([u8; X25519_LEN], Vec<u8>, Shared), Error> {
    let kem = recipient
        .kem
        .as_ref()
        .ok_or(Error("a public key without ML-KEM"))?;
    let mut ephemeral = Zeroizing::new([0; X25519_LEN]);
    OsRng.fill_bytes(ephemeral.as_mut());
    let ephemeral_public = x25519_public(&ephemeral);
    let shared = Zeroizing::new(x25519(&ephemeral, recipient.x25519())?);
    let mut m = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(m.as_mut());
    let (ciphertext, kem_shared) = kem.encapsulate_deterministic(&ml_kem::B32::from(*m));
    Ok((
        ephemeral_public,
        ciphertext.to_vec(),
        (shared, Zeroizing::new(kem_shared.to_vec())),
    ))
}

/// The other end of `encapsulate`, for the holder of `x25519_secret` and
/// `kem`.
fn decapsulate(
    x25519_secret: &[u8; X25519_LEN],
    kem: &KemSecret,
    ephemeral: &[u8; X25519_LEN],
    ciphertext: &[u8],
    what: &'static str,
) -> Result<Shared, Error> {
    let shared = Zeroizing::new(x25519(x25519_secret, ephemeral).map_err(|_| Error(what))?);
    let ct = ml_kem::kem::Ciphertext::<MlKem768>::try_from(ciphertext).map_err(|_| Error(what))?;
    let kem_shared = Zeroizing::new(kem.decapsulate(&ct).to_vec());
    Ok((shared, kem_shared))
}

/// What opening a hybrid seal needs: the recipient's X25519 secret and
/// ML-KEM key, and its public bundle.
pub(crate) struct Recipient<'a> {
    pub(crate) x25519: &'a [u8; X25519_LEN],
    pub(crate) kem: &'a KemSecret,
    pub(crate) public: &'a PublicKey,
}

/// What `seal_signed` needs from the sender.
pub(crate) struct Sender<'a> {
    pub(crate) x25519: &'a [u8; X25519_LEN],
    pub(crate) sig: &'a SigSecret,
    pub(crate) public: &'a PublicKey,
}

/// Seals `plain` from `sender` to `recipient`, signed. `header` goes first,
/// in the clear (the format's tag and the sender's name). `domain` says what
/// the item is, so one kind can't be passed off as another.
///
/// The output is `header`, the ephemeral X25519 key, the ML-KEM
/// ciphertext, the sealed `plain`, and an ML-DSA signature of all that and
/// the recipient's key.
pub(crate) fn seal_signed(
    sender: &Sender<'_>,
    recipient: &PublicKey,
    domain: &[u8],
    header: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    let (ephemeral, ciphertext, (shared, kem_shared)) = encapsulate(recipient)?;
    let static_shared = Zeroizing::new(x25519(sender.x25519, recipient.x25519())?);
    let key = hybrid_key(
        &[static_shared.as_ref(), shared.as_ref(), &kem_shared],
        domain,
        Some(sender.public),
        recipient,
        &ephemeral,
        &ciphertext,
    );
    let mut out = header.to_vec();
    out.extend_from_slice(&ephemeral);
    out.extend_from_slice(&ciphertext);
    let body = seal(&key, &out, plain);
    out.extend_from_slice(&body);
    let signature = sender
        .sig
        .expanded_key()
        .sign_deterministic(&signed_message(recipient, &out), domain)
        .map_err(|_| Error("signing"))?;
    out.extend_from_slice(&signature.encode());
    Ok(out)
}

fn signed_message(recipient: &PublicKey, sealed: &[u8]) -> Vec<u8> {
    let mut message = recipient.digest().to_vec();
    message.extend_from_slice(sealed);
    message
}

/// Opens what `seal_signed` sealed with `header_len` bytes of header, if
/// `sender` signed it. Returns the plaintext.
pub(crate) fn open_signed(
    me: &Recipient<'_>,
    sender: &PublicKey,
    domain: &[u8],
    header_len: usize,
    sealed: &[u8],
    what: &'static str,
) -> Result<Vec<u8>, Error> {
    let sig_key = sender.sig.as_ref().ok_or(Error(what))?;
    let split = sealed
        .len()
        .checked_sub(ML_DSA_SIGNATURE_LEN)
        .ok_or(Error(what))?;
    let (signed, signature) = sealed.split_at(split);
    let signature = ml_dsa::Signature::<MlDsa65>::decode(
        &ml_dsa::EncodedSignature::<MlDsa65>::try_from(signature).map_err(|_| Error(what))?,
    )
    .ok_or(Error(what))?;
    if !sig_key.verify_with_context(&signed_message(me.public, signed), domain, &signature) {
        return Err(Error(what));
    }
    let mut r = Reader::new(signed, what);
    let header = r.take(header_len)?;
    let ephemeral: [u8; X25519_LEN] = r.take(X25519_LEN)?.try_into().unwrap();
    let ciphertext = r.take(ML_KEM_CIPHERTEXT_LEN)?;
    let body = r.rest();
    let (shared, kem_shared) = decapsulate(me.x25519, me.kem, &ephemeral, ciphertext, what)?;
    let static_shared =
        Zeroizing::new(x25519(me.x25519, sender.x25519()).map_err(|_| Error(what))?);
    let key = hybrid_key(
        &[static_shared.as_ref(), shared.as_ref(), &kem_shared],
        domain,
        Some(sender),
        me.public,
        &ephemeral,
        ciphertext,
    );
    let mut aad = header.to_vec();
    aad.extend_from_slice(&ephemeral);
    aad.extend_from_slice(ciphertext);
    open(&key, &aad, body, what)
}

/// Seals `plain` to `recipient` from no one: anyone could have made it.
/// The output is `header`, the ephemeral X25519 key, the ML-KEM ciphertext
/// and the sealed `plain`.
pub fn seal_anonymous(
    recipient: &PublicKey,
    domain: &[u8],
    header: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    let (ephemeral, ciphertext, (shared, kem_shared)) = encapsulate(recipient)?;
    let key = hybrid_key(
        &[shared.as_ref(), &kem_shared],
        domain,
        None,
        recipient,
        &ephemeral,
        &ciphertext,
    );
    let mut out = header.to_vec();
    out.extend_from_slice(&ephemeral);
    out.extend_from_slice(&ciphertext);
    let body = seal(&key, &out, plain);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Opens what `seal_anonymous` sealed with `header_len` bytes of header.
pub(crate) fn open_anonymous(
    me: &Recipient<'_>,
    domain: &[u8],
    header_len: usize,
    sealed: &[u8],
    what: &'static str,
) -> Result<Vec<u8>, Error> {
    let mut r = Reader::new(sealed, what);
    let header = r.take(header_len)?;
    let ephemeral: [u8; X25519_LEN] = r.take(X25519_LEN)?.try_into().unwrap();
    let ciphertext = r.take(ML_KEM_CIPHERTEXT_LEN)?;
    let body = r.rest();
    let (shared, kem_shared) = decapsulate(me.x25519, me.kem, &ephemeral, ciphertext, what)?;
    let key = hybrid_key(
        &[shared.as_ref(), &kem_shared],
        domain,
        None,
        me.public,
        &ephemeral,
        ciphertext,
    );
    let mut aad = header.to_vec();
    aad.extend_from_slice(&ephemeral);
    aad.extend_from_slice(ciphertext);
    open(&key, &aad, body, what)
}

// -- XEdDSA -----------------------------------------------------------------

/// XEdDSA (Signal's specification): an Ed25519-style signature made with an
/// X25519 private key, checked with the X25519 public key. Used only to
/// vouch for a legacy account's first post-quantum bundle.
fn xeddsa_sign(secret: &[u8; X25519_LEN], message: &[u8]) -> [u8; XEDDSA_SIGNATURE_LEN] {
    let k = Zeroizing::new(clamp_integer(*secret));
    let point = EdwardsPoint::mul_base_clamped(*k);
    let mut public = point.compress().to_bytes();
    let negative = public[31] >> 7 == 1;
    public[31] &= 0x7f;
    let mut a = Scalar::from_bytes_mod_order(*k);
    if negative {
        a = -a;
    }
    let mut z = Zeroizing::new([0; 64]);
    OsRng.fill_bytes(z.as_mut());
    let mut hash1 = Sha512::new();
    hash1.update([0xfe]);
    hash1.update([0xff; 31]);
    hash1.update(a.as_bytes());
    hash1.update(message);
    hash1.update(z.as_ref());
    let r = Scalar::from_hash(hash1);
    let big_r = (&r * ED25519_BASEPOINT_TABLE).compress().to_bytes();
    let mut hash = Sha512::new();
    hash.update(big_r);
    hash.update(public);
    hash.update(message);
    let h = Scalar::from_hash(hash);
    let s = r + h * a;
    let mut signature = [0; XEDDSA_SIGNATURE_LEN];
    signature[..32].copy_from_slice(&big_r);
    signature[32..].copy_from_slice(s.as_bytes());
    signature
}

/// Whether `signature` is `xeddsa_sign` of `message` by the holder of the
/// X25519 key `public`.
fn xeddsa_verify(public: &[u8; X25519_LEN], message: &[u8], signature: &[u8]) -> bool {
    let Ok(signature) = <[u8; XEDDSA_SIGNATURE_LEN]>::try_from(signature) else {
        return false;
    };
    let Some(point) = MontgomeryPoint(*public).to_edwards(0) else {
        return false;
    };
    let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(
        signature[32..].try_into().unwrap(),
    )) else {
        return false;
    };
    let edwards_public = point.compress().to_bytes();
    let mut hash = Sha512::new();
    hash.update(&signature[..32]);
    hash.update(edwards_public);
    hash.update(message);
    let h = Scalar::from_hash(hash);
    let check = EdwardsPoint::vartime_double_scalar_mul_basepoint(&-h, &point, &s);
    check.compress().to_bytes() == signature[..32]
}

// -- Key changes ------------------------------------------------------------

/// How a key change was proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeProof {
    /// By the old bundle's SLH-DSA key. As strong as the old key was.
    KeyChangeKey,
    /// By the old legacy key's X25519 (XEdDSA). Proves only as much as
    /// X25519 does: check the new key in person.
    Vouched,
}

const PROOF_SLH_DSA: u8 = 1;
const PROOF_XEDDSA: u8 = 2;
const KEY_CHANGE_DOMAIN: &[u8] = b"raft5fs/key-change";

fn key_change_message(user: &str, old: &PublicKey, new: &PublicKey) -> Vec<u8> {
    let mut message = KEY_CHANGE_DOMAIN.to_vec();
    put_bytes(&mut message, user.as_bytes());
    put_bytes(&mut message, old.as_bytes());
    put_bytes(&mut message, new.as_bytes());
    message
}

/// Proves, with the keys behind `old`, that `user`'s key is now `new`.
pub(crate) fn prove_key_change(
    x25519_secret: &[u8; X25519_LEN],
    pq: Option<&PqSecret>,
    user: &str,
    old: &PublicKey,
    new: &PublicKey,
) -> Result<Vec<u8>, Error> {
    let message = key_change_message(user, old, new);
    match pq {
        Some(pq) if old.can_prove_changes() => {
            let mut random = [0; 16];
            OsRng.fill_bytes(&mut random);
            let signature = pq
                .change
                .try_sign_with_context(&message, KEY_CHANGE_DOMAIN, Some(&random))
                .map_err(|_| Error("signing"))?;
            let mut out = vec![PROOF_SLH_DSA];
            out.extend_from_slice(&signature.to_bytes());
            Ok(out)
        }
        _ => {
            let mut out = vec![PROOF_XEDDSA];
            out.extend_from_slice(&xeddsa_sign(x25519_secret, &message));
            Ok(out)
        }
    }
}

/// Checks that `proof` says, with the keys of `old`, that `user`'s key is
/// now `new`. Returns how strong the proof is.
pub fn check_key_change(
    user: &str,
    old: &PublicKey,
    new: &PublicKey,
    proof: &[u8],
) -> Result<ChangeProof, Error> {
    let what = "a key change";
    let message = key_change_message(user, old, new);
    let (&kind, signature) = proof.split_first().ok_or(Error(what))?;
    match kind {
        PROOF_SLH_DSA => {
            let key = old.change.as_ref().ok_or(Error(what))?;
            if signature.len() != SLH_DSA_SIGNATURE_LEN {
                return Err(Error(what));
            }
            let signature =
                slh_dsa::Signature::<Sha2_128s>::try_from(signature).map_err(|_| Error(what))?;
            key.try_verify_with_context(&message, KEY_CHANGE_DOMAIN, &signature)
                .map_err(|_| Error(what))?;
            Ok(ChangeProof::KeyChangeKey)
        }
        // A bundle with a key-change key must use it: its X25519 key alone
        // isn't enough once there is something stronger.
        PROOF_XEDDSA if !old.can_prove_changes() => {
            if xeddsa_verify(old.x25519(), &message, signature) {
                Ok(ChangeProof::Vouched)
            } else {
                Err(Error(what))
            }
        }
        _ => Err(Error(what)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret_pair() -> ([u8; 32], PqSecret, PublicKey) {
        let mut x = [0; 32];
        OsRng.fill_bytes(&mut x);
        let pq = PqSecret::generate();
        let public = pq.public(x25519_public(&x));
        (x, pq, public)
    }

    #[test]
    fn a_bundle_reads_back_and_keeps_unknown_entries() {
        let (_, _, public) = secret_pair();
        let back = PublicKey::from_bytes(public.as_bytes()).unwrap();
        assert_eq!(back, public);
        assert!(back.can_receive_hybrid() && back.can_sign() && back.can_prove_changes());
        assert_eq!(
            public.as_bytes().len(),
            1 + 3 * 4 + X25519_LEN + ML_KEM_KEY_LEN + ML_DSA_KEY_LEN + SLH_DSA_KEY_LEN
        );

        // A newer client's bundle, with an algorithm this one doesn't know.
        let mut newer = public.as_bytes().to_vec();
        newer.extend_from_slice(&[200, 0, 3, 1, 2, 3]);
        let read = PublicKey::from_bytes(&newer).unwrap();
        assert!(read.can_receive_hybrid());
        assert_ne!(read, public, "the unknown entry is part of the key");

        let legacy = PublicKey::from_bytes(&[7; 32]).unwrap();
        assert!(legacy.is_legacy() && !legacy.can_receive_hybrid());
    }

    #[test]
    fn a_malformed_bundle_is_refused() {
        let (_, _, public) = secret_pair();
        let bytes = public.as_bytes();
        // Cut short, a wrong version, and entries out of order.
        assert!(PublicKey::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut version = bytes.to_vec();
        version[0] = 9;
        assert!(PublicKey::from_bytes(&version).is_err());
        let x25519_entry = &bytes[1..1 + 3 + 32];
        let mut twice = bytes.to_vec();
        twice.extend_from_slice(x25519_entry);
        assert!(PublicKey::from_bytes(&twice).is_err());
        // No X25519 key.
        assert!(PublicKey::from_bytes(&[BUNDLE_VERSION]).is_err());
    }

    #[test]
    fn a_pq_secret_reads_back_to_the_same_keys() {
        let (x, pq, public) = secret_pair();
        let back = PqSecret::from_bytes(&pq.to_bytes()).unwrap();
        assert_eq!(back.public(x25519_public(&x)), public);
    }

    #[test]
    fn a_signed_seal_opens_only_for_its_recipient_and_sender() {
        let (ax, apq, alice) = secret_pair();
        let (bx, bpq, bob) = secret_pair();
        let (ex, epq, eve) = secret_pair();
        let sender = Sender {
            x25519: &ax,
            sig: &apq.sig,
            public: &alice,
        };
        let sealed = seal_signed(&sender, &bob, b"test", b"hdr", b"secret").unwrap();
        let me = Recipient {
            x25519: &bx,
            kem: &bpq.kem,
            public: &bob,
        };
        assert_eq!(
            open_signed(&me, &alice, b"test", 3, &sealed, "t").unwrap(),
            b"secret"
        );
        // Not as from someone else, not for another purpose, not for eve.
        assert!(open_signed(&me, &eve, b"test", 3, &sealed, "t").is_err());
        assert!(open_signed(&me, &alice, b"other", 3, &sealed, "t").is_err());
        let as_eve = Recipient {
            x25519: &ex,
            kem: &epq.kem,
            public: &eve,
        };
        assert!(open_signed(&as_eve, &alice, b"test", 3, &sealed, "t").is_err());
        // Any changed byte, header included, fails.
        for i in [0, 3, 40, 2000, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(
                open_signed(&me, &alice, b"test", 3, &bad, "t").is_err(),
                "byte {i}"
            );
        }
        // Eve can't sign a seal as alice.
        let forged = seal_signed(
            &Sender {
                x25519: &ex,
                sig: &epq.sig,
                public: &alice,
            },
            &bob,
            b"test",
            b"hdr",
            b"secret",
        )
        .unwrap();
        assert!(open_signed(&me, &alice, b"test", 3, &forged, "t").is_err());
    }

    #[test]
    fn an_anonymous_seal_opens_only_for_its_recipient() {
        let (bx, bpq, bob) = secret_pair();
        let (ex, epq, eve) = secret_pair();
        let sealed = seal_anonymous(&bob, b"test", &[0xa7], b"note").unwrap();
        let me = Recipient {
            x25519: &bx,
            kem: &bpq.kem,
            public: &bob,
        };
        assert_eq!(
            open_anonymous(&me, b"test", 1, &sealed, "t").unwrap(),
            b"note"
        );
        assert!(open_anonymous(&me, b"else", 1, &sealed, "t").is_err());
        let as_eve = Recipient {
            x25519: &ex,
            kem: &epq.kem,
            public: &eve,
        };
        assert!(open_anonymous(&as_eve, b"test", 1, &sealed, "t").is_err());
        assert!(seal_anonymous(&PublicKey::legacy([9; 32]), b"t", &[], b"x").is_err());
    }

    #[test]
    fn xeddsa_signs_with_an_x25519_key() {
        for _ in 0..16 {
            let mut secret = [0; 32];
            OsRng.fill_bytes(&mut secret);
            // The public key as crypto_box makes it.
            let public = crypto_box::SecretKey::from_bytes(secret)
                .public_key()
                .to_bytes();
            let signature = xeddsa_sign(&secret, b"message");
            assert!(xeddsa_verify(&public, b"message", &signature));
            assert!(!xeddsa_verify(&public, b"messagf", &signature));
            let mut other = [0; 32];
            OsRng.fill_bytes(&mut other);
            assert!(!xeddsa_verify(
                &x25519_public(&other),
                b"message",
                &signature
            ));
            let mut bad = signature;
            bad[40] ^= 1;
            assert!(!xeddsa_verify(&public, b"message", &bad));
        }
    }

    #[test]
    fn a_key_change_is_proved_by_the_old_key_only() {
        let mut legacy_x = [0; 32];
        OsRng.fill_bytes(&mut legacy_x);
        let legacy = PublicKey::legacy(x25519_public(&legacy_x));
        let (x, pq, upgraded) = {
            let pq = PqSecret::generate();
            let public = pq.public(*legacy.x25519());
            (legacy_x, pq, public)
        };
        // The first bundle is vouched for by the legacy X25519 key.
        let vouch = prove_key_change(&x, None, "alice", &legacy, &upgraded).unwrap();
        assert_eq!(
            check_key_change("alice", &legacy, &upgraded, &vouch).unwrap(),
            ChangeProof::Vouched
        );
        assert!(check_key_change("bob", &legacy, &upgraded, &vouch).is_err());

        // A later change is proved by the key-change key.
        let (_, _, next) = secret_pair();
        let proof = prove_key_change(&x, Some(&pq), "alice", &upgraded, &next).unwrap();
        assert_eq!(
            check_key_change("alice", &upgraded, &next, &proof).unwrap(),
            ChangeProof::KeyChangeKey
        );
        // An X25519 vouch from a bundle that has a key-change key is refused.
        let weak = prove_key_change(&x, None, "alice", &upgraded, &next).unwrap();
        assert!(check_key_change("alice", &upgraded, &next, &weak).is_err());
        // Someone else's key can't prove it.
        let (ox, opq, _) = secret_pair();
        let forged = prove_key_change(&ox, Some(&opq), "alice", &upgraded, &next).unwrap();
        assert!(check_key_change("alice", &upgraded, &next, &forged).is_err());
    }
}
