//! Post-quantum signing (FIPS 204 ML-DSA-65), key exchange (FIPS 203 ML-KEM-768),
//! revocation-aware [`TrustStore`], and generic [`SignedEnvelope`].

use std::collections::{HashMap, HashSet};
use std::fmt;

use cordis_core::codec::{decode_postcard, encode_postcard};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};

use crate::{
    Blake3Hash, Blake3Hasher, IntegrityError, MAX_ML_DSA_65_CONTEXT_LEN, blake3_derive_key,
    blake3_hash, blake3_keyed_hash, constant_time_eq_32, ser_err, to_arr,
};

pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
pub const ML_DSA_65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;
pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
pub const ML_DSA_65_SEED_LEN: usize = 32;
pub const ML_DSA_65_MAX_CONTEXT_LEN: usize = MAX_ML_DSA_65_CONTEXT_LEN;

pub const ML_KEM_768_EK_LEN: usize = ml_kem_768::EK_LEN;
pub const ML_KEM_768_CT_LEN: usize = ml_kem_768::CT_LEN;
pub const ML_KEM_768_SEED_LEN: usize = 32;
const ML_KEM_SESSION_KEY_CONTEXT: &str = "cordis-integrity 2026-12 ML-KEM-768 session key";

fn check_pqc_ctx(c: &[u8]) -> Result<(), IntegrityError> {
    (c.len() <= ML_DSA_65_MAX_CONTEXT_LEN)
        .then_some(())
        .ok_or(IntegrityError::ContextTooLong { actual: c.len() })
}

pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    core::hint::black_box(buf);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

macro_rules! impl_pqc_serde {
    ($ty:ty, |$s:ident| => $sl:expr) => {
        impl Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let $s = self;
                s.serialize_bytes($sl)
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                Self::try_from_slice(&Vec::<u8>::deserialize(d)?).map_err(serde::de::Error::custom)
            }
        }
    };
}

#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa65Signature {
    bytes: Box<[u8; ML_DSA_65_SIGNATURE_LEN]>,
}

impl MlDsa65Signature {
    pub fn from_bytes(b: [u8; ML_DSA_65_SIGNATURE_LEN]) -> Self {
        Self { bytes: Box::new(b) }
    }

    pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
        to_arr(s, "ML-DSA-65 signature").map(Self::from_bytes)
    }

    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_SIGNATURE_LEN] {
        &self.bytes
    }

    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl fmt::Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65Signature")
            .field("len", &ML_DSA_65_SIGNATURE_LEN)
            .field("digest", &blake3_hash(self.as_slice()))
            .finish()
    }
}

impl_pqc_serde!(MlDsa65Signature, |s| => s.as_slice());

#[derive(Clone)]
pub struct MlDsa65PublicKey {
    inner: Box<ml_dsa_65::PublicKey>,
}

impl MlDsa65PublicKey {
    pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
        ml_dsa_65::PublicKey::try_from_bytes(to_arr(s, "ML-DSA-65 public key")?)
            .map(|k| Self { inner: Box::new(k) })
            .map_err(|e| IntegrityError::InvalidKey(e.to_string()))
    }

    pub fn to_bytes(&self) -> [u8; ML_DSA_65_PUBLIC_KEY_LEN] {
        (*self.inner).clone().into_bytes()
    }

    pub fn key_id(&self) -> Blake3Hash {
        blake3_hash(&self.to_bytes())
    }

    #[must_use]
    pub fn verify(&self, msg: &[u8], sig: &MlDsa65Signature, ctx: &[u8]) -> bool {
        self.inner.verify(msg, sig.as_bytes(), ctx)
    }

    pub fn verify_strict(
        &self,
        msg: &[u8],
        sig: &MlDsa65Signature,
        ctx: &[u8],
    ) -> Result<(), IntegrityError> {
        check_pqc_ctx(ctx)?;
        self.verify(msg, sig, ctx)
            .then_some(())
            .ok_or(IntegrityError::VerificationFailed)
    }
}

impl PartialEq for MlDsa65PublicKey {
    fn eq(&self, o: &Self) -> bool {
        self.to_bytes() == o.to_bytes()
    }
}

impl Eq for MlDsa65PublicKey {}

impl fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65PublicKey")
            .field("key_id", &self.key_id())
            .finish()
    }
}

impl_pqc_serde!(MlDsa65PublicKey, |s| => &s.to_bytes());

#[derive(Clone)]
pub struct MlDsa65SecretKey(Box<[u8; ML_DSA_65_SECRET_KEY_LEN]>);

impl Drop for MlDsa65SecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0[..]);
    }
}

impl MlDsa65SecretKey {
    pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
        let mut raw = to_arr::<ML_DSA_65_SECRET_KEY_LEN>(s, "ML-DSA-65 secret key")?;
        if let Err(e) = ml_dsa_65::PrivateKey::try_from_bytes(raw) {
            zeroize_bytes(&mut raw);
            return Err(IntegrityError::InvalidKey(e.to_string()));
        }
        let boxed = Box::new(raw);
        zeroize_bytes(&mut raw);
        Ok(Self(boxed))
    }

    pub fn to_bytes(&self) -> [u8; ML_DSA_65_SECRET_KEY_LEN] {
        *self.0
    }

    fn to_private_key(&self) -> Result<ml_dsa_65::PrivateKey, IntegrityError> {
        ml_dsa_65::PrivateKey::try_from_bytes(*self.0)
            .map_err(|e| IntegrityError::InvalidKey(e.to_string()))
    }

    pub fn public_key(&self) -> MlDsa65PublicKey {
        MlDsa65PublicKey {
            inner: Box::new(
                self.to_private_key()
                    .expect("validated ML-DSA-65 secret key")
                    .get_public_key(),
            ),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
        check_pqc_ctx(ctx)?;
        self.to_private_key()?
            .try_sign(msg, ctx)
            .map(MlDsa65Signature::from_bytes)
            .map_err(|e| IntegrityError::SigningFailed(e.to_string()))
    }

    pub fn sign_deterministic(
        &self,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<MlDsa65Signature, IntegrityError> {
        check_pqc_ctx(ctx)?;
        self.to_private_key()?
            .try_sign_with_seed(&[0u8; ML_DSA_65_SEED_LEN], msg, ctx)
            .map(MlDsa65Signature::from_bytes)
            .map_err(|e| IntegrityError::SigningFailed(e.to_string()))
    }
}

impl fmt::Debug for MlDsa65SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65SecretKey")
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct MlDsa65Keypair {
    public: MlDsa65PublicKey,
    secret: MlDsa65SecretKey,
}

impl MlDsa65Keypair {
    fn from_raw(pk: ml_dsa_65::PublicKey, sk: ml_dsa_65::PrivateKey) -> Self {
        let mut raw = sk.into_bytes();
        let secret = MlDsa65SecretKey(Box::new(raw));
        zeroize_bytes(&mut raw);
        Self {
            public: MlDsa65PublicKey {
                inner: Box::new(pk),
            },
            secret,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Result<Self, IntegrityError> {
        ml_dsa_65::KG::try_keygen()
            .map(|(pk, sk)| Self::from_raw(pk, sk))
            .map_err(|e| IntegrityError::SigningFailed(e.to_string()))
    }

    pub fn from_seed(seed: &[u8; ML_DSA_65_SEED_LEN]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Self::from_raw(pk, sk)
    }

    pub fn public_key(&self) -> &MlDsa65PublicKey {
        &self.public
    }

    pub fn secret_key(&self) -> &MlDsa65SecretKey {
        &self.secret
    }
}

// ---------------------------------------------------------------------------
// FIPS 203 ML-KEM-768 key exchange
// ---------------------------------------------------------------------------

/// Shared session key derived from an ML-KEM-768 exchange, zeroized on drop.
pub struct SessionKey([u8; 32]);

impl Drop for SessionKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKey")
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl SessionKey {
    fn derive(shared: &[u8]) -> Self {
        Self(*blake3_derive_key(ML_KEM_SESSION_KEY_CONTEXT, shared).as_bytes())
    }

    pub fn tag(&self, message: &[u8]) -> [u8; 32] {
        *blake3_keyed_hash(&self.0, message).as_bytes()
    }

    /// Verify a MAC tag in constant time.
    #[must_use]
    pub fn check(&self, message: &[u8], tag: &[u8; 32]) -> bool {
        constant_time_eq_32(&self.tag(message), tag)
    }
}

/// Receiver side of an ML-KEM-768 key exchange.
pub struct MlKem768Receiver {
    dk: ml_kem_768::DecapsKey,
    ek_bytes: Box<[u8; ML_KEM_768_EK_LEN]>,
}

pub type Receiver = MlKem768Receiver;

impl fmt::Debug for MlKem768Receiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKem768Receiver")
            .field("ek_digest", &blake3_hash(&self.ek_bytes[..]))
            .finish_non_exhaustive()
    }
}

impl MlKem768Receiver {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Result<Self, IntegrityError> {
        let (ek, dk) =
            ml_kem_768::KG::try_keygen().map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
        Ok(Self {
            dk,
            ek_bytes: Box::new(ek.into_bytes()),
        })
    }

    pub fn from_seed(d: [u8; ML_KEM_768_SEED_LEN], z: [u8; ML_KEM_768_SEED_LEN]) -> Self {
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
        Self {
            dk,
            ek_bytes: Box::new(ek.into_bytes()),
        }
    }

    pub fn public(&self) -> &[u8] {
        &self.ek_bytes[..]
    }

    pub fn accept(&self, ciphertext: &[u8]) -> Result<SessionKey, IntegrityError> {
        let ct =
            ml_kem_768::CipherText::try_from_bytes(to_arr(ciphertext, "ML-KEM-768 ciphertext")?)
                .map_err(|e| IntegrityError::BadCiphertext(e.to_string()))?;
        let ss = self
            .dk
            .try_decaps(&ct)
            .map_err(|e| IntegrityError::BadCiphertext(e.to_string()))?;
        let mut raw = ss.into_bytes();
        let key = SessionKey::derive(&raw);
        zeroize_bytes(&mut raw);
        Ok(key)
    }
}

/// Encapsulate a fresh session key for the owner of `public` (ML-KEM-768 encapsulation key).
#[cfg(not(target_arch = "wasm32"))]
pub fn offer(public: &[u8]) -> Result<(Vec<u8>, SessionKey), IntegrityError> {
    let ek = ml_kem_768::EncapsKey::try_from_bytes(to_arr(public, "ML-KEM-768 public key")?)
        .map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
    let (ss, ct) = ek
        .try_encaps()
        .map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
    let mut raw = ss.into_bytes();
    let key = SessionKey::derive(&raw);
    zeroize_bytes(&mut raw);
    Ok((ct.into_bytes().to_vec(), key))
}

/// Deterministic ML-KEM-768 encapsulation (usable on `wasm32`).
pub fn offer_with_seed(
    public: &[u8],
    seed: [u8; ML_KEM_768_SEED_LEN],
) -> Result<(Vec<u8>, SessionKey), IntegrityError> {
    let ek = ml_kem_768::EncapsKey::try_from_bytes(to_arr(public, "ML-KEM-768 public key")?)
        .map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
    let (ss, ct) = ek.encaps_from_seed(&seed);
    let mut raw = ss.into_bytes();
    let key = SessionKey::derive(&raw);
    zeroize_bytes(&mut raw);
    Ok((ct.into_bytes().to_vec(), key))
}

// ---------------------------------------------------------------------------
// Unified revocation-aware TrustStore
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct TrustStoreWire {
    keys: Vec<MlDsa65PublicKey>,
    revoked: Vec<Blake3Hash>,
}

#[derive(Serialize, Deserialize)]
struct LegacyTrustBundle {
    keys: Vec<MlDsa65PublicKey>,
}

/// O(1) ML-DSA-65 trust store with permanent revocation tracking and canonical sorted serde.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustStore {
    keys: HashMap<Blake3Hash, MlDsa65PublicKey>,
    revoked: HashSet<Blake3Hash>,
}

impl TrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, pk: MlDsa65PublicKey) -> Result<Blake3Hash, IntegrityError> {
        let id = pk.key_id();
        if self.revoked.contains(&id) {
            return Err(IntegrityError::InvalidKey(format!(
                "cannot insert revoked ML-DSA-65 key {id}"
            )));
        }
        self.keys.insert(id, pk);
        Ok(id)
    }

    pub fn with_key(mut self, pk: MlDsa65PublicKey) -> Result<Self, IntegrityError> {
        self.insert(pk)?;
        Ok(self)
    }

    pub fn remove(&mut self, id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
        self.keys.remove(id)
    }

    pub fn revoke(&mut self, id: Blake3Hash) -> bool {
        self.keys.remove(&id);
        self.revoked.insert(id)
    }

    pub fn clear_revocation(&mut self, id: &Blake3Hash) -> bool {
        self.revoked.remove(id)
    }

    pub fn clear_revocations(&mut self) {
        self.revoked.clear();
    }

    pub fn extend_from(&mut self, other: Self) {
        for id in other.revoked {
            self.keys.remove(&id);
            self.revoked.insert(id);
        }
        for (id, pk) in other.keys {
            if !self.revoked.contains(&id) {
                self.keys.insert(id, pk);
            }
        }
    }

    pub fn get(&self, id: &Blake3Hash) -> Option<&MlDsa65PublicKey> {
        (!self.revoked.contains(id))
            .then(|| self.keys.get(id))
            .flatten()
    }

    pub fn contains(&self, id: &Blake3Hash) -> bool {
        !self.revoked.contains(id) && self.keys.contains_key(id)
    }

    pub fn is_revoked(&self, id: &Blake3Hash) -> bool {
        self.revoked.contains(id)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn revoked_len(&self) -> usize {
        self.revoked.len()
    }

    pub fn key_ids(&self) -> impl Iterator<Item = &Blake3Hash> {
        self.keys.keys()
    }

    pub fn revoked_ids(&self) -> impl Iterator<Item = &Blake3Hash> {
        self.revoked.iter()
    }

    pub fn digest(&self, domain: &[u8]) -> Blake3Hash {
        let mut active: Vec<Blake3Hash> = self.keys.keys().copied().collect();
        let mut revoked: Vec<Blake3Hash> = self.revoked.iter().copied().collect();
        active.sort_unstable();
        revoked.sort_unstable();
        let mut h = Blake3Hasher::new();
        h.update(domain)
            .update(&(active.len() as u64).to_le_bytes());
        for id in active {
            h.update(id.as_bytes());
        }
        h.update(&(revoked.len() as u64).to_le_bytes());
        for id in revoked {
            h.update(id.as_bytes());
        }
        h.finalize()
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
        encode_postcard(self).map_err(ser_err)
    }

    /// Decodes a full `TrustStore` bundle (with revocations), a legacy key-only bundle,
    /// a single postcard-encoded `MlDsa65PublicKey`, or raw `ML_DSA_65_PUBLIC_KEY_LEN` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
        if let Ok(store) = decode_postcard::<Self>(bytes) {
            return Ok(store);
        }
        if let Ok(pk) = decode_postcard::<MlDsa65PublicKey>(bytes) {
            let mut s = Self::new();
            let _ = s.insert(pk);
            return Ok(s);
        }
        if let Ok(legacy) = decode_postcard::<LegacyTrustBundle>(bytes) {
            let mut s = Self::new();
            for pk in legacy.keys {
                let _ = s.insert(pk);
            }
            return Ok(s);
        }
        if let Ok(pk) = MlDsa65PublicKey::try_from_slice(bytes) {
            let mut s = Self::new();
            let _ = s.insert(pk);
            return Ok(s);
        }
        Err(IntegrityError::Serialization(
            "failed to decode ML-DSA-65 public key or trust bundle".into(),
        ))
    }
}

impl Serialize for TrustStore {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut pairs: Vec<_> = self.keys.iter().map(|(&id, pk)| (id, pk)).collect();
        pairs.sort_unstable_by_key(|(id, _)| *id);
        let mut revoked: Vec<_> = self.revoked.iter().copied().collect();
        revoked.sort_unstable();
        TrustStoreWire {
            keys: pairs.into_iter().map(|(_, pk)| pk.clone()).collect(),
            revoked,
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for TrustStore {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let wire = TrustStoreWire::deserialize(d)?;
        let revoked: HashSet<_> = wire.revoked.into_iter().collect();
        let keys = wire
            .keys
            .into_iter()
            .filter_map(|pk| {
                let id = pk.key_id();
                (!revoked.contains(&id)).then_some((id, pk))
            })
            .collect();
        Ok(Self { keys, revoked })
    }
}

// ---------------------------------------------------------------------------
// Generic SignedEnvelope<B> & shared signing/decoding helpers
// ---------------------------------------------------------------------------

pub fn sign_digest(
    sk: &MlDsa65SecretKey,
    digest: &Blake3Hash,
    ctx: &[u8],
    deterministic: bool,
) -> Result<MlDsa65Signature, IntegrityError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        if deterministic {
            sk.sign_deterministic(digest.as_bytes(), ctx)
        } else {
            sk.sign(digest.as_bytes(), ctx)
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = deterministic;
        sk.sign_deterministic(digest.as_bytes(), ctx)
    }
}

pub fn decode_versioned_postcard<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    expected_version: u16,
    get_version: impl FnOnce(&T) -> u16,
    label: &str,
) -> Result<T, IntegrityError> {
    let val: T = decode_postcard(bytes).map_err(|e| {
        if matches!(e, postcard::Error::DeserializeBadEncoding) {
            IntegrityError::Serialization(format!(
                "failed to decode {label} (invalid encoding or unexpected trailing byte): {e}"
            ))
        } else {
            IntegrityError::Serialization(format!("failed to decode {label}: {e}"))
        }
    })?;
    let v = get_version(&val);
    if v != expected_version {
        return Err(IntegrityError::Serialization(format!(
            "unsupported {label} version {v} (expected {expected_version})"
        )));
    }
    Ok(val)
}

/// Generic versioned ML-DSA-65 signed envelope whose postcard wire layout serializes
/// `(version, key_id, body, signature)` inline with zero framing bytes around `body`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope<B> {
    pub version: u16,
    pub key_id: Blake3Hash,
    pub body: B,
    pub signature: MlDsa65Signature,
}

impl<B> SignedEnvelope<B> {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(
        sk: &MlDsa65SecretKey,
        version: u16,
        body: B,
        ctx: &[u8],
        digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash,
    ) -> Result<Self, IntegrityError> {
        let key_id = sk.public_key().key_id();
        let digest = digest_fn(version, &key_id, &body);
        let signature = sk.sign(digest.as_bytes(), ctx)?;
        Ok(Self {
            version,
            key_id,
            body,
            signature,
        })
    }

    pub fn sign_deterministic(
        sk: &MlDsa65SecretKey,
        version: u16,
        body: B,
        ctx: &[u8],
        digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash,
    ) -> Result<Self, IntegrityError> {
        let key_id = sk.public_key().key_id();
        let digest = digest_fn(version, &key_id, &body);
        let signature = sk.sign_deterministic(digest.as_bytes(), ctx)?;
        Ok(Self {
            version,
            key_id,
            body,
            signature,
        })
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError>
    where
        B: Serialize,
    {
        encode_postcard(self).map_err(ser_err)
    }

    pub fn from_postcard(
        bytes: &[u8],
        expected_version: u16,
        label: &str,
    ) -> Result<Self, IntegrityError>
    where
        B: for<'de> Deserialize<'de>,
    {
        decode_versioned_postcard(bytes, expected_version, |e: &Self| e.version, label)
    }

    pub fn verify_with_key(
        &self,
        pk: &MlDsa65PublicKey,
        expected_version: u16,
        ctx: &[u8],
        digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash,
    ) -> Result<(), IntegrityError> {
        if self.version != expected_version {
            return Err(IntegrityError::Serialization(format!(
                "unsupported envelope version {} (expected {expected_version})",
                self.version
            )));
        }
        if self.key_id != pk.key_id() {
            return Err(IntegrityError::VerificationFailed);
        }
        let digest = digest_fn(self.version, &self.key_id, &self.body);
        pk.verify_strict(digest.as_bytes(), &self.signature, ctx)
    }

    pub fn verify_with_trust_store(
        &self,
        store: &TrustStore,
        expected_version: u16,
        ctx: &[u8],
        digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash,
    ) -> Result<(), IntegrityError> {
        if store.is_revoked(&self.key_id) {
            return Err(IntegrityError::RevokedKey(self.key_id));
        }
        let pk = store
            .get(&self.key_id)
            .ok_or(IntegrityError::UntrustedKey(self.key_id))?;
        self.verify_with_key(pk, expected_version, ctx, digest_fn)
    }
}
