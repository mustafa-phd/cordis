//! Post-quantum signing (FIPS 204 ML-DSA-65), key exchange (FIPS 203 ML-KEM-768),
//! revocation-aware [`TrustStore`], and generic [`SignedEnvelope`].

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard, decode_postcard_with_limits, encode_postcard};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{Blake3Hash, Blake3Hasher, IntegrityError, MAX_ML_DSA_65_CONTEXT_LEN, blake3_derive_key, blake3_hash, blake3_keyed_hash, constant_time_eq_32, ser_err, to_arr};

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
  (c.len() <= ML_DSA_65_MAX_CONTEXT_LEN).then_some(()).ok_or(IntegrityError::ContextTooLong { actual: c.len() })
}

fn zeroize_bytes(buf: &mut [u8]) {
  buf.zeroize();
}

macro_rules! impl_pqc_serde {
  ($ty:ty, $len:expr, $label:literal, |$s:ident| => $sl:expr) => {
    impl Serialize for $ty {
      fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let $s = self;
        s.serialize_bytes($sl)
      }
    }
    impl<'de> Deserialize<'de> for $ty {
      fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct FixedBytesVisitor;
        impl<'de> serde::de::Visitor<'de> for FixedBytesVisitor {
          type Value = $ty;

          fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{} ({} bytes)", $label, $len)
          }

          fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            if v.len() != $len {
              return Err(E::invalid_length(v.len(), &self));
            }
            <$ty>::try_from_slice(v).map_err(E::custom)
          }

          fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            if let Some(hint) = seq.size_hint()
              && hint > $len
            {
              return Err(serde::de::Error::invalid_length(hint, &self));
            }
            let mut buf = [0u8; $len];
            for (i, slot) in buf.iter_mut().enumerate() {
              *slot = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
            }
            if seq.next_element::<u8>()?.is_some() {
              return Err(serde::de::Error::invalid_length($len + 1, &self));
            }
            <$ty>::try_from_slice(&buf).map_err(serde::de::Error::custom)
          }
        }
        d.deserialize_bytes(FixedBytesVisitor)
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
    f.debug_struct("MlDsa65Signature").field("len", &ML_DSA_65_SIGNATURE_LEN).field("digest", &blake3_hash(self.as_slice())).finish()
  }
}

impl_pqc_serde!(MlDsa65Signature, ML_DSA_65_SIGNATURE_LEN, "ML-DSA-65 signature", |s| => s.as_slice());

struct MlDsa65PublicKeyInner {
  key: ml_dsa_65::PublicKey,
  bytes: [u8; ML_DSA_65_PUBLIC_KEY_LEN],
  key_id: Blake3Hash,
}

#[derive(Clone)]
pub struct MlDsa65PublicKey {
  inner: Arc<MlDsa65PublicKeyInner>,
}

impl MlDsa65PublicKey {
  fn from_parts(key: ml_dsa_65::PublicKey, bytes: [u8; ML_DSA_65_PUBLIC_KEY_LEN]) -> Self {
    let key_id = blake3_hash(&bytes);
    Self { inner: Arc::new(MlDsa65PublicKeyInner { key, bytes, key_id }) }
  }

  fn from_parsed(key: ml_dsa_65::PublicKey) -> Self {
    let bytes = key.clone().into_bytes();
    Self::from_parts(key, bytes)
  }

  pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
    let bytes = to_arr::<ML_DSA_65_PUBLIC_KEY_LEN>(s, "ML-DSA-65 public key")?;
    let key = ml_dsa_65::PublicKey::try_from_bytes(bytes).map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
    Ok(Self::from_parts(key, bytes))
  }

  pub fn as_bytes(&self) -> &[u8; ML_DSA_65_PUBLIC_KEY_LEN] {
    &self.inner.bytes
  }

  pub fn to_bytes(&self) -> [u8; ML_DSA_65_PUBLIC_KEY_LEN] {
    self.inner.bytes
  }

  pub fn key_id(&self) -> Blake3Hash {
    self.inner.key_id
  }

  #[must_use]
  pub fn verify(&self, msg: &[u8], sig: &MlDsa65Signature, ctx: &[u8]) -> bool {
    if ctx.len() > ML_DSA_65_MAX_CONTEXT_LEN {
      return false;
    }
    self.inner.key.verify(msg, sig.as_bytes(), ctx)
  }

  pub fn verify_strict(&self, msg: &[u8], sig: &MlDsa65Signature, ctx: &[u8]) -> Result<(), IntegrityError> {
    check_pqc_ctx(ctx)?;
    self.verify(msg, sig, ctx).then_some(()).ok_or(IntegrityError::VerificationFailed)
  }
}

impl PartialEq for MlDsa65PublicKey {
  fn eq(&self, o: &Self) -> bool {
    Arc::ptr_eq(&self.inner, &o.inner) || (self.inner.key_id == o.inner.key_id && self.inner.bytes == o.inner.bytes)
  }
}

impl Eq for MlDsa65PublicKey {}

impl fmt::Debug for MlDsa65PublicKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("MlDsa65PublicKey").field("key_id", &self.key_id()).finish()
  }
}

impl_pqc_serde!(MlDsa65PublicKey, ML_DSA_65_PUBLIC_KEY_LEN, "ML-DSA-65 public key", |s| => s.as_bytes());

#[derive(Clone)]
pub struct MlDsa65SecretKey {
  inner: Option<Box<ml_dsa_65::PrivateKey>>,
  public: MlDsa65PublicKey,
}

impl Drop for MlDsa65SecretKey {
  fn drop(&mut self) {
    if let Some(mut sk) = self.inner.take() {
      sk.zeroize();
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
  }
}

impl MlDsa65SecretKey {
  fn inner(&self) -> &ml_dsa_65::PrivateKey {
    self.inner.as_deref().expect("ML-DSA-65 secret key not dropped")
  }

  pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
    let mut raw = to_arr::<ML_DSA_65_SECRET_KEY_LEN>(s, "ML-DSA-65 secret key")?;
    let res = ml_dsa_65::PrivateKey::try_from_bytes(raw);
    zeroize_bytes(&mut raw);
    let inner = res.map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
    let public = MlDsa65PublicKey::from_parsed(inner.get_public_key());
    Ok(Self { inner: Some(Box::new(inner)), public })
  }

  pub fn to_bytes(&self) -> [u8; ML_DSA_65_SECRET_KEY_LEN] {
    self.inner().clone().into_bytes()
  }

  pub fn key_id(&self) -> Blake3Hash {
    self.public.key_id()
  }

  pub fn public_key_ref(&self) -> &MlDsa65PublicKey {
    &self.public
  }

  pub fn public_key(&self) -> MlDsa65PublicKey {
    self.public.clone()
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
    check_pqc_ctx(ctx)?;
    self.inner().try_sign(msg, ctx).map(MlDsa65Signature::from_bytes).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
  }

  pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
    check_pqc_ctx(ctx)?;
    self.inner().try_sign_with_seed(&[0u8; ML_DSA_65_SEED_LEN], msg, ctx).map(MlDsa65Signature::from_bytes).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
  }
}

impl fmt::Debug for MlDsa65SecretKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("MlDsa65SecretKey").field("bytes", &"[REDACTED]").finish()
  }
}

#[derive(Clone, Debug)]
pub struct MlDsa65Keypair {
  public: MlDsa65PublicKey,
  secret: MlDsa65SecretKey,
}

impl MlDsa65Keypair {
  fn from_raw(pk: ml_dsa_65::PublicKey, sk: ml_dsa_65::PrivateKey) -> Self {
    let public = MlDsa65PublicKey::from_parsed(pk);
    let secret = MlDsa65SecretKey { inner: Some(Box::new(sk)), public: public.clone() };
    Self { public, secret }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn generate() -> Result<Self, IntegrityError> {
    ml_dsa_65::KG::try_keygen().map(|(pk, sk)| Self::from_raw(pk, sk)).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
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
    f.debug_struct("SessionKey").field("bytes", &"[REDACTED]").finish()
  }
}

impl SessionKey {
  fn derive_and_zeroize(mut shared: [u8; 32]) -> Self {
    let key = Self(*blake3_derive_key(ML_KEM_SESSION_KEY_CONTEXT, &shared).as_bytes());
    zeroize_bytes(&mut shared);
    key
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

impl Drop for MlKem768Receiver {
  fn drop(&mut self) {
    self.dk.zeroize();
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
  }
}

impl fmt::Debug for MlKem768Receiver {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("MlKem768Receiver").field("ek_digest", &blake3_hash(&self.ek_bytes[..])).finish_non_exhaustive()
  }
}

impl MlKem768Receiver {
  #[cfg(not(target_arch = "wasm32"))]
  pub fn generate() -> Result<Self, IntegrityError> {
    let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
    Ok(Self { dk, ek_bytes: Box::new(ek.into_bytes()) })
  }

  pub fn from_seed(d: [u8; ML_KEM_768_SEED_LEN], z: [u8; ML_KEM_768_SEED_LEN]) -> Self {
    let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
    Self { dk, ek_bytes: Box::new(ek.into_bytes()) }
  }

  pub fn public(&self) -> &[u8] {
    &self.ek_bytes[..]
  }

  pub fn accept(&self, ciphertext: &[u8]) -> Result<SessionKey, IntegrityError> {
    let ct = ml_kem_768::CipherText::try_from_bytes(to_arr(ciphertext, "ML-KEM-768 ciphertext")?).map_err(|e| IntegrityError::BadCiphertext(e.to_string()))?;
    let ss = self.dk.try_decaps(&ct).map_err(|e| IntegrityError::BadCiphertext(e.to_string()))?;
    Ok(SessionKey::derive_and_zeroize(ss.into_bytes()))
  }
}

fn parse_kem_ek(public: &[u8]) -> Result<ml_kem_768::EncapsKey, IntegrityError> {
  ml_kem_768::EncapsKey::try_from_bytes(to_arr(public, "ML-KEM-768 public key")?).map_err(|e| IntegrityError::InvalidKey(e.to_string()))
}

/// Encapsulate a fresh session key for the owner of `public` (ML-KEM-768 encapsulation key).
#[cfg(not(target_arch = "wasm32"))]
pub fn offer(public: &[u8]) -> Result<(Vec<u8>, SessionKey), IntegrityError> {
  let (ss, ct) = parse_kem_ek(public)?.try_encaps().map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
  Ok((ct.into_bytes().to_vec(), SessionKey::derive_and_zeroize(ss.into_bytes())))
}

/// Deterministic ML-KEM-768 encapsulation (usable on `wasm32`).
pub fn offer_with_seed(public: &[u8], seed: [u8; ML_KEM_768_SEED_LEN]) -> Result<(Vec<u8>, SessionKey), IntegrityError> {
  let (ss, ct) = parse_kem_ek(public)?.encaps_from_seed(&seed);
  Ok((ct.into_bytes().to_vec(), SessionKey::derive_and_zeroize(ss.into_bytes())))
}

// ---------------------------------------------------------------------------
// Unified revocation-aware TrustStore
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct TrustStoreWire {
  keys: Vec<MlDsa65PublicKey>,
  revoked: Vec<Blake3Hash>,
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
      return Err(IntegrityError::InvalidKey(format!("cannot insert revoked ML-DSA-65 key {id}")));
    }
    self.keys.insert(id, pk);
    Ok(id)
  }

  pub fn remove(&mut self, id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
    self.keys.remove(id)
  }

  pub fn revoke(&mut self, id: Blake3Hash) -> bool {
    self.keys.remove(&id);
    self.revoked.insert(id)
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
    (!self.revoked.contains(id)).then(|| self.keys.get(id)).flatten()
  }

  pub fn resolve_key(&self, id: &Blake3Hash) -> Result<&MlDsa65PublicKey, IntegrityError> {
    if self.is_revoked(id) {
      return Err(IntegrityError::RevokedKey(*id));
    }
    self.get(id).ok_or(IntegrityError::UntrustedKey(*id))
  }

  /// Verifies that at least `threshold` distinct, non-revoked, trusted keys in this store
  /// produced valid ML-DSA-65 signatures over `digest` with context `ctx`.
  pub fn verify_quorum(&self, digest: &Blake3Hash, ctx: &[u8], signatures: &[SignatureEntry], threshold: u16) -> Result<usize, IntegrityError> {
    if threshold == 0 {
      return Err(IntegrityError::InvalidThreshold { threshold });
    }
    check_pqc_ctx(ctx)?;
    let required = usize::from(threshold);
    let mut verified = HashSet::with_capacity(signatures.len().min(required));
    for entry in signatures {
      if verified.contains(&entry.key_id) {
        continue;
      }
      if let Some(pk) = self.get(&entry.key_id)
        && pk.verify(digest.as_bytes(), &entry.signature, ctx)
      {
        verified.insert(entry.key_id);
        if verified.len() >= required {
          return Ok(verified.len());
        }
      }
    }
    Err(IntegrityError::QuorumNotMet { required: threshold, verified: verified.len() })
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

  pub fn digest(&self, domain: &[u8]) -> Blake3Hash {
    let mut active: Vec<Blake3Hash> = self.keys.keys().copied().collect();
    let mut revoked: Vec<Blake3Hash> = self.revoked.iter().copied().collect();
    active.sort_unstable();
    revoked.sort_unstable();
    let mut h = Blake3Hasher::new();
    h.update(domain).update(&(active.len() as u64).to_le_bytes());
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

  /// Decodes a full `TrustStore` bundle (with revocations),
  /// a single postcard-encoded `MlDsa65PublicKey`, or raw `ML_DSA_65_PUBLIC_KEY_LEN` bytes.
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    if let Ok(store) = decode_postcard::<Self>(bytes) {
      return Ok(store);
    }
    let pk = decode_postcard::<MlDsa65PublicKey>(bytes)
      .ok()
      .or_else(|| MlDsa65PublicKey::try_from_slice(bytes).ok())
      .ok_or_else(|| IntegrityError::Serialization("failed to decode ML-DSA-65 public key or trust bundle".into()))?;
    let mut s = Self::new();
    let _ = s.insert(pk);
    Ok(s)
  }
}

impl Serialize for TrustStore {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    let mut pairs: Vec<_> = self.keys.iter().map(|(&id, pk)| (id, pk)).collect();
    pairs.sort_unstable_by_key(|(id, _)| *id);
    let mut revoked: Vec<_> = self.revoked.iter().copied().collect();
    revoked.sort_unstable();
    TrustStoreWire { keys: pairs.into_iter().map(|(_, pk)| pk.clone()).collect(), revoked }.serialize(s)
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

pub fn sign_digest(sk: &MlDsa65SecretKey, digest: &Blake3Hash, ctx: &[u8], deterministic: bool) -> Result<MlDsa65Signature, IntegrityError> {
  #[cfg(not(target_arch = "wasm32"))]
  {
    if deterministic { sk.sign_deterministic(digest.as_bytes(), ctx) } else { sk.sign(digest.as_bytes(), ctx) }
  }
  #[cfg(target_arch = "wasm32")]
  {
    let _ = deterministic;
    sk.sign_deterministic(digest.as_bytes(), ctx)
  }
}

pub fn decode_versioned_postcard<T: for<'de> Deserialize<'de>>(bytes: &[u8], expected_version: u16, get_version: impl FnOnce(&T) -> u16, label: &str) -> Result<T, IntegrityError> {
  decode_versioned_postcard_with_max_bytes(bytes, DEFAULT_MAX_POSTCARD_BYTES, expected_version, get_version, label)
}

pub fn decode_versioned_postcard_with_max_bytes<T: for<'de> Deserialize<'de>>(
  bytes: &[u8], max_bytes: usize, expected_version: u16, get_version: impl FnOnce(&T) -> u16, label: &str,
) -> Result<T, IntegrityError> {
  let val: T = decode_postcard_with_limits(bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| match e {
    PostcardDecodeError::PayloadTooLarge { actual, max } => IntegrityError::LimitExceeded { kind: "postcard bytes", limit: max, actual },
    PostcardDecodeError::TrailingBytes { count } => IntegrityError::Serialization(format!("failed to decode {label} (unexpected {count} trailing byte(s))")),
    PostcardDecodeError::DepthExceeded { max } => IntegrityError::Serialization(format!("failed to decode {label}: nesting depth exceeded ({max})")),
    PostcardDecodeError::Postcard(postcard::Error::DeserializeBadEncoding) => IntegrityError::Serialization(format!("failed to decode {label} (invalid encoding or unexpected trailing byte)")),
    PostcardDecodeError::Postcard(other) => IntegrityError::Serialization(format!("failed to decode {label}: {other}")),
  })?;
  let v = get_version(&val);
  if v != expected_version {
    return Err(IntegrityError::Serialization(format!("unsupported {label} version {v} (expected {expected_version})")));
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
  fn sign_with(sk: &MlDsa65SecretKey, version: u16, body: B, ctx: &[u8], deterministic: bool, digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash) -> Result<Self, IntegrityError> {
    let key_id = sk.key_id();
    let digest = digest_fn(version, &key_id, &body);
    let signature = sign_digest(sk, &digest, ctx, deterministic)?;
    Ok(Self { version, key_id, body, signature })
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, version: u16, body: B, ctx: &[u8], digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, version, body, ctx, false, digest_fn)
  }

  pub fn sign_deterministic(sk: &MlDsa65SecretKey, version: u16, body: B, ctx: &[u8], digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, version, body, ctx, true, digest_fn)
  }

  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError>
  where
    B: Serialize,
  {
    encode_postcard(self).map_err(ser_err)
  }

  pub fn from_postcard(bytes: &[u8], expected_version: u16, label: &str) -> Result<Self, IntegrityError>
  where
    B: for<'de> Deserialize<'de>,
  {
    decode_versioned_postcard(bytes, expected_version, |e: &Self| e.version, label)
  }

  pub fn verify_with_key(&self, pk: &MlDsa65PublicKey, expected_version: u16, ctx: &[u8], digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash) -> Result<(), IntegrityError> {
    if self.version != expected_version {
      return Err(IntegrityError::Serialization(format!("unsupported envelope version {} (expected {expected_version})", self.version)));
    }
    if self.key_id != pk.key_id() {
      return Err(IntegrityError::VerificationFailed);
    }
    let digest = digest_fn(self.version, &self.key_id, &self.body);
    pk.verify_strict(digest.as_bytes(), &self.signature, ctx)
  }

  pub fn verify_with_trust_store(&self, store: &TrustStore, expected_version: u16, ctx: &[u8], digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash) -> Result<(), IntegrityError> {
    self.verify_with_key(store.resolve_key(&self.key_id)?, expected_version, ctx, digest_fn)
  }
}

/// Compact signer entry pairing an ML-DSA-65 `key_id` with its signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEntry {
  pub key_id: Blake3Hash,
  pub signature: MlDsa65Signature,
}

/// Generic versioned multi-signature ML-DSA-65 envelope serialized with binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiSignedEnvelope<B> {
  pub version: u16,
  pub body: B,
  pub signatures: Vec<SignatureEntry>,
}

impl<B> MultiSignedEnvelope<B> {
  fn sign_with(sk: &MlDsa65SecretKey, version: u16, body: B, ctx: &[u8], deterministic: bool, digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<Self, IntegrityError> {
    let digest = digest_fn(version, &body);
    let signature = sign_digest(sk, &digest, ctx, deterministic)?;
    Ok(Self { version, body, signatures: vec![SignatureEntry { key_id: sk.key_id(), signature }] })
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, version: u16, body: B, ctx: &[u8], digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, version, body, ctx, false, digest_fn)
  }

  pub fn sign_deterministic(sk: &MlDsa65SecretKey, version: u16, body: B, ctx: &[u8], digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, version, body, ctx, true, digest_fn)
  }

  fn cosign_with(&mut self, sk: &MlDsa65SecretKey, ctx: &[u8], deterministic: bool, digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<(), IntegrityError> {
    let digest = digest_fn(self.version, &self.body);
    let signature = sign_digest(sk, &digest, ctx, deterministic)?;
    self.signatures.push(SignatureEntry { key_id: sk.key_id(), signature });
    Ok(())
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn cosign(&mut self, sk: &MlDsa65SecretKey, ctx: &[u8], digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<(), IntegrityError> {
    self.cosign_with(sk, ctx, false, digest_fn)
  }

  pub fn cosign_deterministic(&mut self, sk: &MlDsa65SecretKey, ctx: &[u8], digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<(), IntegrityError> {
    self.cosign_with(sk, ctx, true, digest_fn)
  }

  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError>
  where
    B: Serialize,
  {
    encode_postcard(self).map_err(ser_err)
  }

  pub fn from_postcard(bytes: &[u8], expected_version: u16, label: &str) -> Result<Self, IntegrityError>
  where
    B: for<'de> Deserialize<'de>,
  {
    decode_versioned_postcard(bytes, expected_version, |e: &Self| e.version, label)
  }

  pub fn verify_quorum(&self, store: &TrustStore, expected_version: u16, ctx: &[u8], threshold: u16, digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<usize, IntegrityError> {
    if self.version != expected_version {
      return Err(IntegrityError::Serialization(format!("unsupported envelope version {} (expected {expected_version})", self.version)));
    }
    let digest = digest_fn(self.version, &self.body);
    store.verify_quorum(&digest, ctx, &self.signatures, threshold)
  }
}
