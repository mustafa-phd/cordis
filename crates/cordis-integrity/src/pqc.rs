//! Post-quantum signing (FIPS 204 ML-DSA-65) and revocation-aware [`TrustStore`].

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
pub use zeroize::Zeroizing;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use crate::envelope::SignedEnvelope;
use crate::error::{IntegrityError, MAX_ML_DSA_65_CONTEXT_LEN, to_arr};
use crate::hash::{Blake3Hash, Blake3Hasher, blake3_hash};
pub use crate::trust_store::{KeyRoles, SignedTrustStoreUpdate, TRUST_STORE_UPDATE_VERSION, TrustStore, TrustStoreUpdate};

pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
pub const ML_DSA_65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;
pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
pub const ML_DSA_65_SEED_LEN: usize = 32;
pub const ML_DSA_65_MAX_CONTEXT_LEN: usize = MAX_ML_DSA_65_CONTEXT_LEN;

pub(crate) fn current_unix_secs(at_method: &'static str) -> Result<u64, IntegrityError> {
  #[cfg(not(target_arch = "wasm32"))]
  {
    let _ = at_method;
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .map(|d| d.as_secs())
      .map_err(|e| IntegrityError::ClockUnavailable(format!("system clock precedes UNIX epoch; cannot enforce key validity windows: {e}")))
  }
  #[cfg(target_arch = "wasm32")]
  {
    Err(IntegrityError::ClockUnavailable(format!("system clock is unavailable on wasm32; pass an explicit timestamp via {at_method}")))
  }
}

fn check_pqc_ctx(c: &[u8]) -> Result<(), IntegrityError> {
  (c.len() <= ML_DSA_65_MAX_CONTEXT_LEN).then_some(()).ok_or(IntegrityError::ContextTooLong { actual: c.len() })
}

fn de_fixed_bytes<'de, const N: usize, T, D: serde::Deserializer<'de>>(d: D, label: &'static str, parse: fn(&[u8]) -> Result<T, IntegrityError>) -> Result<T, D::Error> {
  struct FixedVisitor<const N: usize, T>(&'static str, fn(&[u8]) -> Result<T, IntegrityError>);
  impl<'de, const N: usize, T> Visitor<'de> for FixedVisitor<N, T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "{} ({N} bytes)", self.0)
    }
    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<T, E> {
      if v.len() != N {
        return Err(E::invalid_length(v.len(), &self));
      }
      (self.1)(v).map_err(E::custom)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<T, A::Error> {
      if let Some(hint) = seq.size_hint()
        && hint > N
      {
        return Err(de::Error::invalid_length(hint, &self));
      }
      let mut buf = [0u8; N];
      for (i, slot) in buf.iter_mut().enumerate() {
        *slot = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(i, &self))?;
      }
      if seq.next_element::<u8>()?.is_some() {
        return Err(de::Error::invalid_length(N + 1, &self));
      }
      (self.1)(&buf).map_err(de::Error::custom)
    }
  }
  d.deserialize_bytes(FixedVisitor::<N, T>(label, parse))
}

macro_rules! impl_pqc_serde {
  ($ty:ty, $len:expr, $label:literal, $slice:ident) => {
    impl Serialize for $ty {
      fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.$slice())
      }
    }
    impl<'de> Deserialize<'de> for $ty {
      fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        de_fixed_bytes::<$len, Self, D>(d, $label, Self::try_from_slice)
      }
    }
  };
}

const VERIFY_CACHE_SHARDS: usize = 16;
const VERIFY_CACHE_SLOTS: usize = 32;
const VERIFY_CACHE_DOMAIN: &[u8] = b"cordis:integrity:mldsa65-verify-cache:v1\0";

struct VerifyCacheShardInner {
  entries: [Blake3Hash; VERIFY_CACHE_SLOTS],
  occupied: u32,
  cursor: usize,
}

impl VerifyCacheShardInner {
  const fn new() -> Self {
    Self { entries: [Blake3Hash::ZERO; VERIFY_CACHE_SLOTS], occupied: 0, cursor: 0 }
  }
  fn contains(&self, key: &Blake3Hash) -> bool {
    let mut mask = self.occupied;
    while mask != 0 {
      let idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      if self.entries[idx] == *key {
        return true;
      }
    }
    false
  }
  fn insert(&mut self, key: Blake3Hash) -> Option<usize> {
    if self.contains(&key) {
      return None;
    }
    let idx = self.cursor;
    self.entries[idx] = key;
    self.occupied |= 1u32 << idx;
    self.cursor = (idx + 1) & (VERIFY_CACHE_SLOTS - 1);
    Some(idx)
  }
}

struct VerifyCacheShard {
  tags: [AtomicU64; VERIFY_CACHE_SLOTS],
  inner: Mutex<VerifyCacheShardInner>,
}

impl VerifyCacheShard {
  fn new() -> Self {
    Self { tags: std::array::from_fn(|_| AtomicU64::new(0)), inner: Mutex::new(VerifyCacheShardInner::new()) }
  }
  #[inline]
  fn may_contain(&self, tag: u64) -> bool {
    self.tags.iter().any(|slot| slot.load(Ordering::Relaxed) == tag)
  }
}

static VERIFY_CACHE: OnceLock<[VerifyCacheShard; VERIFY_CACHE_SHARDS]> = OnceLock::new();

#[inline]
fn verify_cache_shards() -> &'static [VerifyCacheShard; VERIFY_CACHE_SHARDS] {
  VERIFY_CACHE.get_or_init(|| std::array::from_fn(|_| VerifyCacheShard::new()))
}

#[inline]
fn verify_input_key(key_id: &Blake3Hash, msg: &[u8], ctx: &[u8]) -> Blake3Hash {
  const D_LEN: usize = VERIFY_CACHE_DOMAIN.len();
  const FAST_MAX: usize = 384;
  let total = D_LEN + 32 + 8 + ctx.len() + 8 + msg.len();
  if total <= FAST_MAX {
    let mut buf = [0u8; FAST_MAX];
    buf[..D_LEN].copy_from_slice(VERIFY_CACHE_DOMAIN);
    let mut off = D_LEN;
    buf[off..off + 32].copy_from_slice(key_id.as_bytes());
    off += 32;
    buf[off..off + 8].copy_from_slice(&(ctx.len() as u64).to_le_bytes());
    off += 8;
    buf[off..off + ctx.len()].copy_from_slice(ctx);
    off += ctx.len();
    buf[off..off + 8].copy_from_slice(&(msg.len() as u64).to_le_bytes());
    off += 8;
    buf[off..off + msg.len()].copy_from_slice(msg);
    return blake3_hash(&buf[..total]);
  }
  let mut h = Blake3Hasher::new();
  h.update(VERIFY_CACHE_DOMAIN).update(key_id.as_bytes()).update_len_prefixed(ctx).update_len_prefixed(msg);
  h.finalize()
}

#[inline]
fn verify_cache_key(key_id: &Blake3Hash, msg: &[u8], sig: &[u8; ML_DSA_65_SIGNATURE_LEN], ctx: &[u8]) -> Blake3Hash {
  let mut h = Blake3Hasher::new();
  h.update(sig).update(VERIFY_CACHE_DOMAIN).update(key_id.as_bytes()).update_len_prefixed(ctx).update_len_prefixed(msg);
  h.finalize()
}

#[inline]
fn cache_key_tag(key: &Blake3Hash) -> u64 {
  let b = key.as_bytes();
  u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) | 1
}

pub struct MlDsa65Signature {
  bytes: Box<[u8; ML_DSA_65_SIGNATURE_LEN]>,
  verified_input: OnceLock<Blake3Hash>,
}

impl Clone for MlDsa65Signature {
  fn clone(&self) -> Self {
    let verified_input = OnceLock::new();
    if let Some(&v) = self.verified_input.get() {
      let _ = verified_input.set(v);
    }
    Self { bytes: self.bytes.clone(), verified_input }
  }
}

impl PartialEq for MlDsa65Signature {
  fn eq(&self, other: &Self) -> bool {
    self.bytes == other.bytes
  }
}

impl Eq for MlDsa65Signature {}

impl MlDsa65Signature {
  pub fn from_bytes(b: [u8; ML_DSA_65_SIGNATURE_LEN]) -> Self {
    Self { bytes: Box::new(b), verified_input: OnceLock::new() }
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

impl_pqc_serde!(MlDsa65Signature, ML_DSA_65_SIGNATURE_LEN, "ML-DSA-65 signature", as_slice);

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
    Self { inner: Arc::new(MlDsa65PublicKeyInner { key_id: blake3_hash(&bytes), key, bytes }) }
  }
  fn from_parsed(key: ml_dsa_65::PublicKey) -> Self {
    let bytes = key.clone().into_bytes();
    Self::from_parts(key, bytes)
  }
  pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
    let bytes = to_arr::<ML_DSA_65_PUBLIC_KEY_LEN>(s, "ML-DSA-65 public key")?;
    Ok(Self::from_parts(ml_dsa_65::PublicKey::try_from_bytes(bytes).map_err(|e| IntegrityError::InvalidKey(e.to_string()))?, bytes))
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
    if let Some(verified) = sig.verified_input.get()
      && *verified == verify_input_key(&self.inner.key_id, msg, ctx)
    {
      return true;
    }
    let cache_key = verify_cache_key(&self.inner.key_id, msg, sig.as_bytes(), ctx);
    let tag = cache_key_tag(&cache_key);
    let shard_idx = (cache_key.as_bytes()[0] as usize) & (VERIFY_CACHE_SHARDS - 1);
    let shard = &verify_cache_shards()[shard_idx];
    if shard.may_contain(tag)
      && let Ok(guard) = shard.inner.lock()
      && guard.contains(&cache_key)
    {
      let _ = sig.verified_input.set(verify_input_key(&self.inner.key_id, msg, ctx));
      return true;
    }
    let valid = self.inner.key.verify(msg, sig.as_bytes(), ctx);
    if valid
      && let Ok(mut guard) = shard.inner.lock()
      && let Some(idx) = guard.insert(cache_key)
    {
      shard.tags[idx].store(tag, Ordering::Release);
    }
    valid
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

impl_pqc_serde!(MlDsa65PublicKey, ML_DSA_65_PUBLIC_KEY_LEN, "ML-DSA-65 public key", as_bytes);

#[derive(Clone)]
pub struct MlDsa65SecretKey {
  inner: Option<Box<ml_dsa_65::PrivateKey>>,
  public: MlDsa65PublicKey,
}

impl Zeroize for MlDsa65SecretKey {
  fn zeroize(&mut self) {
    if let Some(mut sk) = self.inner.take() {
      (*sk).zeroize();
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
  }
}
impl ZeroizeOnDrop for MlDsa65SecretKey {}
impl Drop for MlDsa65SecretKey {
  fn drop(&mut self) {
    self.zeroize();
  }
}
impl fmt::Debug for MlDsa65SecretKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("MlDsa65SecretKey").field("bytes", &"[REDACTED]").finish()
  }
}
impl MlDsa65SecretKey {
  fn inner(&self) -> Result<&ml_dsa_65::PrivateKey, IntegrityError> {
    self.inner.as_deref().ok_or_else(|| IntegrityError::InvalidKey("ML-DSA-65 secret key has been zeroized".into()))
  }
  pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
    if s.len() != ML_DSA_65_SECRET_KEY_LEN {
      return Err(IntegrityError::InvalidLength { kind: "ML-DSA-65 secret key", expected: ML_DSA_65_SECRET_KEY_LEN, actual: s.len() });
    }
    let mut raw = Zeroizing::new([0u8; ML_DSA_65_SECRET_KEY_LEN]);
    raw.copy_from_slice(s);
    let res = ml_dsa_65::PrivateKey::try_from_bytes(*raw);
    raw.zeroize();
    let inner = res.map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
    let public = MlDsa65PublicKey::from_parsed(inner.get_public_key());
    Ok(Self { inner: Some(Box::new(inner)), public })
  }
  pub fn try_to_bytes(&self) -> Result<Zeroizing<[u8; ML_DSA_65_SECRET_KEY_LEN]>, IntegrityError> {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ml_dsa_65::PrivateKey>();

    let mut raw = self.inner()?.clone().into_bytes();
    let mut out = Zeroizing::new([0u8; ML_DSA_65_SECRET_KEY_LEN]);
    out.copy_from_slice(&raw);
    raw.zeroize();
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    Ok(out)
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
    self.inner()?.try_sign(msg, ctx).map(MlDsa65Signature::from_bytes).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
  }
  pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
    check_pqc_ctx(ctx)?;
    self.inner()?.try_sign_with_seed(&[0u8; ML_DSA_65_SEED_LEN], msg, ctx).map(MlDsa65Signature::from_bytes).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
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
    Self { secret: MlDsa65SecretKey { inner: Some(Box::new(sk)), public: public.clone() }, public }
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

pub fn sign_digest(sk: &MlDsa65SecretKey, digest: &Blake3Hash, ctx: &[u8], deterministic: bool) -> Result<MlDsa65Signature, IntegrityError> {
  #[cfg(not(target_arch = "wasm32"))]
  if !deterministic {
    return sk.sign(digest.as_bytes(), ctx);
  }
  let _ = deterministic;
  sk.sign_deterministic(digest.as_bytes(), ctx)
}
