//! Post-quantum signing (FIPS 204 ML-DSA-65), key encapsulation (FIPS 203 ML-KEM-768),
//! and revocation-aware [`TrustStore`].

use std::fmt;
use std::sync::Arc;

use fips203::ml_kem_768;
use fips203::traits::{Decaps as KemDecaps, Encaps as KemEncaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
pub use zeroize::Zeroizing;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use crate::envelope::SignedEnvelope;
use crate::error::{IntegrityError, MAX_ML_DSA_65_CONTEXT_LEN, to_arr};
use crate::hash::{Blake3Hash, blake3_hash, constant_time_eq_32};
pub use crate::trust_store::{KeyRoles, SignedTrustStoreUpdate, TRUST_STORE_UPDATE_VERSION, TrustStore, TrustStoreUpdate};

pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
pub const ML_DSA_65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;
pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
pub const ML_DSA_65_SEED_LEN: usize = 32;
pub const ML_DSA_65_MAX_CONTEXT_LEN: usize = MAX_ML_DSA_65_CONTEXT_LEN;

pub const ML_KEM_768_PUBLIC_KEY_LEN: usize = ml_kem_768::EK_LEN;
pub const ML_KEM_768_SECRET_KEY_LEN: usize = ml_kem_768::DK_LEN;
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = ml_kem_768::CT_LEN;
pub const ML_KEM_768_SHARED_SECRET_LEN: usize = fips203::SSK_LEN;
pub const ML_KEM_768_SEED_LEN: usize = 32;
pub const ML_KEM_768_SESSION_KEY_LEN: usize = 32;
const ML_KEM_768_SESSION_KEY_CONTEXT: &str = "cordis-integrity 2026-12 ML-KEM-768 session key";
const ML_KEM_768_DK_PKE_LEN: usize = 384 * 3;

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

#[derive(Clone)]
pub struct MlDsa65Signature {
  bytes: Arc<[u8; ML_DSA_65_SIGNATURE_LEN]>,
}

impl PartialEq for MlDsa65Signature {
  fn eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.bytes, &other.bytes) || self.bytes == other.bytes
  }
}

impl Eq for MlDsa65Signature {}

impl MlDsa65Signature {
  pub fn from_bytes(b: [u8; ML_DSA_65_SIGNATURE_LEN]) -> Self {
    Self { bytes: Arc::new(b) }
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

/// Domain-separated 32-byte BLAKE3 session key derived from an ML-KEM-768 shared secret.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlKem768SessionKey([u8; ML_KEM_768_SESSION_KEY_LEN]);

impl MlKem768SessionKey {
  fn derive_from_shared(shared: fips203::SharedSecretKey) -> Self {
    let raw = Zeroizing::new(shared.into_bytes());
    Self(blake3::derive_key(ML_KEM_768_SESSION_KEY_CONTEXT, &raw[..]))
  }
  pub fn as_bytes(&self) -> &[u8; ML_KEM_768_SESSION_KEY_LEN] {
    &self.0
  }
  /// Computes a keyed BLAKE3 authentication tag for `message` under this session key.
  pub fn tag(&self, message: &[u8]) -> Blake3Hash {
    Blake3Hash::from_bytes(*blake3::keyed_hash(&self.0, message).as_bytes())
  }
  /// Verifies a keyed BLAKE3 authentication tag in constant time.
  #[must_use]
  pub fn verify_tag(&self, message: &[u8], tag: &Blake3Hash) -> bool {
    constant_time_eq_32(self.tag(message).as_bytes(), tag.as_bytes())
  }
}
impl PartialEq for MlKem768SessionKey {
  fn eq(&self, other: &Self) -> bool {
    constant_time_eq_32(&self.0, &other.0)
  }
}
impl Eq for MlKem768SessionKey {}
impl fmt::Debug for MlKem768SessionKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("MlKem768SessionKey").field("bytes", &"[REDACTED]").finish()
  }
}

#[derive(Clone)]
pub struct MlKem768Ciphertext {
  bytes: Arc<[u8; ML_KEM_768_CIPHERTEXT_LEN]>,
}

impl MlKem768Ciphertext {
  pub fn from_bytes(bytes: [u8; ML_KEM_768_CIPHERTEXT_LEN]) -> Self {
    Self { bytes: Arc::new(bytes) }
  }
  pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
    to_arr(s, "ML-KEM-768 ciphertext").map(Self::from_bytes)
  }
  pub fn as_bytes(&self) -> &[u8; ML_KEM_768_CIPHERTEXT_LEN] {
    &self.bytes
  }
  pub fn as_slice(&self) -> &[u8] {
    self.bytes.as_slice()
  }
}
impl PartialEq for MlKem768Ciphertext {
  fn eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.bytes, &other.bytes) || self.bytes == other.bytes
  }
}
impl Eq for MlKem768Ciphertext {}
impl fmt::Debug for MlKem768Ciphertext {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("MlKem768Ciphertext").field("len", &ML_KEM_768_CIPHERTEXT_LEN).field("digest", &blake3_hash(self.as_slice())).finish()
  }
}
impl_pqc_serde!(MlKem768Ciphertext, ML_KEM_768_CIPHERTEXT_LEN, "ML-KEM-768 ciphertext", as_slice);

struct MlKem768PublicKeyInner {
  key: ml_kem_768::EncapsKey,
  bytes: [u8; ML_KEM_768_PUBLIC_KEY_LEN],
  key_id: Blake3Hash,
}

#[derive(Clone)]
pub struct MlKem768PublicKey {
  inner: Arc<MlKem768PublicKeyInner>,
}

impl MlKem768PublicKey {
  fn from_parts(key: ml_kem_768::EncapsKey, bytes: [u8; ML_KEM_768_PUBLIC_KEY_LEN]) -> Self {
    Self { inner: Arc::new(MlKem768PublicKeyInner { key_id: blake3_hash(&bytes), key, bytes }) }
  }
  fn from_parsed(key: ml_kem_768::EncapsKey) -> Self {
    let bytes = key.clone().into_bytes();
    Self::from_parts(key, bytes)
  }
  pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
    let bytes = to_arr::<ML_KEM_768_PUBLIC_KEY_LEN>(s, "ML-KEM-768 public key")?;
    Ok(Self::from_parts(ml_kem_768::EncapsKey::try_from_bytes(bytes).map_err(|e| IntegrityError::InvalidKey(e.to_string()))?, bytes))
  }
  pub fn as_bytes(&self) -> &[u8; ML_KEM_768_PUBLIC_KEY_LEN] {
    &self.inner.bytes
  }
  pub fn to_bytes(&self) -> [u8; ML_KEM_768_PUBLIC_KEY_LEN] {
    self.inner.bytes
  }
  pub fn key_id(&self) -> Blake3Hash {
    self.inner.key_id
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn encapsulate(&self) -> Result<(MlKem768Ciphertext, MlKem768SessionKey), IntegrityError> {
    let (ssk, ct) = self.inner.key.try_encaps().map_err(|e| IntegrityError::SigningFailed(e.to_string()))?;
    Ok((MlKem768Ciphertext::from_bytes(ct.into_bytes()), MlKem768SessionKey::derive_from_shared(ssk)))
  }
  pub fn encapsulate_from_seed(&self, seed: &[u8; ML_KEM_768_SEED_LEN]) -> (MlKem768Ciphertext, MlKem768SessionKey) {
    let (ssk, ct) = self.inner.key.encaps_from_seed(seed);
    (MlKem768Ciphertext::from_bytes(ct.into_bytes()), MlKem768SessionKey::derive_from_shared(ssk))
  }
}
impl PartialEq for MlKem768PublicKey {
  fn eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.inner, &other.inner) || (self.inner.key_id == other.inner.key_id && self.inner.bytes == other.inner.bytes)
  }
}
impl Eq for MlKem768PublicKey {}
impl fmt::Debug for MlKem768PublicKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("MlKem768PublicKey").field("key_id", &self.key_id()).finish()
  }
}
impl_pqc_serde!(MlKem768PublicKey, ML_KEM_768_PUBLIC_KEY_LEN, "ML-KEM-768 public key", as_bytes);

#[derive(Clone)]
pub struct MlKem768SecretKey {
  inner: Option<Box<ml_kem_768::DecapsKey>>,
  public: MlKem768PublicKey,
}

impl Zeroize for MlKem768SecretKey {
  fn zeroize(&mut self) {
    if let Some(mut dk) = self.inner.take() {
      (*dk).zeroize();
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
  }
}
impl ZeroizeOnDrop for MlKem768SecretKey {}
impl Drop for MlKem768SecretKey {
  fn drop(&mut self) {
    self.zeroize();
  }
}
impl fmt::Debug for MlKem768SecretKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("MlKem768SecretKey").field("bytes", &"[REDACTED]").finish()
  }
}
impl MlKem768SecretKey {
  fn inner(&self) -> Result<&ml_kem_768::DecapsKey, IntegrityError> {
    self.inner.as_deref().ok_or_else(|| IntegrityError::InvalidKey("ML-KEM-768 secret key has been zeroized".into()))
  }
  pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
    if s.len() != ML_KEM_768_SECRET_KEY_LEN {
      return Err(IntegrityError::InvalidLength { kind: "ML-KEM-768 secret key", expected: ML_KEM_768_SECRET_KEY_LEN, actual: s.len() });
    }
    let mut raw = Zeroizing::new([0u8; ML_KEM_768_SECRET_KEY_LEN]);
    raw.copy_from_slice(s);
    let res = ml_kem_768::DecapsKey::try_from_bytes(*raw);
    let ek_slice = &s[ML_KEM_768_DK_PKE_LEN..ML_KEM_768_DK_PKE_LEN + ML_KEM_768_PUBLIC_KEY_LEN];
    raw.zeroize();
    let inner = res.map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
    let public = MlKem768PublicKey::try_from_slice(ek_slice)?;
    Ok(Self { inner: Some(Box::new(inner)), public })
  }
  pub fn try_to_bytes(&self) -> Result<Zeroizing<[u8; ML_KEM_768_SECRET_KEY_LEN]>, IntegrityError> {
    let mut raw = self.inner()?.clone().into_bytes();
    let mut out = Zeroizing::new([0u8; ML_KEM_768_SECRET_KEY_LEN]);
    out.copy_from_slice(&raw);
    raw.zeroize();
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    Ok(out)
  }
  pub fn key_id(&self) -> Blake3Hash {
    self.public.key_id()
  }
  pub fn public_key_ref(&self) -> &MlKem768PublicKey {
    &self.public
  }
  pub fn public_key(&self) -> MlKem768PublicKey {
    self.public.clone()
  }
  pub fn decapsulate(&self, ct: &MlKem768Ciphertext) -> Result<MlKem768SessionKey, IntegrityError> {
    let parsed = ml_kem_768::CipherText::try_from_bytes(*ct.as_bytes()).map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
    let ssk = self.inner()?.try_decaps(&parsed).map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
    Ok(MlKem768SessionKey::derive_from_shared(ssk))
  }
}

#[derive(Clone, Debug)]
pub struct MlKem768Keypair {
  public: MlKem768PublicKey,
  secret: MlKem768SecretKey,
}

impl MlKem768Keypair {
  fn from_raw(ek: ml_kem_768::EncapsKey, dk: ml_kem_768::DecapsKey) -> Self {
    let public = MlKem768PublicKey::from_parsed(ek);
    Self { secret: MlKem768SecretKey { inner: Some(Box::new(dk)), public: public.clone() }, public }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn generate() -> Result<Self, IntegrityError> {
    ml_kem_768::KG::try_keygen().map(|(ek, dk)| Self::from_raw(ek, dk)).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
  }
  pub fn from_seed(d: &[u8; ML_KEM_768_SEED_LEN], z: &[u8; ML_KEM_768_SEED_LEN]) -> Self {
    let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*d, *z);
    Self::from_raw(ek, dk)
  }
  pub fn public_key(&self) -> &MlKem768PublicKey {
    &self.public
  }
  pub fn secret_key(&self) -> &MlKem768SecretKey {
    &self.secret
  }
  pub fn decapsulate(&self, ct: &MlKem768Ciphertext) -> Result<MlKem768SessionKey, IntegrityError> {
    self.secret.decapsulate(ct)
  }
}
