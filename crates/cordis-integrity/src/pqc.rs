//! Post-quantum signing (FIPS 204 ML-DSA-65), key encapsulation (FIPS 203 ML-KEM-768),
//! and revocation-aware [`TrustStore`].

#[path = "mldsa65_verify.rs"]
mod mldsa65_verify;

use crate::codec::{
  DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_hex_array, decode_postcard_canonical_seed_with_limits, encode_hex_lower_stack, encode_postcard_bounded, is_lowercase_hex,
};
use crate::error::{ErrorSlot, IntegrityError, check_limit, check_version, map_decode_err, slot_check, to_arr};
use crate::hash::{Blake3Hash, blake3_hash, constant_time_eq_32};
pub use crate::trust_store::{
  DEFAULT_MAX_DELEGATION_DEPTH, DEFAULT_MAX_DELEGATIONS_VISITED, DelegatedRole, KeyRoles, MAX_DELEGATION_DEPTH, PathDelegation, RootCounterSignature, SignedSnapshotMeta, SignedTargetsMeta,
  SignedTimestampMeta, SignedTrustStoreUpdate, SnapshotEntry, SnapshotMeta, TRUST_STORE_UPDATE_VERSION, TUF_SNAPSHOT_VERSION, TUF_TARGETS_ROLE, TUF_TARGETS_VERSION, TUF_TIMESTAMP_VERSION,
  TargetEntry, TargetsDelegations, TargetsMeta, TargetsSignature, TimestampMeta, TrustStore, TrustStoreUpdate, TufMetadataState, TufTargetsVerifier, VerifiedSnapshot, VerifiedTargets,
};
use crate::trust_store::{MAX_C2SP_SIGNER_NAME_BYTES, validate_c2sp_signer_name};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use fips203::ml_kem_768;
use fips203::traits::{Decaps as KemDecaps, Encaps as KemEncaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use mldsa65_verify::ExpandedVerifyKey;
use serde::de::{self, DeserializeOwned, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::{Arc, OnceLock};
pub use zeroize::Zeroizing;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
pub const ML_DSA_65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;
pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
pub const ML_DSA_65_SEED_LEN: usize = 32;
pub const ML_DSA_65_MAX_CONTEXT_LEN: usize = 255;
pub const ML_KEM_768_PUBLIC_KEY_LEN: usize = ml_kem_768::EK_LEN;
pub const ML_KEM_768_SECRET_KEY_LEN: usize = ml_kem_768::DK_LEN;
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = ml_kem_768::CT_LEN;
pub const ML_KEM_768_SHARED_SECRET_LEN: usize = fips203::SSK_LEN;
pub const ML_KEM_768_SEED_LEN: usize = 32;
pub const ML_KEM_768_SESSION_KEY_LEN: usize = 32;
const C2SP_VKEY_HASH_LEN: usize = 4;
const C2SP_VKEY_RAW_LEN: usize = 1 + ML_DSA_65_PUBLIC_KEY_LEN;
const C2SP_VKEY_B64_LEN: usize = C2SP_VKEY_RAW_LEN.div_ceil(3) * 4;
const MAX_C2SP_VKEY_BYTES: usize = MAX_C2SP_SIGNER_NAME_BYTES + 1 + C2SP_VKEY_HASH_LEN * 2 + 1 + C2SP_VKEY_B64_LEN;

/// C2SP signed-note / tlog-witness verifier key type byte for Cordis ML-DSA-65 keys.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum C2spKeyType {
  /// Checkpoint / log origin verifier key (`0x81`).
  Checkpoint = 0x81,
  /// Witness cosignature verifier key (`0x84`).
  Witness = 0x84,
}
impl C2spKeyType {
  /// Parses a C2SP verifier key type byte.
  #[must_use]
  pub const fn from_byte(byte: u8) -> Option<Self> {
    match byte {
      0x81 => Some(Self::Checkpoint),
      0x84 => Some(Self::Witness),
      _ => None,
    }
  }
  /// Returns the [`KeyRoles`] bit corresponding to this C2SP verifier key type.
  #[must_use]
  pub const fn role(self) -> KeyRoles {
    match self {
      Self::Checkpoint => KeyRoles::CHECKPOINT,
      Self::Witness => KeyRoles::WITNESS,
    }
  }
}
pub fn current_unix_secs(at_method: &'static str) -> Result<u64, IntegrityError> {
  #[cfg(not(target_arch = "wasm32"))]
  {
    let _ = at_method;
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .map(|d| d.as_secs())
      .map_err(|e| IntegrityError::ClockUnavailable(format!("system clock precedes UNIX epoch; cannot enforce key validity windows: {e}")))
  }
  #[cfg(target_arch = "wasm32")]
  Err(IntegrityError::ClockUnavailable(format!("system clock is unavailable on wasm32; pass an explicit timestamp via {at_method}")))
}
fn check_pqc_ctx(c: &[u8]) -> Result<(), IntegrityError> {
  (c.len() <= ML_DSA_65_MAX_CONTEXT_LEN).then_some(()).ok_or(IntegrityError::ContextTooLong { actual: c.len() })
}
fn de_fixed_bytes<'de, const N: usize, T, D: serde::Deserializer<'de>>(d: D, label: &'static str, parse: fn(&[u8]) -> Result<T, IntegrityError>, err: Option<&ErrorSlot>) -> Result<T, D::Error> {
  struct FixedVisitor<'a, const N: usize, T>(&'static str, fn(&[u8]) -> Result<T, IntegrityError>, Option<&'a ErrorSlot>);
  impl<'de, const N: usize, T> Visitor<'de> for FixedVisitor<'_, N, T> {
    type Value = T;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "{} ({N} bytes)", self.0)
    }
    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<T, E> {
      (v.len() == N).then_some(()).ok_or_else(|| E::invalid_length(v.len(), &self))?;
      slot_check(self.2, (self.1)(v))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<T, A::Error> {
      seq.size_hint().filter(|&h| h > N).map_or(Ok(()), |h| Err(de::Error::invalid_length(h, &self)))?;
      let mut buf = [0u8; N];
      for (i, slot) in buf.iter_mut().enumerate() {
        *slot = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(i, &self))?;
      }
      seq.next_element::<u8>()?.is_none().then_some(()).ok_or_else(|| de::Error::invalid_length(N + 1, &self))?;
      slot_check(self.2, (self.1)(&buf))
    }
  }
  d.deserialize_bytes(FixedVisitor::<N, T>(label, parse, err))
}
#[derive(Clone, Copy)]
struct MlDsa65PublicKeySeed<'a>(Option<&'a ErrorSlot>);
impl_seq_seed!(
  MlDsa65PublicKeySeed<'_> => MlDsa65PublicKey,
  de: |s, d| de_fixed_bytes::<ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65PublicKey, D>(d, "ML-DSA-65 public key", MlDsa65PublicKey::try_from_slice, s.0)
);
#[derive(Clone, Copy)]
struct MlDsa65SignatureSeed<'a>(Option<&'a ErrorSlot>);
impl_seq_seed!(
  MlDsa65SignatureSeed<'_> => MlDsa65Signature,
  de: |s, d| de_fixed_bytes::<ML_DSA_65_SIGNATURE_LEN, MlDsa65Signature, D>(d, "ML-DSA-65 signature", MlDsa65Signature::try_from_slice, s.0)
);
macro_rules! impl_pqc_serde {
  ($ty:ty, $len:expr, $label:literal, $slice:ident) => {
    impl Serialize for $ty {
      fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.$slice())
      }
    }
    impl<'de> Deserialize<'de> for $ty {
      fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        de_fixed_bytes::<$len, Self, D>(d, $label, Self::try_from_slice, None)
      }
    }
  };
}
macro_rules! impl_pqc_arc_bytes {
  ($ty:ident, $len:expr, $label:literal) => {
    #[derive(Clone)]
    pub struct $ty {
      bytes: Arc<[u8; $len]>,
    }
    impl PartialEq for $ty {
      fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.bytes, &other.bytes) || self.bytes == other.bytes
      }
    }
    impl Eq for $ty {}
    impl $ty {
      pub fn from_bytes(bytes: [u8; $len]) -> Self {
        Self { bytes: Arc::new(bytes) }
      }
      pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
        to_arr(s, $label).map(Self::from_bytes)
      }
      pub fn as_bytes(&self) -> &[u8; $len] {
        &self.bytes
      }
      pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
      }
    }
    impl fmt::Debug for $ty {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(stringify!($ty)).field("len", &$len).field("digest", &blake3_hash(self.as_slice())).finish()
      }
    }
    impl_pqc_serde!($ty, $len, $label, as_slice);
  };
}
macro_rules! impl_pqc_public_key {
  ($ty:ident, $inner_struct:ident, $raw:ty, $len:expr, $label:literal, $extra:ident: $extra_ty:ty, |$k:ident| $to_extra:expr) => {
    struct $inner_struct {
      $extra: $extra_ty,
      bytes: [u8; $len],
      key_id: Blake3Hash,
    }
    #[derive(Clone)]
    pub struct $ty {
      inner: Arc<$inner_struct>,
    }
    impl $ty {
      fn from_parts($extra: $extra_ty, bytes: [u8; $len]) -> Self {
        Self { inner: Arc::new($inner_struct { key_id: blake3_hash(&bytes), $extra, bytes }) }
      }
      fn from_parsed(key: $raw) -> Self {
        let bytes = key.clone().into_bytes();
        let $k = key;
        Self::from_parts($to_extra, bytes)
      }
      pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
        let bytes = to_arr::<$len>(s, $label)?;
        let $k = <$raw>::try_from_bytes(bytes).map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
        Ok(Self::from_parts($to_extra, bytes))
      }
      pub fn as_bytes(&self) -> &[u8; $len] {
        &self.inner.bytes
      }
      pub fn to_bytes(&self) -> [u8; $len] {
        self.inner.bytes
      }
      pub fn key_id(&self) -> Blake3Hash {
        self.inner.key_id
      }
    }
    impl PartialEq for $ty {
      fn eq(&self, o: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &o.inner) || (self.inner.key_id == o.inner.key_id && self.inner.bytes == o.inner.bytes)
      }
    }
    impl Eq for $ty {}
    impl fmt::Debug for $ty {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(stringify!($ty)).field("key_id", &self.key_id()).finish()
      }
    }
    impl_pqc_serde!($ty, $len, $label, as_bytes);
  };
}
macro_rules! impl_pqc_secret_key {
  ($ty:ident, $pub_ty:ty, $raw:ty, $len:expr, $label:literal, $zeroized_msg:literal, |$inner:ident, $slice:ident| $pub_expr:expr) => {
    #[derive(Clone)]
    pub struct $ty {
      inner: Option<Box<$raw>>,
      public: $pub_ty,
    }
    impl Zeroize for $ty {
      fn zeroize(&mut self) {
        self.inner.take().into_iter().for_each(|mut sk| (*sk).zeroize());
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
      }
    }
    impl ZeroizeOnDrop for $ty {}
    impl Drop for $ty {
      fn drop(&mut self) {
        self.zeroize();
      }
    }
    impl fmt::Debug for $ty {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(stringify!($ty)).field("bytes", &"[REDACTED]").finish()
      }
    }
    impl $ty {
      pub fn try_from_slice($slice: &[u8]) -> Result<Self, IntegrityError> {
        let raw = Zeroizing::new(to_arr::<$len>($slice, $label)?);
        let $inner = <$raw>::try_from_bytes(*raw).map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
        let public = $pub_expr;
        Ok(Self { inner: Some(Box::new($inner)), public })
      }
      fn inner(&self) -> Result<&$raw, IntegrityError> {
        self.inner.as_deref().ok_or_else(|| IntegrityError::InvalidKey($zeroized_msg.into()))
      }
      pub fn try_to_bytes(&self) -> Result<Zeroizing<[u8; $len]>, IntegrityError> {
        const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<$raw>();
        Ok(Zeroizing::new(self.inner()?.clone().into_bytes()))
      }
      pub fn key_id(&self) -> Blake3Hash {
        self.public.key_id()
      }
      pub fn public_key_ref(&self) -> &$pub_ty {
        &self.public
      }
      pub fn public_key(&self) -> $pub_ty {
        self.public.clone()
      }
    }
  };
}
macro_rules! impl_pqc_keypair {
  ($ty:ident, $pub_ty:ident, $sec_ty:ident, $raw_pub:ty, $raw_sec:ty, $kg:ty, $err_variant:ident) => {
    #[derive(Clone, Debug)]
    pub struct $ty {
      public: $pub_ty,
      secret: $sec_ty,
    }
    impl $ty {
      fn from_raw(pk: $raw_pub, sk: $raw_sec) -> Self {
        let public = $pub_ty::from_parsed(pk);
        Self { secret: $sec_ty { inner: Some(Box::new(sk)), public: public.clone() }, public }
      }
      #[cfg(not(target_arch = "wasm32"))]
      pub fn generate() -> Result<Self, IntegrityError> {
        <$kg>::try_keygen().map(|(pk, sk)| Self::from_raw(pk, sk)).map_err(|e| IntegrityError::$err_variant(e.to_string()))
      }
      pub fn public_key(&self) -> &$pub_ty {
        &self.public
      }
      pub fn secret_key(&self) -> &$sec_ty {
        &self.secret
      }
    }
  };
}
impl_pqc_arc_bytes!(MlDsa65Signature, ML_DSA_65_SIGNATURE_LEN, "ML-DSA-65 signature");
impl MlDsa65Signature {
  pub(crate) fn de_seed<'a>(err: Option<&'a ErrorSlot>) -> impl for<'de> de::DeserializeSeed<'de, Value = Self> + Copy + use<'a> {
    MlDsa65SignatureSeed(err)
  }
}
impl_pqc_public_key!(
  MlDsa65PublicKey,
  MlDsa65PublicKeyInner,
  ml_dsa_65::PublicKey,
  ML_DSA_65_PUBLIC_KEY_LEN,
  "ML-DSA-65 public key",
  verify_cache: OnceLock<Box<ExpandedVerifyKey>>,
  |_k| OnceLock::new()
);
impl MlDsa65PublicKey {
  pub(crate) fn de_seed<'a>(err: Option<&'a ErrorSlot>) -> impl for<'de> de::DeserializeSeed<'de, Value = Self> + Copy + use<'a> {
    MlDsa65PublicKeySeed(err)
  }
  #[must_use]
  pub fn verify(&self, msg: &[u8], sig: &MlDsa65Signature, ctx: &[u8]) -> bool {
    ctx.len() <= ML_DSA_65_MAX_CONTEXT_LEN && self.inner.verify_cache.get_or_init(|| Box::new(ExpandedVerifyKey::from_pk_bytes(&self.inner.bytes))).verify(msg, sig.as_bytes(), ctx)
  }
  pub fn verify_strict(&self, msg: &[u8], sig: &MlDsa65Signature, ctx: &[u8]) -> Result<(), IntegrityError> {
    check_pqc_ctx(ctx)?;
    self.verify(msg, sig, ctx).then_some(()).ok_or(IntegrityError::VerificationFailed)
  }
  /// Formats this public key as a single-line C2SP verifier key (`<name>+<hex_keyhash>+<base64_key>`).
  pub fn to_c2sp_vkey(&self, signer_name: &str, key_type: C2spKeyType) -> Result<String, IntegrityError> {
    validate_c2sp_signer_name(signer_name)?;
    let [b0, b1, b2, b3, ..] = *self.key_id().as_bytes();
    let hex_buf = encode_hex_lower_stack::<4, 8>(&[b0, b1, b2, b3]);
    let hex_str = core::str::from_utf8(&hex_buf).unwrap_or("");
    let mut raw = [0u8; C2SP_VKEY_RAW_LEN];
    raw[0] = key_type as u8;
    raw[1..].copy_from_slice(self.as_bytes());
    let mut out = String::with_capacity(signer_name.len() + 1 + C2SP_VKEY_HASH_LEN * 2 + 1 + C2SP_VKEY_B64_LEN);
    out.push_str(signer_name);
    out.push('+');
    out.push_str(hex_str);
    out.push('+');
    BASE64_STANDARD.encode_string(raw, &mut out);
    Ok(out)
  }
  /// Parses and self-checks a single-line C2SP verifier key (`<name>+<hex_keyhash>+<base64_key>`).
  pub fn from_c2sp_vkey(vkey: &str) -> Result<(String, C2spKeyType, Self), IntegrityError> {
    check_limit(vkey.len(), MAX_C2SP_VKEY_BYTES, "C2SP verifier key bytes")?;
    let (signer_name, rest) = vkey.split_once('+').ok_or_else(|| IntegrityError::InvalidKey("invalid C2SP verifier key: missing '+' separator".into()))?;
    validate_c2sp_signer_name(signer_name)?;
    let (hex_hash, key_b64) = rest.split_once('+').ok_or_else(|| IntegrityError::InvalidKey("invalid C2SP verifier key: missing key hash separator".into()))?;
    is_lowercase_hex(hex_hash).then_some(()).ok_or_else(|| IntegrityError::InvalidHex("C2SP verifier key hash must be canonical lowercase hex".into()))?;
    let expected_hash = decode_hex_array::<4>(hex_hash).map_err(IntegrityError::InvalidHex)?;
    (key_b64.len() == C2SP_VKEY_B64_LEN)
      .then_some(())
      .ok_or_else(|| IntegrityError::InvalidKey(format!("invalid C2SP verifier key base64 length: expected {C2SP_VKEY_B64_LEN}, got {}", key_b64.len())))?;
    let mut raw = [0u8; C2SP_VKEY_RAW_LEN + 3];
    let decoded_len = BASE64_STANDARD.decode_slice(key_b64, &mut raw).map_err(|e| IntegrityError::InvalidKey(format!("invalid C2SP verifier key base64: {e}")))?;
    (decoded_len == C2SP_VKEY_RAW_LEN)
      .then_some(())
      .ok_or_else(|| IntegrityError::InvalidKey(format!("invalid C2SP verifier key decoded length: expected {C2SP_VKEY_RAW_LEN} bytes, got {decoded_len}")))?;
    let key_type = C2spKeyType::from_byte(raw[0]).ok_or_else(|| IntegrityError::InvalidKey(format!("unknown C2SP verifier key type byte 0x{:02x}", raw[0])))?;
    let pk = Self::try_from_slice(&raw[1..C2SP_VKEY_RAW_LEN])?;
    (pk.key_id().as_bytes()[..C2SP_VKEY_HASH_LEN] == expected_hash).then_some(()).ok_or_else(|| IntegrityError::InvalidKey("C2SP verifier key hash prefix does not match public key".into()))?;
    Ok((signer_name.to_owned(), key_type, pk))
  }
}
impl_pqc_secret_key!(MlDsa65SecretKey, MlDsa65PublicKey, ml_dsa_65::PrivateKey, ML_DSA_65_SECRET_KEY_LEN, "ML-DSA-65 secret key", "ML-DSA-65 secret key has been zeroized", |inner, _s| {
  MlDsa65PublicKey::from_parsed(inner.get_public_key())
});
impl MlDsa65SecretKey {
  fn sign_inner(&self, msg: &[u8], ctx: &[u8], deterministic: bool) -> Result<MlDsa65Signature, IntegrityError> {
    check_pqc_ctx(ctx)?;
    let sk = self.inner()?;
    #[cfg(not(target_arch = "wasm32"))]
    let raw = if deterministic { sk.try_sign_with_seed(&[0u8; ML_DSA_65_SEED_LEN], msg, ctx) } else { sk.try_sign(msg, ctx) };
    #[cfg(target_arch = "wasm32")]
    let raw = (deterministic, sk.try_sign_with_seed(&[0u8; ML_DSA_65_SEED_LEN], msg, ctx)).1;
    raw.map(MlDsa65Signature::from_bytes).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
    self.sign_inner(msg, ctx, false)
  }
  pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
    self.sign_inner(msg, ctx, true)
  }
}
impl_pqc_keypair!(MlDsa65Keypair, MlDsa65PublicKey, MlDsa65SecretKey, ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey, ml_dsa_65::KG, SigningFailed);
impl MlDsa65Keypair {
  pub fn from_seed(seed: &[u8; ML_DSA_65_SEED_LEN]) -> Self {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
    Self::from_raw(pk, sk)
  }
}
pub(crate) fn sign_bytes(sk: &MlDsa65SecretKey, msg: &[u8], ctx: &[u8], deterministic: bool) -> Result<MlDsa65Signature, IntegrityError> {
  sk.sign_inner(msg, ctx, deterministic)
}
pub fn sign_digest(sk: &MlDsa65SecretKey, digest: &Blake3Hash, ctx: &[u8], deterministic: bool) -> Result<MlDsa65Signature, IntegrityError> {
  sign_bytes(sk, digest.as_bytes(), ctx, deterministic)
}
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlKem768SessionKey([u8; ML_KEM_768_SESSION_KEY_LEN]);
impl MlKem768SessionKey {
  fn derive_from_shared(shared: fips203::SharedSecretKey, context: &[u8]) -> Self {
    let raw = Zeroizing::new(shared.into_bytes());
    Self(*blake3::Hasher::new_derive_key("cordis-integrity 2026-12 ML-KEM-768 session key").update(&raw[..]).update(context).finalize().as_bytes())
  }
  fn derive_hasher(&self, kdf_context: &str, out_len: Option<usize>, label: &[u8], context: &[u8]) -> blake3::Hasher {
    let mut h = blake3::Hasher::new_derive_key(kdf_context);
    h.update(&self.0);
    out_len.into_iter().for_each(|len| _ = h.update(&(len as u64).to_le_bytes()));
    h.update(&(label.len() as u64).to_le_bytes()).update(label).update(context);
    h
  }
  pub fn as_bytes(&self) -> &[u8; ML_KEM_768_SESSION_KEY_LEN] {
    &self.0
  }
  pub fn derive_subkey(&self, label: &[u8], context: &[u8]) -> Self {
    Self(*self.derive_hasher("cordis-integrity 2026-12 ML-KEM-768 subkey", None, label, context).finalize().as_bytes())
  }
  pub fn export_secret(&self, label: &[u8], context: &[u8], out: &mut [u8]) {
    (!out.is_empty()).then(|| self.derive_hasher("cordis-integrity 2026-12 ML-KEM-768 export secret", Some(out.len()), label, context).finalize_xof().fill(out));
  }
  pub fn tag(&self, message: &[u8]) -> Blake3Hash {
    Blake3Hash::from_bytes(*blake3::keyed_hash(&self.0, message).as_bytes())
  }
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
impl_pqc_arc_bytes!(MlKem768Ciphertext, ML_KEM_768_CIPHERTEXT_LEN, "ML-KEM-768 ciphertext");
impl_pqc_public_key!(MlKem768PublicKey, MlKem768PublicKeyInner, ml_kem_768::EncapsKey, ML_KEM_768_PUBLIC_KEY_LEN, "ML-KEM-768 public key", key: ml_kem_768::EncapsKey, |k| k);
impl MlKem768PublicKey {
  fn from_encaps(ssk: fips203::SharedSecretKey, ct: ml_kem_768::CipherText, context: &[u8]) -> (MlKem768Ciphertext, MlKem768SessionKey) {
    (MlKem768Ciphertext::from_bytes(ct.into_bytes()), MlKem768SessionKey::derive_from_shared(ssk, context))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn encapsulate(&self) -> Result<(MlKem768Ciphertext, MlKem768SessionKey), IntegrityError> {
    self.encapsulate_with_context(&[])
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn encapsulate_with_context(&self, context: &[u8]) -> Result<(MlKem768Ciphertext, MlKem768SessionKey), IntegrityError> {
    let (ssk, ct) = self.inner.key.try_encaps().map_err(|e| IntegrityError::KemFailed(e.to_string()))?;
    Ok(Self::from_encaps(ssk, ct, context))
  }
  pub fn encapsulate_from_seed(&self, seed: &[u8; ML_KEM_768_SEED_LEN]) -> (MlKem768Ciphertext, MlKem768SessionKey) {
    self.encapsulate_from_seed_with_context(seed, &[])
  }
  pub fn encapsulate_from_seed_with_context(&self, seed: &[u8; ML_KEM_768_SEED_LEN], context: &[u8]) -> (MlKem768Ciphertext, MlKem768SessionKey) {
    let (ssk, ct) = self.inner.key.encaps_from_seed(seed);
    Self::from_encaps(ssk, ct, context)
  }
}
impl_pqc_secret_key!(MlKem768SecretKey, MlKem768PublicKey, ml_kem_768::DecapsKey, ML_KEM_768_SECRET_KEY_LEN, "ML-KEM-768 secret key", "ML-KEM-768 secret key has been zeroized", |_inner, s| {
  MlKem768PublicKey::try_from_slice(&s[384 * 3..384 * 3 + ML_KEM_768_PUBLIC_KEY_LEN])?
});
impl MlKem768SecretKey {
  pub fn decapsulate(&self, ct: &MlKem768Ciphertext) -> Result<MlKem768SessionKey, IntegrityError> {
    self.decapsulate_with_context(ct, &[])
  }
  pub fn decapsulate_with_context(&self, ct: &MlKem768Ciphertext, context: &[u8]) -> Result<MlKem768SessionKey, IntegrityError> {
    let parsed = ml_kem_768::CipherText::try_from_bytes(*ct.as_bytes()).map_err(|e| IntegrityError::KemFailed(e.to_string()))?;
    self.inner()?.try_decaps(&parsed).map(|ssk| MlKem768SessionKey::derive_from_shared(ssk, context)).map_err(|e| IntegrityError::KemFailed(e.to_string()))
  }
}
impl_pqc_keypair!(MlKem768Keypair, MlKem768PublicKey, MlKem768SecretKey, ml_kem_768::EncapsKey, ml_kem_768::DecapsKey, ml_kem_768::KG, KemFailed);
impl MlKem768Keypair {
  pub fn from_seed(d: &[u8; ML_KEM_768_SEED_LEN], z: &[u8; ML_KEM_768_SEED_LEN]) -> Self {
    let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*d, *z);
    Self::from_raw(ek, dk)
  }
  pub fn decapsulate(&self, ct: &MlKem768Ciphertext) -> Result<MlKem768SessionKey, IntegrityError> {
    self.decapsulate_with_context(ct, &[])
  }
  pub fn decapsulate_with_context(&self, ct: &MlKem768Ciphertext, context: &[u8]) -> Result<MlKem768SessionKey, IntegrityError> {
    self.secret.decapsulate_with_context(ct, context)
  }
}
/// Generic versioned ML-DSA-65 signed envelope with pre-allocation version validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope<B> {
  pub version: u16,
  pub key_id: Blake3Hash,
  pub body: B,
  pub signature: MlDsa65Signature,
}
impl<B> SignedEnvelope<B> {
  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, version: u16, body: B, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8]) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, version, body, payload_digest, ctx, false)
  }
  pub fn sign_deterministic(sk: &MlDsa65SecretKey, version: u16, body: B, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8]) -> Result<Self, IntegrityError> {
    Self::sign_with(sk, version, body, payload_digest, ctx, true)
  }
  pub fn sign_with(sk: &MlDsa65SecretKey, version: u16, body: B, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], deterministic: bool) -> Result<Self, IntegrityError> {
    let key_id = sk.key_id();
    Ok(Self { version, key_id, signature: sign_digest(sk, &payload_digest(version, &key_id, &body), ctx, deterministic)?, body })
  }
  fn verify_resolved(&self, pk: &MlDsa65PublicKey, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8]) -> Result<(), IntegrityError> {
    pk.verify_strict(payload_digest(self.version, &self.key_id, &self.body).as_bytes(), &self.signature, ctx)
  }
  pub fn verify_signature(&self, expected_version: u16, pk: &MlDsa65PublicKey, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str) -> Result<(), IntegrityError> {
    check_version(self.version, expected_version, label)?;
    (self.key_id == pk.key_id()).then_some(()).ok_or(IntegrityError::VerificationFailed)?;
    self.verify_resolved(pk, payload_digest, ctx)
  }
  pub fn verify_with_trust_store_for_role(
    &self, expected_version: u16, store: &TrustStore, required_role: KeyRoles, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str,
  ) -> Result<Blake3Hash, IntegrityError> {
    self.verify_with_trust_store_for_role_at(expected_version, store, required_role, current_unix_secs("verify_with_trust_store_for_role_at")?, payload_digest, ctx, label)
  }
  #[allow(clippy::too_many_arguments)]
  pub fn verify_with_trust_store_for_role_at(
    &self, expected_version: u16, store: &TrustStore, required_role: KeyRoles, now_unix_secs: u64, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str,
  ) -> Result<Blake3Hash, IntegrityError> {
    self.verify_with_trust_store_for_role_and_path_at(expected_version, store, required_role, None, now_unix_secs, payload_digest, ctx, label)
  }
  #[allow(clippy::too_many_arguments)]
  pub fn verify_with_trust_store_for_role_and_path_at(
    &self, expected_version: u16, store: &TrustStore, required_role: KeyRoles, target_path: Option<&str>, now_unix_secs: u64, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash,
    ctx: &[u8], label: &str,
  ) -> Result<Blake3Hash, IntegrityError> {
    check_version(self.version, expected_version, label)?;
    self.verify_resolved(store.resolve_key_for_role_opt_path_at(&self.key_id, required_role, target_path, now_unix_secs)?, payload_digest, ctx)?;
    Ok(self.key_id)
  }
}
impl<B: Serialize> SignedEnvelope<B> {
  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    self.to_postcard_with_max_bytes(DEFAULT_MAX_POSTCARD_BYTES)
  }
  pub fn to_postcard_with_max_bytes(&self, max_bytes: usize) -> Result<Vec<u8>, IntegrityError> {
    encode_postcard_bounded(self, max_bytes).map_err(|e| map_decode_err(e, "postcard bytes", "signed envelope"))
  }
}
struct SignedEnvelopeSeed<'a, S> {
  expected_version: u16,
  label: &'a str,
  err: &'a ErrorSlot,
  body_seed: S,
}
impl<'de, S: de::DeserializeSeed<'de>> Visitor<'de> for SignedEnvelopeSeed<'_, S> {
  type Value = SignedEnvelope<S::Value>;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "signed {}", self.label)
  }
  fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
    let Self { expected_version, label, err, body_seed } = self;
    let version: u16 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &label))?;
    slot_check(Some(err), check_version(version, expected_version, label))?;
    let key_id: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &label))?;
    let body = seq.next_element_seed(body_seed)?.ok_or_else(|| de::Error::invalid_length(2, &label))?;
    let signature = seq.next_element_seed(MlDsa65Signature::de_seed(Some(err)))?.ok_or_else(|| de::Error::invalid_length(3, &label))?;
    Ok(SignedEnvelope { version, key_id, body, signature })
  }
}
impl<'de, S: de::DeserializeSeed<'de>> de::DeserializeSeed<'de> for SignedEnvelopeSeed<'_, S> {
  type Value = SignedEnvelope<S::Value>;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    d.deserialize_struct("SignedEnvelope", &["version", "key_id", "body", "signature"], self)
  }
}
impl<B> SignedEnvelope<B> {
  pub(crate) fn de_seed<'a, S>(expected_version: u16, label: &'a str, err: &'a ErrorSlot, body_seed: S) -> impl for<'de> de::DeserializeSeed<'de, Value = Self> + use<'a, B, S>
  where
    S: for<'de> de::DeserializeSeed<'de, Value = B>,
  {
    SignedEnvelopeSeed { expected_version, label, err, body_seed }
  }
}
impl<B: DeserializeOwned> SignedEnvelope<B> {
  pub fn from_postcard(bytes: &[u8], expected_version: u16, label: &str) -> Result<Self, IntegrityError> {
    Self::from_postcard_with_max_bytes(bytes, DEFAULT_MAX_POSTCARD_BYTES, expected_version, label)
  }
  pub fn from_postcard_with_max_bytes(bytes: &[u8], max_bytes: usize, expected_version: u16, label: &str) -> Result<Self, IntegrityError> {
    let err = ErrorSlot::default();
    let seed = SignedEnvelopeSeed { expected_version, label, err: &err, body_seed: core::marker::PhantomData::<B> };
    decode_postcard_canonical_seed_with_limits(seed, bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH, "postcard bytes", label, &err)
  }
}
