use serde::de::{self, DeserializeOwned};
use serde::{Deserialize, Serialize};

use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits, encode_postcard};
use crate::error::{DecodeGuard, IntegrityError, check_version, map_decode_err, ser_err, version_err, with_decode_state};
use crate::hash::Blake3Hash;
use crate::pqc::{MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, current_unix_secs, sign_digest};
use crate::trust_store::TrustStore;

/// Generic versioned ML-DSA-65 signed envelope with pre-allocation version validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope<B> {
  pub version: u16,
  pub key_id: Blake3Hash,
  pub body: B,
  pub signature: MlDsa65Signature,
}

fn de_checked_version<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
  let v = u16::deserialize(d)?;
  let mismatch = with_decode_state(|s| {
    if s.ver_check.0.is_some_and(|exp| v != exp) {
      s.ver_check.1 = Some(v);
      true
    } else {
      false
    }
  });
  if mismatch {
    return Err(de::Error::custom("unsupported envelope version"));
  }
  Ok(v)
}

#[derive(Deserialize)]
struct VersionedEnvelope<B> {
  #[serde(deserialize_with = "de_checked_version")]
  version: u16,
  key_id: Blake3Hash,
  body: B,
  signature: MlDsa65Signature,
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
    let signature = sign_digest(sk, &payload_digest(version, &key_id, &body), ctx, deterministic)?;
    Ok(Self { version, key_id, body, signature })
  }
  fn verify_resolved(&self, pk: &MlDsa65PublicKey, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8]) -> Result<(), IntegrityError> {
    pk.verify_strict(payload_digest(self.version, &self.key_id, &self.body).as_bytes(), &self.signature, ctx)
  }
  pub fn verify_signature(&self, expected_version: u16, pk: &MlDsa65PublicKey, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str) -> Result<(), IntegrityError> {
    check_version(self.version, expected_version, label)?;
    if self.key_id != pk.key_id() {
      return Err(IntegrityError::VerificationFailed);
    }
    self.verify_resolved(pk, payload_digest, ctx)
  }
  /// Verifies the envelope against `store` at current UNIX time, enforcing key validity windows.
  ///
  /// Fails closed with [`IntegrityError::ClockUnavailable`] on `wasm32` or if the system clock
  /// precedes `UNIX_EPOCH`; callers in those environments must use
  /// [`Self::verify_with_trust_store_at`].
  pub fn verify_with_trust_store(
    &self, expected_version: u16, store: &TrustStore, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str,
  ) -> Result<Blake3Hash, IntegrityError> {
    self.verify_with_trust_store_at(expected_version, store, current_unix_secs("verify_with_trust_store_at")?, payload_digest, ctx, label)
  }
  pub fn verify_with_trust_store_at(
    &self, expected_version: u16, store: &TrustStore, now_unix_secs: u64, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str,
  ) -> Result<Blake3Hash, IntegrityError> {
    check_version(self.version, expected_version, label)?;
    self.verify_resolved(store.resolve_key_at(&self.key_id, now_unix_secs)?, payload_digest, ctx)?;
    Ok(self.key_id)
  }
}

impl<B: Serialize> SignedEnvelope<B> {
  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    encode_postcard(self).map_err(ser_err)
  }
}

impl<B: DeserializeOwned> SignedEnvelope<B> {
  pub fn from_postcard(bytes: &[u8], expected_version: u16, label: &str) -> Result<Self, IntegrityError> {
    Self::from_postcard_with_max_bytes(bytes, DEFAULT_MAX_POSTCARD_BYTES, expected_version, label)
  }
  pub fn from_postcard_with_max_bytes(bytes: &[u8], max_bytes: usize, expected_version: u16, label: &str) -> Result<Self, IntegrityError> {
    let guard = DecodeGuard::enter_with(|s| s.ver_check = (Some(expected_version), None));
    let env = decode_postcard_with_limits::<VersionedEnvelope<B>>(bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| {
      if let Some(actual) = guard.take_bad_version() { version_err(actual, expected_version, label) } else { guard.take_err().unwrap_or_else(|| map_decode_err(e, "postcard bytes", label)) }
    })?;
    Ok(Self { version: env.version, key_id: env.key_id, body: env.body, signature: env.signature })
  }
}
