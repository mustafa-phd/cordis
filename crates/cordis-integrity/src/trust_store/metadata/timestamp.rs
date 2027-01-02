use super::seeds::TimestampMetaSeed;
use super::{TUF_TIMESTAMP_CONTEXT, TUF_TIMESTAMP_DOMAIN, TUF_TIMESTAMP_LABEL, TUF_TIMESTAMP_VERSION, validate_positive_version};
use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_canonical_seed_with_limits};
use crate::error::{ErrorSlot, IntegrityError};
use crate::hash::{Blake3Hash, StackBlake3Hasher, blake3_hash};
use crate::pqc::{MlDsa65SecretKey, SignedEnvelope};
use serde::{Deserialize, Serialize};

/// Short-lived TUF Timestamp metadata pinning the latest signed [`super::SnapshotMeta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampMeta {
  pub version: u64,
  pub expires_at: u64,
  pub snapshot_version: u64,
  pub snapshot_length: u64,
  pub snapshot_blake3: Blake3Hash,
}

pub type SignedTimestampMeta = SignedEnvelope<TimestampMeta>;

impl TimestampMeta {
  /// Constructs a [`TimestampMeta`] pinning the exact raw postcard bytes of a signed Snapshot.
  #[must_use]
  pub fn for_snapshot_bytes(version: u64, expires_at: u64, snapshot_version: u64, snapshot_bytes: &[u8]) -> Self {
    Self { version, expires_at, snapshot_version, snapshot_length: snapshot_bytes.len() as u64, snapshot_blake3: blake3_hash(snapshot_bytes) }
  }

  /// Computes the domain-separated BLAKE3 signing digest for a [`SignedTimestampMeta`].
  #[must_use]
  pub fn signing_payload(envelope_version: u16, key_id: &Blake3Hash, body: &Self) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<128>::new();
    [
      TUF_TIMESTAMP_DOMAIN,
      &envelope_version.to_le_bytes(),
      key_id.as_bytes(),
      &body.version.to_le_bytes(),
      &body.expires_at.to_le_bytes(),
      &body.snapshot_version.to_le_bytes(),
      &body.snapshot_length.to_le_bytes(),
      body.snapshot_blake3.as_bytes(),
    ]
    .into_iter()
    .for_each(|part| h.update(part));
    h.finalize()
  }

  pub(super) fn validate(&self) -> Result<(), IntegrityError> {
    validate_positive_version(self.version, TUF_TIMESTAMP_LABEL)?;
    validate_positive_version(self.snapshot_version, "TUF timestamp snapshot")
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, meta: Self) -> Result<SignedTimestampMeta, IntegrityError> {
    meta.validate()?;
    SignedEnvelope::sign_with(sk, TUF_TIMESTAMP_VERSION, meta, Self::signing_payload, TUF_TIMESTAMP_CONTEXT, false)
  }

  pub fn sign_deterministic(sk: &MlDsa65SecretKey, meta: Self) -> Result<SignedTimestampMeta, IntegrityError> {
    meta.validate()?;
    SignedEnvelope::sign_with(sk, TUF_TIMESTAMP_VERSION, meta, Self::signing_payload, TUF_TIMESTAMP_CONTEXT, true)
  }

  pub fn from_postcard(bytes: &[u8]) -> Result<SignedTimestampMeta, IntegrityError> {
    Self::from_postcard_with_max_bytes(bytes, DEFAULT_MAX_POSTCARD_BYTES)
  }

  pub fn from_postcard_with_max_bytes(bytes: &[u8], max_bytes: usize) -> Result<SignedTimestampMeta, IntegrityError> {
    let err = ErrorSlot::default();
    let seed = SignedEnvelope::de_seed(TUF_TIMESTAMP_VERSION, TUF_TIMESTAMP_LABEL, &err, TimestampMetaSeed(&err));
    decode_postcard_canonical_seed_with_limits(seed, bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH, "postcard bytes", TUF_TIMESTAMP_LABEL, &err)
  }
}
