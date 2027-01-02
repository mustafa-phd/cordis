use super::seeds::TufMetadataStateSeed;
use super::snapshot::{SnapshotMeta, VerifiedSnapshot};
use super::targets::VerifiedTargets;
use super::timestamp::TimestampMeta;
use super::{
  TUF_SNAPSHOT_CONTEXT, TUF_SNAPSHOT_LABEL, TUF_SNAPSHOT_VERSION, TUF_STATE_LABEL, TUF_TIMESTAMP_CONTEXT, TUF_TIMESTAMP_LABEL, TUF_TIMESTAMP_VERSION, validate_positive_version, validate_target_role,
};
use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_canonical_seed_with_limits, encode_postcard_bounded};
use crate::error::{ErrorSlot, IntegrityError, check_limit, map_encode_bounded_err, ser_err};
use crate::fxhash::FxHashMap;
use crate::hash::{Blake3Hash, blake3_hash, constant_time_eq_32};
use crate::pqc::current_unix_secs;
use crate::trust_store::{KeyRoles, TrustStore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Persisted monotonic rollback-protection state for TUF Timestamp and Snapshot verification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufMetadataState {
  pub timestamp_version: u64,
  pub snapshot_version: u64,
  pub timestamp_blake3: Option<Blake3Hash>,
  pub snapshot_blake3: Option<Blake3Hash>,
  pub target_role_versions: BTreeMap<String, u64>,
}

impl TufMetadataState {
  #[must_use]
  pub fn new() -> Self {
    Self::default()
  }

  pub(super) fn validate_invariants(&self) -> Result<(), IntegrityError> {
    if (self.timestamp_version == 0) != self.timestamp_blake3.is_none() {
      return Err(ser_err("TUF metadata state timestamp_version and timestamp_blake3 presence mismatch"));
    }
    if (self.snapshot_version == 0) != self.snapshot_blake3.is_none() {
      return Err(ser_err("TUF metadata state snapshot_version and snapshot_blake3 presence mismatch"));
    }
    if !self.target_role_versions.is_empty() && (self.timestamp_version == 0 || self.snapshot_version == 0) {
      return Err(ser_err("TUF metadata state cannot record target_role_versions with zero timestamp_version or snapshot_version"));
    }
    Ok(())
  }

  /// Verifies a signed Timestamp and raw signed Snapshot pair at an explicit Unix timestamp without
  /// mutating `self`.
  pub fn verify_at(&self, store: &TrustStore, timestamp_bytes: &[u8], snapshot_bytes: &[u8], now_unix_secs: u64) -> Result<VerifiedSnapshot, IntegrityError> {
    self.validate_invariants()?;
    let signed_ts = TimestampMeta::from_postcard(timestamp_bytes)?;
    let timestamp_key_id =
      signed_ts.verify_with_trust_store_for_role_at(TUF_TIMESTAMP_VERSION, store, KeyRoles::TIMESTAMP, now_unix_secs, TimestampMeta::signing_payload, TUF_TIMESTAMP_CONTEXT, TUF_TIMESTAMP_LABEL)?;
    let ts = signed_ts.body;
    ts.validate()?;
    if now_unix_secs > ts.expires_at {
      return Err(IntegrityError::TimestampExpired { version: ts.version, expires_at: ts.expires_at, now: now_unix_secs });
    }
    if ts.version < self.timestamp_version {
      return Err(IntegrityError::TimestampRollback { current_version: self.timestamp_version, incoming_version: ts.version });
    }
    let timestamp_blake3 = blake3_hash(timestamp_bytes);
    if ts.version == self.timestamp_version {
      let expected = self.timestamp_blake3.ok_or_else(|| ser_err("TUF metadata state missing pinned timestamp_blake3"))?;
      if !constant_time_eq_32(timestamp_blake3.as_bytes(), expected.as_bytes()) {
        return Err(IntegrityError::DigestMismatch { label: TUF_TIMESTAMP_LABEL.to_owned(), expected, actual: timestamp_blake3 });
      }
    }
    if ts.snapshot_version < self.snapshot_version {
      return Err(IntegrityError::SnapshotRollback { current_version: self.snapshot_version, incoming_version: ts.snapshot_version });
    }
    let actual_len = snapshot_bytes.len() as u64;
    if actual_len != ts.snapshot_length {
      return Err(IntegrityError::SnapshotLengthMismatch { expected: ts.snapshot_length, actual: actual_len });
    }
    let actual_digest = blake3_hash(snapshot_bytes);
    if !constant_time_eq_32(actual_digest.as_bytes(), ts.snapshot_blake3.as_bytes()) {
      return Err(IntegrityError::SnapshotDigestMismatch { expected: ts.snapshot_blake3, actual: actual_digest });
    }
    if ts.snapshot_version == self.snapshot_version {
      let expected = self.snapshot_blake3.ok_or_else(|| ser_err("TUF metadata state missing pinned snapshot_blake3"))?;
      if !constant_time_eq_32(actual_digest.as_bytes(), expected.as_bytes()) {
        return Err(IntegrityError::SnapshotDigestMismatch { expected, actual: actual_digest });
      }
    }

    let signed_snap = SnapshotMeta::from_postcard(snapshot_bytes)?;
    let snapshot_key_id =
      signed_snap.verify_with_trust_store_for_role_at(TUF_SNAPSHOT_VERSION, store, KeyRoles::SNAPSHOT, now_unix_secs, SnapshotMeta::signing_payload, TUF_SNAPSHOT_CONTEXT, TUF_SNAPSHOT_LABEL)?;
    let snap = signed_snap.body;
    validate_positive_version(snap.version, TUF_SNAPSHOT_LABEL)?;
    if snap.version != ts.snapshot_version {
      return Err(IntegrityError::SnapshotVersionMismatch { expected: ts.snapshot_version, actual: snap.version });
    }
    if snap.version < self.snapshot_version {
      return Err(IntegrityError::SnapshotRollback { current_version: self.snapshot_version, incoming_version: snap.version });
    }
    if now_unix_secs > snap.expires_at {
      return Err(IntegrityError::SnapshotExpired { version: snap.version, expires_at: snap.expires_at, now: now_unix_secs });
    }

    let mut entries = FxHashMap::with_capacity_and_hasher(snap.entries.len(), Default::default());
    for entry in snap.entries {
      validate_positive_version(entry.version, "TUF snapshot entry")?;
      entries.insert(entry.target_role.clone(), entry);
    }
    for (role, &prev_version) in &self.target_role_versions {
      validate_positive_version(prev_version, "TUF target role")?;
      match entries.get(role.as_str()) {
        Some(entry) if entry.version >= prev_version => {}
        Some(entry) => {
          return Err(IntegrityError::TargetRoleRollback { target_role: role.clone(), current_version: prev_version, incoming_version: entry.version });
        }
        None => {
          return Err(IntegrityError::TargetRoleRollback { target_role: role.clone(), current_version: prev_version, incoming_version: 0 });
        }
      }
    }

    Ok(VerifiedSnapshot { timestamp_key_id, snapshot_key_id, timestamp_blake3, timestamp: ts, snapshot_version: snap.version, snapshot_expires_at: snap.expires_at, entries })
  }

  /// Verifies a signed Timestamp and Snapshot pair using the system clock without mutating `self`.
  pub fn verify(&self, store: &TrustStore, timestamp_bytes: &[u8], snapshot_bytes: &[u8]) -> Result<VerifiedSnapshot, IntegrityError> {
    self.verify_at(store, timestamp_bytes, snapshot_bytes, current_unix_secs("verify_at")?)
  }

  fn apply_verified_snapshot(&mut self, verified: &VerifiedSnapshot) {
    self.timestamp_version = verified.timestamp.version;
    self.snapshot_version = verified.snapshot_version;
    self.timestamp_blake3 = Some(verified.timestamp_blake3);
    self.snapshot_blake3 = Some(verified.timestamp.snapshot_blake3);
    for (role, entry) in &verified.entries {
      self.target_role_versions.insert(role.clone(), entry.version);
    }
  }

  /// Verifies a signed Timestamp and Snapshot pair at an explicit Unix timestamp and atomically
  /// advances `self` on success.
  pub fn verify_and_advance_at(&mut self, store: &TrustStore, timestamp_bytes: &[u8], snapshot_bytes: &[u8], now_unix_secs: u64) -> Result<VerifiedSnapshot, IntegrityError> {
    let verified = self.verify_at(store, timestamp_bytes, snapshot_bytes, now_unix_secs)?;
    self.apply_verified_snapshot(&verified);
    Ok(verified)
  }

  /// Verifies a signed Timestamp and Snapshot pair using the system clock and atomically advances
  /// `self` on success.
  pub fn verify_and_advance(&mut self, store: &TrustStore, timestamp_bytes: &[u8], snapshot_bytes: &[u8]) -> Result<VerifiedSnapshot, IntegrityError> {
    self.verify_and_advance_at(store, timestamp_bytes, snapshot_bytes, current_unix_secs("verify_and_advance_at")?)
  }

  /// End-to-end verification of signed Timestamp, Snapshot, and top-level `"targets"` metadata at
  /// an explicit Unix timestamp without mutating `self`.
  pub fn verify_with_targets_at(
    &self, store: &TrustStore, timestamp_bytes: &[u8], snapshot_bytes: &[u8], targets_bytes: &[u8], targets_threshold: usize, now_unix_secs: u64,
  ) -> Result<(VerifiedSnapshot, VerifiedTargets), IntegrityError> {
    let verified_snap = self.verify_at(store, timestamp_bytes, snapshot_bytes, now_unix_secs)?;
    let verified_targets = verified_snap.verify_targets_at(store, targets_bytes, targets_threshold, now_unix_secs)?;
    Ok((verified_snap, verified_targets))
  }

  /// End-to-end verification of signed Timestamp, Snapshot, and top-level `"targets"` metadata
  /// using the system clock without mutating `self`.
  pub fn verify_with_targets(
    &self, store: &TrustStore, timestamp_bytes: &[u8], snapshot_bytes: &[u8], targets_bytes: &[u8], targets_threshold: usize,
  ) -> Result<(VerifiedSnapshot, VerifiedTargets), IntegrityError> {
    self.verify_with_targets_at(store, timestamp_bytes, snapshot_bytes, targets_bytes, targets_threshold, current_unix_secs("verify_with_targets_at")?)
  }

  /// End-to-end verification of signed Timestamp, Snapshot, and top-level `"targets"` metadata at
  /// an explicit Unix timestamp, atomically advancing `self` only if all three roles verify.
  pub fn verify_and_advance_with_targets_at(
    &mut self, store: &TrustStore, timestamp_bytes: &[u8], snapshot_bytes: &[u8], targets_bytes: &[u8], targets_threshold: usize, now_unix_secs: u64,
  ) -> Result<(VerifiedSnapshot, VerifiedTargets), IntegrityError> {
    let (verified_snap, verified_targets) = self.verify_with_targets_at(store, timestamp_bytes, snapshot_bytes, targets_bytes, targets_threshold, now_unix_secs)?;
    self.apply_verified_snapshot(&verified_snap);
    Ok((verified_snap, verified_targets))
  }

  /// End-to-end verification of signed Timestamp, Snapshot, and top-level `"targets"` metadata
  /// using the system clock, atomically advancing `self` only if all three roles verify.
  pub fn verify_and_advance_with_targets(
    &mut self, store: &TrustStore, timestamp_bytes: &[u8], snapshot_bytes: &[u8], targets_bytes: &[u8], targets_threshold: usize,
  ) -> Result<(VerifiedSnapshot, VerifiedTargets), IntegrityError> {
    self.verify_and_advance_with_targets_at(store, timestamp_bytes, snapshot_bytes, targets_bytes, targets_threshold, current_unix_secs("verify_and_advance_with_targets_at")?)
  }

  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    self.validate_invariants()?;
    check_limit(self.target_role_versions.len(), SnapshotMeta::MAX_ENTRIES, "TUF snapshot entries")?;
    for (role, &version) in &self.target_role_versions {
      validate_target_role(role)?;
      validate_positive_version(version, "TUF target role")?;
    }
    encode_postcard_bounded(self, DEFAULT_MAX_POSTCARD_BYTES).map_err(|err| map_encode_bounded_err(self, err, "TUF metadata state bytes"))
  }

  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    Self::from_postcard_with_max_bytes(bytes, DEFAULT_MAX_POSTCARD_BYTES)
  }

  pub fn from_postcard_with_max_bytes(bytes: &[u8], max_bytes: usize) -> Result<Self, IntegrityError> {
    let err = ErrorSlot::default();
    decode_postcard_canonical_seed_with_limits(TufMetadataStateSeed(&err), bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH, "TUF metadata state bytes", TUF_STATE_LABEL, &err)
  }
}
