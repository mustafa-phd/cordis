use super::delegation::{PathDelegation, normalize_target_path, target_path_hash_hex};
use super::{KeyRoles, TrustStore};
use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_canonical_seed_with_limits, encode_hex_lower_stack, encode_postcard_bounded};
use crate::error::{
  ErrorSlot, IntegrityError, bounded_str_seed, check_bounded_str, check_limit, check_strictly_sorted, check_version, map_decode_err, map_encode_bounded_err, ser_err, slot_check, sorted_seq_seed,
};
use crate::fxhash::{FxHashMap, FxHashSet};
use crate::hash::{Blake3Hash, StackBlake3Hasher, blake3_hash, constant_time_eq_32, sha256_bytes};
use crate::pqc::{MlDsa65SecretKey, MlDsa65Signature, SignedEnvelope, current_unix_secs, sign_digest};
use serde::de;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const TUF_TIMESTAMP_VERSION: u16 = 1;
pub const TUF_SNAPSHOT_VERSION: u16 = 1;
pub const TUF_TARGETS_VERSION: u16 = 1;
pub const TUF_TARGETS_ROLE: &str = "targets";

const TUF_TIMESTAMP_CONTEXT: &[u8] = b"cordis:integrity:tuf-timestamp:v1";
const TUF_TIMESTAMP_DOMAIN: &[u8] = b"cordis:integrity:tuf-timestamp:v1\0";
const TUF_SNAPSHOT_CONTEXT: &[u8] = b"cordis:integrity:tuf-snapshot:v1";
const TUF_SNAPSHOT_DOMAIN: &[u8] = b"cordis:integrity:tuf-snapshot:v1\0";
const TUF_TARGETS_CONTEXT: &[u8] = b"cordis:integrity:tuf-targets:v1";
const TUF_TARGETS_DOMAIN: &[u8] = b"cordis:integrity:tuf-targets:v1\0";
const TUF_TIMESTAMP_LABEL: &str = "TUF timestamp metadata";
const TUF_SNAPSHOT_LABEL: &str = "TUF snapshot metadata";
const TUF_TARGETS_LABEL: &str = "TUF targets metadata";
const TUF_STATE_LABEL: &str = "TUF metadata state";

fn validate_target_role(role: &str) -> Result<(), IntegrityError> {
  check_bounded_str(role.len(), SnapshotEntry::MAX_TARGET_ROLE_BYTES, "TUF snapshot target role bytes", Some("TUF snapshot target role cannot be empty"))?;
  (!role.chars().any(char::is_control)).then_some(()).ok_or_else(|| ser_err(format!("TUF snapshot target role must not contain control characters: {role:?}")))
}

fn validate_positive_version(version: u64, label: &str) -> Result<(), IntegrityError> {
  (version >= 1).then_some(()).ok_or_else(|| ser_err(format!("{label} version must be >= 1")))
}

fn check_u64_len(expected: u64, actual: usize, kind: &'static str, label_prefix: &str, name: &str) -> Result<(), IntegrityError> {
  let actual_u64 = actual as u64;
  if actual_u64 != expected {
    return Err(match usize::try_from(expected) {
      Ok(exp) => IntegrityError::InvalidLength { kind, expected: exp, actual },
      Err(_) => IntegrityError::PolicyViolation(format!("{label_prefix} {name:?} length mismatch: expected {expected} bytes, got {actual_u64}")),
    });
  }
  Ok(())
}

#[inline]
fn hash_opt_bytes<const N: usize>(h: &mut StackBlake3Hasher<N>, bytes: Option<&[u8]>) {
  match bytes {
    Some(b) => {
      h.update(&[1]);
      h.update(b);
    }
    None => h.update(&[0]),
  }
}

#[inline]
fn delegation_signer_mask(rule: &PathDelegation, signer_bits: &FxHashMap<Blake3Hash, u64>) -> u64 {
  let mut mask = 0u64;
  if rule.key_ids.len() <= signer_bits.len() {
    for id in &rule.key_ids {
      if let Some(&bit) = signer_bits.get(id) {
        mask |= bit;
      }
    }
  } else {
    for (id, &bit) in signer_bits {
      if rule.authorizes_key(id) {
        mask |= bit;
      }
    }
  }
  mask
}

/// Short-lived TUF Timestamp metadata pinning the latest signed [`SnapshotMeta`].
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

  fn validate(&self) -> Result<(), IntegrityError> {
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

/// Single delegated target role entry recorded inside a TUF [`SnapshotMeta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
  pub target_role: String,
  pub version: u64,
  pub length: Option<u64>,
  pub blake3: Option<Blake3Hash>,
}

impl SnapshotEntry {
  pub const MAX_TARGET_ROLE_BYTES: usize = 256;

  pub fn new(target_role: impl Into<String>, version: u64, length: Option<u64>, blake3: Option<Blake3Hash>) -> Result<Self, IntegrityError> {
    let target_role = target_role.into();
    validate_target_role(&target_role)?;
    validate_positive_version(version, "TUF snapshot entry")?;
    Ok(Self { target_role, version, length, blake3 })
  }
}

/// TUF Snapshot metadata pinning a consistent set of delegated target metadata versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
  pub version: u64,
  pub expires_at: u64,
  pub entries: Vec<SnapshotEntry>,
}

pub type SignedSnapshotMeta = SignedEnvelope<SnapshotMeta>;

impl SnapshotMeta {
  pub const MAX_ENTRIES: usize = 4096;

  /// Builds a canonical [`SnapshotMeta`] by validating and sorting `entries` by `target_role`,
  /// rejecting duplicate target role names.
  pub fn new(version: u64, expires_at: u64, mut entries: Vec<SnapshotEntry>) -> Result<Self, IntegrityError> {
    validate_positive_version(version, TUF_SNAPSHOT_LABEL)?;
    check_limit(entries.len(), Self::MAX_ENTRIES, "TUF snapshot entries")?;
    for entry in &entries {
      validate_target_role(&entry.target_role)?;
      validate_positive_version(entry.version, "TUF snapshot entry")?;
    }
    entries.sort_by(|a, b| a.target_role.cmp(&b.target_role));
    let meta = Self { version, expires_at, entries };
    meta.validate_canonical()?;
    Ok(meta)
  }

  /// Validates that `entries` are within bounds, have valid names, and are strictly sorted and unique.
  pub fn validate_canonical(&self) -> Result<(), IntegrityError> {
    validate_positive_version(self.version, TUF_SNAPSHOT_LABEL)?;
    check_limit(self.entries.len(), Self::MAX_ENTRIES, "TUF snapshot entries")?;
    let mut prev: Option<&str> = None;
    for entry in &self.entries {
      validate_target_role(&entry.target_role)?;
      validate_positive_version(entry.version, "TUF snapshot entry")?;
      check_strictly_sorted(&mut prev, entry.target_role.as_str(), |kind, cur| format!("{kind} TUF snapshot entry for target role {cur:?}"))?;
    }
    Ok(())
  }

  /// Computes the domain-separated BLAKE3 signing digest for a [`SignedSnapshotMeta`].
  #[must_use]
  pub fn signing_payload(envelope_version: u16, key_id: &Blake3Hash, body: &Self) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<512>::new();
    h.update(TUF_SNAPSHOT_DOMAIN);
    h.update(&envelope_version.to_le_bytes());
    h.update(key_id.as_bytes());
    h.update(&body.version.to_le_bytes());
    h.update(&body.expires_at.to_le_bytes());
    h.update(&(body.entries.len() as u64).to_le_bytes());
    for entry in &body.entries {
      h.update_len_prefixed(entry.target_role.as_bytes());
      h.update(&entry.version.to_le_bytes());
      let len_bytes = entry.length.map(u64::to_le_bytes);
      hash_opt_bytes(&mut h, len_bytes.as_ref().map(|b| b.as_slice()));
      hash_opt_bytes(&mut h, entry.blake3.as_ref().map(|d| d.as_bytes().as_slice()));
    }
    h.finalize()
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, meta: Self) -> Result<SignedSnapshotMeta, IntegrityError> {
    meta.validate_canonical()?;
    SignedEnvelope::sign_with(sk, TUF_SNAPSHOT_VERSION, meta, Self::signing_payload, TUF_SNAPSHOT_CONTEXT, false)
  }

  pub fn sign_deterministic(sk: &MlDsa65SecretKey, meta: Self) -> Result<SignedSnapshotMeta, IntegrityError> {
    meta.validate_canonical()?;
    SignedEnvelope::sign_with(sk, TUF_SNAPSHOT_VERSION, meta, Self::signing_payload, TUF_SNAPSHOT_CONTEXT, true)
  }

  pub fn from_postcard(bytes: &[u8]) -> Result<SignedSnapshotMeta, IntegrityError> {
    Self::from_postcard_with_max_bytes(bytes, DEFAULT_MAX_POSTCARD_BYTES)
  }

  pub fn from_postcard_with_max_bytes(bytes: &[u8], max_bytes: usize) -> Result<SignedSnapshotMeta, IntegrityError> {
    let err = ErrorSlot::default();
    let seed = SignedEnvelope::de_seed(TUF_SNAPSHOT_VERSION, TUF_SNAPSHOT_LABEL, &err, SnapshotMetaSeed(&err));
    decode_postcard_canonical_seed_with_limits(seed, bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH, "postcard bytes", TUF_SNAPSHOT_LABEL, &err)
  }
}

/// Verified TUF Snapshot handle with an O(1) target role lookup index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSnapshot {
  timestamp_key_id: Blake3Hash,
  snapshot_key_id: Blake3Hash,
  timestamp_blake3: Blake3Hash,
  timestamp: TimestampMeta,
  snapshot_version: u64,
  snapshot_expires_at: u64,
  entries: FxHashMap<String, SnapshotEntry>,
}

impl VerifiedSnapshot {
  #[must_use]
  pub const fn timestamp_key_id(&self) -> Blake3Hash {
    self.timestamp_key_id
  }

  #[must_use]
  pub const fn snapshot_key_id(&self) -> Blake3Hash {
    self.snapshot_key_id
  }

  #[must_use]
  pub const fn timestamp(&self) -> &TimestampMeta {
    &self.timestamp
  }

  #[must_use]
  pub const fn snapshot_version(&self) -> u64 {
    self.snapshot_version
  }

  #[must_use]
  pub const fn snapshot_expires_at(&self) -> u64 {
    self.snapshot_expires_at
  }

  /// O(1) lookup of a delegated target role's pinned [`SnapshotEntry`].
  #[inline]
  #[must_use]
  pub fn get(&self, target_role: &str) -> Option<&SnapshotEntry> {
    self.entries.get(target_role)
  }

  #[must_use]
  pub fn len(&self) -> usize {
    self.entries.len()
  }

  #[must_use]
  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }

  #[must_use]
  pub fn entries(&self) -> &FxHashMap<String, SnapshotEntry> {
    &self.entries
  }

  /// Verifies a delegated target role's version and optional raw bytes (length + BLAKE3 digest)
  /// against this verified Snapshot in O(1) time.
  pub fn verify_target_role(&self, target_role: &str, actual_version: u64, raw_target_bytes: Option<&[u8]>) -> Result<&SnapshotEntry, IntegrityError> {
    let entry = self.entries.get(target_role).ok_or_else(|| IntegrityError::PolicyViolation(format!("target role {target_role:?} is not listed in verified TUF snapshot")))?;
    if actual_version < entry.version {
      return Err(IntegrityError::TargetRoleRollback { target_role: target_role.to_owned(), current_version: entry.version, incoming_version: actual_version });
    }
    if actual_version == 0 {
      return Err(IntegrityError::PolicyViolation(format!("target role {target_role:?} version must be >= 1")));
    }
    if actual_version != entry.version {
      return Err(IntegrityError::PolicyViolation(format!("target role {target_role:?} version {actual_version} does not match snapshot pinned version {}", entry.version)));
    }
    match raw_target_bytes {
      Some(bytes) => {
        if let Some(expected_len) = entry.length {
          check_u64_len(expected_len, bytes.len(), "TUF target role metadata", "TUF target role", target_role)?;
        }
        if let Some(expected_digest) = entry.blake3 {
          let actual_digest = blake3_hash(bytes);
          if !constant_time_eq_32(actual_digest.as_bytes(), expected_digest.as_bytes()) {
            return Err(IntegrityError::DigestMismatch { label: format!("TUF target role {target_role:?}"), expected: expected_digest, actual: actual_digest });
          }
        }
      }
      None if entry.length.is_some() || entry.blake3.is_some() => {
        return Err(IntegrityError::PolicyViolation(format!("target role {target_role:?} requires raw metadata bytes to verify snapshot-pinned length/BLAKE3")));
      }
      None => {}
    }
    Ok(entry)
  }

  /// Verifies raw signed top-level `"targets"` metadata against this verified Snapshot and
  /// [`TrustStore`] at an explicit Unix timestamp, enforcing snapshot length/BLAKE3 pinning,
  /// version equality, expiry, and M-of-N distinct-signer `threshold`.
  pub fn verify_targets_at(&self, store: &TrustStore, targets_bytes: &[u8], threshold: usize, now_unix_secs: u64) -> Result<VerifiedTargets, IntegrityError> {
    self.verify_targets_for_role_at(store, TUF_TARGETS_ROLE, targets_bytes, threshold, now_unix_secs)
  }

  /// Verifies raw signed top-level `"targets"` metadata using the system clock.
  pub fn verify_targets(&self, store: &TrustStore, targets_bytes: &[u8], threshold: usize) -> Result<VerifiedTargets, IntegrityError> {
    self.verify_targets_at(store, targets_bytes, threshold, current_unix_secs("verify_targets_at")?)
  }

  /// Verifies raw signed TUF Targets metadata for `target_role` against this verified Snapshot and
  /// [`TrustStore`] at an explicit Unix timestamp.
  pub fn verify_targets_for_role_at(&self, store: &TrustStore, target_role: &str, targets_bytes: &[u8], threshold: usize, now_unix_secs: u64) -> Result<VerifiedTargets, IntegrityError> {
    if threshold == 0 || threshold > SignedTargetsMeta::MAX_SIGNATURES {
      return Err(IntegrityError::PolicyViolation(format!("TUF targets threshold {threshold} must be within 1..={}", SignedTargetsMeta::MAX_SIGNATURES)));
    }
    let entry = self.entries.get(target_role).ok_or_else(|| IntegrityError::PolicyViolation(format!("target role {target_role:?} is not listed in verified TUF snapshot")))?;
    if let Some(expected_len) = entry.length {
      let actual_len = targets_bytes.len() as u64;
      if actual_len != expected_len {
        return Err(IntegrityError::TargetsLengthMismatch { target_role: target_role.to_owned(), expected: expected_len, actual: actual_len });
      }
    }
    let targets_blake3 = blake3_hash(targets_bytes);
    if let Some(expected_digest) = entry.blake3
      && !constant_time_eq_32(targets_blake3.as_bytes(), expected_digest.as_bytes())
    {
      return Err(IntegrityError::TargetsDigestMismatch { target_role: target_role.to_owned(), expected: expected_digest, actual: targets_blake3 });
    }

    let signed = TargetsMeta::from_postcard(targets_bytes)?;
    check_version(signed.version, TUF_TARGETS_VERSION, TUF_TARGETS_LABEL)?;
    if signed.body.role != target_role {
      return Err(IntegrityError::PolicyViolation(format!("TUF targets metadata role {:?} does not match expected role {target_role:?}", signed.body.role)));
    }
    if signed.body.version < entry.version {
      return Err(IntegrityError::TargetRoleRollback { target_role: target_role.to_owned(), current_version: entry.version, incoming_version: signed.body.version });
    }
    if signed.body.version != entry.version {
      return Err(IntegrityError::TargetsVersionMismatch { target_role: target_role.to_owned(), expected: entry.version, actual: signed.body.version });
    }
    if now_unix_secs > signed.body.expires_at {
      return Err(IntegrityError::TargetsExpired { target_role: target_role.to_owned(), version: signed.body.version, expires_at: signed.body.expires_at, now: now_unix_secs });
    }
    if signed.signatures.len() < threshold {
      return Err(IntegrityError::TargetsThresholdNotMet { target_role: target_role.to_owned(), threshold, valid_signatures: 0 });
    }

    let payload = TargetsMeta::signing_payload(signed.version, &signed.body);
    let has_target_delegations = (store.delegated_roles_mask & KeyRoles::TARGETS.bits()) != 0;
    let mut seen_keys = FxHashSet::with_capacity_and_hasher(signed.signatures.len(), Default::default());
    let mut candidates = Vec::with_capacity(signed.signatures.len());
    let mut signer_bits = FxHashMap::with_capacity_and_hasher(signed.signatures.len(), Default::default());
    let mut single_err: Option<IntegrityError> = None;

    for sig in &signed.signatures {
      if !seen_keys.insert(sig.key_id) {
        continue;
      }
      match store.resolve_slot(&sig.key_id, Some(now_unix_secs), Some(KeyRoles::TARGETS)) {
        Ok(pk) => {
          let bit = 1u64 << candidates.len();
          signer_bits.insert(sig.key_id, bit);
          candidates.push((sig.key_id, pk, &sig.signature));
        }
        Err(err) => {
          if single_err.is_none() {
            single_err = Some(err);
          }
        }
      }
    }

    let mut eligible_mask = if candidates.len() == 64 { u64::MAX } else { (1u64 << candidates.len()) - 1 };

    if has_target_delegations && eligible_mask != 0 {
      let target_rules: Vec<(&PathDelegation, u64)> = store.delegations.iter().filter(|d| d.roles.contains(KeyRoles::TARGETS)).map(|d| (d, delegation_signer_mask(d, &signer_bits))).collect();

      let named_rule = store.delegation(target_role).filter(|d| d.roles.contains(KeyRoles::TARGETS));
      if let Some(rule) = named_rule {
        let named_mask = delegation_signer_mask(rule, &signer_bits);
        let dropped = eligible_mask & !named_mask;
        if dropped != 0 && candidates.len() == 1 && single_err.is_none() {
          let path = signed.body.targets.first().map_or_else(String::new, |t| t.path.clone());
          single_err = Some(IntegrityError::UnauthorizedTargetPath { key_id: candidates[0].0, role: KeyRoles::TARGETS, target_path: path });
        }
        eligible_mask &= named_mask;
      }

      if signed.body.targets.is_empty() {
        if named_rule.is_none() {
          let any_mask = target_rules.iter().fold(0u64, |acc, &(_, m)| acc | m);
          let dropped = eligible_mask & !any_mask;
          if dropped != 0 && candidates.len() == 1 && single_err.is_none() {
            single_err = Some(IntegrityError::UnauthorizedTargetPath { key_id: candidates[0].0, role: KeyRoles::TARGETS, target_path: String::new() });
          }
          eligible_mask &= any_mask;
        }
      } else {
        for target in &signed.body.targets {
          if eligible_mask == 0 {
            break;
          }
          let mut target_hash_hex: Option<[u8; 64]> = None;
          if let Some(rule) = named_rule {
            let matched = if rule.uses_hash_prefixes() {
              let hex_buf = target_hash_hex.get_or_insert_with(|| target_path_hash_hex(&target.path));
              rule.matches_normalized_path_with_hash(&target.path, core::str::from_utf8(hex_buf).ok())
            } else {
              rule.matches_normalized_path(&target.path)
            };
            if !matched {
              if candidates.len() == 1 && single_err.is_none() {
                single_err = Some(IntegrityError::UnauthorizedTargetPath { key_id: candidates[0].0, role: KeyRoles::TARGETS, target_path: target.path.clone() });
              }
              eligible_mask = 0;
              break;
            }
          }
          let mut authorized_for_t = 0u64;
          let mut terminated_for_t = 0u64;
          for &(rule, rule_mask) in &target_rules {
            let undecided = eligible_mask & !authorized_for_t & !terminated_for_t;
            if undecided == 0 {
              break;
            }
            let matched = if rule.uses_hash_prefixes() {
              let hex_buf = target_hash_hex.get_or_insert_with(|| target_path_hash_hex(&target.path));
              rule.matches_normalized_path_with_hash(&target.path, core::str::from_utf8(hex_buf).ok())
            } else {
              rule.matches_normalized_path(&target.path)
            };
            if matched {
              authorized_for_t |= undecided & rule_mask;
              if rule.terminating {
                terminated_for_t |= undecided & !rule_mask;
              }
            }
          }
          let dropped = eligible_mask & !authorized_for_t;
          if dropped != 0 && candidates.len() == 1 && single_err.is_none() {
            single_err = Some(IntegrityError::UnauthorizedTargetPath { key_id: candidates[0].0, role: KeyRoles::TARGETS, target_path: target.path.clone() });
          }
          eligible_mask &= authorized_for_t;
        }
      }
    }

    let mut signer_key_ids = Vec::with_capacity(candidates.len().min(threshold));
    if eligible_mask != 0 {
      for (idx, &(key_id, pk, signature)) in candidates.iter().enumerate() {
        if (eligible_mask & (1u64 << idx)) == 0 {
          continue;
        }
        match pk.verify_strict(payload.as_bytes(), signature, TUF_TARGETS_CONTEXT) {
          Ok(()) => signer_key_ids.push(key_id),
          Err(err) => {
            if single_err.is_none() {
              single_err = Some(err);
            }
          }
        }
      }
    }

    if signer_key_ids.len() < threshold {
      if threshold == 1
        && signed.signatures.len() == 1
        && let Some(err) = single_err
      {
        return Err(err);
      }
      return Err(IntegrityError::TargetsThresholdNotMet { target_role: target_role.to_owned(), threshold, valid_signatures: signer_key_ids.len() });
    }

    let mut targets = FxHashMap::with_capacity_and_hasher(signed.body.targets.len(), Default::default());
    for target in signed.body.targets {
      targets.insert(target.path.clone(), target);
    }

    Ok(VerifiedTargets { role: signed.body.role, version: signed.body.version, expires_at: signed.body.expires_at, signer_key_ids, targets_blake3, targets })
  }

  /// Verifies raw signed TUF Targets metadata for `target_role` using the system clock.
  pub fn verify_targets_for_role(&self, store: &TrustStore, target_role: &str, targets_bytes: &[u8], threshold: usize) -> Result<VerifiedTargets, IntegrityError> {
    self.verify_targets_for_role_at(store, target_role, targets_bytes, threshold, current_unix_secs("verify_targets_for_role_at")?)
  }
}

/// Single artifact target entry recorded inside TUF [`TargetsMeta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetEntry {
  pub path: String,
  pub length: u64,
  pub blake3: Blake3Hash,
  pub sha256: Option<[u8; 32]>,
}

impl TargetEntry {
  /// Constructs a canonical [`TargetEntry`] after normalizing `path`.
  pub fn new(path: impl Into<String>, length: u64, blake3: Blake3Hash) -> Result<Self, IntegrityError> {
    let raw = path.into();
    let path = normalize_target_path(&raw)?.into_owned();
    Ok(Self { path, length, blake3, sha256: None })
  }

  /// Attaches an expected SHA-256 digest alongside the mandatory BLAKE3 digest.
  #[must_use]
  pub const fn with_sha256(mut self, sha256: [u8; 32]) -> Self {
    self.sha256 = Some(sha256);
    self
  }

  /// Constructs a [`TargetEntry`] pinning the exact length, BLAKE3 digest, and SHA-256 digest
  /// of `artifact_bytes`.
  pub fn for_bytes(path: impl Into<String>, artifact_bytes: &[u8]) -> Result<Self, IntegrityError> {
    Ok(Self::new(path, artifact_bytes.len() as u64, blake3_hash(artifact_bytes))?.with_sha256(sha256_bytes(artifact_bytes)))
  }

  /// Verifies `artifact_bytes` against this entry's exact length, BLAKE3 digest, and optional
  /// SHA-256 digest in constant time.
  pub fn verify_bytes(&self, artifact_bytes: &[u8]) -> Result<(), IntegrityError> {
    check_u64_len(self.length, artifact_bytes.len(), "TUF target artifact", "TUF target", &self.path)?;
    let actual_blake3 = blake3_hash(artifact_bytes);
    if !constant_time_eq_32(actual_blake3.as_bytes(), self.blake3.as_bytes()) {
      return Err(IntegrityError::DigestMismatch { label: format!("TUF target {:?}", self.path), expected: self.blake3, actual: actual_blake3 });
    }
    if let Some(expected_sha256) = self.sha256 {
      let actual_sha256 = sha256_bytes(artifact_bytes);
      if !constant_time_eq_32(&actual_sha256, &expected_sha256) {
        let exp_hex = encode_hex_lower_stack::<32, 64>(&expected_sha256);
        let act_hex = encode_hex_lower_stack::<32, 64>(&actual_sha256);
        return Err(IntegrityError::Sha256DigestMismatch {
          label: format!("TUF target {:?}", self.path),
          expected: core::str::from_utf8(&exp_hex).unwrap_or("").to_owned(),
          actual: core::str::from_utf8(&act_hex).unwrap_or("").to_owned(),
        });
      }
    }
    Ok(())
  }
}

/// Single ML-DSA-65 signature entry on a [`SignedTargetsMeta`] envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetsSignature {
  pub key_id: Blake3Hash,
  pub signature: MlDsa65Signature,
}

/// TUF Targets metadata pinning artifact target lengths and cryptographic digests for a role
/// (top-level `"targets"` or a delegated targets role).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetsMeta {
  pub role: String,
  pub version: u64,
  pub expires_at: u64,
  pub targets: Vec<TargetEntry>,
}

/// Multi-signature versioned ML-DSA-65 signed envelope for TUF [`TargetsMeta`], supporting M-of-N
/// threshold verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTargetsMeta {
  pub version: u16,
  pub body: TargetsMeta,
  pub signatures: Vec<TargetsSignature>,
}

impl SignedTargetsMeta {
  pub const MAX_SIGNATURES: usize = 64;

  fn add_signature_with(&mut self, sk: &MlDsa65SecretKey, deterministic: bool) -> Result<(), IntegrityError> {
    check_version(self.version, TUF_TARGETS_VERSION, TUF_TARGETS_LABEL)?;
    self.body.validate_canonical()?;
    let key_id = sk.key_id();
    let pos = match self.signatures.binary_search_by_key(&key_id, |s| s.key_id) {
      Ok(_) => return Err(IntegrityError::PolicyViolation(format!("duplicate TUF targets signature for ML-DSA-65 key {key_id}"))),
      Err(pos) => pos,
    };
    check_limit(self.signatures.len().saturating_add(1), Self::MAX_SIGNATURES, "TUF targets signatures")?;
    let digest = TargetsMeta::signing_payload(self.version, &self.body);
    let signature = sign_digest(sk, &digest, TUF_TARGETS_CONTEXT, deterministic)?;
    self.signatures.insert(pos, TargetsSignature { key_id, signature });
    Ok(())
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn add_signature(&mut self, sk: &MlDsa65SecretKey) -> Result<(), IntegrityError> {
    self.add_signature_with(sk, false)
  }

  pub fn add_signature_deterministic(&mut self, sk: &MlDsa65SecretKey) -> Result<(), IntegrityError> {
    self.add_signature_with(sk, true)
  }

  pub fn validate_canonical(&self) -> Result<(), IntegrityError> {
    check_version(self.version, TUF_TARGETS_VERSION, TUF_TARGETS_LABEL)?;
    self.body.validate_canonical()?;
    if self.signatures.is_empty() {
      return Err(ser_err("TUF targets metadata must contain at least one signature"));
    }
    check_limit(self.signatures.len(), Self::MAX_SIGNATURES, "TUF targets signatures")?;
    let mut prev: Option<Blake3Hash> = None;
    for sig in &self.signatures {
      check_strictly_sorted(&mut prev, sig.key_id, |kind, cur| format!("{kind} TUF targets signature for ML-DSA-65 key {cur}"))?;
    }
    Ok(())
  }

  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    self.to_postcard_with_max_bytes(DEFAULT_MAX_POSTCARD_BYTES)
  }

  pub fn to_postcard_with_max_bytes(&self, max_bytes: usize) -> Result<Vec<u8>, IntegrityError> {
    self.validate_canonical()?;
    encode_postcard_bounded(self, max_bytes).map_err(|e| map_decode_err(e, "postcard bytes", TUF_TARGETS_LABEL))
  }
}

impl TargetsMeta {
  pub const MAX_TARGETS: usize = 4096;

  /// Builds a canonical top-level `"targets"` [`TargetsMeta`] by normalizing and sorting `targets`
  /// by `path`, rejecting duplicate target paths.
  pub fn new(version: u64, expires_at: u64, targets: Vec<TargetEntry>) -> Result<Self, IntegrityError> {
    Self::new_for_role(TUF_TARGETS_ROLE, version, expires_at, targets)
  }

  /// Builds a canonical [`TargetsMeta`] for `role`, normalizing and sorting `targets` by `path`,
  /// rejecting duplicate target paths.
  pub fn new_for_role(role: impl Into<String>, version: u64, expires_at: u64, mut targets: Vec<TargetEntry>) -> Result<Self, IntegrityError> {
    let role = role.into();
    validate_target_role(&role)?;
    validate_positive_version(version, TUF_TARGETS_LABEL)?;
    check_limit(targets.len(), Self::MAX_TARGETS, "TUF targets entries")?;
    for target in &mut targets {
      if let std::borrow::Cow::Owned(norm) = normalize_target_path(&target.path)? {
        target.path = norm;
      }
    }
    targets.sort_by(|a, b| a.path.cmp(&b.path));
    let meta = Self { role, version, expires_at, targets };
    meta.validate_canonical()?;
    Ok(meta)
  }

  /// Validates that `role`, `version`, and `targets` are within bounds, canonical, strictly sorted,
  /// and unique.
  pub fn validate_canonical(&self) -> Result<(), IntegrityError> {
    validate_target_role(&self.role)?;
    validate_positive_version(self.version, TUF_TARGETS_LABEL)?;
    check_limit(self.targets.len(), Self::MAX_TARGETS, "TUF targets entries")?;
    let mut prev: Option<&str> = None;
    for target in &self.targets {
      let norm = normalize_target_path(&target.path)?;
      if norm.as_ref() != target.path.as_str() {
        return Err(ser_err(format!("non-canonical TUF target path {:?}", target.path)));
      }
      check_strictly_sorted(&mut prev, target.path.as_str(), |kind, cur| format!("{kind} TUF target entry for path {cur:?}"))?;
    }
    Ok(())
  }

  /// Computes the domain-separated BLAKE3 signing digest for a [`SignedTargetsMeta`].
  #[must_use]
  pub fn signing_payload(envelope_version: u16, body: &Self) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<512>::new();
    h.update(TUF_TARGETS_DOMAIN);
    h.update(&envelope_version.to_le_bytes());
    h.update_len_prefixed(body.role.as_bytes());
    h.update(&body.version.to_le_bytes());
    h.update(&body.expires_at.to_le_bytes());
    h.update(&(body.targets.len() as u64).to_le_bytes());
    for target in &body.targets {
      h.update_len_prefixed(target.path.as_bytes());
      h.update(&target.length.to_le_bytes());
      h.update(target.blake3.as_bytes());
      hash_opt_bytes(&mut h, target.sha256.as_ref().map(|d| d.as_slice()));
    }
    h.finalize()
  }

  fn sign_multi_with(signers: &[&MlDsa65SecretKey], meta: Self, deterministic: bool) -> Result<SignedTargetsMeta, IntegrityError> {
    if signers.is_empty() {
      return Err(IntegrityError::PolicyViolation("TUF targets signing requires at least one secret key".into()));
    }
    check_limit(signers.len(), SignedTargetsMeta::MAX_SIGNATURES, "TUF targets signatures")?;
    meta.validate_canonical()?;
    let digest = Self::signing_payload(TUF_TARGETS_VERSION, &meta);
    let mut signatures = Vec::with_capacity(signers.len());
    for sk in signers {
      let key_id = sk.key_id();
      let signature = sign_digest(sk, &digest, TUF_TARGETS_CONTEXT, deterministic)?;
      signatures.push(TargetsSignature { key_id, signature });
    }
    signatures.sort_by_key(|s| s.key_id);
    if !signatures.windows(2).all(|w| w[0].key_id < w[1].key_id) {
      return Err(IntegrityError::PolicyViolation("duplicate signer key_id in TUF targets multi-signature".into()));
    }
    Ok(SignedTargetsMeta { version: TUF_TARGETS_VERSION, body: meta, signatures })
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign(sk: &MlDsa65SecretKey, meta: Self) -> Result<SignedTargetsMeta, IntegrityError> {
    Self::sign_multi_with(&[sk], meta, false)
  }

  pub fn sign_deterministic(sk: &MlDsa65SecretKey, meta: Self) -> Result<SignedTargetsMeta, IntegrityError> {
    Self::sign_multi_with(&[sk], meta, true)
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn sign_multi(signers: &[&MlDsa65SecretKey], meta: Self) -> Result<SignedTargetsMeta, IntegrityError> {
    Self::sign_multi_with(signers, meta, false)
  }

  pub fn sign_multi_deterministic(signers: &[&MlDsa65SecretKey], meta: Self) -> Result<SignedTargetsMeta, IntegrityError> {
    Self::sign_multi_with(signers, meta, true)
  }

  pub fn from_postcard(bytes: &[u8]) -> Result<SignedTargetsMeta, IntegrityError> {
    Self::from_postcard_with_max_bytes(bytes, DEFAULT_MAX_POSTCARD_BYTES)
  }

  pub fn from_postcard_with_max_bytes(bytes: &[u8], max_bytes: usize) -> Result<SignedTargetsMeta, IntegrityError> {
    let err = ErrorSlot::default();
    decode_postcard_canonical_seed_with_limits(SignedTargetsMetaSeed(&err), bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH, "postcard bytes", TUF_TARGETS_LABEL, &err)
  }
}

/// Verified TUF Targets handle with an O(1) target path lookup index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTargets {
  role: String,
  version: u64,
  expires_at: u64,
  signer_key_ids: Vec<Blake3Hash>,
  targets_blake3: Blake3Hash,
  targets: FxHashMap<String, TargetEntry>,
}

impl VerifiedTargets {
  #[must_use]
  pub fn role(&self) -> &str {
    &self.role
  }

  #[must_use]
  pub const fn version(&self) -> u64 {
    self.version
  }

  #[must_use]
  pub const fn expires_at(&self) -> u64 {
    self.expires_at
  }

  #[must_use]
  pub fn signer_key_ids(&self) -> &[Blake3Hash] {
    &self.signer_key_ids
  }

  #[must_use]
  pub const fn targets_blake3(&self) -> Blake3Hash {
    self.targets_blake3
  }

  #[must_use]
  pub fn len(&self) -> usize {
    self.targets.len()
  }

  #[must_use]
  pub fn is_empty(&self) -> bool {
    self.targets.is_empty()
  }

  #[must_use]
  pub fn targets(&self) -> &FxHashMap<String, TargetEntry> {
    &self.targets
  }

  /// O(1) lookup of a target artifact's [`TargetEntry`] after canonical path normalization.
  pub fn get(&self, target_path: &str) -> Result<Option<&TargetEntry>, IntegrityError> {
    let normalized = normalize_target_path(target_path)?;
    Ok(self.targets.get(normalized.as_ref()))
  }

  /// Looks up `target_path` in O(1) time and verifies `artifact_bytes` against its pinned length,
  /// BLAKE3 digest, and optional SHA-256 digest in constant time.
  pub fn verify_target_bytes(&self, target_path: &str, artifact_bytes: &[u8]) -> Result<&TargetEntry, IntegrityError> {
    let normalized = normalize_target_path(target_path)?;
    let entry =
      self.targets.get(normalized.as_ref()).ok_or_else(|| IntegrityError::PolicyViolation(format!("target path {:?} is not listed in verified TUF targets role {:?}", normalized, self.role)))?;
    entry.verify_bytes(artifact_bytes)?;
    Ok(entry)
  }
}

/// Caching verifier for TUF Targets roles scoped to an immutable [`TrustStore`],
/// [`VerifiedSnapshot`], and verification timestamp, providing O(1) cached role lookups without
/// redundant postcard decoding, delegation evaluation, or ML-DSA-65 signature verification.
#[derive(Debug)]
pub struct TufTargetsVerifier<'a> {
  store: &'a TrustStore,
  snapshot: &'a VerifiedSnapshot,
  now_unix_secs: u64,
  verified_roles: FxHashMap<String, VerifiedTargets>,
}

impl<'a> TufTargetsVerifier<'a> {
  #[must_use]
  pub fn new(store: &'a TrustStore, snapshot: &'a VerifiedSnapshot, now_unix_secs: u64) -> Self {
    Self { store, snapshot, now_unix_secs, verified_roles: FxHashMap::default() }
  }

  /// Verifies (or returns the cached verified handle for) top-level `"targets"` metadata.
  pub fn verify_targets(&mut self, targets_bytes: &[u8], threshold: usize) -> Result<&VerifiedTargets, IntegrityError> {
    self.verify_role(TUF_TARGETS_ROLE, targets_bytes, threshold)
  }

  /// Verifies (or returns the cached verified handle for) `target_role` metadata in O(1) on cache hit.
  pub fn verify_role(&mut self, target_role: &str, targets_bytes: &[u8], threshold: usize) -> Result<&VerifiedTargets, IntegrityError> {
    if threshold == 0 || threshold > SignedTargetsMeta::MAX_SIGNATURES {
      return Err(IntegrityError::PolicyViolation(format!("TUF targets threshold {threshold} must be within 1..={}", SignedTargetsMeta::MAX_SIGNATURES)));
    }
    let cache_hit = self.verified_roles.get(target_role).is_some_and(|cached| {
      let digest = blake3_hash(targets_bytes);
      constant_time_eq_32(digest.as_bytes(), cached.targets_blake3.as_bytes()) && cached.signer_key_ids.len() >= threshold
    });
    if !cache_hit {
      let verified = self.snapshot.verify_targets_for_role_at(self.store, target_role, targets_bytes, threshold, self.now_unix_secs)?;
      self.verified_roles.insert(target_role.to_owned(), verified);
    }
    self.verified_roles.get(target_role).ok_or_else(|| IntegrityError::PolicyViolation(format!("TUF targets role {target_role:?} missing from verifier cache")))
  }

  /// O(1) lookup of an already-verified role in this verifier's cache.
  #[inline]
  #[must_use]
  pub fn get_role(&self, target_role: &str) -> Option<&VerifiedTargets> {
    self.verified_roles.get(target_role)
  }

  #[must_use]
  pub fn cached_roles_len(&self) -> usize {
    self.verified_roles.len()
  }

  /// O(1) lookup and constant-time verification of `artifact_bytes` against a cached verified role.
  pub fn verify_target_bytes(&self, target_role: &str, target_path: &str, artifact_bytes: &[u8]) -> Result<&TargetEntry, IntegrityError> {
    let role = self.verified_roles.get(target_role).ok_or_else(|| IntegrityError::PolicyViolation(format!("TUF targets role {target_role:?} has not been verified")))?;
    role.verify_target_bytes(target_path, artifact_bytes)
  }
}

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

  fn validate_invariants(&self) -> Result<(), IntegrityError> {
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

#[derive(Clone, Copy)]
struct TimestampMetaSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  TimestampMetaSeed<'_> => TimestampMeta,
  expecting: "TUF timestamp metadata",
  de: |s, d| d.deserialize_struct("TimestampMeta", &["version", "expires_at", "snapshot_version", "snapshot_length", "snapshot_blake3"], s),
  visit_seq: |s, seq| {
    let version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &s))?;
    slot_check(Some(s.0), validate_positive_version(version, TUF_TIMESTAMP_LABEL))?;
    let expires_at: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let snapshot_version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &s))?;
    slot_check(Some(s.0), validate_positive_version(snapshot_version, "TUF timestamp snapshot"))?;
    let snapshot_length: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(3, &s))?;
    let snapshot_blake3: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(4, &s))?;
    Ok(TimestampMeta { version, expires_at, snapshot_version, snapshot_length, snapshot_blake3 })
  }
);

#[derive(Clone, Copy)]
struct SnapshotEntrySeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  SnapshotEntrySeed<'_> => SnapshotEntry,
  expecting: "TUF snapshot entry",
  de: |s, d| d.deserialize_struct("SnapshotEntry", &["target_role", "version", "length", "blake3"], s),
  visit_seq: |s, seq| {
    let target_role = seq
      .next_element_seed(bounded_str_seed(SnapshotEntry::MAX_TARGET_ROLE_BYTES, "TUF snapshot target role bytes", Some("TUF snapshot target role cannot be empty"), Some(s.0)))?
      .ok_or_else(|| de::Error::invalid_length(0, &s))?;
    slot_check(Some(s.0), validate_target_role(&target_role))?;
    let version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    slot_check(Some(s.0), validate_positive_version(version, "TUF snapshot entry"))?;
    let length: Option<u64> = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let blake3: Option<Blake3Hash> = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(3, &s))?;
    Ok(SnapshotEntry { target_role, version, length, blake3 })
  }
);

#[derive(Clone, Copy)]
struct SnapshotMetaSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  SnapshotMetaSeed<'_> => SnapshotMeta,
  expecting: "TUF snapshot metadata",
  de: |s, d| d.deserialize_struct("SnapshotMeta", &["version", "expires_at", "entries"], s),
  visit_seq: |s, seq| {
    let version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &s))?;
    slot_check(Some(s.0), validate_positive_version(version, TUF_SNAPSHOT_LABEL))?;
    let expires_at: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let entries = seq
      .next_element_seed(sorted_seq_seed(
        SnapshotMeta::MAX_ENTRIES,
        "TUF snapshot entries",
        None,
        s.0,
        SnapshotEntrySeed(s.0),
        |a, b| a.target_role.cmp(&b.target_role),
        |kind, entry| format!("{kind} TUF snapshot entry for target role {:?}", entry.target_role),
      ))?
      .ok_or_else(|| de::Error::invalid_length(2, &s))?;
    Ok(SnapshotMeta { version, expires_at, entries })
  }
);

#[derive(Clone, Copy)]
struct TargetRoleMapSeed<'a>(&'a ErrorSlot);
impl<'de> de::Visitor<'de> for TargetRoleMapSeed<'_> {
  type Value = BTreeMap<String, u64>;
  fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str("canonically sorted TUF target role version map")
  }
  fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
    if let Some(h) = map.size_hint() {
      slot_check(Some(self.0), check_limit(h, SnapshotMeta::MAX_ENTRIES, "TUF snapshot entries"))?;
    }
    let mut out = BTreeMap::new();
    let mut prev: Option<String> = None;
    let role_seed = bounded_str_seed(SnapshotEntry::MAX_TARGET_ROLE_BYTES, "TUF snapshot target role bytes", Some("TUF snapshot target role cannot be empty"), Some(self.0));
    while let Some(role) = map.next_key_seed(role_seed)? {
      if out.len() >= SnapshotMeta::MAX_ENTRIES {
        let actual = out.len().saturating_add(1).saturating_add(map.size_hint().unwrap_or(0));
        return slot_check(Some(self.0), Err(IntegrityError::LimitExceeded { kind: "TUF snapshot entries", limit: SnapshotMeta::MAX_ENTRIES, actual }));
      }
      slot_check(Some(self.0), validate_target_role(&role))?;
      if let Some(ref p) = prev
        && role.as_str() <= p.as_str()
      {
        let kind = if role == *p { "duplicate" } else { "out-of-order" };
        return slot_check(Some(self.0), Err(ser_err(format!("{kind} TUF metadata state target role {role:?}"))));
      }
      let version: u64 = map.next_value()?;
      slot_check(Some(self.0), validate_positive_version(version, "TUF target role"))?;
      prev = Some(role.clone());
      out.insert(role, version);
    }
    Ok(out)
  }
}
impl_seq_seed!(
  TargetRoleMapSeed<'_> => BTreeMap<String, u64>,
  de: |s, d| d.deserialize_map(s)
);

#[derive(Clone, Copy)]
struct TufMetadataStateSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  TufMetadataStateSeed<'_> => TufMetadataState,
  expecting: "TUF metadata state",
  de: |s, d| d.deserialize_struct("TufMetadataState", &["timestamp_version", "snapshot_version", "timestamp_blake3", "snapshot_blake3", "target_role_versions"], s),
  visit_seq: |s, seq| {
    let timestamp_version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let snapshot_version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let timestamp_blake3: Option<Blake3Hash> = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let snapshot_blake3: Option<Blake3Hash> = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(3, &s))?;
    let target_role_versions = seq.next_element_seed(TargetRoleMapSeed(s.0))?.ok_or_else(|| de::Error::invalid_length(4, &s))?;
    let state = TufMetadataState { timestamp_version, snapshot_version, timestamp_blake3, snapshot_blake3, target_role_versions };
    slot_check(Some(s.0), state.validate_invariants())?;
    Ok(state)
  }
);

#[derive(Clone, Copy)]
struct TargetEntrySeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  TargetEntrySeed<'_> => TargetEntry,
  expecting: "TUF target entry",
  de: |s, d| d.deserialize_struct("TargetEntry", &["path", "length", "blake3", "sha256"], s),
  visit_seq: |s, seq| {
    let path = seq
      .next_element_seed(bounded_str_seed(PathDelegation::MAX_PATH_BYTES, "target path bytes", Some("target path bytes cannot be empty"), Some(s.0)))?
      .ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let norm = slot_check(Some(s.0), normalize_target_path(&path))?;
    if norm.as_ref() != path.as_str() {
      return slot_check(Some(s.0), Err(ser_err(format!("non-canonical TUF target path {path:?}"))));
    }
    let length: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let blake3: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let sha256: Option<[u8; 32]> = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(3, &s))?;
    Ok(TargetEntry { path, length, blake3, sha256 })
  }
);

#[derive(Clone, Copy)]
struct TargetsMetaSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  TargetsMetaSeed<'_> => TargetsMeta,
  expecting: "TUF targets metadata",
  de: |s, d| d.deserialize_struct("TargetsMeta", &["role", "version", "expires_at", "targets"], s),
  visit_seq: |s, seq| {
    let role = seq
      .next_element_seed(bounded_str_seed(SnapshotEntry::MAX_TARGET_ROLE_BYTES, "TUF snapshot target role bytes", Some("TUF snapshot target role cannot be empty"), Some(s.0)))?
      .ok_or_else(|| de::Error::invalid_length(0, &s))?;
    slot_check(Some(s.0), validate_target_role(&role))?;
    let version: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    slot_check(Some(s.0), validate_positive_version(version, TUF_TARGETS_LABEL))?;
    let expires_at: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let targets = seq
      .next_element_seed(sorted_seq_seed(
        TargetsMeta::MAX_TARGETS,
        "TUF targets entries",
        None,
        s.0,
        TargetEntrySeed(s.0),
        |a, b| a.path.cmp(&b.path),
        |kind, entry| format!("{kind} TUF target entry for path {:?}", entry.path),
      ))?
      .ok_or_else(|| de::Error::invalid_length(3, &s))?;
    Ok(TargetsMeta { role, version, expires_at, targets })
  }
);

#[derive(Clone, Copy)]
struct TargetsSignatureSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  TargetsSignatureSeed<'_> => TargetsSignature,
  expecting: "TUF targets signature",
  de: |s, d| d.deserialize_struct("TargetsSignature", &["key_id", "signature"], s),
  visit_seq: |s, seq| {
    let key_id: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let signature = seq.next_element_seed(MlDsa65Signature::de_seed(Some(s.0)))?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    Ok(TargetsSignature { key_id, signature })
  }
);

#[derive(Clone, Copy)]
struct SignedTargetsMetaSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  SignedTargetsMetaSeed<'_> => SignedTargetsMeta,
  expecting: "signed TUF targets metadata",
  de: |s, d| d.deserialize_struct("SignedTargetsMeta", &["version", "body", "signatures"], s),
  visit_seq: |s, seq| {
    let version: u16 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &s))?;
    slot_check(Some(s.0), check_version(version, TUF_TARGETS_VERSION, TUF_TARGETS_LABEL))?;
    let body = seq.next_element_seed(TargetsMetaSeed(s.0))?.ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let signatures = seq
      .next_element_seed(sorted_seq_seed(
        SignedTargetsMeta::MAX_SIGNATURES,
        "TUF targets signatures",
        Some("TUF targets metadata must contain at least one signature"),
        s.0,
        TargetsSignatureSeed(s.0),
        |a, b| a.key_id.cmp(&b.key_id),
        |kind, sig| format!("{kind} TUF targets signature for ML-DSA-65 key {}", sig.key_id),
      ))?
      .ok_or_else(|| de::Error::invalid_length(2, &s))?;
    Ok(SignedTargetsMeta { version, body, signatures })
  }
);
