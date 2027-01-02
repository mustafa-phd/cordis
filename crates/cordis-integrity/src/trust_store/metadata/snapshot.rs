use super::seeds::SnapshotMetaSeed;
use super::targets::{SignedTargetsMeta, TargetsMeta, VerifiedTargets};
use super::timestamp::TimestampMeta;
use super::{
  TUF_SNAPSHOT_CONTEXT, TUF_SNAPSHOT_DOMAIN, TUF_SNAPSHOT_LABEL, TUF_SNAPSHOT_VERSION, TUF_TARGETS_CONTEXT, TUF_TARGETS_LABEL, TUF_TARGETS_ROLE, TUF_TARGETS_VERSION, check_u64_len, hash_opt_bytes,
  validate_positive_version, validate_target_role,
};
use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_canonical_seed_with_limits};
use crate::error::{ErrorSlot, IntegrityError, check_limit, check_strictly_sorted, check_version};
use crate::fxhash::{FxHashMap, FxHashSet};
use crate::hash::{Blake3Hash, StackBlake3Hasher, blake3_hash, constant_time_eq_32};
use crate::pqc::{MlDsa65SecretKey, SignedEnvelope, current_unix_secs};
use crate::trust_store::delegation::{PathDelegation, target_path_hash_hex};
use crate::trust_store::{KeyRoles, TrustStore};
use serde::{Deserialize, Serialize};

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
  pub(super) timestamp_key_id: Blake3Hash,
  pub(super) snapshot_key_id: Blake3Hash,
  pub(super) timestamp_blake3: Blake3Hash,
  pub(super) timestamp: TimestampMeta,
  pub(super) snapshot_version: u64,
  pub(super) snapshot_expires_at: u64,
  pub(super) entries: FxHashMap<String, SnapshotEntry>,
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

  /// Decodes and validates a signed Targets payload against this Snapshot entry's length, BLAKE3
  /// digest, role name, version, and expiry timestamp.
  pub(super) fn decode_and_check_targets(&self, target_role: &str, targets_bytes: &[u8], now_unix_secs: u64) -> Result<(SignedTargetsMeta, Blake3Hash), IntegrityError> {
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
    Ok((signed, targets_blake3))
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
    let (signed, targets_blake3) = self.decode_and_check_targets(target_role, targets_bytes, now_unix_secs)?;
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
      let rule_masks: Vec<u64> = store.delegations.iter().map(|d| if d.roles.contains(KeyRoles::TARGETS) { delegation_signer_mask(d, &signer_bits) } else { 0 }).collect();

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
          let any_mask = rule_masks.iter().fold(0u64, |acc, &m| acc | m);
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
          if let Some(rule) = named_rule {
            let matched = if rule.uses_hash_prefixes() {
              let hex_buf = target_path_hash_hex(&target.path);
              rule.matches_normalized_path_with_hash(&target.path, core::str::from_utf8(&hex_buf).ok())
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
          let matched_rules = store.match_delegations_for_role(&target.path, KeyRoles::TARGETS.bits());
          for (word_idx, &word) in matched_rules.iter().enumerate() {
            let mut w = word;
            while w != 0 {
              let undecided = eligible_mask & !authorized_for_t & !terminated_for_t;
              if undecided == 0 {
                break;
              }
              let tz = w.trailing_zeros() as usize;
              w &= w - 1;
              let rule_idx = (word_idx << 6) + tz;
              let rule = &store.delegations[rule_idx];
              let rule_mask = rule_masks[rule_idx];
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

    Ok(VerifiedTargets::from_verified(signed.body, signer_key_ids, targets_blake3))
  }

  /// Verifies raw signed TUF Targets metadata for `target_role` using the system clock.
  pub fn verify_targets_for_role(&self, store: &TrustStore, target_role: &str, targets_bytes: &[u8], threshold: usize) -> Result<VerifiedTargets, IntegrityError> {
    self.verify_targets_for_role_at(store, target_role, targets_bytes, threshold, current_unix_secs("verify_targets_for_role_at")?)
  }
}
