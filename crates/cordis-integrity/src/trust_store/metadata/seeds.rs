use super::delegations::{DelegatedRole, TargetsDelegations, validate_delegated_role_name};
use super::snapshot::{SnapshotEntry, SnapshotMeta};
use super::state::TufMetadataState;
use super::targets::{SignedTargetsMeta, TargetEntry, TargetsMeta, TargetsSignature};
use super::timestamp::TimestampMeta;
use super::{TUF_SNAPSHOT_LABEL, TUF_TARGETS_LABEL, TUF_TARGETS_VERSION, TUF_TIMESTAMP_LABEL, validate_positive_version, validate_target_role};
use crate::error::{ErrorSlot, IntegrityError, OptionSeed, bounded_seq_seed, bounded_str_seed, check_limit, check_strictly_sorted, check_version, ser_err, slot_check, sorted_seq_seed};
use crate::hash::Blake3Hash;
use crate::pqc::{MlDsa65PublicKey, MlDsa65Signature};
use crate::trust_store::delegation::{PathDelegation, normalize_hash_prefix, normalize_path_pattern, normalize_target_path};
use serde::de;
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub(super) struct TimestampMetaSeed<'a>(pub(super) &'a ErrorSlot);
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
pub(super) struct SnapshotMetaSeed<'a>(pub(super) &'a ErrorSlot);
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
      slot_check(Some(self.0), check_strictly_sorted(&mut prev, role.clone(), |kind, cur| format!("{kind} TUF metadata state target role {cur:?}")))?;
      let version: u64 = map.next_value()?;
      slot_check(Some(self.0), validate_positive_version(version, "TUF target role"))?;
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
pub(super) struct TufMetadataStateSeed<'a>(pub(super) &'a ErrorSlot);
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
struct DelegatedStrSeed<'a> {
  err: &'a ErrorSlot,
  max: usize,
  kind: &'static str,
  empty_err: &'static str,
  label: &'static str,
  normalize: fn(&str) -> Result<std::borrow::Cow<'_, str>, IntegrityError>,
}
impl<'de> de::DeserializeSeed<'de> for DelegatedStrSeed<'_> {
  type Value = String;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<String, D::Error> {
    let raw = bounded_str_seed(self.max, self.kind, Some(self.empty_err), Some(self.err)).deserialize(d)?;
    let normalized = slot_check(Some(self.err), (self.normalize)(&raw))?;
    if normalized.as_ref() != raw.as_str() {
      return slot_check(Some(self.err), Err(ser_err(format!("non-canonical {} {raw:?}", self.label))));
    }
    Ok(raw)
  }
}

#[derive(Clone, Copy)]
struct DelegatedRoleSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  DelegatedRoleSeed<'_> => DelegatedRole,
  expecting: "TUF delegated role",
  de: |s, d| d.deserialize_struct("DelegatedRole", &["name", "key_ids", "threshold", "paths", "path_hash_prefixes", "terminating"], s),
  visit_seq: |s, seq| {
    let name = seq
      .next_element_seed(bounded_str_seed(PathDelegation::MAX_NAME_BYTES, "path delegation name bytes", Some("path delegation name cannot be empty"), Some(s.0)))?
      .ok_or_else(|| de::Error::invalid_length(0, &s))?;
    slot_check(Some(s.0), validate_delegated_role_name(&name))?;
    let key_ids = seq
      .next_element_seed(bounded_seq_seed(PathDelegation::MAX_KEYS, "TUF delegated role keys", Some(s.0), core::marker::PhantomData::<Blake3Hash>))?
      .ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let threshold: u32 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &s))?;
    let path_seed = DelegatedStrSeed {
      err: s.0,
      max: PathDelegation::MAX_PATH_BYTES,
      kind: "path delegation pattern bytes",
      empty_err: "path delegation pattern cannot be empty",
      label: "TUF delegated role path pattern",
      normalize: normalize_path_pattern,
    };
    let paths = seq.next_element_seed(bounded_seq_seed(PathDelegation::MAX_PATTERNS, "TUF delegated role paths", Some(s.0), path_seed))?.ok_or_else(|| de::Error::invalid_length(3, &s))?;
    let pfx_seed = DelegatedStrSeed {
      err: s.0,
      max: PathDelegation::MAX_HASH_PREFIX_BYTES,
      kind: "path delegation hash prefix bytes",
      empty_err: "path delegation hash prefix cannot be empty",
      label: "TUF delegated role hash prefix",
      normalize: normalize_hash_prefix,
    };
    let path_hash_prefixes =
      seq.next_element_seed(bounded_seq_seed(PathDelegation::MAX_HASH_PREFIXES, "TUF delegated role hash prefixes", Some(s.0), pfx_seed))?.ok_or_else(|| de::Error::invalid_length(4, &s))?;
    let terminating: bool = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(5, &s))?;
    let role = DelegatedRole { name, key_ids, threshold, paths, path_hash_prefixes, terminating };
    slot_check(Some(s.0), role.validate_canonical())?;
    Ok(role)
  }
);

#[derive(Clone, Copy)]
struct TargetsDelegationsSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  TargetsDelegationsSeed<'_> => TargetsDelegations,
  expecting: "TUF targets delegations",
  de: |s, d| d.deserialize_struct("TargetsDelegations", &["keys", "roles"], s),
  visit_seq: |s, seq| {
    let keys = seq
      .next_element_seed(sorted_seq_seed(
        TargetsDelegations::MAX_KEYS,
        "TUF targets delegation keys",
        None,
        s.0,
        MlDsa65PublicKey::de_seed(Some(s.0)),
        |a, b| a.key_id().cmp(&b.key_id()),
        |kind, key| format!("{kind} TUF targets delegation key {}", key.key_id()),
      ))?
      .ok_or_else(|| de::Error::invalid_length(0, &s))?;
    let roles = seq
      .next_element_seed(bounded_seq_seed(TargetsDelegations::MAX_ROLES, "TUF targets delegation roles", Some(s.0), DelegatedRoleSeed(s.0)))?
      .ok_or_else(|| de::Error::invalid_length(1, &s))?;
    let delegations = TargetsDelegations { keys, roles };
    slot_check(Some(s.0), delegations.validate_canonical())?;
    Ok(delegations)
  }
);

#[derive(Clone, Copy)]
struct TargetsMetaSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  TargetsMetaSeed<'_> => TargetsMeta,
  expecting: "TUF targets metadata",
  de: |s, d| d.deserialize_struct("TargetsMeta", &["role", "version", "expires_at", "targets", "delegations"], s),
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
    let delegations = seq.next_element_seed(OptionSeed(TargetsDelegationsSeed(s.0)))?.ok_or_else(|| de::Error::invalid_length(4, &s))?;
    Ok(TargetsMeta { role, version, expires_at, targets, delegations })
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
pub(super) struct SignedTargetsMetaSeed<'a>(pub(super) &'a ErrorSlot);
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
