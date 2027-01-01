use super::{KeyRoles, TrustStore};
use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_canonical_seed_with_limits, encode_postcard_bounded};
use crate::error::{ErrorSlot, IntegrityError, bounded_str_seed, check_bounded_str, check_limit, map_encode_bounded_err, ser_err, slot_check};
use crate::fxhash::FxHashMap;
use crate::hash::{Blake3Hash, StackBlake3Hasher, blake3_hash, constant_time_eq_32};
use crate::pqc::{MlDsa65SecretKey, SignedEnvelope, current_unix_secs};
use serde::de;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const TUF_TIMESTAMP_VERSION: u16 = 1;
pub const TUF_SNAPSHOT_VERSION: u16 = 1;

const TUF_TIMESTAMP_CONTEXT: &[u8] = b"cordis:integrity:tuf-timestamp:v1";
const TUF_TIMESTAMP_DOMAIN: &[u8] = b"cordis:integrity:tuf-timestamp:v1\0";
const TUF_SNAPSHOT_CONTEXT: &[u8] = b"cordis:integrity:tuf-snapshot:v1";
const TUF_SNAPSHOT_DOMAIN: &[u8] = b"cordis:integrity:tuf-snapshot:v1\0";
const TUF_TIMESTAMP_LABEL: &str = "TUF timestamp metadata";
const TUF_SNAPSHOT_LABEL: &str = "TUF snapshot metadata";
const TUF_STATE_LABEL: &str = "TUF metadata state";

fn validate_target_role(role: &str) -> Result<(), IntegrityError> {
  check_bounded_str(role.len(), SnapshotEntry::MAX_TARGET_ROLE_BYTES, "TUF snapshot target role bytes", Some("TUF snapshot target role cannot be empty"))?;
  (!role.chars().any(char::is_control)).then_some(()).ok_or_else(|| ser_err(format!("TUF snapshot target role must not contain control characters: {role:?}")))
}

fn validate_positive_version(version: u64, label: &str) -> Result<(), IntegrityError> {
  (version >= 1).then_some(()).ok_or_else(|| ser_err(format!("{label} version must be >= 1")))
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
      if let Some(p) = prev.replace(entry.target_role.as_str()).filter(|&p| entry.target_role.as_str() <= p) {
        return Err(ser_err(format!("{} TUF snapshot entry for target role {:?}", if entry.target_role.as_str() == p { "duplicate" } else { "out-of-order" }, entry.target_role)));
      }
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
      match entry.length {
        Some(len) => {
          h.update(&[1]);
          h.update(&len.to_le_bytes());
        }
        None => h.update(&[0]),
      }
      match &entry.blake3 {
        Some(digest) => {
          h.update(&[1]);
          h.update(digest.as_bytes());
        }
        None => h.update(&[0]),
      }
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
          let actual_len = bytes.len() as u64;
          if actual_len != expected_len {
            return Err(match usize::try_from(expected_len) {
              Ok(expected) => IntegrityError::InvalidLength { kind: "TUF target role metadata", expected, actual: bytes.len() },
              Err(_) => IntegrityError::PolicyViolation(format!("TUF target role {target_role:?} length mismatch: expected {expected_len} bytes, got {actual_len}")),
            });
          }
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

  /// Verifies a signed Timestamp and Snapshot pair at an explicit Unix timestamp and atomically
  /// advances `self` on success.
  pub fn verify_and_advance_at(&mut self, store: &TrustStore, timestamp_bytes: &[u8], snapshot_bytes: &[u8], now_unix_secs: u64) -> Result<VerifiedSnapshot, IntegrityError> {
    let verified = self.verify_at(store, timestamp_bytes, snapshot_bytes, now_unix_secs)?;
    self.timestamp_version = verified.timestamp.version;
    self.snapshot_version = verified.snapshot_version;
    self.timestamp_blake3 = Some(verified.timestamp_blake3);
    self.snapshot_blake3 = Some(verified.timestamp.snapshot_blake3);
    for (role, entry) in &verified.entries {
      self.target_role_versions.insert(role.clone(), entry.version);
    }
    Ok(verified)
  }

  /// Verifies a signed Timestamp and Snapshot pair using the system clock and atomically advances
  /// `self` on success.
  pub fn verify_and_advance(&mut self, store: &TrustStore, timestamp_bytes: &[u8], snapshot_bytes: &[u8]) -> Result<VerifiedSnapshot, IntegrityError> {
    self.verify_and_advance_at(store, timestamp_bytes, snapshot_bytes, current_unix_secs("verify_and_advance_at")?)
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
struct SortedSnapshotEntriesSeed<'a>(&'a ErrorSlot);
impl_seq_seed!(
  SortedSnapshotEntriesSeed<'_> => Vec<SnapshotEntry>,
  expecting: "canonically sorted TUF snapshot entries",
  de: |s, d| d.deserialize_seq(s),
  visit_seq: |s, seq| {
    if let Some(h) = seq.size_hint() {
      slot_check(Some(s.0), check_limit(h, SnapshotMeta::MAX_ENTRIES, "TUF snapshot entries"))?;
    }
    let mut out: Vec<SnapshotEntry> = Vec::with_capacity(seq.size_hint().map_or(0, |h| h.min(SnapshotMeta::MAX_ENTRIES).min(1024)));
    while let Some(entry) = seq.next_element_seed(SnapshotEntrySeed(s.0))? {
      if out.len() >= SnapshotMeta::MAX_ENTRIES {
        let actual = out.len().saturating_add(1).saturating_add(seq.size_hint().unwrap_or(0));
        return slot_check(Some(s.0), Err(IntegrityError::LimitExceeded { kind: "TUF snapshot entries", limit: SnapshotMeta::MAX_ENTRIES, actual }));
      }
      if let Some(prev) = out.last()
        && entry.target_role <= prev.target_role
      {
        let kind = if entry.target_role == prev.target_role { "duplicate" } else { "out-of-order" };
        return slot_check(Some(s.0), Err(ser_err(format!("{kind} TUF snapshot entry for target role {:?}", entry.target_role))));
      }
      out.push(entry);
    }
    Ok(out)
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
    let entries = seq.next_element_seed(SortedSnapshotEntriesSeed(s.0))?.ok_or_else(|| de::Error::invalid_length(2, &s))?;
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
