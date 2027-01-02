use crate::hash::Blake3Hash;
#[cfg(any(feature = "ledger", feature = "pqc"))]
use alloc::{borrow::ToOwned, string::ToString};
use alloc::{string::String, vec::Vec};
use core::fmt;

const MAX_ML_DSA_65_CONTEXT_LEN: usize = 255;
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityError {
  InvalidLength {
    kind: &'static str,
    expected: usize,
    actual: usize,
  },
  InvalidHex(String),
  InvalidKey(String),
  ContextTooLong {
    actual: usize,
  },
  SigningFailed(String),
  KemFailed(String),
  VerificationFailed,
  RevokedKey(Blake3Hash),
  UntrustedKey(Blake3Hash),
  #[cfg(feature = "pqc")]
  UnauthorizedRole {
    key_id: Blake3Hash,
    required: crate::trust_store::KeyRoles,
    actual: crate::trust_store::KeyRoles,
  },
  #[cfg(feature = "pqc")]
  UnauthorizedTargetPath {
    key_id: Blake3Hash,
    role: crate::trust_store::KeyRoles,
    target_path: String,
  },
  NotYetValid {
    key_id: Blake3Hash,
    not_before: u64,
    now: u64,
  },
  Expired {
    key_id: Blake3Hash,
    expires_at: u64,
    now: u64,
  },
  ClockUnavailable(String),
  OriginMismatch {
    expected: String,
    actual: String,
  },
  TrustStoreRollback {
    current_version: u64,
    update_version: u64,
  },
  TrustStoreVersionSkip {
    current_version: u64,
    expected_version: u64,
    update_version: u64,
  },
  TrustStoreVersionOverflow {
    current_version: u64,
  },
  TrustStoreMissingRootCounterSignature {
    version: u64,
    old_key_id: Blake3Hash,
  },
  TrustStoreRootLockout {
    version: u64,
  },
  TrustStoreRootThresholdNotMet {
    version: u64,
    threshold: usize,
    valid_signatures: usize,
  },
  TrustStoreExpired {
    version: u64,
    expires_at: u64,
    now: u64,
  },
  TimestampExpired {
    version: u64,
    expires_at: u64,
    now: u64,
  },
  TimestampRollback {
    current_version: u64,
    incoming_version: u64,
  },
  SnapshotExpired {
    version: u64,
    expires_at: u64,
    now: u64,
  },
  SnapshotRollback {
    current_version: u64,
    incoming_version: u64,
  },
  SnapshotVersionMismatch {
    expected: u64,
    actual: u64,
  },
  SnapshotLengthMismatch {
    expected: u64,
    actual: u64,
  },
  SnapshotDigestMismatch {
    expected: Blake3Hash,
    actual: Blake3Hash,
  },
  TargetRoleRollback {
    target_role: String,
    current_version: u64,
    incoming_version: u64,
  },
  TargetsExpired {
    target_role: String,
    version: u64,
    expires_at: u64,
    now: u64,
  },
  TargetsVersionMismatch {
    target_role: String,
    expected: u64,
    actual: u64,
  },
  TargetsLengthMismatch {
    target_role: String,
    expected: u64,
    actual: u64,
  },
  TargetsDigestMismatch {
    target_role: String,
    expected: Blake3Hash,
    actual: Blake3Hash,
  },
  TargetsThresholdNotMet {
    target_role: String,
    threshold: usize,
    valid_signatures: usize,
  },
  DsseThresholdNotMet {
    threshold: usize,
    valid_signatures: usize,
  },
  Serialization(String),
  SequenceMismatch {
    index: usize,
    expected: u64,
    actual: u64,
  },
  BrokenLink {
    index: usize,
    expected: Blake3Hash,
    actual: Blake3Hash,
  },
  EntryHashMismatch {
    index: usize,
    expected: Blake3Hash,
    actual: Blake3Hash,
  },
  DigestMismatch {
    label: String,
    expected: Blake3Hash,
    actual: Blake3Hash,
  },
  Sha256DigestMismatch {
    label: String,
    expected: String,
    actual: String,
  },
  Sha384DigestMismatch {
    label: String,
    expected: String,
    actual: String,
  },
  Sha512DigestMismatch {
    label: String,
    expected: String,
    actual: String,
  },
  LimitExceeded {
    kind: &'static str,
    limit: usize,
    actual: usize,
  },
  PolicyViolation(String),
  Io {
    path: String,
    message: String,
  },
}
impl_display_error!(IntegrityError, |s, f| match s {
  Self::InvalidLength { kind, expected, actual } => write!(f, "invalid {kind} length: expected {expected} bytes, got {actual}"),
  Self::InvalidHex(m) => write!(f, "invalid hex digest: {m}"),
  Self::InvalidKey(m) => write!(f, "invalid key: {m}"),
  Self::ContextTooLong { actual } => write!(f, "ML-DSA-65 context length {actual} exceeds maximum {MAX_ML_DSA_65_CONTEXT_LEN}"),
  Self::SigningFailed(m) => write!(f, "ML-DSA-65 signing failed: {m}"),
  Self::KemFailed(m) => write!(f, "ML-KEM-768 operation failed: {m}"),
  Self::VerificationFailed => f.write_str("ML-DSA-65 signature verification failed"),
  Self::RevokedKey(id) => write!(f, "ML-DSA-65 key {id} is revoked"),
  Self::UntrustedKey(id) => write!(f, "ML-DSA-65 key {id} is not trusted"),
  #[cfg(feature = "pqc")]
  Self::UnauthorizedRole { key_id, required, actual } => write!(f, "ML-DSA-65 key {key_id} lacks required role {required} (has {actual})"),
  #[cfg(feature = "pqc")]
  Self::UnauthorizedTargetPath { key_id, role, target_path } => {
    write!(f, "ML-DSA-65 key {key_id} is not delegated for role {role} on target path {target_path:?}")
  }
  Self::NotYetValid { key_id, not_before, now } => write!(f, "ML-DSA-65 key {key_id} is not yet valid: not_before {not_before}, now {now}"),
  Self::Expired { key_id, expires_at, now } => write!(f, "ML-DSA-65 key {key_id} is expired: expires_at {expires_at}, now {now}"),
  Self::ClockUnavailable(m) => f.write_str(m),
  Self::OriginMismatch { expected, actual } => write!(f, "ledger checkpoint origin mismatch: expected {expected:?}, got {actual:?}"),
  Self::TrustStoreRollback { current_version, update_version } => write!(f, "trust store update version {update_version} is not greater than current version {current_version}"),
  Self::TrustStoreVersionSkip { current_version, expected_version, update_version } => {
    write!(f, "trust store update version {update_version} skips sequential version {expected_version} from current version {current_version}")
  }
  Self::TrustStoreVersionOverflow { current_version } => write!(f, "trust store version {current_version} cannot be incremented without overflow"),
  Self::TrustStoreMissingRootCounterSignature { version, old_key_id } => {
    write!(f, "trust store root rotation update version {version} signed by {old_key_id} requires an incoming root counter-signature")
  }
  Self::TrustStoreRootLockout { version } => write!(f, "trust store update version {version} leaves zero active, currently valid ROOT keys"),
  Self::TrustStoreRootThresholdNotMet { version, threshold, valid_signatures } => {
    write!(f, "trust store update version {version} root signature threshold not met: required {threshold}, got {valid_signatures}")
  }
  Self::TrustStoreExpired { version, expires_at, now } => write!(f, "trust store update version {version} is expired: expires_at {expires_at}, now {now}"),
  Self::TimestampExpired { version, expires_at, now } => write!(f, "TUF timestamp metadata version {version} is expired: expires_at {expires_at}, now {now}"),
  Self::TimestampRollback { current_version, incoming_version } => {
    write!(f, "TUF timestamp metadata version {incoming_version} rolls back below trusted version {current_version}")
  }
  Self::SnapshotExpired { version, expires_at, now } => write!(f, "TUF snapshot metadata version {version} is expired: expires_at {expires_at}, now {now}"),
  Self::SnapshotRollback { current_version, incoming_version } => {
    write!(f, "TUF snapshot metadata version {incoming_version} rolls back below trusted version {current_version}")
  }
  Self::SnapshotVersionMismatch { expected, actual } => {
    write!(f, "TUF snapshot metadata version {actual} does not match timestamp pinned version {expected}")
  }
  Self::SnapshotLengthMismatch { expected, actual } => {
    write!(f, "TUF snapshot metadata length mismatch: expected {expected} bytes, got {actual}")
  }
  Self::SnapshotDigestMismatch { expected, actual } => {
    write!(f, "TUF snapshot metadata BLAKE3 digest mismatch: expected {expected}, got {actual}")
  }
  Self::TargetRoleRollback { target_role, current_version, incoming_version } => {
    write!(f, "TUF target role {target_role:?} version {incoming_version} rolls back below trusted version {current_version}")
  }
  Self::TargetsExpired { target_role, version, expires_at, now } => {
    write!(f, "TUF targets metadata {target_role:?} version {version} is expired: expires_at {expires_at}, now {now}")
  }
  Self::TargetsVersionMismatch { target_role, expected, actual } => {
    write!(f, "TUF targets metadata {target_role:?} version {actual} does not match snapshot pinned version {expected}")
  }
  Self::TargetsLengthMismatch { target_role, expected, actual } => {
    write!(f, "TUF targets metadata {target_role:?} length mismatch: expected {expected} bytes, got {actual}")
  }
  Self::TargetsDigestMismatch { target_role, expected, actual } => {
    write!(f, "TUF targets metadata {target_role:?} BLAKE3 digest mismatch: expected {expected}, got {actual}")
  }
  Self::TargetsThresholdNotMet { target_role, threshold, valid_signatures } => {
    write!(f, "TUF targets metadata {target_role:?} signature threshold not met: required {threshold}, got {valid_signatures}")
  }
  Self::DsseThresholdNotMet { threshold, valid_signatures } => {
    write!(f, "DSSE signature threshold not met: required {threshold}, got {valid_signatures}")
  }
  Self::Serialization(m) => write!(f, "integrity postcard serialization error: {m}"),
  Self::SequenceMismatch { index, expected, actual } => write!(f, "ledger sequence mismatch at entry {index}: expected {expected}, got {actual}"),
  Self::BrokenLink { index, expected, actual } => write!(f, "broken ledger hash link at entry {index}: expected prev_hash {expected}, got {actual}"),
  Self::EntryHashMismatch { index, expected, actual } => write!(f, "ledger entry hash mismatch at entry {index}: expected {expected}, got {actual}"),
  Self::DigestMismatch { label, expected, actual } => write!(f, "BLAKE3 digest mismatch for {label}: expected {expected}, got {actual}"),
  Self::Sha256DigestMismatch { label, expected, actual } => write!(f, "SHA-256 digest mismatch for {label}: expected {expected}, got {actual}"),
  Self::Sha384DigestMismatch { label, expected, actual } => write!(f, "SHA-384 digest mismatch for {label}: expected {expected}, got {actual}"),
  Self::Sha512DigestMismatch { label, expected, actual } => write!(f, "SHA-512 digest mismatch for {label}: expected {expected}, got {actual}"),
  Self::LimitExceeded { kind, limit, actual } => write!(f, "{kind} limit exceeded: max {limit}, got {actual}"),
  Self::PolicyViolation(m) => write!(f, "integrity policy violation: {m}"),
  Self::Io { path, message } => write!(f, "I/O error for {path}: {message}"),
});
pub(crate) fn to_arr<const N: usize>(slice: &[u8], kind: &'static str) -> Result<[u8; N], IntegrityError> {
  slice.try_into().map_err(|_| IntegrityError::InvalidLength { kind, expected: N, actual: slice.len() })
}
pub(crate) fn check_limit(actual: usize, limit: usize, kind: &'static str) -> Result<(), IntegrityError> {
  (actual <= limit).then_some(()).ok_or(IntegrityError::LimitExceeded { kind, limit, actual })
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) fn ser_err(e: impl fmt::Display) -> IntegrityError {
  IntegrityError::Serialization(e.to_string())
}
#[cfg(feature = "pqc")]
pub(crate) fn check_version(actual: u16, expected: u16, label: &str) -> Result<(), IntegrityError> {
  (actual == expected).then_some(()).ok_or_else(|| IntegrityError::Serialization(alloc::format!("unsupported {label} version {actual} (expected {expected})")))
}
pub(crate) fn check_digest(label: &str, expected: Blake3Hash, actual: Blake3Hash) -> Result<(), IntegrityError> {
  (expected == actual).then_some(()).ok_or_else(|| IntegrityError::DigestMismatch { label: label.into(), expected, actual })
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) fn check_bounded_str(len: usize, max: usize, kind: &'static str, empty_err: Option<&'static str>) -> Result<(), IntegrityError> {
  empty_err.filter(|_| len == 0).map_or(Ok(()), |m| Err(IntegrityError::Serialization(m.into())))?;
  check_limit(len, max, kind)
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
type StrLimit = (usize, &'static str, Option<&'static str>);
#[derive(Default)]
pub(crate) struct ErrorSlot {
  #[cfg(any(feature = "ledger", feature = "pqc"))]
  err: core::cell::RefCell<Option<IntegrityError>>,
  #[cfg(any(feature = "ledger", feature = "pqc"))]
  str_limit: core::cell::Cell<Option<StrLimit>>,
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
impl ErrorSlot {
  fn set_str_limit(&self, max: usize, kind: &'static str, empty_err: Option<&'static str>) {
    self.str_limit.set(Some((max, kind, empty_err)));
  }
  pub(crate) fn take_str_limit(&self) -> Option<StrLimit> {
    self.str_limit.take()
  }
  pub(crate) fn fail<E: serde::de::Error>(&self, err: IntegrityError) -> E {
    let mut slot = self.err.borrow_mut();
    if slot.is_none() {
      *slot = Some(err);
    }
    E::custom("integrity error")
  }
  fn check<T, E: serde::de::Error>(&self, res: Result<T, IntegrityError>) -> Result<T, E> {
    res.map_err(|err| self.fail(err))
  }
  fn take(&self) -> Option<IntegrityError> {
    self.err.borrow_mut().take()
  }
  pub(crate) fn resolve<T>(&self, res: Result<T, crate::codec::PostcardDecodeError>, bytes_kind: &'static str, label: &str) -> Result<T, IntegrityError> {
    res.map_err(|err| self.take().unwrap_or_else(|| map_decode_err(err, bytes_kind, label)))
  }
}
pub(crate) fn slot_check<T, E: serde::de::Error>(slot: Option<&ErrorSlot>, res: Result<T, IntegrityError>) -> Result<T, E> {
  #[cfg(any(feature = "ledger", feature = "pqc"))]
  if let Some(s) = slot {
    return s.check(res);
  }
  #[cfg(not(any(feature = "ledger", feature = "pqc")))]
  let _ = slot;
  res.map_err(E::custom)
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
#[derive(Clone, Copy)]
struct BoundedStrSeed<'a> {
  max: usize,
  kind: &'static str,
  empty_err: Option<&'static str>,
  err: Option<&'a ErrorSlot>,
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
impl serde::de::Visitor<'_> for BoundedStrSeed<'_> {
  type Value = String;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}{} (max {} bytes)", if self.empty_err.is_some() { "non-empty " } else { "" }, self.kind, self.max)
  }
  fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<String, E> {
    slot_check(self.err, check_bounded_str(v.len(), self.max, self.kind, self.empty_err)).map(|()| ToOwned::to_owned(v))
  }
  fn visit_string<E: serde::de::Error>(self, v: String) -> Result<String, E> {
    slot_check(self.err, check_bounded_str(v.len(), self.max, self.kind, self.empty_err)).map(|()| v)
  }
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
impl<'de> serde::de::DeserializeSeed<'de> for BoundedStrSeed<'_> {
  type Value = String;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<String, D::Error> {
    if let Some(err) = self.err {
      err.set_str_limit(self.max, self.kind, self.empty_err);
    }
    let res = d.deserialize_str(self);
    if let Some(err) = self.err {
      let _ = err.take_str_limit();
    }
    res
  }
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) fn bounded_str_seed<'a>(
  max: usize, kind: &'static str, empty_err: Option<&'static str>, err: Option<&'a ErrorSlot>,
) -> impl for<'de> serde::de::DeserializeSeed<'de, Value = String> + Copy + use<'a> {
  BoundedStrSeed { max, kind, empty_err, err }
}
#[cfg(any(feature = "ledger", feature = "attestation"))]
pub(crate) fn de_bounded_str<'de, D: serde::Deserializer<'de>>(d: D, max: usize, kind: &'static str, empty_err: Option<&'static str>) -> Result<String, D::Error> {
  serde::de::DeserializeSeed::deserialize(BoundedStrSeed { max, kind, empty_err, err: None }, d)
}
#[cfg(feature = "pqc")]
#[derive(Clone, Copy)]
pub(crate) struct OptionSeed<S>(pub(crate) S);
#[cfg(feature = "pqc")]
impl<'de, S: serde::de::DeserializeSeed<'de>> serde::de::Visitor<'de> for OptionSeed<S> {
  type Value = Option<S::Value>;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("optional value")
  }
  #[inline]
  fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
    Ok(None)
  }
  #[inline]
  fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
    Ok(None)
  }
  #[inline]
  fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    self.0.deserialize(d).map(Some)
  }
}
#[cfg(feature = "pqc")]
impl<'de, S: serde::de::DeserializeSeed<'de>> serde::de::DeserializeSeed<'de> for OptionSeed<S> {
  type Value = Option<S::Value>;
  #[inline]
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    d.deserialize_option(self)
  }
}
#[derive(Clone, Copy)]
struct BoundedSeqSeed<'a, S> {
  max: usize,
  kind: &'static str,
  err: Option<&'a ErrorSlot>,
  elem: S,
}
impl<'de, S: Copy + serde::de::DeserializeSeed<'de>> serde::de::Visitor<'de> for BoundedSeqSeed<'_, S> {
  type Value = Vec<S::Value>;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "a sequence of at most {} {}", self.max, self.kind)
  }
  fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
    if let Some(h) = seq.size_hint() {
      slot_check(self.err, check_limit(h, self.max, self.kind))?;
    }
    let mut out = Vec::with_capacity(seq.size_hint().map_or(0, |h| h.min(self.max).min(1024)));
    while let Some(item) = seq.next_element_seed(self.elem)? {
      if out.len() >= self.max {
        let actual = out.len().saturating_add(1).saturating_add(seq.size_hint().unwrap_or(0));
        return slot_check(self.err, Err(IntegrityError::LimitExceeded { kind: self.kind, limit: self.max, actual }));
      }
      out.push(item);
    }
    Ok(out)
  }
}
impl<'de, S: Copy + serde::de::DeserializeSeed<'de>> serde::de::DeserializeSeed<'de> for BoundedSeqSeed<'_, S> {
  type Value = Vec<S::Value>;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    d.deserialize_seq(self)
  }
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) fn bounded_seq_seed<'a, T, S>(max: usize, kind: &'static str, err: Option<&'a ErrorSlot>, elem: S) -> impl for<'de> serde::de::DeserializeSeed<'de, Value = Vec<T>> + Copy + use<'a, T, S>
where
  S: Copy + for<'de> serde::de::DeserializeSeed<'de, Value = T>,
{
  BoundedSeqSeed { max, kind, err, elem }
}
#[cfg(feature = "pqc")]
pub(crate) fn check_strictly_sorted<K: Ord>(prev: &mut Option<K>, cur: K, err_msg: impl FnOnce(&'static str, &K) -> String) -> Result<(), IntegrityError> {
  if let Some(p) = prev.as_ref()
    && cur <= *p
  {
    return Err(ser_err(err_msg(if cur == *p { "duplicate" } else { "out-of-order" }, &cur)));
  }
  *prev = Some(cur);
  Ok(())
}
#[cfg(feature = "pqc")]
struct SortedSeqSeed<'a, S, T> {
  max: usize,
  kind: &'static str,
  empty_err: Option<&'static str>,
  err: &'a ErrorSlot,
  elem: S,
  cmp: fn(&T, &T) -> core::cmp::Ordering,
  order_err: fn(&'static str, &T) -> String,
}
#[cfg(feature = "pqc")]
impl<S: Copy, T> Clone for SortedSeqSeed<'_, S, T> {
  fn clone(&self) -> Self {
    *self
  }
}
#[cfg(feature = "pqc")]
impl<S: Copy, T> Copy for SortedSeqSeed<'_, S, T> {}
#[cfg(feature = "pqc")]
impl<'de, S: Copy + serde::de::DeserializeSeed<'de, Value = T>, T> serde::de::Visitor<'de> for SortedSeqSeed<'_, S, T> {
  type Value = Vec<T>;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "canonically sorted {}", self.kind)
  }
  fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
    if let Some(h) = seq.size_hint() {
      slot_check(Some(self.err), check_limit(h, self.max, self.kind))?;
    }
    let mut out: Vec<T> = Vec::with_capacity(seq.size_hint().map_or(0, |h| h.min(self.max).min(1024)));
    while let Some(item) = seq.next_element_seed(self.elem)? {
      if out.len() >= self.max {
        let actual = out.len().saturating_add(1).saturating_add(seq.size_hint().unwrap_or(0));
        return slot_check(Some(self.err), Err(IntegrityError::LimitExceeded { kind: self.kind, limit: self.max, actual }));
      }
      if let Some(prev) = out.last() {
        let ord = (self.cmp)(&item, prev);
        if ord != core::cmp::Ordering::Greater {
          let dup = if ord == core::cmp::Ordering::Equal { "duplicate" } else { "out-of-order" };
          return slot_check(Some(self.err), Err(ser_err((self.order_err)(dup, &item))));
        }
      }
      out.push(item);
    }
    if out.is_empty()
      && let Some(msg) = self.empty_err
    {
      return slot_check(Some(self.err), Err(ser_err(msg)));
    }
    Ok(out)
  }
}
#[cfg(feature = "pqc")]
impl<'de, S: Copy + serde::de::DeserializeSeed<'de, Value = T>, T> serde::de::DeserializeSeed<'de> for SortedSeqSeed<'_, S, T> {
  type Value = Vec<T>;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    d.deserialize_seq(self)
  }
}
#[cfg(feature = "pqc")]
pub(crate) fn sorted_seq_seed<'a, T, S>(
  max: usize, kind: &'static str, empty_err: Option<&'static str>, err: &'a ErrorSlot, elem: S, cmp: fn(&T, &T) -> core::cmp::Ordering, order_err: fn(&'static str, &T) -> String,
) -> impl for<'de> serde::de::DeserializeSeed<'de, Value = Vec<T>> + Copy + use<'a, T, S>
where
  S: Copy + for<'de> serde::de::DeserializeSeed<'de, Value = T>,
{
  SortedSeqSeed { max, kind, empty_err, err, elem, cmp, order_err }
}
pub(crate) fn de_bounded_seq<'de, T: serde::Deserialize<'de>, D: serde::Deserializer<'de>>(d: D, max: usize, kind: &'static str) -> Result<Vec<T>, D::Error> {
  serde::de::DeserializeSeed::deserialize(BoundedSeqSeed { max, kind, err: None, elem: core::marker::PhantomData::<T> }, d)
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) fn map_encode_bounded_err<T: serde::Serialize + ?Sized>(value: &T, err: crate::codec::PostcardDecodeError, kind: &'static str) -> IntegrityError {
  match err {
    crate::codec::PostcardDecodeError::PayloadTooLarge { actual, max } => {
      IntegrityError::LimitExceeded { kind, limit: max, actual: postcard::serialize_with_flavor(value, postcard::ser_flavors::Size::default()).unwrap_or(actual) }
    }
    other => ser_err(other),
  }
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) fn map_decode_err(err: crate::codec::PostcardDecodeError, bytes_kind: &'static str, label: &str) -> IntegrityError {
  use crate::codec::PostcardDecodeError as E;
  match err {
    E::PayloadTooLarge { actual, max } => IntegrityError::LimitExceeded { kind: bytes_kind, limit: max, actual },
    E::DepthExceeded { max } => IntegrityError::Serialization(alloc::format!("failed to decode {label}: nesting depth exceeded ({max})")),
    E::TrailingBytes { count } => IntegrityError::Serialization(alloc::format!("failed to decode {label} (unexpected {count} trailing byte(s))")),
    E::Postcard(postcard::Error::DeserializeBadEncoding) => IntegrityError::Serialization(alloc::format!("failed to decode {label} (invalid encoding or unexpected trailing byte)")),
    E::Postcard(other) => IntegrityError::Serialization(alloc::format!("failed to decode {label}: {other}")),
  }
}
