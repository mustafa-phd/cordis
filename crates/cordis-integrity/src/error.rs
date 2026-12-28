use crate::hash::Blake3Hash;
use alloc::string::String;
#[cfg(any(feature = "ledger", feature = "pqc"))]
use alloc::string::ToString;
use core::fmt;

pub(crate) const MAX_ML_DSA_65_CONTEXT_LEN: usize = 255;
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
  TrustStoreExpired {
    version: u64,
    expires_at: u64,
    now: u64,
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
  LimitExceeded {
    kind: &'static str,
    limit: usize,
    actual: usize,
  },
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
  Self::NotYetValid { key_id, not_before, now } => write!(f, "ML-DSA-65 key {key_id} is not yet valid: not_before {not_before}, now {now}"),
  Self::Expired { key_id, expires_at, now } => write!(f, "ML-DSA-65 key {key_id} is expired: expires_at {expires_at}, now {now}"),
  Self::ClockUnavailable(m) => f.write_str(m),
  Self::OriginMismatch { expected, actual } => write!(f, "ledger checkpoint origin mismatch: expected {expected:?}, got {actual:?}"),
  Self::TrustStoreRollback { current_version, update_version } => write!(f, "trust store update version {update_version} is not greater than current version {current_version}"),
  Self::TrustStoreExpired { version, expires_at, now } => write!(f, "trust store update version {version} is expired: expires_at {expires_at}, now {now}"),
  Self::Serialization(m) => write!(f, "integrity postcard serialization error: {m}"),
  Self::SequenceMismatch { index, expected, actual } => write!(f, "ledger sequence mismatch at entry {index}: expected {expected}, got {actual}"),
  Self::BrokenLink { index, expected, actual } => write!(f, "broken ledger hash link at entry {index}: expected prev_hash {expected}, got {actual}"),
  Self::EntryHashMismatch { index, expected, actual } => write!(f, "ledger entry hash mismatch at entry {index}: expected {expected}, got {actual}"),
  Self::DigestMismatch { label, expected, actual } => write!(f, "BLAKE3 digest mismatch for {label}: expected {expected}, got {actual}"),
  Self::LimitExceeded { kind, limit, actual } => write!(f, "{kind} limit exceeded: max {limit}, got {actual}"),
  Self::Io { path, message } => write!(f, "I/O error for {path}: {message}"),
});
pub(crate) fn to_arr<const N: usize>(slice: &[u8], kind: &'static str) -> Result<[u8; N], IntegrityError> {
  slice.try_into().map_err(|_| IntegrityError::InvalidLength { kind, expected: N, actual: slice.len() })
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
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
#[cfg(any(feature = "ledger", feature = "pqc"))]
#[derive(Default)]
pub(crate) struct ErrorSlot {
  err: core::cell::RefCell<Option<IntegrityError>>,
  str_limit: core::cell::Cell<Option<StrLimit>>,
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
impl ErrorSlot {
  pub(crate) const fn new() -> Self {
    Self { err: core::cell::RefCell::new(None), str_limit: core::cell::Cell::new(None) }
  }
  pub(crate) fn set_str_limit(&self, max: usize, kind: &'static str, empty_err: Option<&'static str>) {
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
  pub(crate) fn check<T, E: serde::de::Error>(&self, res: Result<T, IntegrityError>) -> Result<T, E> {
    res.map_err(|err| self.fail(err))
  }
  pub(crate) fn take(&self) -> Option<IntegrityError> {
    self.err.borrow_mut().take()
  }
  pub(crate) fn resolve<T>(&self, res: Result<T, crate::codec::PostcardDecodeError>, bytes_kind: &'static str, label: &str) -> Result<T, IntegrityError> {
    res.map_err(|err| self.take().unwrap_or_else(|| map_decode_err(err, bytes_kind, label)))
  }
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) fn slot_check<T, E: serde::de::Error>(slot: Option<&ErrorSlot>, res: Result<T, IntegrityError>) -> Result<T, E> {
  match slot {
    Some(s) => s.check(res),
    None => res.map_err(E::custom),
  }
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
#[derive(Clone, Copy)]
pub(crate) struct BoundedStrSeed<'a> {
  pub(crate) max: usize,
  pub(crate) kind: &'static str,
  pub(crate) empty_err: Option<&'static str>,
  pub(crate) err: Option<&'a ErrorSlot>,
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
impl serde::de::Visitor<'_> for BoundedStrSeed<'_> {
  type Value = String;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}{} (max {} bytes)", if self.empty_err.is_some() { "non-empty " } else { "" }, self.kind, self.max)
  }
  fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<String, E> {
    slot_check(self.err, check_bounded_str(v.len(), self.max, self.kind, self.empty_err)).map(|()| alloc::borrow::ToOwned::to_owned(v))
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
#[cfg(feature = "ledger")]
pub(crate) fn de_bounded_str<'de, D: serde::Deserializer<'de>>(d: D, max: usize, kind: &'static str, empty_err: Option<&'static str>) -> Result<String, D::Error> {
  serde::de::DeserializeSeed::deserialize(BoundedStrSeed { max, kind, empty_err, err: None }, d)
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
#[derive(Clone, Copy)]
pub(crate) struct BoundedSeqSeed<'a, S> {
  pub(crate) max: usize,
  pub(crate) kind: &'static str,
  pub(crate) err: Option<&'a ErrorSlot>,
  pub(crate) elem: S,
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
impl<'de, S: Copy + serde::de::DeserializeSeed<'de>> serde::de::Visitor<'de> for BoundedSeqSeed<'_, S> {
  type Value = alloc::vec::Vec<S::Value>;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "a sequence of at most {} {}", self.max, self.kind)
  }
  fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
    if let Some(h) = seq.size_hint() {
      slot_check(self.err, check_limit(h, self.max, self.kind))?;
    }
    let mut out = alloc::vec::Vec::with_capacity(seq.size_hint().map_or(0, |h| h.min(self.max).min(1024)));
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
#[cfg(any(feature = "ledger", feature = "pqc"))]
impl<'de, S: Copy + serde::de::DeserializeSeed<'de>> serde::de::DeserializeSeed<'de> for BoundedSeqSeed<'_, S> {
  type Value = alloc::vec::Vec<S::Value>;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    d.deserialize_seq(self)
  }
}
pub(crate) fn de_bounded_seq<'de, T: serde::Deserialize<'de>, D: serde::Deserializer<'de>>(d: D, max: usize, kind: &'static str) -> Result<alloc::vec::Vec<T>, D::Error> {
  struct V<T>(usize, &'static str, core::marker::PhantomData<T>);
  impl<'de, T: serde::Deserialize<'de>> serde::de::Visitor<'de> for V<T> {
    type Value = alloc::vec::Vec<T>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "a sequence of at most {} {}", self.0, self.1)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      seq.size_hint().filter(|&h| h > self.0).map_or(Ok(()), |actual| Err(serde::de::Error::custom(IntegrityError::LimitExceeded { kind: self.1, limit: self.0, actual })))?;
      let mut out = alloc::vec::Vec::with_capacity(seq.size_hint().map_or(0, |h| h.min(self.0).min(1024)));
      while let Some(item) = seq.next_element()? {
        (out.len() < self.0)
          .then_some(())
          .ok_or_else(|| serde::de::Error::custom(IntegrityError::LimitExceeded { kind: self.1, limit: self.0, actual: out.len().saturating_add(1).saturating_add(seq.size_hint().unwrap_or(0)) }))?;
        out.push(item);
      }
      Ok(out)
    }
  }
  d.deserialize_seq(V(max, kind, core::marker::PhantomData))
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
