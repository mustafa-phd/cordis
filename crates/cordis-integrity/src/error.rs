use alloc::string::String;
#[cfg(any(feature = "ledger", feature = "pqc"))]
use alloc::string::ToString;
use core::fmt;

use crate::hash::Blake3Hash;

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
pub(crate) fn ser_err(e: impl fmt::Display) -> IntegrityError {
  IntegrityError::Serialization(e.to_string())
}

#[cfg(feature = "pqc")]
pub(crate) fn check_version(actual: u16, expected: u16, label: &str) -> Result<(), IntegrityError> {
  (actual == expected).then_some(()).ok_or_else(|| IntegrityError::Serialization(alloc::format!("unsupported {label} version {actual} (expected {expected})")))
}

#[inline]
pub(crate) fn check_digest(label: &str, expected: Blake3Hash, actual: Blake3Hash) -> Result<(), IntegrityError> {
  (expected == actual).then_some(()).ok_or_else(|| IntegrityError::DigestMismatch { label: label.into(), expected, actual })
}

#[cfg(feature = "ledger")]
pub(crate) fn de_bounded_str<'de, D: serde::Deserializer<'de>>(d: D, max: usize, kind: &'static str, empty_err: Option<&'static str>) -> Result<String, D::Error> {
  struct BoundedStrVisitor {
    max: usize,
    kind: &'static str,
    empty_err: Option<&'static str>,
  }
  impl serde::de::Visitor<'_> for BoundedStrVisitor {
    type Value = String;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      if self.empty_err.is_some() { write!(f, "non-empty {} (max {} bytes)", self.kind, self.max) } else { write!(f, "{} (max {} bytes)", self.kind, self.max) }
    }
    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<String, E> {
      if v.is_empty()
        && let Some(msg) = self.empty_err
      {
        return Err(E::custom(IntegrityError::Serialization(msg.into())));
      }
      if v.len() > self.max {
        return Err(E::custom(IntegrityError::LimitExceeded { kind: self.kind, limit: self.max, actual: v.len() }));
      }
      Ok(alloc::borrow::ToOwned::to_owned(v))
    }
    fn visit_string<E: serde::de::Error>(self, v: String) -> Result<String, E> {
      if v.is_empty()
        && let Some(msg) = self.empty_err
      {
        return Err(E::custom(IntegrityError::Serialization(msg.into())));
      }
      if v.len() > self.max {
        return Err(E::custom(IntegrityError::LimitExceeded { kind: self.kind, limit: self.max, actual: v.len() }));
      }
      Ok(v)
    }
  }
  d.deserialize_str(BoundedStrVisitor { max, kind, empty_err })
}

pub(crate) fn de_bounded_seq<'de, T: serde::Deserialize<'de>, D: serde::Deserializer<'de>>(d: D, max: usize, kind: &'static str) -> Result<alloc::vec::Vec<T>, D::Error> {
  struct SeqVisitor<T>(usize, &'static str, core::marker::PhantomData<T>);
  impl<'de, T: serde::Deserialize<'de>> serde::de::Visitor<'de> for SeqVisitor<T> {
    type Value = alloc::vec::Vec<T>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "a sequence of at most {} {}", self.0, self.1)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      if let Some(hint) = seq.size_hint()
        && hint > self.0
      {
        return Err(serde::de::Error::custom(IntegrityError::LimitExceeded { kind: self.1, limit: self.0, actual: hint }));
      }
      let mut out = alloc::vec::Vec::with_capacity(seq.size_hint().map_or(0, |h| h.min(self.0).min(1024)));
      while let Some(item) = seq.next_element()? {
        if out.len() >= self.0 {
          let actual = out.len().saturating_add(1).saturating_add(seq.size_hint().unwrap_or(0));
          return Err(serde::de::Error::custom(IntegrityError::LimitExceeded { kind: self.1, limit: self.0, actual }));
        }
        out.push(item);
      }
      Ok(out)
    }
  }
  d.deserialize_seq(SeqVisitor(max, kind, core::marker::PhantomData))
}

#[cfg(any(feature = "ledger", feature = "pqc"))]
#[inline]
pub(crate) fn map_encode_bounded_err<T: serde::Serialize + ?Sized>(value: &T, err: crate::codec::PostcardDecodeError, kind: &'static str) -> IntegrityError {
  match err {
    crate::codec::PostcardDecodeError::PayloadTooLarge { actual, max } => IntegrityError::LimitExceeded { kind, limit: max, actual: crate::codec::encoded_postcard_len(value).unwrap_or(actual) },
    other => ser_err(other),
  }
}

#[cfg(feature = "pqc")]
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
