//! BLAKE3 hashing, post-quantum cryptography (FIPS 204 ML-DSA-65),
//! revocation-aware trust stores, bounded postcard codec, and tamper-evident audit ledgers.
//!
//! # Audit Status
//!
//! The `fips204` (FIPS 204 ML-DSA-65) crate used under the `pqc` feature implements the NIST
//! post-quantum standard in pure Rust, but has not undergone an independent third-party
//! cryptographic audit. Review its audit status before relying on it for high-assurance
//! production deployments.

#![forbid(unsafe_code)]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub use codec::{
  DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardCodec, PostcardDecodeError, decode_hex_array, decode_hex_bytes, decode_postcard, decode_postcard_bounded,
  decode_postcard_with_limits, encode_hex_lower, encode_postcard, hex_nibble,
};
#[cfg(feature = "hash")]
pub use hash_core::*;
#[cfg(feature = "ledger")]
pub use ledger::*;
#[cfg(feature = "pqc")]
pub use pqc::*;

macro_rules! impl_display_error {
  ($ty:ty, |$s:ident, $f:ident| $body:expr) => {
    impl core::fmt::Display for $ty {
      fn fmt(&self, $f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let $s = self;
        $body
      }
    }
    impl core::error::Error for $ty {}
  };
}

#[cfg(feature = "std")]
pub fn sidecar_path_for(path: &std::path::Path, ext: &str) -> std::path::PathBuf {
  let mut os = path.as_os_str().to_os_string();
  os.push(".");
  os.push(ext);
  std::path::PathBuf::from(os)
}

/// Native-only `cap-std` atomic symlink-safe directory and file open helpers.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub mod safe_open {
  pub use cap_std::fs::Dir as CapDir;
  #[cfg(any(unix, windows))]
  use cap_std::fs::OpenOptionsExt as _;
  use cap_std::{ambient_authority, fs::OpenOptions as CapOpenOptions};
  use std::ffi::OsStr;
  use std::fs::File;
  use std::io;
  use std::path::{Component, Path, PathBuf};

  #[cfg(windows)]
  const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
  #[cfg(windows)]
  const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

  pub enum PathTarget {
    File(File),
    Dir(CapDir),
  }

  fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
  }

  fn symlink_err(name: &OsStr) -> io::Error {
    invalid(format!("path {} must not be a symlink", Path::new(name).display()))
  }

  fn is_symlink_open_err(dir: &CapDir, name: &OsStr, err: &io::Error) -> bool {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
      return true;
    }
    err.kind() != io::ErrorKind::NotFound && dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink())
  }

  fn ensure_supported() -> io::Result<()> {
    if cfg!(any(unix, windows)) { Ok(()) } else { Err(io::Error::new(io::ErrorKind::Unsupported, "atomic symlink-safe open unsupported")) }
  }

  fn split_base_and_steps(path: &Path, allow_temp_prefix: bool) -> (PathBuf, Vec<Option<&OsStr>>) {
    let (mut base, mut rest) = (PathBuf::new(), path);
    if allow_temp_prefix {
      let temp_dir = std::env::temp_dir();
      for trusted in [temp_dir.as_path(), Path::new("/tmp")] {
        if let Ok(stripped) = path.strip_prefix(trusted)
          && let Ok(canon) = std::fs::canonicalize(trusted)
        {
          (base, rest) = (canon, stripped);
          break;
        }
      }
    }
    let mut steps = Vec::new();
    for c in rest.components() {
      match c {
        Component::Prefix(p) => base.push(p.as_os_str()),
        Component::RootDir => base.push(c.as_os_str()),
        Component::CurDir => {}
        Component::Normal(s) => steps.push(Some(s)),
        Component::ParentDir => steps.push(None),
      }
    }
    if base.as_os_str().is_empty() {
      base.push(".");
    }
    (base, steps)
  }

  fn open_nofollow_in_dir(dir: &CapDir, name: &OsStr, opts: &mut CapOpenOptions, dir_only: bool, allow_dir: bool) -> io::Result<(File, std::fs::Metadata)> {
    ensure_supported()?;
    let _ = (dir_only, allow_dir);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | if dir_only { libc::O_DIRECTORY } else { libc::O_NONBLOCK });
    #[cfg(windows)]
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | if dir_only || allow_dir { FILE_FLAG_BACKUP_SEMANTICS } else { 0 });
    let f = dir.open_with(name, opts).map_err(|e| if is_symlink_open_err(dir, name, &e) { symlink_err(name) } else { e })?.into_std();
    let meta = f.metadata()?;
    if meta.file_type().is_symlink() {
      return Err(symlink_err(name));
    }
    Ok((f, meta))
  }

  fn open_dir_step(dir: &CapDir, name: &OsStr) -> io::Result<CapDir> {
    let mut opts = CapOpenOptions::new();
    opts.read(true);
    let (f, meta) = open_nofollow_in_dir(dir, name, &mut opts, true, true)?;
    if !meta.is_dir() {
      return Err(invalid(format!("not a directory: {}", Path::new(name).display())));
    }
    Ok(CapDir::from_std_file(f))
  }

  fn walk_dirs(mut cur: CapDir, steps: &[Option<&OsStr>], path: &Path, create: bool) -> io::Result<CapDir> {
    for &step in steps {
      let comp = step.ok_or_else(|| invalid(format!("parent traversal ('..') disallowed: {}", path.display())))?;
      cur = match open_dir_step(&cur, comp) {
        Ok(next) => next,
        Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
          if let Err(ce) = cur.create_dir(comp)
            && ce.kind() != io::ErrorKind::AlreadyExists
          {
            return Err(ce);
          }
          open_dir_step(&cur, comp)?
        }
        Err(e) => return Err(e),
      };
    }
    Ok(cur)
  }

  /// Opens or creates a directory without following symlink components.
  pub fn create_dir_all_nofollow(path: &Path, allow_temp_prefix: bool) -> io::Result<CapDir> {
    if path.as_os_str().is_empty() {
      return Err(invalid("directory path cannot be empty"));
    }
    let (base, steps) = split_base_and_steps(path, allow_temp_prefix);
    walk_dirs(CapDir::open_ambient_dir(&base, ambient_authority())?, &steps, path, true)
  }

  /// Opens a regular file inside a pinned [`CapDir`] with `O_NOFOLLOW | O_NONBLOCK` (Unix)
  /// or `FILE_FLAG_OPEN_REPARSE_POINT` (Windows).
  pub fn open_regular_file_in_dir(dir: &CapDir, name: &OsStr, append_create: bool) -> io::Result<File> {
    let mut opts = CapOpenOptions::new();
    if append_create {
      opts.create(true).append(true);
    } else {
      opts.read(true);
    }
    let (file, meta) = open_nofollow_in_dir(dir, name, &mut opts, false, false).map_err(|e| {
      if e.kind() != io::ErrorKind::InvalidInput && dir.symlink_metadata(name).is_ok_and(|m| !m.is_file()) { invalid(format!("path {} is not a regular file", Path::new(name).display())) } else { e }
    })?;
    if !meta.is_file() {
      return Err(invalid(format!("path {} is not a regular file", Path::new(name).display())));
    }
    Ok(file)
  }

  pub fn has_trailing_separator(path: &Path) -> bool {
    let raw = path.as_os_str().as_encoded_bytes();
    raw.ends_with(b"/") || (cfg!(windows) && raw.ends_with(b"\\"))
  }

  /// Atomically opens a regular file or directory without following symlinks in any component.
  pub fn open_path_nofollow(path: &Path) -> io::Result<PathTarget> {
    ensure_supported()?;
    if path.as_os_str().is_empty() {
      return Err(invalid("path cannot be empty"));
    }
    let trailing_sep = has_trailing_separator(path);
    let (base, steps) = split_base_and_steps(path, true);
    let anchor = CapDir::open_ambient_dir(&base, ambient_authority())?;
    let Some((&last, parents)) = steps.split_last() else {
      return Ok(PathTarget::Dir(anchor));
    };
    let parent_dir = walk_dirs(anchor, parents, path, false)?;
    let leaf = last.ok_or_else(|| invalid(format!("parent traversal ('..') disallowed: {}", path.display())))?;
    if trailing_sep {
      return Ok(PathTarget::Dir(open_dir_step(&parent_dir, leaf)?));
    }
    let mut opts = CapOpenOptions::new();
    opts.read(true);
    let (file, meta) = open_nofollow_in_dir(&parent_dir, leaf, &mut opts, false, true)?;
    if meta.is_file() {
      Ok(PathTarget::File(file))
    } else if meta.is_dir() {
      Ok(PathTarget::Dir(CapDir::from_std_file(file)))
    } else {
      Err(io::Error::new(io::ErrorKind::InvalidData, format!("path {} is neither a regular file nor a directory", path.display())))
    }
  }
}

#[cfg(feature = "hash")]
mod hash_core {
  use alloc::string::{String, ToString};
  use core::fmt;

  pub const BLAKE3_HASH_LEN: usize = 32;
  pub(super) const MAX_ML_DSA_65_CONTEXT_LEN: usize = 255;

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum IntegrityError {
    InvalidLength { kind: &'static str, expected: usize, actual: usize },
    InvalidHex(String),
    InvalidKey(String),
    ContextTooLong { actual: usize },
    SigningFailed(String),
    VerificationFailed,
    RevokedKey(Blake3Hash),
    UntrustedKey(Blake3Hash),
    NotYetValid { key_id: Blake3Hash, not_before: u64, now: u64 },
    Expired { key_id: Blake3Hash, expires_at: u64, now: u64 },
    ClockUnavailable(String),
    OriginMismatch { expected: String, actual: String },
    TrustStoreRollback { current_version: u64, update_version: u64 },
    TrustStoreExpired { version: u64, expires_at: u64, now: u64 },
    Serialization(String),
    SequenceMismatch { index: usize, expected: u64, actual: u64 },
    BrokenLink { index: usize, expected: Blake3Hash, actual: Blake3Hash },
    EntryHashMismatch { index: usize, expected: Blake3Hash, actual: Blake3Hash },
    DigestMismatch { label: String, expected: Blake3Hash, actual: Blake3Hash },
    LimitExceeded { kind: &'static str, limit: usize, actual: usize },
    Io { path: String, message: String },
  }

  impl_display_error!(IntegrityError, |s, f| match s {
    Self::InvalidLength { kind, expected, actual } => write!(f, "invalid {kind} length: expected {expected} bytes, got {actual}"),
    Self::InvalidHex(m) => write!(f, "invalid hex digest: {m}"),
    Self::InvalidKey(m) => write!(f, "invalid key: {m}"),
    Self::ContextTooLong { actual } => write!(f, "ML-DSA-65 context length {actual} exceeds maximum {MAX_ML_DSA_65_CONTEXT_LEN}"),
    Self::SigningFailed(m) => write!(f, "ML-DSA-65 signing failed: {m}"),
    Self::VerificationFailed => f.write_str("ML-DSA-65 signature verification failed"),
    Self::RevokedKey(id) => write!(f, "ML-DSA-65 key {id} is revoked"),
    Self::UntrustedKey(id) => write!(f, "ML-DSA-65 key {id} is not trusted"),
    Self::NotYetValid { key_id, not_before, now } => write!(f, "ML-DSA-65 key {key_id} is not yet valid: not_before {not_before}, now {now}"),
    Self::Expired { key_id, expires_at, now } => write!(f, "ML-DSA-65 key {key_id} is expired: expires_at {expires_at}, now {now}"),
    Self::ClockUnavailable(m) => f.write_str(m),
    Self::OriginMismatch { expected, actual } => write!(f, "ledger checkpoint origin mismatch: expected {expected:?}, got {actual:?}"),
    Self::TrustStoreRollback { current_version, update_version } => {
      write!(f, "trust store update version {update_version} is not greater than current version {current_version}")
    }
    Self::TrustStoreExpired { version, expires_at, now } => write!(f, "trust store update version {version} is expired: expires_at {expires_at}, now {now}"),
    Self::Serialization(m) => write!(f, "integrity postcard serialization error: {m}"),
    Self::SequenceMismatch { index, expected, actual } => write!(f, "ledger sequence mismatch at entry {index}: expected {expected}, got {actual}"),
    Self::BrokenLink { index, expected, actual } => write!(f, "broken ledger hash link at entry {index}: expected prev_hash {expected}, got {actual}"),
    Self::EntryHashMismatch { index, expected, actual } => write!(f, "ledger entry hash mismatch at entry {index}: expected {expected}, got {actual}"),
    Self::DigestMismatch { label, expected, actual } => write!(f, "BLAKE3 digest mismatch for {label}: expected {expected}, got {actual}"),
    Self::LimitExceeded { kind, limit, actual } => write!(f, "{kind} limit exceeded: max {limit}, got {actual}"),
    Self::Io { path, message } => write!(f, "I/O error for {path}: {message}"),
  });

  pub(super) fn to_arr<const N: usize>(slice: &[u8], kind: &'static str) -> Result<[u8; N], IntegrityError> {
    slice.try_into().map_err(|_| IntegrityError::InvalidLength { kind, expected: N, actual: slice.len() })
  }
  #[cfg(any(feature = "ledger", feature = "pqc"))]
  pub(super) fn ser_err(e: impl fmt::Display) -> IntegrityError {
    IntegrityError::Serialization(e.to_string())
  }
  #[cfg(feature = "pqc")]
  pub(super) fn version_err(actual: u16, expected: u16, label: &str) -> IntegrityError {
    IntegrityError::Serialization(alloc::format!("unsupported {label} version {actual} (expected {expected})"))
  }
  #[cfg(feature = "pqc")]
  pub(super) fn check_version(actual: u16, expected: u16, label: &str) -> Result<(), IntegrityError> {
    (actual == expected).then_some(()).ok_or_else(|| version_err(actual, expected, label))
  }
  #[inline]
  pub fn blake3_hash(d: &[u8]) -> Blake3Hash {
    Blake3Hash(*blake3::hash(d).as_bytes())
  }
  #[inline]
  pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    blake3::Hash::from(*a) == blake3::Hash::from(*b)
  }

  #[cfg(any(feature = "ledger", feature = "pqc"))]
  std::thread_local! {
    static DECODE_ERR: core::cell::Cell<Option<IntegrityError>> = const { core::cell::Cell::new(None) };
  }
  #[cfg(any(feature = "ledger", feature = "pqc"))]
  pub(super) struct DecodeErrGuard(Option<IntegrityError>);
  #[cfg(any(feature = "ledger", feature = "pqc"))]
  impl DecodeErrGuard {
    pub fn enter() -> Self {
      Self(DECODE_ERR.replace(None))
    }
    pub fn take_err(&self) -> Option<IntegrityError> {
      DECODE_ERR.take()
    }
  }
  #[cfg(any(feature = "ledger", feature = "pqc"))]
  impl Drop for DecodeErrGuard {
    fn drop(&mut self) {
      DECODE_ERR.set(self.0.take());
    }
  }
  #[cfg(any(feature = "ledger", feature = "pqc"))]
  pub(super) fn record_decode_err<E: serde::de::Error>(err: IntegrityError) -> E {
    let msg = err.to_string();
    DECODE_ERR.set(Some(err));
    E::custom(msg)
  }
  #[cfg(any(feature = "ledger", feature = "pqc"))]
  pub(super) fn de_bounded_seq<'de, T: serde::Deserialize<'de>, D: serde::Deserializer<'de>>(d: D, max: usize, kind: &'static str) -> Result<alloc::vec::Vec<T>, D::Error> {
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
          return Err(record_decode_err(IntegrityError::LimitExceeded { kind: self.1, limit: self.0, actual: hint }));
        }
        let cap = seq.size_hint().map_or(0, |h| h.min(self.0).min(1024));
        let mut out = alloc::vec::Vec::with_capacity(cap);
        while let Some(item) = seq.next_element()? {
          if out.len() >= self.0 {
            let actual = out.len().saturating_add(1).saturating_add(seq.size_hint().unwrap_or(0));
            return Err(record_decode_err(IntegrityError::LimitExceeded { kind: self.1, limit: self.0, actual }));
          }
          out.push(item);
        }
        Ok(out)
      }
    }
    d.deserialize_seq(SeqVisitor(max, kind, core::marker::PhantomData))
  }

  #[cfg(any(feature = "ledger", feature = "pqc"))]
  pub(super) fn map_decode_err(err: crate::codec::PostcardDecodeError, bytes_kind: &'static str, label: &str) -> IntegrityError {
    use crate::codec::PostcardDecodeError as E;
    match err {
      E::PayloadTooLarge { actual, max } => IntegrityError::LimitExceeded { kind: bytes_kind, limit: max, actual },
      E::DepthExceeded { max } => IntegrityError::Serialization(alloc::format!("failed to decode {label}: nesting depth exceeded ({max})")),
      E::TrailingBytes { count } => IntegrityError::Serialization(alloc::format!("failed to decode {label} (unexpected {count} trailing byte(s))")),
      E::Postcard(postcard::Error::DeserializeBadEncoding) => IntegrityError::Serialization(alloc::format!("failed to decode {label} (invalid encoding or unexpected trailing byte)")),
      E::Postcard(other) => IntegrityError::Serialization(alloc::format!("failed to decode {label}: {other}")),
    }
  }

  #[allow(clippy::derived_hash_with_manual_eq)]
  #[derive(Clone, Copy, Eq, PartialOrd, Ord, Hash, Default, serde::Serialize, serde::Deserialize)]
  #[repr(transparent)]
  pub struct Blake3Hash([u8; BLAKE3_HASH_LEN]);

  impl Blake3Hash {
    pub const ZERO: Self = Self([0u8; BLAKE3_HASH_LEN]);
    #[inline]
    pub const fn from_bytes(b: [u8; BLAKE3_HASH_LEN]) -> Self {
      Self(b)
    }
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; BLAKE3_HASH_LEN] {
      &self.0
    }
    pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
      to_arr(s, "BLAKE3 hash").map(Self)
    }
    pub fn to_hex(&self) -> String {
      String::from(blake3::Hash::from(self.0).to_hex().as_str())
    }
    pub fn from_hex(h: &str) -> Result<Self, IntegrityError> {
      crate::codec::decode_hex_array::<BLAKE3_HASH_LEN>(h).map(Self).map_err(|e| IntegrityError::InvalidHex(e.to_string()))
    }
  }
  impl PartialEq for Blake3Hash {
    #[inline]
    fn eq(&self, o: &Self) -> bool {
      constant_time_eq_32(&self.0, &o.0)
    }
  }
  impl fmt::Display for Blake3Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(blake3::Hash::from(self.0).to_hex().as_str())
    }
  }
  impl fmt::Debug for Blake3Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "Blake3Hash({self})")
    }
  }
  impl AsRef<[u8]> for Blake3Hash {
    fn as_ref(&self) -> &[u8] {
      &self.0
    }
  }
  impl From<[u8; BLAKE3_HASH_LEN]> for Blake3Hash {
    fn from(b: [u8; BLAKE3_HASH_LEN]) -> Self {
      Self(b)
    }
  }
  impl From<Blake3Hash> for [u8; BLAKE3_HASH_LEN] {
    fn from(h: Blake3Hash) -> Self {
      h.0
    }
  }

  #[derive(Clone, Default)]
  pub struct Blake3Hasher {
    inner: blake3::Hasher,
  }

  impl fmt::Debug for Blake3Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("Blake3Hasher").finish_non_exhaustive()
    }
  }
  impl Blake3Hasher {
    #[inline]
    pub fn new() -> Self {
      Self::default()
    }
    #[inline]
    pub fn update(&mut self, i: &[u8]) -> &mut Self {
      self.inner.update(i);
      self
    }
    #[inline]
    pub fn update_len_prefixed(&mut self, i: &[u8]) -> &mut Self {
      self.inner.update(&(i.len() as u64).to_le_bytes()).update(i);
      self
    }
    #[inline]
    pub fn finalize(&self) -> Blake3Hash {
      Blake3Hash(*self.inner.finalize().as_bytes())
    }
  }
}

/// Shared `postcard` binary serialization and strict ASCII hex helpers.
pub mod codec {
  use alloc::string::String;
  use alloc::vec;
  use alloc::vec::Vec;
  use core::cell::Cell;
  use core::fmt;
  use serde::Serialize;
  use serde::de::{self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};

  pub const DEFAULT_MAX_POSTCARD_BYTES: usize = 4 * 1024 * 1024;
  pub const DEFAULT_MAX_POSTCARD_DEPTH: usize = 128;
  const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
  const HEX_LUT: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0u8;
    while i < 10 {
      t[(b'0' + i) as usize] = i;
      i += 1;
    }
    let mut i = 0u8;
    while i < 6 {
      t[(b'a' + i) as usize] = 10 + i;
      t[(b'A' + i) as usize] = 10 + i;
      i += 1;
    }
    t
  };

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum PostcardDecodeError {
    PayloadTooLarge { actual: usize, max: usize },
    DepthExceeded { max: usize },
    TrailingBytes { count: usize },
    Postcard(postcard::Error),
  }
  impl_display_error!(PostcardDecodeError, |s, f| match s {
    Self::PayloadTooLarge { actual, max } => write!(f, "postcard payload {actual} exceeds {max} bytes"),
    Self::DepthExceeded { max } => write!(f, "postcard nesting depth exceeded ({max})"),
    Self::TrailingBytes { count } => write!(f, "unexpected {count} trailing byte(s) in postcard"),
    Self::Postcard(e) => fmt::Display::fmt(e, f),
  });
  impl From<postcard::Error> for PostcardDecodeError {
    fn from(e: postcard::Error) -> Self {
      Self::Postcard(e)
    }
  }

  #[inline]
  pub fn hex_nibble(b: u8) -> Option<u8> {
    let v = HEX_LUT[b as usize];
    (v != 0xFF).then_some(v)
  }
  #[inline]
  pub fn encode_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(value)
  }
  #[inline]
  pub fn decode_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
    decode_postcard_bounded(bytes).map_err(|e| match e {
      PostcardDecodeError::Postcard(err) => err,
      _ => postcard::Error::DeserializeBadEncoding,
    })
  }
  #[inline]
  pub fn decode_postcard_bounded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, PostcardDecodeError> {
    decode_postcard_with_limits(bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH)
  }
  pub fn decode_postcard_with_limits<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<T, PostcardDecodeError> {
    if bytes.len() > max_bytes {
      return Err(PostcardDecodeError::PayloadTooLarge { actual: bytes.len(), max: max_bytes });
    }
    let mut inner = postcard::Deserializer::from_bytes(bytes);
    let st = DepthState(Cell::new(max_depth), Cell::new(false));
    let val = T::deserialize(DepthWrap(&mut inner, &st)).map_err(|e| if st.1.get() { PostcardDecodeError::DepthExceeded { max: max_depth } } else { e.into() })?;
    let rem = inner.finalize()?;
    if !rem.is_empty() {
      return Err(PostcardDecodeError::TrailingBytes { count: rem.len() });
    }
    Ok(val)
  }

  struct DepthState(Cell<usize>, Cell<bool>);
  struct DepthGuard<'a>(&'a DepthState);
  struct DepthWrap<'a, T>(T, &'a DepthState);
  impl Drop for DepthGuard<'_> {
    #[inline]
    fn drop(&mut self) {
      self.0.0.set(self.0.0.get() + 1);
    }
  }
  impl DepthState {
    #[inline]
    fn enter<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
      let rem = self.0.get();
      if rem == 0 {
        self.1.set(true);
        return Err(de::Error::custom("postcard nesting depth exceeded"));
      }
      self.0.set(rem - 1);
      Ok(DepthGuard(self))
    }
  }

  macro_rules! impl_depth_wrap {
    (dl: $($m:ident($($a:ident: $t:ty),*)),*; dn: $($nm:ident($($na:ident: $nt:ty),*)),*; vv: $($vm:ident($($va:ident: $vt:ty)?)),*; vw: $($wm:ident<$wb:ident>),*) => {
      impl<'a, 'de, D: Deserializer<'de>> Deserializer<'de> for DepthWrap<'a, D> {
        type Error = D::Error;
        #[inline]
        fn is_human_readable(&self) -> bool { self.0.is_human_readable() }
        $(#[inline] fn $m<V: Visitor<'de>>(self, $($a: $t,)* v: V) -> Result<V::Value, Self::Error> { self.0.$m($($a,)* v) })*
        $(#[inline] fn $nm<V: Visitor<'de>>(self, $($na: $nt,)* v: V) -> Result<V::Value, Self::Error> { let _g = self.1.enter::<Self::Error>()?; self.0.$nm($($na,)* DepthWrap(v, self.1)) })*
      }
      impl<'a, 'de, V: Visitor<'de>> Visitor<'de> for DepthWrap<'a, V> {
        type Value = V::Value;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.0.expecting(f) }
        $(#[inline] fn $vm<E: de::Error>(self $(, $va: $vt)?) -> Result<Self::Value, E> { self.0.$vm($($va)?) })*
        $(#[inline] fn $wm<T: $wb<'de>>(self, x: T) -> Result<Self::Value, T::Error> { self.0.$wm(DepthWrap(x, self.1)) })*
      }
      impl<'a, 'de, A: SeqAccess<'de>> SeqAccess<'de> for DepthWrap<'a, A> {
        type Error = A::Error;
        #[inline]
        fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, s: T) -> Result<Option<T::Value>, Self::Error> { self.0.next_element_seed(DepthWrap(s, self.1)) }
        #[inline]
        fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
      }
      impl<'a, 'de, A: MapAccess<'de>> MapAccess<'de> for DepthWrap<'a, A> {
        type Error = A::Error;
        #[inline]
        fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, s: K) -> Result<Option<K::Value>, Self::Error> { self.0.next_key_seed(DepthWrap(s, self.1)) }
        #[inline]
        fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, s: V) -> Result<V::Value, Self::Error> { self.0.next_value_seed(DepthWrap(s, self.1)) }
        #[inline]
        fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(&mut self, k: K, v: V) -> Result<Option<(K::Value, V::Value)>, Self::Error> {
          self.0.next_entry_seed(DepthWrap(k, self.1), DepthWrap(v, self.1))
        }
        #[inline]
        fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
      }
      impl<'a, 'de, A: EnumAccess<'de>> EnumAccess<'de> for DepthWrap<'a, A> {
        type Error = A::Error;
        type Variant = DepthWrap<'a, A::Variant>;
        #[inline]
        fn variant_seed<V: DeserializeSeed<'de>>(self, s: V) -> Result<(V::Value, Self::Variant), Self::Error> {
          let (v, r) = self.0.variant_seed(DepthWrap(s, self.1))?;
          Ok((v, DepthWrap(r, self.1)))
        }
      }
      impl<'a, 'de, A: VariantAccess<'de>> VariantAccess<'de> for DepthWrap<'a, A> {
        type Error = A::Error;
        #[inline]
        fn unit_variant(self) -> Result<(), Self::Error> { self.0.unit_variant() }
        #[inline]
        fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, s: T) -> Result<T::Value, Self::Error> { self.0.newtype_variant_seed(DepthWrap(s, self.1)) }
        #[inline]
        fn tuple_variant<V: Visitor<'de>>(self, l: usize, v: V) -> Result<V::Value, Self::Error> { self.0.tuple_variant(l, DepthWrap(v, self.1)) }
        #[inline]
        fn struct_variant<V: Visitor<'de>>(self, f: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> { self.0.struct_variant(f, DepthWrap(v, self.1)) }
      }
      impl<'a, 'de, T: DeserializeSeed<'de>> DeserializeSeed<'de> for DepthWrap<'a, T> {
        type Value = T::Value;
        #[inline]
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> { self.0.deserialize(DepthWrap(d, self.1)) }
      }
    };
  }

  impl_depth_wrap!(
    dl: deserialize_bool(), deserialize_i8(), deserialize_i16(), deserialize_i32(), deserialize_i64(), deserialize_i128(), deserialize_u8(), deserialize_u16(), deserialize_u32(), deserialize_u64(),
      deserialize_u128(), deserialize_f32(), deserialize_f64(), deserialize_char(), deserialize_str(), deserialize_string(), deserialize_bytes(), deserialize_byte_buf(), deserialize_unit(),
      deserialize_unit_struct(n: &'static str), deserialize_identifier();
    dn: deserialize_any(), deserialize_option(), deserialize_newtype_struct(n: &'static str), deserialize_seq(), deserialize_tuple(l: usize), deserialize_tuple_struct(n: &'static str, l: usize),
      deserialize_map(), deserialize_struct(n: &'static str, f: &'static [&'static str]), deserialize_enum(n: &'static str, v: &'static [&'static str]), deserialize_ignored_any();
    vv: visit_bool(v: bool), visit_i8(v: i8), visit_i16(v: i16), visit_i32(v: i32), visit_i64(v: i64), visit_i128(v: i128), visit_u8(v: u8), visit_u16(v: u16), visit_u32(v: u32),
      visit_u64(v: u64), visit_u128(v: u128), visit_f32(v: f32), visit_f64(v: f64), visit_char(v: char), visit_str(v: &str), visit_borrowed_str(v: &'de str), visit_string(v: String),
      visit_bytes(v: &[u8]), visit_borrowed_bytes(v: &'de [u8]), visit_byte_buf(v: Vec<u8>), visit_none(), visit_unit();
    vw: visit_some<Deserializer>, visit_newtype_struct<Deserializer>, visit_seq<SeqAccess>, visit_map<MapAccess>, visit_enum<EnumAccess>
  );

  pub fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = vec![0u8; bytes.len().saturating_mul(2)];
    for (&b, dst) in bytes.iter().zip(out.as_chunks_mut::<2>().0) {
      dst[0] = HEX_LOWER[(b >> 4) as usize];
      dst[1] = HEX_LOWER[(b & 0x0f) as usize];
    }
    String::from_utf8(out).unwrap_or_default()
  }

  fn decode_hex_into(bytes: &[u8], out: &mut [u8]) -> Result<(), String> {
    for (i, &[hi_b, lo_b]) in bytes.as_chunks::<2>().0.iter().enumerate() {
      let hi = HEX_LUT[hi_b as usize];
      let lo = HEX_LUT[lo_b as usize];
      if (hi | lo) >= 0x80 {
        let off = if hi == 0xFF { i * 2 } else { i * 2 + 1 };
        return Err(alloc::format!("invalid hex byte at offset {off}"));
      }
      out[i] = (hi << 4) | lo;
    }
    Ok(())
  }

  pub fn decode_hex_array<const N: usize>(hex: &str) -> Result<[u8; N], String> {
    let b = hex.as_bytes();
    if b.len() != N * 2 {
      return Err(alloc::format!("expected {} hex chars, got {}", N * 2, b.len()));
    }
    let mut out = [0u8; N];
    decode_hex_into(b, &mut out)?;
    Ok(out)
  }
  pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let b = hex.as_bytes();
    if !b.len().is_multiple_of(2) {
      return Err(alloc::format!("expected even number of hex chars, got {}", b.len()));
    }
    let mut out = vec![0u8; b.len() / 2];
    decode_hex_into(b, &mut out)?;
    Ok(out)
  }
  pub trait PostcardCodec: Serialize + DeserializeOwned {
    #[inline]
    fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
      encode_postcard(self)
    }
    #[inline]
    fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
      decode_postcard(bytes)
    }
    #[inline]
    fn from_postcard_bounded(bytes: &[u8]) -> Result<Self, PostcardDecodeError> {
      decode_postcard_bounded(bytes)
    }
    #[inline]
    fn from_postcard_with_limits(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<Self, PostcardDecodeError> {
      decode_postcard_with_limits(bytes, max_bytes, max_depth)
    }
  }
  impl<T: Serialize + DeserializeOwned> PostcardCodec for T {}
}

/// Tamper-evident BLAKE3 hash-chained audit ledger with ML-DSA-65 checkpoints.
#[cfg(feature = "ledger")]
pub mod ledger {
  use std::cell::Cell;
  use std::collections::VecDeque;
  use std::fmt;
  use std::sync::atomic::{AtomicBool, Ordering};

  use crate::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits};
  use crate::{Blake3Hash, Blake3Hasher, DecodeErrGuard, IntegrityError, blake3_hash, de_bounded_seq, map_decode_err, record_decode_err, ser_err};
  #[cfg(feature = "pqc")]
  pub use checkpoint::*;
  use serde::de::{self, Visitor};
  use serde::{Deserialize, Serialize};

  pub const DEFAULT_LEDGER_MAX_ENTRIES: usize = 65_536;
  pub const DEFAULT_LEDGER_MAX_BYTES: usize = 16 * 1024 * 1024;
  pub const DEFAULT_LEDGER_MAX_KIND_BYTES: usize = 1024;
  const LEDGER_DOMAIN: &[u8] = b"cordis:integrity:ledger:v1\0";

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct LedgerLimits {
    pub max_entries: usize,
    pub max_bytes: usize,
    pub max_kind_bytes: usize,
  }
  impl Default for LedgerLimits {
    fn default() -> Self {
      Self { max_entries: DEFAULT_LEDGER_MAX_ENTRIES, max_bytes: DEFAULT_LEDGER_MAX_BYTES, max_kind_bytes: DEFAULT_LEDGER_MAX_KIND_BYTES }
    }
  }
  impl LedgerLimits {
    fn normalized(self) -> Self {
      Self { max_entries: self.max_entries.max(1), ..self }
    }
  }

  thread_local! {
    static LEDGER_DECODE_LIMITS: Cell<(usize, usize)> = const { Cell::new((DEFAULT_LEDGER_MAX_ENTRIES, DEFAULT_LEDGER_MAX_KIND_BYTES)) };
  }

  struct LedgerDecodeGuard {
    prev: (usize, usize),
    err: DecodeErrGuard,
  }
  impl LedgerDecodeGuard {
    fn enter(limits: LedgerLimits) -> Self {
      Self { prev: LEDGER_DECODE_LIMITS.replace((limits.max_entries, limits.max_kind_bytes)), err: DecodeErrGuard::enter() }
    }
  }
  impl Drop for LedgerDecodeGuard {
    fn drop(&mut self) {
      LEDGER_DECODE_LIMITS.set(self.prev);
    }
  }

  fn de_bounded_kind<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    struct KindVisitor(usize);
    impl Visitor<'_> for KindVisitor {
      type Value = String;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ledger entry kind string (max {} bytes)", self.0)
      }
      fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
        if v.len() > self.0 {
          return Err(record_decode_err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: self.0, actual: v.len() }));
        }
        Ok(v.to_owned())
      }
    }
    d.deserialize_str(KindVisitor(LEDGER_DECODE_LIMITS.get().1))
  }

  fn de_bounded_entries<'de, D: serde::Deserializer<'de>>(d: D) -> Result<VecDeque<LedgerEntry>, D::Error> {
    de_bounded_seq::<LedgerEntry, D>(d, LEDGER_DECODE_LIMITS.get().0, "ledger entries").map(VecDeque::from)
  }

  #[inline]
  fn varint_len(v: u64) -> usize {
    if v == 0 { 1 } else { (64 - v.leading_zeros() as usize).div_ceil(7) }
  }

  struct HashFlavor(blake3::Hasher);
  impl postcard::ser_flavors::Flavor for HashFlavor {
    type Output = Blake3Hash;
    #[inline]
    fn try_push(&mut self, data: u8) -> postcard::Result<()> {
      self.0.update(&[data]);
      Ok(())
    }
    #[inline]
    fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
      self.0.update(data);
      Ok(())
    }
    #[inline]
    fn finalize(self) -> postcard::Result<Self::Output> {
      Ok(Blake3Hash::from_bytes(*self.0.finalize().as_bytes()))
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct LedgerEntry {
    pub seq: u64,
    pub prev_hash: Blake3Hash,
    pub payload_hash: Blake3Hash,
    #[serde(deserialize_with = "de_bounded_kind")]
    pub kind: String,
    pub entry_hash: Blake3Hash,
  }
  impl LedgerEntry {
    fn compute_entry_hash(seq: u64, prev: &Blake3Hash, payload: &Blake3Hash, kind: &str) -> Blake3Hash {
      const D: usize = LEDGER_DOMAIN.len();
      const HDR: usize = D + 80;
      const FAST_KIND_MAX: usize = 256;
      let kb = kind.as_bytes();
      if kb.len() <= FAST_KIND_MAX {
        let mut buf = [0u8; HDR + FAST_KIND_MAX];
        buf[..D].copy_from_slice(LEDGER_DOMAIN);
        buf[D..D + 8].copy_from_slice(&seq.to_le_bytes());
        buf[D + 8..D + 40].copy_from_slice(prev.as_bytes());
        buf[D + 40..D + 72].copy_from_slice(payload.as_bytes());
        buf[D + 72..HDR].copy_from_slice(&(kb.len() as u64).to_le_bytes());
        buf[HDR..HDR + kb.len()].copy_from_slice(kb);
        return blake3_hash(&buf[..HDR + kb.len()]);
      }
      let mut h = Blake3Hasher::new();
      h.update(LEDGER_DOMAIN).update(&seq.to_le_bytes()).update(prev.as_bytes()).update(payload.as_bytes()).update_len_prefixed(kb);
      h.finalize()
    }
  }

  #[derive(Deserialize)]
  struct LedgerWire(u64, Blake3Hash, #[serde(deserialize_with = "de_bounded_entries")] VecDeque<LedgerEntry>);

  pub struct IntegrityLedger {
    entries: VecDeque<LedgerEntry>,
    limits: LedgerLimits,
    evicted_count: u64,
    anchor_prev_hash: Blake3Hash,
    verified: AtomicBool,
  }

  impl Default for IntegrityLedger {
    fn default() -> Self {
      Self::with_limits(LedgerLimits::default())
    }
  }
  impl Clone for IntegrityLedger {
    fn clone(&self) -> Self {
      Self {
        entries: self.entries.clone(),
        limits: self.limits,
        evicted_count: self.evicted_count,
        anchor_prev_hash: self.anchor_prev_hash,
        verified: AtomicBool::new(self.verified.load(Ordering::Acquire)),
      }
    }
  }
  impl PartialEq for IntegrityLedger {
    fn eq(&self, o: &Self) -> bool {
      self.evicted_count == o.evicted_count && self.anchor_prev_hash == o.anchor_prev_hash && self.entries == o.entries
    }
  }
  impl Eq for IntegrityLedger {}
  impl fmt::Debug for IntegrityLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("IntegrityLedger")
        .field("entries", &self.entries)
        .field("limits", &self.limits)
        .field("evicted_count", &self.evicted_count)
        .field("anchor_prev_hash", &self.anchor_prev_hash)
        .finish()
    }
  }
  impl Serialize for IntegrityLedger {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      (&self.evicted_count, &self.anchor_prev_hash, &self.entries).serialize(s)
    }
  }
  impl<'de> Deserialize<'de> for IntegrityLedger {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      let limits = LedgerLimits::default();
      let _guard = LedgerDecodeGuard::enter(limits);
      let LedgerWire(evicted, anchor, entries) = LedgerWire::deserialize(d)?;
      Ok(Self::from_wire(evicted, anchor, entries, limits))
    }
  }

  impl IntegrityLedger {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn with_max_entries(max_entries: usize) -> Self {
      Self::with_limits(LedgerLimits { max_entries: max_entries.clamp(1, DEFAULT_LEDGER_MAX_ENTRIES), ..LedgerLimits::default() })
    }
    pub fn with_limits(limits: LedgerLimits) -> Self {
      Self { entries: VecDeque::new(), limits: limits.normalized(), evicted_count: 0, anchor_prev_hash: Blake3Hash::ZERO, verified: AtomicBool::new(true) }
    }
    fn from_wire(evicted_count: u64, anchor_prev_hash: Blake3Hash, entries: VecDeque<LedgerEntry>, limits: LedgerLimits) -> Self {
      Self { entries, limits: limits.normalized(), evicted_count, anchor_prev_hash, verified: AtomicBool::new(false) }
    }
    pub fn limits(&self) -> LedgerLimits {
      self.limits
    }
    pub fn max_entries(&self) -> usize {
      self.limits.max_entries
    }
    pub fn evicted_count(&self) -> u64 {
      self.evicted_count
    }
    pub fn anchor_prev_hash(&self) -> Blake3Hash {
      self.anchor_prev_hash
    }
    pub fn total_count(&self) -> u64 {
      self.evicted_count.saturating_add(self.entries.len() as u64)
    }
    pub fn head(&self) -> Blake3Hash {
      self.entries.back().map_or(self.anchor_prev_hash, |e| e.entry_hash)
    }
    /// Returns the ledger head hash at `entry_count`, or `None` if `entry_count` was evicted
    /// (`< evicted_count()`) or exceeds `total_count()`.
    pub fn head_at(&self, entry_count: u64) -> Option<Blake3Hash> {
      if entry_count < self.evicted_count || entry_count > self.total_count() {
        return None;
      }
      if entry_count == self.evicted_count { Some(self.anchor_prev_hash) } else { self.get(entry_count - 1).map(|e| e.entry_hash) }
    }
    pub fn get(&self, seq: u64) -> Option<&LedgerEntry> {
      seq.checked_sub(self.evicted_count).and_then(|off| usize::try_from(off).ok()).and_then(|i| self.entries.get(i))
    }
    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, LedgerEntry> {
      self.entries.iter()
    }
    pub fn as_slices(&self) -> (&[LedgerEntry], &[LedgerEntry]) {
      self.entries.as_slices()
    }
    pub fn len(&self) -> usize {
      self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
      self.entries.is_empty()
    }
    pub fn is_verified(&self) -> bool {
      self.verified.load(Ordering::Acquire)
    }

    fn check_kind(&self, kind: &str) -> Result<(), IntegrityError> {
      if kind.len() > self.limits.max_kind_bytes {
        return Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: self.limits.max_kind_bytes, actual: kind.len() });
      }
      Ok(())
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
      if self.entries.len() > self.limits.max_entries {
        return Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: self.limits.max_entries, actual: self.entries.len() });
      }
      let mut exact_len = varint_len(self.evicted_count) + 32 + varint_len(self.entries.len() as u64);
      for entry in &self.entries {
        self.check_kind(&entry.kind)?;
        exact_len = exact_len.saturating_add(varint_len(entry.seq) + 96 + varint_len(entry.kind.len() as u64) + entry.kind.len());
      }
      if exact_len > self.limits.max_bytes {
        return Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: self.limits.max_bytes, actual: exact_len });
      }
      let mut buf = vec![0u8; exact_len];
      let written = postcard::to_slice(self, &mut buf).map_err(ser_err)?.len();
      buf.truncate(written);
      Ok(buf)
    }

    pub fn append_postcard<T: Serialize>(&mut self, kind: impl Into<String>, payload: &T) -> Result<&LedgerEntry, IntegrityError> {
      let kind = kind.into();
      self.check_kind(&kind)?;
      let payload_hash = postcard::serialize_with_flavor(payload, HashFlavor(blake3::Hasher::new())).map_err(ser_err)?;
      self.try_push_entry(kind, payload_hash)
    }

    pub fn from_postcard_verified(bytes: &[u8]) -> Result<Self, IntegrityError> {
      Self::from_postcard_verified_with_limits(bytes, LedgerLimits::default())
    }

    pub fn from_postcard_verified_with_limits(bytes: &[u8], limits: LedgerLimits) -> Result<Self, IntegrityError> {
      let limits = limits.normalized();
      let guard = LedgerDecodeGuard::enter(limits);
      let LedgerWire(evicted, anchor, entries) = decode_postcard_with_limits::<LedgerWire>(bytes, limits.max_bytes, DEFAULT_MAX_POSTCARD_DEPTH)
        .map_err(|e| guard.err.take_err().unwrap_or_else(|| map_decode_err(e, "ledger bytes", "ledger")))?;
      let ledger = Self::from_wire(evicted, anchor, entries, limits);
      ledger.verify()?;
      Ok(ledger)
    }

    pub fn try_append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> Result<&LedgerEntry, IntegrityError> {
      let kind = kind.into();
      self.check_kind(&kind)?;
      self.try_push_entry(kind, payload_hash)
    }

    pub fn append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> &LedgerEntry {
      let mut kind = kind.into();
      if kind.len() > self.limits.max_kind_bytes {
        kind.truncate(kind.floor_char_boundary(self.limits.max_kind_bytes));
      }
      match self.try_push_entry(kind, payload_hash) {
        Ok(entry) => entry,
        Err(err) => panic!("integrity ledger sequence overflow: {err}"),
      }
    }

    fn try_push_entry(&mut self, kind: String, payload_hash: Blake3Hash) -> Result<&LedgerEntry, IntegrityError> {
      let seq = self.evicted_count.checked_add(self.entries.len() as u64).filter(|&n| n < u64::MAX).ok_or(IntegrityError::SequenceMismatch {
        index: self.entries.len(),
        expected: u64::MAX,
        actual: self.total_count(),
      })?;
      let prev_hash = self.head();
      let entry_hash = LedgerEntry::compute_entry_hash(seq, &prev_hash, &payload_hash, &kind);
      if self.entries.len() >= self.limits.max_entries
        && let Some(evicted) = self.entries.pop_front()
      {
        self.evicted_count += 1;
        self.anchor_prev_hash = evicted.entry_hash;
      }
      let idx = self.entries.len();
      self.entries.push_back(LedgerEntry { seq, prev_hash, payload_hash, kind, entry_hash });
      Ok(&self.entries[idx])
    }

    pub fn verify(&self) -> Result<(), IntegrityError> {
      if self.evicted_count == 0 && self.anchor_prev_hash != Blake3Hash::ZERO {
        return Err(IntegrityError::BrokenLink { index: 0, expected: Blake3Hash::ZERO, actual: self.anchor_prev_hash });
      }
      if self.evicted_count > 0 && self.entries.is_empty() {
        return Err(IntegrityError::SequenceMismatch { index: 0, expected: self.evicted_count, actual: 0 });
      }
      let mut prev = self.anchor_prev_hash;
      for (index, e) in self.entries.iter().enumerate() {
        let expected_seq = self.evicted_count.checked_add(index as u64).ok_or(IntegrityError::SequenceMismatch { index, expected: u64::MAX, actual: e.seq })?;
        if e.seq != expected_seq {
          return Err(IntegrityError::SequenceMismatch { index, expected: expected_seq, actual: e.seq });
        }
        if e.prev_hash != prev {
          return Err(IntegrityError::BrokenLink { index, expected: prev, actual: e.prev_hash });
        }
        let expected = LedgerEntry::compute_entry_hash(e.seq, &e.prev_hash, &e.payload_hash, &e.kind);
        if e.entry_hash != expected {
          return Err(IntegrityError::EntryHashMismatch { index, expected, actual: e.entry_hash });
        }
        prev = e.entry_hash;
      }
      if self.evicted_count.checked_add(self.entries.len() as u64).is_none() {
        return Err(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: u64::MAX, actual: self.total_count() });
      }
      self.verified.store(true, Ordering::Release);
      Ok(())
    }

    fn ensure_verified(&self) -> Result<(), IntegrityError> {
      if self.verified.load(Ordering::Acquire) { Ok(()) } else { self.verify() }
    }

    /// Verifies that this ledger is a valid append-only extension of the pinned prefix
    /// `(entry_count, head_hash)`, rejecting rollback, truncation/eviction past `entry_count`,
    /// or diverging prefix hashes (forks).
    pub fn verify_prefix(&self, entry_count: u64, head_hash: &Blake3Hash) -> Result<(), IntegrityError> {
      self.ensure_verified()?;
      let total = self.total_count();
      if total < entry_count {
        return Err(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: entry_count, actual: total });
      }
      if entry_count < self.evicted_count {
        return Err(IntegrityError::SequenceMismatch { index: 0, expected: entry_count, actual: self.evicted_count });
      }
      let actual = self.head_at(entry_count).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: entry_count, actual: self.evicted_count })?;
      if actual != *head_hash {
        return Err(IntegrityError::DigestMismatch { label: "ledger checkpoint continuity".into(), expected: *head_hash, actual });
      }
      Ok(())
    }
  }

  #[cfg(feature = "pqc")]
  mod checkpoint {
    use std::fmt;
    use std::path::{Path, PathBuf};

    use serde::de::{self, Visitor};
    use serde::{Deserialize, Serialize};

    use super::IntegrityLedger;
    use crate::codec::encode_postcard;
    use crate::pqc::{MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, SignedEnvelope, TrustStore, current_unix_secs};
    use crate::{Blake3Hash, Blake3Hasher, IntegrityError, blake3_hash, check_version, record_decode_err, ser_err};

    pub const LEDGER_CHECKPOINT_VERSION: u16 = 1;
    pub const DEFAULT_LEDGER_ORIGIN: &str = "cordis:integrity:ledger";
    pub const MAX_LEDGER_ORIGIN_BYTES: usize = 256;
    const LEDGER_CHECKPOINT_CONTEXT: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";
    const LEDGER_CHECKPOINT_DOMAIN: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";
    const LEDGER_CHECKPOINT_LABEL: &str = "ledger checkpoint";

    fn validate_origin(origin: &str) -> Result<(), IntegrityError> {
      if origin.is_empty() {
        return Err(IntegrityError::Serialization("ledger checkpoint origin cannot be empty".into()));
      }
      if origin.len() > MAX_LEDGER_ORIGIN_BYTES {
        return Err(IntegrityError::LimitExceeded { kind: "ledger checkpoint origin bytes", limit: MAX_LEDGER_ORIGIN_BYTES, actual: origin.len() });
      }
      Ok(())
    }

    fn de_bounded_origin<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
      struct OriginVisitor;
      impl Visitor<'_> for OriginVisitor {
        type Value = String;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
          write!(f, "non-empty ledger checkpoint origin (max {MAX_LEDGER_ORIGIN_BYTES} bytes)")
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
          validate_origin(v).map_err(record_decode_err)?;
          Ok(v.to_owned())
        }
      }
      d.deserialize_str(OriginVisitor)
    }

    #[derive(Serialize)]
    struct CheckpointBodyWire<'a> {
      origin: &'a str,
      entry_count: u64,
      head_hash: &'a Blake3Hash,
    }

    #[derive(Deserialize)]
    struct CheckpointBody {
      #[serde(deserialize_with = "de_bounded_origin")]
      origin: String,
      entry_count: u64,
      head_hash: Blake3Hash,
    }

    #[derive(Serialize)]
    #[serde(rename = "SignedEnvelope")]
    struct CheckpointWire<'a> {
      version: u16,
      key_id: &'a Blake3Hash,
      body: CheckpointBodyWire<'a>,
      signature: &'a MlDsa65Signature,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LedgerCheckpoint {
      pub version: u16,
      pub origin: String,
      pub entry_count: u64,
      pub head_hash: Blake3Hash,
      pub key_id: Blake3Hash,
      pub signature: MlDsa65Signature,
    }

    impl Serialize for LedgerCheckpoint {
      fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.as_wire().serialize(s)
      }
    }
    impl<'de> Deserialize<'de> for LedgerCheckpoint {
      fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        SignedEnvelope::<CheckpointBody>::deserialize(d).map(Self::from_envelope)
      }
    }
    impl LedgerCheckpoint {
      pub fn signing_payload(v: u16, n: u64, head: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
        Self::signing_payload_for_origin(v, DEFAULT_LEDGER_ORIGIN, n, head, key_id)
      }
      pub fn signing_payload_for_origin(v: u16, origin: &str, n: u64, head: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
        const D: usize = LEDGER_CHECKPOINT_DOMAIN.len();
        const HDR: usize = D + 82;
        let ob = origin.as_bytes();
        if ob.len() <= MAX_LEDGER_ORIGIN_BYTES {
          let mut buf = [0u8; HDR + MAX_LEDGER_ORIGIN_BYTES];
          buf[..D].copy_from_slice(LEDGER_CHECKPOINT_DOMAIN);
          buf[D..D + 2].copy_from_slice(&v.to_le_bytes());
          buf[D + 2..D + 10].copy_from_slice(&n.to_le_bytes());
          buf[D + 10..D + 42].copy_from_slice(head.as_bytes());
          buf[D + 42..D + 74].copy_from_slice(key_id.as_bytes());
          buf[D + 74..HDR].copy_from_slice(&(ob.len() as u64).to_le_bytes());
          buf[HDR..HDR + ob.len()].copy_from_slice(ob);
          return blake3_hash(&buf[..HDR + ob.len()]);
        }
        let mut h = Blake3Hasher::new();
        h.update(LEDGER_CHECKPOINT_DOMAIN).update(&v.to_le_bytes()).update(&n.to_le_bytes()).update(head.as_bytes()).update(key_id.as_bytes()).update_len_prefixed(ob);
        h.finalize()
      }
      fn as_wire(&self) -> CheckpointWire<'_> {
        CheckpointWire {
          version: self.version,
          key_id: &self.key_id,
          body: CheckpointBodyWire { origin: &self.origin, entry_count: self.entry_count, head_hash: &self.head_hash },
          signature: &self.signature,
        }
      }
      fn from_envelope(env: SignedEnvelope<CheckpointBody>) -> Self {
        Self { version: env.version, origin: env.body.origin, entry_count: env.body.entry_count, head_hash: env.body.head_hash, key_id: env.key_id, signature: env.signature }
      }
      fn check_origin(&self, expected_origin: &str) -> Result<(), IntegrityError> {
        validate_origin(expected_origin)?;
        if self.origin != expected_origin {
          return Err(IntegrityError::OriginMismatch { expected: expected_origin.to_owned(), actual: self.origin.clone() });
        }
        Ok(())
      }
      pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
        validate_origin(&self.origin)?;
        encode_postcard(&self.as_wire()).map_err(ser_err)
      }
      pub fn sidecar_path_for(p: &Path) -> PathBuf {
        crate::sidecar_path_for(p, "sig")
      }
      pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
        SignedEnvelope::<CheckpointBody>::from_postcard(bytes, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL).map(Self::from_envelope)
      }
      fn verify_with_resolved(&self, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
        validate_origin(&self.origin)?;
        pk.verify_strict(Self::signing_payload_for_origin(self.version, &self.origin, self.entry_count, &self.head_hash, &self.key_id).as_bytes(), &self.signature, LEDGER_CHECKPOINT_CONTEXT)
      }
      pub fn verify_signature(&self, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
        check_version(self.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
        if self.key_id != pk.key_id() {
          return Err(IntegrityError::VerificationFailed);
        }
        self.verify_with_resolved(pk)
      }
      /// Verifies the checkpoint signature and enforces that `self.origin == expected_origin`.
      pub fn verify_signature_for_origin(&self, expected_origin: &str, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
        self.check_origin(expected_origin)?;
        self.verify_signature(pk)
      }
      /// Verifies the checkpoint signature against `store` at current UNIX time.
      ///
      /// Fails closed with [`IntegrityError::ClockUnavailable`] on `wasm32` or if the system clock
      /// precedes `UNIX_EPOCH`; callers in those environments must use
      /// [`Self::verify_signature_with_trust_store_at`].
      pub fn verify_signature_with_trust_store(&self, store: &TrustStore) -> Result<(), IntegrityError> {
        self.verify_signature_with_trust_store_at(store, current_unix_secs("verify_signature_with_trust_store_at")?)
      }
      /// Verifies the checkpoint signature against `store`, enforcing key validity windows at `now_unix_secs`.
      pub fn verify_signature_with_trust_store_at(&self, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
        check_version(self.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
        self.verify_with_resolved(store.resolve_key_at(&self.key_id, now_unix_secs)?)
      }
      /// Verifies the checkpoint signature and expected origin against `store` at current UNIX time.
      pub fn verify_signature_for_origin_with_trust_store(&self, expected_origin: &str, store: &TrustStore) -> Result<(), IntegrityError> {
        self.verify_signature_for_origin_with_trust_store_at(expected_origin, store, current_unix_secs("verify_signature_for_origin_with_trust_store_at")?)
      }
      /// Verifies the checkpoint signature and expected origin against `store` at `now_unix_secs`.
      pub fn verify_signature_for_origin_with_trust_store_at(&self, expected_origin: &str, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
        self.check_origin(expected_origin)?;
        self.verify_signature_with_trust_store_at(store, now_unix_secs)
      }
    }

    impl IntegrityLedger {
      #[cfg(not(target_arch = "wasm32"))]
      pub fn sign_checkpoint(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
        self.build_cp(sk, DEFAULT_LEDGER_ORIGIN, false)
      }
      pub fn sign_checkpoint_deterministic(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
        self.build_cp(sk, DEFAULT_LEDGER_ORIGIN, true)
      }
      #[cfg(not(target_arch = "wasm32"))]
      pub fn sign_checkpoint_for_origin(&self, sk: &MlDsa65SecretKey, origin: &str) -> Result<LedgerCheckpoint, IntegrityError> {
        self.build_cp(sk, origin, false)
      }
      pub fn sign_checkpoint_for_origin_deterministic(&self, sk: &MlDsa65SecretKey, origin: &str) -> Result<LedgerCheckpoint, IntegrityError> {
        self.build_cp(sk, origin, true)
      }
      /// Verifies `checkpoint` against this ledger and `store` at current UNIX time.
      ///
      /// Fails closed with [`IntegrityError::ClockUnavailable`] on `wasm32` or if the system clock
      /// precedes `UNIX_EPOCH`; callers in those environments must use
      /// [`Self::verify_checkpoint_with_trust_store_at`].
      pub fn verify_checkpoint_with_trust_store(&self, checkpoint: &LedgerCheckpoint, store: &TrustStore) -> Result<(), IntegrityError> {
        self.verify_checkpoint_for_origin_with_trust_store_at(checkpoint, DEFAULT_LEDGER_ORIGIN, store, current_unix_secs("verify_checkpoint_with_trust_store_at")?)
      }
      /// Verifies `checkpoint` against this ledger and `store`, enforcing key validity windows at `now_unix_secs`.
      pub fn verify_checkpoint_with_trust_store_at(&self, checkpoint: &LedgerCheckpoint, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
        self.verify_checkpoint_for_origin_with_trust_store_at(checkpoint, DEFAULT_LEDGER_ORIGIN, store, now_unix_secs)
      }
      pub fn verify_checkpoint_for_origin_with_trust_store(&self, checkpoint: &LedgerCheckpoint, expected_origin: &str, store: &TrustStore) -> Result<(), IntegrityError> {
        self.verify_checkpoint_for_origin_with_trust_store_at(checkpoint, expected_origin, store, current_unix_secs("verify_checkpoint_for_origin_with_trust_store_at")?)
      }
      pub fn verify_checkpoint_for_origin_with_trust_store_at(&self, checkpoint: &LedgerCheckpoint, expected_origin: &str, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
        checkpoint.check_origin(expected_origin)?;
        self.verify_checkpoint_for_origin(checkpoint, expected_origin, store.resolve_key_at(&checkpoint.key_id, now_unix_secs)?)
      }
      fn build_cp(&self, sk: &MlDsa65SecretKey, origin: &str, deterministic: bool) -> Result<LedgerCheckpoint, IntegrityError> {
        validate_origin(origin)?;
        self.ensure_verified()?;
        SignedEnvelope::sign_with(
          sk,
          LEDGER_CHECKPOINT_VERSION,
          CheckpointBody { origin: origin.to_owned(), entry_count: self.total_count(), head_hash: self.head() },
          |v, k, body| LedgerCheckpoint::signing_payload_for_origin(v, &body.origin, body.entry_count, &body.head_hash, k),
          LEDGER_CHECKPOINT_CONTEXT,
          deterministic,
        )
        .map(LedgerCheckpoint::from_envelope)
      }

      pub fn verify_checkpoint(&self, cp: &LedgerCheckpoint, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
        self.verify_checkpoint_for_origin(cp, DEFAULT_LEDGER_ORIGIN, pk)
      }

      pub fn verify_checkpoint_for_origin(&self, cp: &LedgerCheckpoint, expected_origin: &str, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
        check_version(cp.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
        cp.check_origin(expected_origin)?;
        let actual_count = self.total_count();
        if cp.entry_count != actual_count {
          return Err(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: cp.entry_count, actual: actual_count });
        }
        let actual_head = self.head();
        if cp.head_hash != actual_head {
          return Err(IntegrityError::DigestMismatch { label: "ledger checkpoint head".into(), expected: cp.head_hash, actual: actual_head });
        }
        if cp.key_id != pk.key_id() {
          return Err(IntegrityError::VerificationFailed);
        }
        self.ensure_verified()?;
        cp.verify_with_resolved(pk)
      }

      /// Verifies that this ledger's current state is a valid append-only extension of an
      /// earlier pinned `checkpoint` signed by `pk`.
      pub fn verify_extends_checkpoint(&self, earlier: &LedgerCheckpoint, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
        self.verify_extends_checkpoint_for_origin(earlier, DEFAULT_LEDGER_ORIGIN, pk)
      }

      /// Verifies that this ledger's current state is a valid append-only extension of an
      /// earlier pinned `checkpoint` bound to `expected_origin` and signed by `pk`.
      pub fn verify_extends_checkpoint_for_origin(&self, earlier: &LedgerCheckpoint, expected_origin: &str, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
        check_version(earlier.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
        earlier.check_origin(expected_origin)?;
        self.verify_prefix(earlier.entry_count, &earlier.head_hash)?;
        earlier.verify_signature(pk)
      }

      /// Verifies that this ledger's current state is a valid append-only extension of `earlier`
      /// using `store` at current UNIX time, failing closed on `wasm32` or pre-epoch clocks.
      pub fn verify_extends_checkpoint_with_trust_store(&self, earlier: &LedgerCheckpoint, store: &TrustStore) -> Result<(), IntegrityError> {
        self.verify_extends_checkpoint_for_origin_with_trust_store_at(earlier, DEFAULT_LEDGER_ORIGIN, store, current_unix_secs("verify_extends_checkpoint_with_trust_store_at")?)
      }

      /// Verifies that this ledger's current state is a valid append-only extension of `earlier`
      /// using `store`, enforcing key validity windows at `now_unix_secs`.
      pub fn verify_extends_checkpoint_with_trust_store_at(&self, earlier: &LedgerCheckpoint, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
        self.verify_extends_checkpoint_for_origin_with_trust_store_at(earlier, DEFAULT_LEDGER_ORIGIN, store, now_unix_secs)
      }

      pub fn verify_extends_checkpoint_for_origin_with_trust_store(&self, earlier: &LedgerCheckpoint, expected_origin: &str, store: &TrustStore) -> Result<(), IntegrityError> {
        self.verify_extends_checkpoint_for_origin_with_trust_store_at(earlier, expected_origin, store, current_unix_secs("verify_extends_checkpoint_for_origin_with_trust_store_at")?)
      }

      pub fn verify_extends_checkpoint_for_origin_with_trust_store_at(&self, earlier: &LedgerCheckpoint, expected_origin: &str, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
        earlier.check_origin(expected_origin)?;
        self.verify_extends_checkpoint_for_origin(earlier, expected_origin, store.resolve_key_at(&earlier.key_id, now_unix_secs)?)
      }

      fn verify_continuity_with_keys(
        &self, earlier: &LedgerCheckpoint, earlier_pk: &MlDsa65PublicKey, newer: &LedgerCheckpoint, newer_pk: &MlDsa65PublicKey, expected_origin: &str,
      ) -> Result<(), IntegrityError> {
        check_version(earlier.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
        check_version(newer.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
        earlier.check_origin(expected_origin)?;
        newer.check_origin(expected_origin)?;
        if newer.entry_count < earlier.entry_count {
          return Err(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: earlier.entry_count, actual: newer.entry_count });
        }
        if newer.entry_count == earlier.entry_count && newer.head_hash != earlier.head_hash {
          return Err(IntegrityError::DigestMismatch { label: "ledger checkpoint continuity".into(), expected: earlier.head_hash, actual: newer.head_hash });
        }
        self.verify_prefix(earlier.entry_count, &earlier.head_hash)?;
        self.verify_prefix(newer.entry_count, &newer.head_hash)?;
        earlier.verify_signature(earlier_pk)?;
        newer.verify_signature(newer_pk)
      }

      /// Verifies append-only continuity from `earlier` to `newer` against this ledger,
      /// detecting rollback, truncation, and forks.
      pub fn verify_checkpoint_continuity(&self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
        self.verify_continuity_with_keys(earlier, pk, newer, pk, DEFAULT_LEDGER_ORIGIN)
      }

      /// Verifies append-only continuity from `earlier` to `newer` bound to `expected_origin`.
      pub fn verify_checkpoint_continuity_for_origin(&self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, expected_origin: &str, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
        self.verify_continuity_with_keys(earlier, pk, newer, pk, expected_origin)
      }

      /// Verifies append-only continuity from `earlier` to `newer` against this ledger and
      /// `store` at current UNIX time, failing closed on `wasm32` or pre-epoch clocks.
      pub fn verify_checkpoint_continuity_with_trust_store(&self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, store: &TrustStore) -> Result<(), IntegrityError> {
        self.verify_checkpoint_continuity_for_origin_with_trust_store_at(earlier, newer, DEFAULT_LEDGER_ORIGIN, store, current_unix_secs("verify_checkpoint_continuity_with_trust_store_at")?)
      }

      /// Verifies append-only continuity from `earlier` to `newer` against this ledger and
      /// `store`, enforcing key validity windows at `now_unix_secs`.
      pub fn verify_checkpoint_continuity_with_trust_store_at(&self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, store: &TrustStore, now_unix_secs: u64) -> Result<(), IntegrityError> {
        self.verify_checkpoint_continuity_for_origin_with_trust_store_at(earlier, newer, DEFAULT_LEDGER_ORIGIN, store, now_unix_secs)
      }

      pub fn verify_checkpoint_continuity_for_origin_with_trust_store(
        &self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, expected_origin: &str, store: &TrustStore,
      ) -> Result<(), IntegrityError> {
        self.verify_checkpoint_continuity_for_origin_with_trust_store_at(earlier, newer, expected_origin, store, current_unix_secs("verify_checkpoint_continuity_for_origin_with_trust_store_at")?)
      }

      pub fn verify_checkpoint_continuity_for_origin_with_trust_store_at(
        &self, earlier: &LedgerCheckpoint, newer: &LedgerCheckpoint, expected_origin: &str, store: &TrustStore, now_unix_secs: u64,
      ) -> Result<(), IntegrityError> {
        earlier.check_origin(expected_origin)?;
        newer.check_origin(expected_origin)?;
        self.verify_continuity_with_keys(earlier, store.resolve_key_at(&earlier.key_id, now_unix_secs)?, newer, store.resolve_key_at(&newer.key_id, now_unix_secs)?, expected_origin)
      }
    }
  }
}

/// Post-quantum signing (FIPS 204 ML-DSA-65) and revocation-aware [`TrustStore`].
#[cfg(feature = "pqc")]
pub mod pqc {
  use std::cell::Cell;
  use std::collections::{HashMap, HashSet, hash_map::Entry};
  use std::fmt;
  use std::sync::Arc;

  use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard, decode_postcard_with_limits, encode_postcard};
  use crate::{Blake3Hash, Blake3Hasher, DecodeErrGuard, IntegrityError, MAX_ML_DSA_65_CONTEXT_LEN, blake3_hash, check_version, de_bounded_seq, map_decode_err, ser_err, to_arr, version_err};
  use fips204::ml_dsa_65;
  use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
  use serde::de::{self, DeserializeOwned, SeqAccess, Visitor};
  use serde::{Deserialize, Serialize};
  pub use zeroize::Zeroizing;
  use zeroize::{Zeroize, ZeroizeOnDrop};

  pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
  pub const ML_DSA_65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;
  pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
  pub const ML_DSA_65_SEED_LEN: usize = 32;
  pub const ML_DSA_65_MAX_CONTEXT_LEN: usize = MAX_ML_DSA_65_CONTEXT_LEN;
  pub const TRUST_STORE_UPDATE_VERSION: u16 = 1;
  const TRUST_STORE_UPDATE_CONTEXT: &[u8] = b"cordis:integrity:trust-store-update:v1";
  const TRUST_STORE_UPDATE_DOMAIN: &[u8] = b"cordis:integrity:trust-store-update:v1\0";
  const TRUST_STORE_UPDATE_LABEL: &str = "trust store update";

  pub(super) fn current_unix_secs(at_method: &'static str) -> Result<u64, IntegrityError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let _ = at_method;
      std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| IntegrityError::ClockUnavailable(format!("system clock precedes UNIX epoch; cannot enforce key validity windows: {e}")))
    }
    #[cfg(target_arch = "wasm32")]
    {
      Err(IntegrityError::ClockUnavailable(format!("system clock is unavailable on wasm32; pass an explicit timestamp via {at_method}")))
    }
  }

  fn check_pqc_ctx(c: &[u8]) -> Result<(), IntegrityError> {
    (c.len() <= ML_DSA_65_MAX_CONTEXT_LEN).then_some(()).ok_or(IntegrityError::ContextTooLong { actual: c.len() })
  }

  fn de_fixed_bytes<'de, const N: usize, T, D: serde::Deserializer<'de>>(d: D, label: &'static str, parse: fn(&[u8]) -> Result<T, IntegrityError>) -> Result<T, D::Error> {
    struct FixedVisitor<const N: usize, T>(&'static str, fn(&[u8]) -> Result<T, IntegrityError>);
    impl<'de, const N: usize, T> Visitor<'de> for FixedVisitor<N, T> {
      type Value = T;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({N} bytes)", self.0)
      }
      fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<T, E> {
        if v.len() != N {
          return Err(E::invalid_length(v.len(), &self));
        }
        (self.1)(v).map_err(E::custom)
      }

      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<T, A::Error> {
        if let Some(hint) = seq.size_hint()
          && hint > N
        {
          return Err(de::Error::invalid_length(hint, &self));
        }
        let mut buf = [0u8; N];
        for (i, slot) in buf.iter_mut().enumerate() {
          *slot = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(i, &self))?;
        }
        if seq.next_element::<u8>()?.is_some() {
          return Err(de::Error::invalid_length(N + 1, &self));
        }
        (self.1)(&buf).map_err(de::Error::custom)
      }
    }
    d.deserialize_bytes(FixedVisitor::<N, T>(label, parse))
  }

  macro_rules! impl_pqc_serde {
    ($ty:ty, $len:expr, $label:literal, $slice:ident) => {
      impl Serialize for $ty {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
          s.serialize_bytes(self.$slice())
        }
      }
      impl<'de> Deserialize<'de> for $ty {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
          de_fixed_bytes::<$len, Self, D>(d, $label, Self::try_from_slice)
        }
      }
    };
  }

  #[derive(Clone, PartialEq, Eq)]
  pub struct MlDsa65Signature {
    bytes: Box<[u8; ML_DSA_65_SIGNATURE_LEN]>,
  }

  impl MlDsa65Signature {
    pub fn from_bytes(b: [u8; ML_DSA_65_SIGNATURE_LEN]) -> Self {
      Self { bytes: Box::new(b) }
    }
    pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
      to_arr(s, "ML-DSA-65 signature").map(Self::from_bytes)
    }
    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_SIGNATURE_LEN] {
      &self.bytes
    }
    pub fn as_slice(&self) -> &[u8] {
      self.bytes.as_slice()
    }
  }
  impl fmt::Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("MlDsa65Signature").field("len", &ML_DSA_65_SIGNATURE_LEN).field("digest", &blake3_hash(self.as_slice())).finish()
    }
  }

  impl_pqc_serde!(MlDsa65Signature, ML_DSA_65_SIGNATURE_LEN, "ML-DSA-65 signature", as_slice);

  struct MlDsa65PublicKeyInner {
    key: ml_dsa_65::PublicKey,
    bytes: [u8; ML_DSA_65_PUBLIC_KEY_LEN],
    key_id: Blake3Hash,
  }

  #[derive(Clone)]
  pub struct MlDsa65PublicKey {
    inner: Arc<MlDsa65PublicKeyInner>,
  }

  impl MlDsa65PublicKey {
    fn from_parts(key: ml_dsa_65::PublicKey, bytes: [u8; ML_DSA_65_PUBLIC_KEY_LEN]) -> Self {
      Self { inner: Arc::new(MlDsa65PublicKeyInner { key_id: blake3_hash(&bytes), key, bytes }) }
    }
    fn from_parsed(key: ml_dsa_65::PublicKey) -> Self {
      let bytes = key.clone().into_bytes();
      Self::from_parts(key, bytes)
    }
    pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
      let bytes = to_arr::<ML_DSA_65_PUBLIC_KEY_LEN>(s, "ML-DSA-65 public key")?;
      Ok(Self::from_parts(ml_dsa_65::PublicKey::try_from_bytes(bytes).map_err(|e| IntegrityError::InvalidKey(e.to_string()))?, bytes))
    }
    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_PUBLIC_KEY_LEN] {
      &self.inner.bytes
    }
    pub fn to_bytes(&self) -> [u8; ML_DSA_65_PUBLIC_KEY_LEN] {
      self.inner.bytes
    }
    pub fn key_id(&self) -> Blake3Hash {
      self.inner.key_id
    }
    #[must_use]
    pub fn verify(&self, msg: &[u8], sig: &MlDsa65Signature, ctx: &[u8]) -> bool {
      ctx.len() <= ML_DSA_65_MAX_CONTEXT_LEN && self.inner.key.verify(msg, sig.as_bytes(), ctx)
    }
    pub fn verify_strict(&self, msg: &[u8], sig: &MlDsa65Signature, ctx: &[u8]) -> Result<(), IntegrityError> {
      check_pqc_ctx(ctx)?;
      self.verify(msg, sig, ctx).then_some(()).ok_or(IntegrityError::VerificationFailed)
    }
  }
  impl PartialEq for MlDsa65PublicKey {
    fn eq(&self, o: &Self) -> bool {
      Arc::ptr_eq(&self.inner, &o.inner) || (self.inner.key_id == o.inner.key_id && self.inner.bytes == o.inner.bytes)
    }
  }
  impl Eq for MlDsa65PublicKey {}
  impl fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("MlDsa65PublicKey").field("key_id", &self.key_id()).finish()
    }
  }

  impl_pqc_serde!(MlDsa65PublicKey, ML_DSA_65_PUBLIC_KEY_LEN, "ML-DSA-65 public key", as_bytes);

  #[derive(Clone)]
  pub struct MlDsa65SecretKey {
    inner: Option<Box<ml_dsa_65::PrivateKey>>,
    public: MlDsa65PublicKey,
  }

  impl Zeroize for MlDsa65SecretKey {
    fn zeroize(&mut self) {
      if let Some(mut sk) = self.inner.take() {
        (*sk).zeroize();
      }
      core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
  }
  impl ZeroizeOnDrop for MlDsa65SecretKey {}
  impl Drop for MlDsa65SecretKey {
    fn drop(&mut self) {
      self.zeroize();
    }
  }
  impl fmt::Debug for MlDsa65SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("MlDsa65SecretKey").field("bytes", &"[REDACTED]").finish()
    }
  }
  impl MlDsa65SecretKey {
    fn inner(&self) -> Result<&ml_dsa_65::PrivateKey, IntegrityError> {
      self.inner.as_deref().ok_or_else(|| IntegrityError::InvalidKey("ML-DSA-65 secret key has been zeroized".into()))
    }
    pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
      if s.len() != ML_DSA_65_SECRET_KEY_LEN {
        return Err(IntegrityError::InvalidLength { kind: "ML-DSA-65 secret key", expected: ML_DSA_65_SECRET_KEY_LEN, actual: s.len() });
      }
      let mut raw = Zeroizing::new([0u8; ML_DSA_65_SECRET_KEY_LEN]);
      raw.copy_from_slice(s);
      let res = ml_dsa_65::PrivateKey::try_from_bytes(*raw);
      raw.zeroize();
      let inner = res.map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
      let public = MlDsa65PublicKey::from_parsed(inner.get_public_key());
      Ok(Self { inner: Some(Box::new(inner)), public })
    }
    pub fn try_to_bytes(&self) -> Result<Zeroizing<[u8; ML_DSA_65_SECRET_KEY_LEN]>, IntegrityError> {
      const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
      assert_zeroize_on_drop::<ml_dsa_65::PrivateKey>();

      let mut raw = self.inner()?.clone().into_bytes();
      let mut out = Zeroizing::new([0u8; ML_DSA_65_SECRET_KEY_LEN]);
      out.copy_from_slice(&raw);
      raw.zeroize();
      core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
      Ok(out)
    }
    pub fn key_id(&self) -> Blake3Hash {
      self.public.key_id()
    }
    pub fn public_key_ref(&self) -> &MlDsa65PublicKey {
      &self.public
    }
    pub fn public_key(&self) -> MlDsa65PublicKey {
      self.public.clone()
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
      check_pqc_ctx(ctx)?;
      self.inner()?.try_sign(msg, ctx).map(MlDsa65Signature::from_bytes).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
    }
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
      check_pqc_ctx(ctx)?;
      self.inner()?.try_sign_with_seed(&[0u8; ML_DSA_65_SEED_LEN], msg, ctx).map(MlDsa65Signature::from_bytes).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
    }
  }

  #[derive(Clone, Debug)]
  pub struct MlDsa65Keypair {
    public: MlDsa65PublicKey,
    secret: MlDsa65SecretKey,
  }

  impl MlDsa65Keypair {
    fn from_raw(pk: ml_dsa_65::PublicKey, sk: ml_dsa_65::PrivateKey) -> Self {
      let public = MlDsa65PublicKey::from_parsed(pk);
      Self { secret: MlDsa65SecretKey { inner: Some(Box::new(sk)), public: public.clone() }, public }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Result<Self, IntegrityError> {
      ml_dsa_65::KG::try_keygen().map(|(pk, sk)| Self::from_raw(pk, sk)).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
    }
    pub fn from_seed(seed: &[u8; ML_DSA_65_SEED_LEN]) -> Self {
      let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
      Self::from_raw(pk, sk)
    }
    pub fn public_key(&self) -> &MlDsa65PublicKey {
      &self.public
    }
    pub fn secret_key(&self) -> &MlDsa65SecretKey {
      &self.secret
    }
  }

  fn validate_window(id: &Blake3Hash, not_before: Option<u64>, expires_at: Option<u64>) -> Result<(), IntegrityError> {
    if let (Some(nb), Some(exp)) = (not_before, expires_at)
      && nb > exp
    {
      return Err(IntegrityError::InvalidKey(format!("inverted validity window for ML-DSA-65 key {id}: not_before {nb} > expires_at {exp}")));
    }
    Ok(())
  }

  fn intersect_windows(id: &Blake3Hash, a: (Option<u64>, Option<u64>), b: (Option<u64>, Option<u64>)) -> Result<(Option<u64>, Option<u64>), IntegrityError> {
    let not_before = match (a.0, b.0) {
      (Some(x), Some(y)) => Some(x.max(y)),
      (x, y) => x.or(y),
    };
    let expires_at = match (a.1, b.1) {
      (Some(x), Some(y)) => Some(x.min(y)),
      (x, y) => x.or(y),
    };
    validate_window(id, not_before, expires_at)?;
    Ok((not_before, expires_at))
  }

  fn upsert_entry(keys: &mut HashMap<Blake3Hash, TrustStoreEntry>, id: Blake3Hash, entry: TrustStoreEntry) -> Result<(), IntegrityError> {
    match keys.entry(id) {
      Entry::Occupied(mut occ) => {
        let existing = occ.get_mut();
        (existing.not_before, existing.expires_at) = intersect_windows(&id, (existing.not_before, existing.expires_at), (entry.not_before, entry.expires_at))?;
      }
      Entry::Vacant(vac) => {
        vac.insert(entry);
      }
    }
    Ok(())
  }

  #[cfg(not(target_arch = "wasm32"))]
  fn has_ext_ci(name: &str, exts: &[&str]) -> bool {
    exts.iter().any(|ext| name.len() >= ext.len() && name.as_bytes()[name.len() - ext.len()..].eq_ignore_ascii_case(ext.as_bytes()))
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  struct TrustStoreEntry {
    key: MlDsa65PublicKey,
    not_before: Option<u64>,
    expires_at: Option<u64>,
  }

  /// O(1) ML-DSA-65 trust store with permanent revocation tracking, optional key validity windows,
  /// and canonical sorted serde.
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct TrustStore {
    keys: HashMap<Blake3Hash, TrustStoreEntry>,
    revoked: HashSet<Blake3Hash>,
    version: u64,
  }

  /// Postcard-native payload for a signed monotonic [`TrustStore`] update.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct TrustStoreUpdate {
    pub version: u64,
    pub expires_at: u64,
    pub store: TrustStore,
  }

  /// ML-DSA-65 signed monotonic [`TrustStore`] update defending against rollback and freeze attacks.
  pub type SignedTrustStoreUpdate = SignedEnvelope<TrustStoreUpdate>;

  impl TrustStoreUpdate {
    pub fn signing_payload(envelope_version: u16, key_id: &Blake3Hash, body: &Self) -> Blake3Hash {
      const D: usize = TRUST_STORE_UPDATE_DOMAIN.len();
      let store_digest = body.store.digest(TRUST_STORE_UPDATE_DOMAIN);
      let mut buf = [0u8; D + 82];
      buf[..D].copy_from_slice(TRUST_STORE_UPDATE_DOMAIN);
      buf[D..D + 2].copy_from_slice(&envelope_version.to_le_bytes());
      buf[D + 2..D + 34].copy_from_slice(key_id.as_bytes());
      buf[D + 34..D + 42].copy_from_slice(&body.version.to_le_bytes());
      buf[D + 42..D + 50].copy_from_slice(&body.expires_at.to_le_bytes());
      buf[D + 50..D + 82].copy_from_slice(store_digest.as_bytes());
      blake3_hash(&buf)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(sk: &MlDsa65SecretKey, version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
      SignedEnvelope::sign_with(sk, TRUST_STORE_UPDATE_VERSION, Self { version, expires_at, store }, Self::signing_payload, TRUST_STORE_UPDATE_CONTEXT, false)
    }
    pub fn sign_deterministic(sk: &MlDsa65SecretKey, version: u64, expires_at: u64, store: TrustStore) -> Result<SignedTrustStoreUpdate, IntegrityError> {
      SignedEnvelope::sign_with(sk, TRUST_STORE_UPDATE_VERSION, Self { version, expires_at, store }, Self::signing_payload, TRUST_STORE_UPDATE_CONTEXT, true)
    }
    pub fn from_postcard(bytes: &[u8]) -> Result<SignedTrustStoreUpdate, IntegrityError> {
      SignedEnvelope::<Self>::from_postcard(bytes, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL)
    }
    pub fn from_postcard_with_max_bytes(bytes: &[u8], max_bytes: usize) -> Result<SignedTrustStoreUpdate, IntegrityError> {
      SignedEnvelope::<Self>::from_postcard_with_max_bytes(bytes, max_bytes, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL)
    }
  }

  impl TrustStore {
    pub const DEFAULT_MAX_TRUST_STORE_FILE_BYTES: usize = DEFAULT_MAX_POSTCARD_BYTES;
    pub const DEFAULT_MAX_TRUST_STORE_DIR_FILES: usize = 256;
    pub const DEFAULT_MAX_TRUST_STORE_KEYS: usize = 1024;
    pub const DEFAULT_MAX_TRUST_STORE_REVOKED: usize = 4096;

    pub fn new() -> Self {
      Self::default()
    }
    pub fn with_key(mut self, pk: MlDsa65PublicKey) -> Self {
      let _ = self.insert(pk);
      self
    }
    pub fn remove(&mut self, id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
      self.keys.remove(id).map(|entry| entry.key)
    }
    pub fn revoke(&mut self, id: Blake3Hash) -> bool {
      self.keys.remove(&id);
      self.revoked.insert(id)
    }
    #[inline]
    pub fn get(&self, id: &Blake3Hash) -> Option<&MlDsa65PublicKey> {
      self.keys.get(id).map(|entry| &entry.key)
    }
    /// Returns the `(not_before, expires_at)` validity window in O(1) for an active trusted key,
    /// or `None` if the key is revoked or unknown.
    #[inline]
    pub fn validity_window(&self, id: &Blake3Hash) -> Option<(Option<u64>, Option<u64>)> {
      self.keys.get(id).map(|entry| (entry.not_before, entry.expires_at))
    }
    /// Resolves a trusted key by ID using O(1) revocation and membership checks only.
    ///
    /// This method does **not** evaluate key validity windows (`not_before` / `expires_at`).
    /// Use [`Self::resolve_key_at`] when time-bounded validity enforcement is required.
    #[inline]
    pub fn resolve_key(&self, id: &Blake3Hash) -> Result<&MlDsa65PublicKey, IntegrityError> {
      if let Some(entry) = self.keys.get(id) {
        Ok(&entry.key)
      } else if self.revoked.contains(id) {
        Err(IntegrityError::RevokedKey(*id))
      } else {
        Err(IntegrityError::UntrustedKey(*id))
      }
    }
    /// Resolves a trusted key by ID in O(1), enforcing revocation status and inclusive
    /// `[not_before, expires_at]` UNIX-second validity bounds at `now_unix_secs`.
    #[inline]
    pub fn resolve_key_at(&self, id: &Blake3Hash, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
      let Some(entry) = self.keys.get(id) else {
        return if self.revoked.contains(id) { Err(IntegrityError::RevokedKey(*id)) } else { Err(IntegrityError::UntrustedKey(*id)) };
      };
      if let Some(not_before) = entry.not_before
        && now_unix_secs < not_before
      {
        return Err(IntegrityError::NotYetValid { key_id: *id, not_before, now: now_unix_secs });
      }
      if let Some(expires_at) = entry.expires_at
        && now_unix_secs > expires_at
      {
        return Err(IntegrityError::Expired { key_id: *id, expires_at, now: now_unix_secs });
      }
      Ok(&entry.key)
    }
    #[inline]
    pub fn contains(&self, id: &Blake3Hash) -> bool {
      self.keys.contains_key(id)
    }
    #[inline]
    pub fn is_revoked(&self, id: &Blake3Hash) -> bool {
      self.revoked.contains(id)
    }
    #[inline]
    pub fn len(&self) -> usize {
      self.keys.len()
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
      self.keys.is_empty()
    }
    #[inline]
    pub fn revoked_len(&self) -> usize {
      self.revoked.len()
    }
    #[inline]
    pub fn version(&self) -> u64 {
      self.version
    }
    /// Verifies a signed monotonic update against this store at current UNIX time without mutating it.
    pub fn verify_signed_update(&self, update: &SignedTrustStoreUpdate) -> Result<Blake3Hash, IntegrityError> {
      self.verify_signed_update_at(update, current_unix_secs("verify_signed_update_at")?)
    }
    /// Verifies a signed monotonic update against this store at `now_unix_secs`, rejecting
    /// version rollbacks/replays, expired metadata (freeze attacks), and invalid/untrusted signers.
    pub fn verify_signed_update_at(&self, update: &SignedTrustStoreUpdate, now_unix_secs: u64) -> Result<Blake3Hash, IntegrityError> {
      check_version(update.version, TRUST_STORE_UPDATE_VERSION, TRUST_STORE_UPDATE_LABEL)?;
      if update.body.version <= self.version {
        return Err(IntegrityError::TrustStoreRollback { current_version: self.version, update_version: update.body.version });
      }
      if now_unix_secs > update.body.expires_at {
        return Err(IntegrityError::TrustStoreExpired { version: update.body.version, expires_at: update.body.expires_at, now: now_unix_secs });
      }
      update.verify_with_trust_store_at(TRUST_STORE_UPDATE_VERSION, self, now_unix_secs, TrustStoreUpdate::signing_payload, TRUST_STORE_UPDATE_CONTEXT, TRUST_STORE_UPDATE_LABEL)
    }
    /// Verifies and atomically applies a signed monotonic update at current UNIX time.
    pub fn apply_signed_update(&mut self, update: &SignedTrustStoreUpdate) -> Result<Blake3Hash, IntegrityError> {
      self.apply_signed_update_at(update, current_unix_secs("apply_signed_update_at")?)
    }
    /// Verifies and atomically applies a signed monotonic update at `now_unix_secs`, preserving
    /// permanent revocations and advancing `self.version()`.
    pub fn apply_signed_update_at(&mut self, update: &SignedTrustStoreUpdate, now_unix_secs: u64) -> Result<Blake3Hash, IntegrityError> {
      let signer = self.verify_signed_update_at(update, now_unix_secs)?;
      let new_revoked = update.body.store.revoked.iter().filter(|id| !self.revoked.contains(*id)).count();
      let total_revoked = self.revoked.len().saturating_add(new_revoked);
      if total_revoked > Self::DEFAULT_MAX_TRUST_STORE_REVOKED {
        return Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: Self::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: total_revoked });
      }
      let mut merged_revoked = self.revoked.clone();
      merged_revoked.extend(update.body.store.revoked.iter().copied());
      let mut next_keys = HashMap::with_capacity(update.body.store.keys.len());
      for (id, entry) in &update.body.store.keys {
        if !merged_revoked.contains(id) {
          next_keys.insert(*id, entry.clone());
        }
      }
      if next_keys.len() > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
        return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: next_keys.len() });
      }
      self.keys = next_keys;
      self.revoked = merged_revoked;
      self.version = update.body.version;
      Ok(signer)
    }
    /// Iterates over all active (non-revoked) `(key_id, public_key)` pairs in arbitrary order.
    pub fn keys(&self) -> impl Iterator<Item = (&Blake3Hash, &MlDsa65PublicKey)> {
      self.keys.iter().map(|(id, entry)| (id, &entry.key))
    }
    /// Iterates over all active (non-revoked) `(key_id, public_key, (not_before, expires_at))`
    /// entries in arbitrary order.
    pub fn entries(&self) -> impl Iterator<Item = (&Blake3Hash, &MlDsa65PublicKey, (Option<u64>, Option<u64>))> {
      self.keys.iter().map(|(id, entry)| (id, &entry.key, (entry.not_before, entry.expires_at)))
    }
    /// Iterates over all revoked key IDs in arbitrary order.
    pub fn revoked(&self) -> impl Iterator<Item = &Blake3Hash> {
      self.revoked.iter()
    }

    pub fn insert(&mut self, pk: MlDsa65PublicKey) -> Result<Blake3Hash, IntegrityError> {
      self.insert_with_window(pk, None, None)
    }

    pub fn insert_with_window(&mut self, pk: MlDsa65PublicKey, not_before: Option<u64>, expires_at: Option<u64>) -> Result<Blake3Hash, IntegrityError> {
      let id = pk.key_id();
      if self.revoked.contains(&id) {
        return Err(IntegrityError::InvalidKey(format!("cannot insert revoked ML-DSA-65 key {id}")));
      }
      validate_window(&id, not_before, expires_at)?;
      let cur_len = self.keys.len();
      match self.keys.entry(id) {
        Entry::Occupied(mut occ) => {
          let existing = occ.get_mut();
          (existing.not_before, existing.expires_at) = intersect_windows(&id, (existing.not_before, existing.expires_at), (not_before, expires_at))?;
        }
        Entry::Vacant(vac) => {
          if cur_len >= Self::DEFAULT_MAX_TRUST_STORE_KEYS {
            return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: cur_len.saturating_add(1) });
          }
          vac.insert(TrustStoreEntry { key: pk, not_before, expires_at });
        }
      }
      Ok(id)
    }

    pub fn try_extend_from(&mut self, other: Self) -> Result<(), IntegrityError> {
      let new_revoked = other.revoked.iter().filter(|id| !self.revoked.contains(*id)).count();
      let total_revoked = self.revoked.len().saturating_add(new_revoked);
      if total_revoked > Self::DEFAULT_MAX_TRUST_STORE_REVOKED {
        return Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: Self::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: total_revoked });
      }
      let removed_keys = if other.revoked.is_empty() {
        0
      } else if other.revoked.len() < self.keys.len() {
        other.revoked.iter().filter(|id| self.keys.contains_key(*id)).count()
      } else {
        self.keys.keys().filter(|id| other.revoked.contains(*id)).count()
      };
      let remaining_keys = self.keys.len() - removed_keys;
      let mut new_keys = 0usize;
      for (id, entry) in &other.keys {
        if self.revoked.contains(id) {
          continue;
        }
        if let Some(existing) = self.keys.get(id) {
          intersect_windows(id, (existing.not_before, existing.expires_at), (entry.not_before, entry.expires_at))?;
        } else {
          new_keys += 1;
        }
      }
      let total_keys = remaining_keys.saturating_add(new_keys);
      if total_keys > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
        return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: total_keys });
      }
      for id in other.revoked {
        self.keys.remove(&id);
        self.revoked.insert(id);
      }
      for (id, entry) in other.keys {
        if !self.revoked.contains(&id) {
          upsert_entry(&mut self.keys, id, entry)?;
        }
      }
      self.version = self.version.max(other.version);
      Ok(())
    }

    pub fn extend_from(&mut self, other: Self) {
      for id in other.revoked {
        self.revoke(id);
      }
      for (id, entry) in other.keys {
        if !self.revoked.contains(&id) && matches!(self.insert_with_window(entry.key, entry.not_before, entry.expires_at), Err(IntegrityError::InvalidKey(_))) {
          self.revoke(id);
        }
      }
      self.version = self.version.max(other.version);
    }

    fn from_wire(wire_keys: Vec<MlDsa65PublicKey>, wire_revoked: Vec<Blake3Hash>, wire_windows: Option<Vec<(Option<u64>, Option<u64>)>>) -> Result<Self, IntegrityError> {
      let windows = match wire_windows {
        Some(w) if w.len() == wire_keys.len() => Some(w),
        Some(w) => {
          return Err(IntegrityError::Serialization(format!("trust store validity windows count ({}) does not match key count ({})", w.len(), wire_keys.len())));
        }
        None => None,
      };
      let revoked: HashSet<_> = wire_revoked.into_iter().collect();
      let mut keys: HashMap<Blake3Hash, TrustStoreEntry> = HashMap::with_capacity(wire_keys.len());
      for (idx, key) in wire_keys.into_iter().enumerate() {
        let (not_before, expires_at) = windows.as_ref().map_or((None, None), |w| w[idx]);
        let id = key.key_id();
        validate_window(&id, not_before, expires_at)?;
        if !revoked.contains(&id) {
          upsert_entry(&mut keys, id, TrustStoreEntry { key, not_before, expires_at })?;
        }
      }
      Ok(Self { keys, revoked, version: 0 })
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
      if self.keys.len() > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
        return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: self.keys.len() });
      }
      if self.revoked.len() > Self::DEFAULT_MAX_TRUST_STORE_REVOKED {
        return Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: Self::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: self.revoked.len() });
      }
      let bytes = encode_postcard(self).map_err(ser_err)?;
      if bytes.len() > DEFAULT_MAX_POSTCARD_BYTES {
        return Err(IntegrityError::LimitExceeded { kind: "trust store bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: bytes.len() });
      }
      Ok(bytes)
    }

    /// Decodes a full `TrustStore` bundle (windowed 3-tuple `(keys, revoked, windows)` or legacy
    /// 2-tuple `(keys, revoked)`), a single postcard-encoded `MlDsa65PublicKey`, or raw
    /// `ML_DSA_65_PUBLIC_KEY_LEN` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
      let guard = DecodeErrGuard::enter();
      match decode_postcard_with_limits::<TrustStoreWire>(bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH) {
        Ok(TrustStoreWire(keys, revoked, windows)) => Self::from_wire(keys, revoked, Some(windows)),
        Err(decode_err) => {
          if matches!(decode_err, PostcardDecodeError::PayloadTooLarge { .. } | PostcardDecodeError::DepthExceeded { .. }) {
            return Err(map_decode_err(decode_err, "trust store bytes", "trust store"));
          }
          let seed_err = guard.take_err();
          if seed_err.is_none() && matches!(decode_err, PostcardDecodeError::Postcard(postcard::Error::DeserializeUnexpectedEnd)) {
            let legacy_guard = DecodeErrGuard::enter();
            match decode_postcard_with_limits::<TrustStoreLegacyWire>(bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH) {
              Ok(TrustStoreLegacyWire(keys, revoked)) => return Self::from_wire(keys, revoked, None),
              Err(_) => {
                if let Some(err) = legacy_guard.take_err() {
                  return Err(err);
                }
              }
            }
          }
          if let Ok(pk) = decode_postcard::<MlDsa65PublicKey>(bytes) {
            return Ok(Self::new().with_key(pk));
          }
          if let Some(seed_err) = seed_err {
            return Err(seed_err);
          }
          if let Ok(pk) = MlDsa65PublicKey::try_from_slice(bytes) {
            return Ok(Self::new().with_key(pk));
          }
          Err(IntegrityError::Serialization("failed to decode ML-DSA-65 public key or trust bundle".into()))
        }
      }
    }

    pub fn digest(&self, domain: &[u8]) -> Blake3Hash {
      let mut active: Vec<(Blake3Hash, Option<u64>, Option<u64>)> = self.keys.iter().map(|(&id, entry)| (id, entry.not_before, entry.expires_at)).collect();
      active.sort_unstable_by_key(|(id, _, _)| *id);
      let mut revoked: Vec<Blake3Hash> = self.revoked.iter().copied().collect();
      revoked.sort_unstable();
      let mut h = Blake3Hasher::new();
      h.update(domain).update(&(active.len() as u64).to_le_bytes());
      for (id, not_before, expires_at) in &active {
        h.update(id.as_bytes());
        for bound in [not_before, expires_at] {
          match bound {
            Some(ts) => {
              h.update(&[1]).update(&ts.to_le_bytes());
            }
            None => {
              h.update(&[0]);
            }
          }
        }
      }
      h.update(&(revoked.len() as u64).to_le_bytes());
      for id in &revoked {
        h.update(id.as_bytes());
      }
      h.finalize()
    }

    /// Loads a [`TrustStore`] from a single regular file or a directory of `.pk` / `.pub` /
    /// `.trust.postcard` files with strict symlink/non-regular-file rejection and size/count bounds.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_from_path(path: &std::path::Path) -> Result<Self, IntegrityError> {
      use crate::safe_open::{PathTarget, open_path_nofollow, open_regular_file_in_dir};

      let decode_loaded = |p: &std::path::Path, bytes: &[u8]| -> Result<Self, IntegrityError> {
        if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| has_ext_ci(n, &[".pk", ".pub"])) && bytes.len() == ML_DSA_65_PUBLIC_KEY_LEN {
          return Ok(Self::new().with_key(MlDsa65PublicKey::try_from_slice(bytes)?));
        }
        Self::from_postcard(bytes)
      };
      match open_path_nofollow(path).map_err(|e| if e.kind() == std::io::ErrorKind::InvalidData { IntegrityError::Serialization(e.to_string()) } else { path_io_err(path, e) })? {
        PathTarget::File(file) => decode_loaded(path, &read_bounded_file(file, path, Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES)?),
        PathTarget::Dir(dir) => {
          let mut names = Vec::new();
          for (seen, entry) in dir.entries().map_err(|e| path_io_err(path, e))?.enumerate() {
            if seen >= Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES {
              return Err(IntegrityError::LimitExceeded { kind: "trust key directory entries", limit: Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES, actual: seen + 1 });
            }
            let entry = entry.map_err(|e| path_io_err(path, e))?;
            let name = entry.file_name();
            if !name.to_str().is_some_and(|n| has_ext_ci(n, &[".pk", ".pub", ".trust.postcard"])) {
              continue;
            }
            let p = path.join(&name);
            let ft = entry.file_type().map_err(|e| path_io_err(&p, e))?;
            if ft.is_symlink() {
              return Err(path_io_err(&p, format!("trust key path {} must be a regular file, not a symlink", p.display())));
            }
            if ft.is_dir() {
              continue;
            }
            if !ft.is_file() {
              return Err(path_io_err(&p, format!("path {} is not a regular file", p.display())));
            }
            names.push(name);
          }
          names.sort_unstable();
          let mut store = Self::new();
          for name in names {
            let p = path.join(&name);
            let file = open_regular_file_in_dir(&dir, &name, false).map_err(|e| path_io_err(&p, e))?;
            let bytes = read_bounded_file(file, &p, Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES)?;
            store.try_extend_from(decode_loaded(&p, &bytes)?)?;
          }
          Ok(store)
        }
      }
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  fn path_io_err(path: &std::path::Path, msg: impl fmt::Display) -> IntegrityError {
    IntegrityError::Io { path: path.display().to_string(), message: msg.to_string() }
  }

  #[cfg(not(target_arch = "wasm32"))]
  fn read_bounded_file(file: std::fs::File, path: &std::path::Path, max: usize) -> Result<Vec<u8>, IntegrityError> {
    use std::io::Read as _;

    let len = file.metadata().map_err(|e| path_io_err(path, e))?.len();
    if len > max as u64 {
      return Err(IntegrityError::LimitExceeded { kind: "trust store file bytes", limit: max, actual: usize::try_from(len).unwrap_or(usize::MAX) });
    }
    let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(max).min(max));
    file.take((max as u64).saturating_add(1)).read_to_end(&mut buf).map_err(|e| path_io_err(path, e))?;
    if buf.len() > max {
      return Err(IntegrityError::LimitExceeded { kind: "trust store file bytes", limit: max, actual: buf.len() });
    }
    Ok(buf)
  }

  type ValidityWindow = (Option<u64>, Option<u64>);

  fn de_trust_keys<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<MlDsa65PublicKey>, D::Error> {
    de_bounded_seq(d, TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")
  }
  fn de_trust_revoked<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Blake3Hash>, D::Error> {
    de_bounded_seq(d, TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, "trust store revocations")
  }
  fn de_trust_windows<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<ValidityWindow>, D::Error> {
    de_bounded_seq(d, TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, "trust store keys")
  }

  #[derive(Deserialize)]
  struct TrustStoreWire(
    #[serde(deserialize_with = "de_trust_keys")] Vec<MlDsa65PublicKey>,
    #[serde(deserialize_with = "de_trust_revoked")] Vec<Blake3Hash>,
    #[serde(deserialize_with = "de_trust_windows")] Vec<ValidityWindow>,
  );

  #[derive(Deserialize)]
  struct TrustStoreLegacyWire(#[serde(deserialize_with = "de_trust_keys")] Vec<MlDsa65PublicKey>, #[serde(deserialize_with = "de_trust_revoked")] Vec<Blake3Hash>);

  enum SerEntries<'a> {
    Keys(&'a [&'a TrustStoreEntry]),
    Windows(&'a [&'a TrustStoreEntry]),
  }
  impl Serialize for SerEntries<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      use serde::ser::SerializeSeq as _;
      match self {
        Self::Keys(es) => {
          let mut seq = s.serialize_seq(Some(es.len()))?;
          for e in *es {
            seq.serialize_element(&e.key)?;
          }
          seq.end()
        }
        Self::Windows(es) => {
          let mut seq = s.serialize_seq(Some(es.len()))?;
          for e in *es {
            seq.serialize_element(&(e.not_before, e.expires_at))?;
          }
          seq.end()
        }
      }
    }
  }

  impl Serialize for TrustStore {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      let mut entries: Vec<&TrustStoreEntry> = self.keys.values().collect();
      entries.sort_unstable_by_key(|e| e.key.key_id());
      let mut revoked: Vec<Blake3Hash> = self.revoked.iter().copied().collect();
      revoked.sort_unstable();
      (SerEntries::Keys(&entries), &revoked, SerEntries::Windows(&entries)).serialize(s)
    }
  }
  impl<'de> Deserialize<'de> for TrustStore {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      let TrustStoreWire(keys, revoked, windows) = TrustStoreWire::deserialize(d)?;
      Self::from_wire(keys, revoked, Some(windows)).map_err(de::Error::custom)
    }
  }

  /// Generic versioned ML-DSA-65 signed envelope with pre-allocation version validation.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct SignedEnvelope<B> {
    pub version: u16,
    pub key_id: Blake3Hash,
    pub body: B,
    pub signature: MlDsa65Signature,
  }

  thread_local! {
    static ENVELOPE_VER_CHECK: Cell<(Option<u16>, Option<u16>)> = const { Cell::new((None, None)) };
  }
  struct EnvelopeVerGuard((Option<u16>, Option<u16>));
  impl EnvelopeVerGuard {
    fn enter(expected: u16) -> Self {
      Self(ENVELOPE_VER_CHECK.replace((Some(expected), None)))
    }
    fn take_mismatch(&self) -> Option<u16> {
      let (exp, bad) = ENVELOPE_VER_CHECK.get();
      ENVELOPE_VER_CHECK.set((exp, None));
      bad
    }
  }
  impl Drop for EnvelopeVerGuard {
    fn drop(&mut self) {
      ENVELOPE_VER_CHECK.set(self.0);
    }
  }
  fn de_checked_version<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    let v = u16::deserialize(d)?;
    if let (Some(exp), _) = ENVELOPE_VER_CHECK.get()
      && v != exp
    {
      ENVELOPE_VER_CHECK.set((Some(exp), Some(v)));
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
    pub fn verify_signature(
      &self, expected_version: u16, pk: &MlDsa65PublicKey, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str,
    ) -> Result<(), IntegrityError> {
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
      let guard = EnvelopeVerGuard::enter(expected_version);
      let err_guard = DecodeErrGuard::enter();
      let env = decode_postcard_with_limits::<VersionedEnvelope<B>>(bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| {
        if let Some(actual) = guard.take_mismatch() { version_err(actual, expected_version, label) } else { err_guard.take_err().unwrap_or_else(|| map_decode_err(e, "postcard bytes", label)) }
      })?;
      Ok(Self { version: env.version, key_id: env.key_id, body: env.body, signature: env.signature })
    }
  }

  pub fn sign_digest(sk: &MlDsa65SecretKey, digest: &Blake3Hash, ctx: &[u8], deterministic: bool) -> Result<MlDsa65Signature, IntegrityError> {
    #[cfg(not(target_arch = "wasm32"))]
    if !deterministic {
      return sk.sign(digest.as_bytes(), ctx);
    }
    let _ = deterministic;
    sk.sign_deterministic(digest.as_bytes(), ctx)
  }
}
