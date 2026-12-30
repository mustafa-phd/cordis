use alloc::{format, string::String, vec::Vec};
use cordis_integrity::codec::PostcardDecodeError;
use core::fmt;
pub use postcard::Error as PostcardError;
use serde::{Serialize, de::DeserializeOwned};
pub const DEFAULT_MAX_WIRE_PAYLOAD_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_WIRE_DEPTH: usize = 128;
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestError {
  Postcard(postcard::Error),
  TrailingBytes { remaining: usize },
  PayloadTooLarge { size: usize, limit: usize },
  DepthExceeded { max: usize },
  Host(String),
  HandlerNotFound(String),
  ConfigDecode(String),
}
impl fmt::Display for GuestError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Postcard(err) => write!(f, "postcard codec error: {err}"),
      Self::TrailingBytes { remaining } => write!(f, "postcard trailing bytes rejected ({remaining} unread)"),
      Self::PayloadTooLarge { size, limit } => write!(f, "wire payload size {size} bytes exceeds limit of {limit} bytes"),
      Self::DepthExceeded { max } => write!(f, "wire payload nesting depth exceeds limit of {max}"),
      Self::Host(msg) => f.write_str(msg),
      Self::HandlerNotFound(event) => write!(f, "no handler registered for event \"{event}\""),
      Self::ConfigDecode(msg) => write!(f, "config decode error: {msg}"),
    }
  }
}
impl core::error::Error for GuestError {}
impl serde::de::Error for GuestError {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self::ConfigDecode(format!("{msg}"))
  }
}
impl From<postcard::Error> for GuestError {
  fn from(err: postcard::Error) -> Self {
    Self::Postcard(err)
  }
}
impl From<PostcardDecodeError> for GuestError {
  fn from(err: PostcardDecodeError) -> Self {
    match err {
      PostcardDecodeError::PayloadTooLarge { actual, max } => Self::PayloadTooLarge { size: actual, limit: max },
      PostcardDecodeError::DepthExceeded { max } => Self::DepthExceeded { max },
      PostcardDecodeError::TrailingBytes { count } => Self::TrailingBytes { remaining: count },
      PostcardDecodeError::Postcard(err) => Self::Postcard(err),
    }
  }
}
impl From<GuestError> for String {
  fn from(err: GuestError) -> Self {
    format!("{err}")
  }
}
/// Zero-copy serde wrapper that serializes `&[u8]` as postcard bytes (`serialize_bytes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BorrowedBytes<'a>(pub &'a [u8]);
impl Serialize for BorrowedBytes<'_> {
  #[inline]
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(self.0)
  }
}
/// Zero-copy serde wrapper for `Option<&[u8]>` matching `Option<Vec<u8>>` postcard framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BorrowedOptBytes<'a>(pub Option<&'a [u8]>);
impl Serialize for BorrowedOptBytes<'_> {
  #[inline]
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    match self.0 {
      Some(b) => serializer.serialize_some(&BorrowedBytes(b)),
      None => serializer.serialize_none(),
    }
  }
}
/// Zero-copy serde wrapper for `&[S]` where `S: AsRef<str>` matching `Vec<String>` postcard framing.
#[derive(Debug, Clone, Copy)]
pub struct BorrowedStrSlice<'a, S: AsRef<str>>(pub &'a [S]);
impl<S: AsRef<str>> Serialize for BorrowedStrSlice<'_, S> {
  #[inline]
  fn serialize<Ser: serde::Serializer>(&self, serializer: Ser) -> Result<Ser::Ok, Ser::Error> {
    serializer.collect_seq(self.0.iter().map(AsRef::as_ref))
  }
}
/// Zero-copy serde wrapper for `&[Option<T>]` where `T: AsRef<[u8]>` matching `Vec<Option<Vec<u8>>>` postcard framing.
#[derive(Debug, Clone, Copy)]
pub struct BorrowedOptBytesSlice<'a, T: AsRef<[u8]>>(pub &'a [Option<T>]);
impl<T: AsRef<[u8]>> Serialize for BorrowedOptBytesSlice<'_, T> {
  #[inline]
  fn serialize<Ser: serde::Serializer>(&self, serializer: Ser) -> Result<Ser::Ok, Ser::Error> {
    serializer.collect_seq(self.0.iter().map(|v| BorrowedOptBytes(v.as_ref().map(AsRef::as_ref))))
  }
}
/// Encodes `value` into a stack-first bounded `postcard` buffer (spilling to `Vec<u8>` up to `max_bytes`)
/// and passes the encoded slice to `f`.
#[inline]
pub fn with_encoded_bounded<T: Serialize + ?Sized, R>(value: &T, max_bytes: usize, f: impl FnOnce(&[u8]) -> R) -> Result<R, GuestError> {
  let mut stack = [0u8; 128];
  let cap = stack.len().min(max_bytes);
  match postcard::to_slice(value, &mut stack[..cap]) {
    Ok(used) => Ok(f(used)),
    Err(postcard::Error::SerializeBufferFull) if max_bytes > cap => {
      let heap = encode_bounded(value, max_bytes)?;
      Ok(f(&heap))
    }
    Err(postcard::Error::SerializeBufferFull) => Err(GuestError::PayloadTooLarge { size: max_bytes.saturating_add(1), limit: max_bytes }),
    Err(err) => Err(GuestError::Postcard(err)),
  }
}
/// Encodes `value` into a `postcard` binary frame bounded by `max_bytes`.
///
/// ```
/// use cordis_package_wasm::wire::codec::{GuestError, decode_bounded, encode_bounded};
///
/// let bytes = encode_bounded(&42u32, 16)?;
/// assert_eq!(decode_bounded::<u32>(&bytes, 16)?, 42);
/// assert!(matches!(
///   encode_bounded(&[0u8; 32][..], 8),
///   Err(GuestError::PayloadTooLarge { limit: 8, .. })
/// ));
/// # Ok::<(), GuestError>(())
/// ```
#[inline]
pub fn encode_bounded<T: Serialize + ?Sized>(value: &T, max_bytes: usize) -> Result<Vec<u8>, GuestError> {
  let mut buf = Vec::with_capacity(64usize.min(max_bytes));
  cordis_integrity::codec::encode_postcard_into_bounded(value, &mut buf, max_bytes).map_err(GuestError::from)?;
  Ok(buf)
}
/// Zero-copy bounded decoder for borrowed postcard structs.
/// Enforces `max_bytes`, `DEFAULT_MAX_WIRE_DEPTH`, and rejects trailing unread bytes identically to [`decode_bounded`].
#[doc(hidden)]
#[inline]
pub fn decode_bounded_borrowed<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8], max_bytes: usize) -> Result<T, GuestError> {
  cordis_integrity::codec::decode_postcard_borrowed_with_limits(bytes, max_bytes, DEFAULT_MAX_WIRE_DEPTH).map_err(GuestError::from)
}
/// Zero-copy bounded decoder for `DeserializeSeed` consumers (enforces `max_bytes` and rejects trailing bytes).
#[doc(hidden)]
#[inline]
pub fn decode_bounded_seed<'a, S: serde::de::DeserializeSeed<'a>>(seed: S, bytes: &'a [u8], max_bytes: usize) -> Result<S::Value, GuestError> {
  if bytes.len() > max_bytes {
    return Err(GuestError::PayloadTooLarge { size: bytes.len(), limit: max_bytes });
  }
  let mut de = postcard::Deserializer::from_bytes(bytes);
  let val = seed.deserialize(&mut de).map_err(GuestError::Postcard)?;
  let rem = de.finalize().map_err(GuestError::Postcard)?;
  if !rem.is_empty() {
    return Err(GuestError::TrailingBytes { remaining: rem.len() });
  }
  Ok(val)
}
#[inline]
pub fn decode_bounded_with_depth<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<T, GuestError> {
  cordis_integrity::codec::decode_postcard_with_limits(bytes, max_bytes, max_depth).map_err(GuestError::from)
}
#[inline]
pub fn decode_bounded<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T, GuestError> {
  decode_bounded_with_depth(bytes, max_bytes, DEFAULT_MAX_WIRE_DEPTH)
}
#[inline]
pub fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, GuestError> {
  encode_bounded(value, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
}
#[inline]
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
  decode_bounded(bytes, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
}
