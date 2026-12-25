use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use cordis_integrity::codec::{PostcardDecodeError, decode_postcard_with_limits};
use core::fmt;
use postcard::ser_flavors::Flavor;
use serde::Serialize;
use serde::de::DeserializeOwned;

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

#[doc(hidden)]
pub const INITIAL_ENCODE_CAPACITY: usize = 256;

struct BoundedMutVec<'a> {
  buf: &'a mut Vec<u8>,
  limit: usize,
  overflow_size: &'a mut Option<usize>,
}

impl Flavor for BoundedMutVec<'_> {
  type Output = ();

  #[inline]
  fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
    let next_len = self.buf.len().saturating_add(1);
    if next_len > self.limit {
      *self.overflow_size = Some(next_len);
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.buf.push(data);
    Ok(())
  }

  #[inline]
  fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
    let next_len = self.buf.len().saturating_add(data.len());
    if next_len > self.limit {
      *self.overflow_size = Some(next_len);
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.buf.extend_from_slice(data);
    Ok(())
  }

  #[inline]
  fn finalize(self) -> Result<Self::Output, postcard::Error> {
    Ok(())
  }
}

#[doc(hidden)]
#[inline]
pub fn encode_into_bounded<T: Serialize + ?Sized>(value: &T, buf: &mut Vec<u8>, max_bytes: usize) -> Result<(), GuestError> {
  buf.clear();
  let mut overflow_size = None;
  let flavor = BoundedMutVec { buf, limit: max_bytes, overflow_size: &mut overflow_size };
  match postcard::serialize_with_flavor(value, flavor) {
    Ok(()) => Ok(()),
    Err(postcard::Error::SerializeBufferFull) => {
      buf.clear();
      if let Some(size) = overflow_size { Err(GuestError::PayloadTooLarge { size, limit: max_bytes }) } else { Err(GuestError::Postcard(postcard::Error::SerializeBufferFull)) }
    }
    Err(err) => {
      buf.clear();
      Err(GuestError::Postcard(err))
    }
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
  let mut buf = Vec::with_capacity(INITIAL_ENCODE_CAPACITY.min(max_bytes));
  encode_into_bounded(value, &mut buf, max_bytes)?;
  Ok(buf)
}

/// Zero-copy bounded decoder for flat (non-recursive) postcard structs.
/// Enforces `max_bytes` and rejects trailing unread bytes identically to [`decode_bounded`].
#[doc(hidden)]
#[inline]
pub fn decode_bounded_borrowed<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8], max_bytes: usize) -> Result<T, GuestError> {
  if bytes.len() > max_bytes {
    return Err(GuestError::PayloadTooLarge { size: bytes.len(), limit: max_bytes });
  }
  let (val, rest) = postcard::take_from_bytes::<T>(bytes)?;
  if !rest.is_empty() {
    return Err(GuestError::TrailingBytes { remaining: rest.len() });
  }
  Ok(val)
}

#[inline]
pub fn decode_bounded_with_depth<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<T, GuestError> {
  decode_postcard_with_limits(bytes, max_bytes, max_depth).map_err(GuestError::from)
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
