use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use cordis_integrity::codec::PostcardDecodeError;
use core::fmt;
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
pub const INITIAL_ENCODE_CAPACITY: usize = 64;
const STACK_ENCODE_TIER: usize = 512;

struct StackTierFlavor<'a> {
  buf: &'a mut [u8; STACK_ENCODE_TIER],
  len: usize,
  limit: usize,
  overflow_size: &'a mut Option<usize>,
  spilled: &'a mut bool,
}

impl postcard::ser_flavors::Flavor for StackTierFlavor<'_> {
  type Output = usize;

  #[inline]
  fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
    let next = self.len.saturating_add(1);
    if next > self.limit {
      *self.overflow_size = Some(next);
      return Err(postcard::Error::SerializeBufferFull);
    }
    if next > STACK_ENCODE_TIER {
      *self.spilled = true;
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.buf[self.len] = data;
    self.len = next;
    Ok(())
  }

  #[inline]
  fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
    let next = self.len.saturating_add(data.len());
    if next > self.limit {
      *self.overflow_size = Some(next);
      return Err(postcard::Error::SerializeBufferFull);
    }
    if next > STACK_ENCODE_TIER {
      *self.spilled = true;
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.buf[self.len..next].copy_from_slice(data);
    self.len = next;
    Ok(())
  }

  #[inline]
  fn finalize(self) -> Result<usize, postcard::Error> {
    Ok(self.len)
  }
}

struct BoundedSizeCountFlavor<'a> {
  len: usize,
  limit: usize,
  overflow_size: &'a mut Option<usize>,
}

impl postcard::ser_flavors::Flavor for BoundedSizeCountFlavor<'_> {
  type Output = usize;

  #[inline]
  fn try_push(&mut self, _data: u8) -> Result<(), postcard::Error> {
    let next = self.len.saturating_add(1);
    if next > self.limit {
      *self.overflow_size = Some(next);
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.len = next;
    Ok(())
  }

  #[inline]
  fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
    let next = self.len.saturating_add(data.len());
    if next > self.limit {
      *self.overflow_size = Some(next);
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.len = next;
    Ok(())
  }

  #[inline]
  fn finalize(self) -> Result<usize, postcard::Error> {
    Ok(self.len)
  }
}

#[cold]
fn encode_bounded_spill<T: Serialize + ?Sized>(value: &T, max_bytes: usize) -> Result<Vec<u8>, GuestError> {
  let mut overflow_size = None;
  let exact_len = match postcard::serialize_with_flavor(value, BoundedSizeCountFlavor { len: 0, limit: max_bytes, overflow_size: &mut overflow_size }) {
    Ok(len) => len,
    Err(postcard::Error::SerializeBufferFull) => {
      if let Some(size) = overflow_size {
        return Err(GuestError::PayloadTooLarge { size, limit: max_bytes });
      }
      return Err(GuestError::Postcard(postcard::Error::SerializeBufferFull));
    }
    Err(err) => return Err(GuestError::Postcard(err)),
  };
  let mut buf = Vec::with_capacity(exact_len);
  encode_into_bounded(value, &mut buf, max_bytes)?;
  Ok(buf)
}

#[doc(hidden)]
#[inline]
pub fn encode_into_bounded<T: Serialize + ?Sized>(value: &T, buf: &mut Vec<u8>, max_bytes: usize) -> Result<(), GuestError> {
  cordis_integrity::codec::encode_postcard_into_bounded(value, buf, max_bytes).map_err(GuestError::from)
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
  let mut stack = [0u8; STACK_ENCODE_TIER];
  let mut overflow_size = None;
  let mut spilled = false;
  match postcard::serialize_with_flavor(value, StackTierFlavor { buf: &mut stack, len: 0, limit: max_bytes, overflow_size: &mut overflow_size, spilled: &mut spilled }) {
    Ok(len) => {
      let mut out = Vec::with_capacity(len.max(INITIAL_ENCODE_CAPACITY.min(max_bytes)));
      out.extend_from_slice(&stack[..len]);
      Ok(out)
    }
    Err(postcard::Error::SerializeBufferFull) if spilled => encode_bounded_spill(value, max_bytes),
    Err(postcard::Error::SerializeBufferFull) => {
      if let Some(size) = overflow_size {
        Err(GuestError::PayloadTooLarge { size, limit: max_bytes })
      } else {
        Err(GuestError::Postcard(postcard::Error::SerializeBufferFull))
      }
    }
    Err(err) => Err(GuestError::Postcard(err)),
  }
}

/// Zero-copy bounded decoder for borrowed postcard structs.
/// Enforces `max_bytes`, `DEFAULT_MAX_WIRE_DEPTH`, and rejects trailing unread bytes identically to [`decode_bounded`].
#[doc(hidden)]
#[inline]
pub fn decode_bounded_borrowed<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8], max_bytes: usize) -> Result<T, GuestError> {
  cordis_integrity::codec::decode_postcard_borrowed_with_limits(bytes, max_bytes, DEFAULT_MAX_WIRE_DEPTH).map_err(GuestError::from)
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
