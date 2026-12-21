use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use postcard::ser_flavors::Flavor;
use serde::{Serialize, de::DeserializeOwned};

/// Default maximum `postcard` wire payload size in bytes (1 MiB), matching
/// `cordis_wasm_host::DEFAULT_MAX_PAYLOAD_BYTES`.
pub const DEFAULT_MAX_WIRE_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Maximum `postcard` wire payload size enforced by [`encode`] and [`decode`].
pub const MAX_WIRE_PAYLOAD_BYTES: usize = DEFAULT_MAX_WIRE_PAYLOAD_BYTES;

/// Errors produced by the Cordis WASM guest SDK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestError {
    /// `postcard` binary serialization or deserialization failed.
    Postcard(postcard::Error),
    /// Decoded a `postcard` value but unexpected trailing bytes remained.
    TrailingBytes {
        /// Number of unconsumed trailing bytes.
        remaining: usize,
    },
    /// Wire payload exceeded the configured byte limit.
    PayloadTooLarge {
        /// Observed or attempted payload size in bytes.
        size: usize,
        /// Maximum permitted payload size in bytes.
        limit: usize,
    },
    /// Host import returned an error string.
    Host(String),
    /// No handler was registered for the dispatched event name.
    HandlerNotFound(String),
}

impl fmt::Display for GuestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Postcard(err) => write!(f, "postcard codec error: {err}"),
            Self::TrailingBytes { remaining } => {
                write!(f, "postcard trailing bytes rejected ({remaining} unread)")
            }
            Self::PayloadTooLarge { size, limit } => {
                write!(
                    f,
                    "wire payload size {size} bytes exceeds limit of {limit} bytes"
                )
            }
            Self::Host(msg) => f.write_str(msg),
            Self::HandlerNotFound(event) => {
                write!(f, "no handler registered for event \"{event}\"")
            }
        }
    }
}

impl From<postcard::Error> for GuestError {
    fn from(err: postcard::Error) -> Self {
        Self::Postcard(err)
    }
}

impl From<GuestError> for String {
    fn from(err: GuestError) -> Self {
        format!("{err}")
    }
}

const INITIAL_ENCODE_CAPACITY: usize = 256;

struct BoundedMutVec<'a> {
    buf: &'a mut Vec<u8>,
    limit: usize,
    overflow_size: &'a mut Option<usize>,
}

impl Flavor for BoundedMutVec<'_> {
    type Output = ();

    fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
        let next_len = self.buf.len().saturating_add(1);
        if next_len > self.limit {
            *self.overflow_size = Some(next_len);
            return Err(postcard::Error::SerializeBufferFull);
        }
        self.buf.push(data);
        Ok(())
    }

    fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
        let next_len = self.buf.len().saturating_add(data.len());
        if next_len > self.limit {
            *self.overflow_size = Some(next_len);
            return Err(postcard::Error::SerializeBufferFull);
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    fn finalize(self) -> Result<Self::Output, postcard::Error> {
        Ok(())
    }
}

/// Clears `buf` and encodes `value` into it as a `postcard` binary frame, rejecting payloads
/// larger than `max_bytes` before writing beyond the limit.
pub(crate) fn encode_into_bounded<T: Serialize + ?Sized>(
    value: &T,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<(), GuestError> {
    buf.clear();
    let mut overflow_size = None;
    let flavor = BoundedMutVec {
        buf,
        limit: max_bytes,
        overflow_size: &mut overflow_size,
    };
    match postcard::serialize_with_flavor(value, flavor) {
        Ok(()) => Ok(()),
        Err(postcard::Error::SerializeBufferFull) => {
            buf.clear();
            if let Some(size) = overflow_size {
                Err(GuestError::PayloadTooLarge {
                    size,
                    limit: max_bytes,
                })
            } else {
                Err(GuestError::Postcard(postcard::Error::SerializeBufferFull))
            }
        }
        Err(err) => {
            buf.clear();
            Err(GuestError::Postcard(err))
        }
    }
}

/// Encodes any `Serialize` value into a `postcard` binary frame, rejecting payloads
/// larger than `max_bytes` before allocating beyond the limit.
///
/// # Example
///
/// ```
/// use cordis_guest::codec::{decode_bounded, encode_bounded, GuestError};
///
/// let bytes = encode_bounded(&42u32, 16).unwrap();
/// assert_eq!(decode_bounded::<u32>(&bytes, 16).unwrap(), 42);
/// assert!(matches!(
///     encode_bounded(&[0u8; 32][..], 8),
///     Err(GuestError::PayloadTooLarge { limit: 8, .. })
/// ));
/// ```
pub fn encode_bounded<T: Serialize + ?Sized>(
    value: &T,
    max_bytes: usize,
) -> Result<Vec<u8>, GuestError> {
    let mut buf = Vec::with_capacity(INITIAL_ENCODE_CAPACITY.min(max_bytes));
    encode_into_bounded(value, &mut buf, max_bytes)?;
    Ok(buf)
}

/// Decodes a `postcard` binary frame into `T`, rejecting frames larger than `max_bytes`
/// and rejecting any trailing unread bytes.
pub fn decode_bounded<T: DeserializeOwned>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<T, GuestError> {
    if bytes.len() > max_bytes {
        return Err(GuestError::PayloadTooLarge {
            size: bytes.len(),
            limit: max_bytes,
        });
    }
    let (value, trailing) = postcard::take_from_bytes(bytes).map_err(GuestError::from)?;
    if !trailing.is_empty() {
        return Err(GuestError::TrailingBytes {
            remaining: trailing.len(),
        });
    }
    Ok(value)
}

/// Encodes any `Serialize` value into a `postcard` binary frame bounded by
/// [`DEFAULT_MAX_WIRE_PAYLOAD_BYTES`].
pub fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, GuestError> {
    encode_bounded(value, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
}

/// Decodes a `postcard` binary frame bounded by [`DEFAULT_MAX_WIRE_PAYLOAD_BYTES`] into `T`,
/// rejecting any trailing unread bytes.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    decode_bounded(bytes, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn encode_into_bounded_clears_buffer_and_enforces_exact_boundary() {
        let payload = vec![0x5Au8; 15];
        let expected = encode(&payload).unwrap();
        assert_eq!(expected.len(), 16); // 1-byte varint length (15) + 15 bytes

        // Pre-existing contents are cleared before encoding.
        let mut buf = vec![0xFFu8; 32];
        encode_into_bounded(&payload, &mut buf, expected.len()).unwrap();
        assert_eq!(buf, expected);

        // One byte smaller than encoded length returns PayloadTooLarge and clears buf.
        let err = encode_into_bounded(&payload, &mut buf, expected.len() - 1).unwrap_err();
        assert_eq!(
            err,
            GuestError::PayloadTooLarge {
                size: expected.len(),
                limit: expected.len() - 1,
            }
        );
        assert!(buf.is_empty());

        // Zero-byte limit permits unit `()` and rejects any non-empty payload.
        buf.extend_from_slice(&[1, 2, 3]);
        encode_into_bounded(&(), &mut buf, 0).unwrap();
        assert!(buf.is_empty());

        let err = encode_into_bounded(&1u8, &mut buf, 0).unwrap_err();
        assert_eq!(err, GuestError::PayloadTooLarge { size: 1, limit: 0 });
        assert!(buf.is_empty());
    }

    #[test]
    fn encode_bounded_presizes_buffer_capacity() {
        let large_limit = encode_bounded(&42u32, 1024).unwrap();
        assert!(large_limit.capacity() >= INITIAL_ENCODE_CAPACITY);

        let small_limit = encode_bounded(&42u32, 16).unwrap();
        assert!(small_limit.capacity() >= 16);
    }
}
