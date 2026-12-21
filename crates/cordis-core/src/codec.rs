//! Shared binary `postcard` serialization helpers, [`PostcardCodec`] trait,
//! and strict ASCII hexadecimal encoding/decoding helpers.

use std::fmt;

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Decodes a single ASCII hex digit into `0..=15`.
#[inline]
pub fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Error returned by strict ASCII hexadecimal decoding helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HexDecodeError {
    /// Input byte length did not match the expected fixed hex character count.
    InvalidLength { expected: usize, actual: usize },
    /// Input had an odd number of ASCII bytes.
    OddLength { actual: usize },
    /// Input contained a non-hex byte at the given 0-based byte offset.
    InvalidByte { offset: usize, byte: u8 },
}

impl fmt::Display for HexDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(f, "expected {expected} hex chars, got {actual}")
            }
            Self::OddLength { actual } => {
                write!(f, "expected even number of hex chars, got {actual}")
            }
            Self::InvalidByte { offset, .. } => {
                write!(f, "invalid hex byte at offset {offset}")
            }
        }
    }
}

impl std::error::Error for HexDecodeError {}

/// Encodes a byte slice as a lowercase hexadecimal string.
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strictly decodes an ASCII hexadecimal string of exact length `N * 2` into `[u8; N]`.
///
/// Accepts both lowercase (`a`–`f`) and uppercase (`A`–`F`) hex digits.
pub fn decode_hex_array<const N: usize>(hex: &str) -> Result<[u8; N], HexDecodeError> {
    let bytes = hex.as_bytes();
    let expected = N * 2;
    if bytes.len() != expected {
        return Err(HexDecodeError::InvalidLength {
            expected,
            actual: bytes.len(),
        });
    }
    let mut out = [0u8; N];
    let (chunks, _) = bytes.as_chunks::<2>();
    for (i, &[hi_b, lo_b]) in chunks.iter().enumerate() {
        let hi = hex_nibble(hi_b).ok_or(HexDecodeError::InvalidByte {
            offset: i * 2,
            byte: hi_b,
        })?;
        let lo = hex_nibble(lo_b).ok_or(HexDecodeError::InvalidByte {
            offset: i * 2 + 1,
            byte: lo_b,
        })?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Strictly decodes an even-length ASCII hexadecimal string into raw bytes.
///
/// Accepts both lowercase (`a`–`f`) and uppercase (`A`–`F`) hex digits.
pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, HexDecodeError> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(HexDecodeError::OddLength {
            actual: bytes.len(),
        });
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (chunks, _) = bytes.as_chunks::<2>();
    for (i, &[hi_b, lo_b]) in chunks.iter().enumerate() {
        let hi = hex_nibble(hi_b).ok_or(HexDecodeError::InvalidByte {
            offset: i * 2,
            byte: hi_b,
        })?;
        let lo = hex_nibble(lo_b).ok_or(HexDecodeError::InvalidByte {
            offset: i * 2 + 1,
            byte: lo_b,
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Encodes any `Serialize` value into a compact binary `postcard` byte vector.
#[inline]
pub fn encode_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(value)
}

/// Strictly decodes a `postcard` binary frame into `T`, rejecting any trailing unconsumed bytes.
#[inline]
pub fn decode_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
    let (value, trailing) = postcard::take_from_bytes(bytes)?;
    if !trailing.is_empty() {
        return Err(postcard::Error::DeserializeBadEncoding);
    }
    Ok(value)
}

/// Decodes a `postcard` binary frame into `T` using standard `postcard::from_bytes`.
#[inline]
pub fn decode_postcard_lenient<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
    postcard::from_bytes(bytes)
}

/// Blanket codec trait providing uniform `to_postcard` and `from_postcard` methods
/// for any `Serialize + DeserializeOwned` type.
pub trait PostcardCodec: Serialize + DeserializeOwned {
    /// Serializes `self` to compact binary `postcard` bytes.
    #[inline]
    fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        encode_postcard(self)
    }

    /// Strictly deserializes `Self` from binary `postcard` bytes, rejecting trailing bytes.
    #[inline]
    fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        decode_postcard(bytes)
    }
}

impl<T: Serialize + DeserializeOwned> PostcardCodec for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        id: u32,
        name: String,
    }

    #[test]
    fn round_trip_and_rejects_trailing_bytes() {
        let value = Sample {
            id: 7,
            name: "cordis".to_owned(),
        };
        let encoded = encode_postcard(&value).unwrap();
        assert_eq!(decode_postcard::<Sample>(&encoded).unwrap(), value);
        assert_eq!(
            <Sample as PostcardCodec>::from_postcard(&encoded).unwrap(),
            value
        );

        let mut trailing = encoded;
        trailing.push(0xFF);
        assert_eq!(
            decode_postcard::<Sample>(&trailing),
            Err(postcard::Error::DeserializeBadEncoding)
        );
    }

    #[test]
    fn hex_codecs_encode_and_decode_strictly() {
        assert_eq!(encode_hex_lower(&[]), "");
        assert_eq!(
            encode_hex_lower(&[0x00, 0x0a, 0xde, 0xad, 0xff]),
            "000adeadff"
        );

        assert_eq!(decode_hex_bytes("").unwrap(), Vec::<u8>::new());
        assert_eq!(
            decode_hex_bytes("000aDEadFF").unwrap(),
            vec![0x00, 0x0a, 0xde, 0xad, 0xff]
        );
        assert_eq!(
            decode_hex_bytes("abc"),
            Err(HexDecodeError::OddLength { actual: 3 })
        );
        assert_eq!(
            decode_hex_bytes("0aZZ"),
            Err(HexDecodeError::InvalidByte {
                offset: 2,
                byte: b'Z'
            })
        );

        let digest_bytes = [0xab; 32];
        let digest_hex = encode_hex_lower(&digest_bytes);
        assert_eq!(digest_hex.len(), 64);
        assert_eq!(decode_hex_array::<32>(&digest_hex).unwrap(), digest_bytes);
        assert_eq!(
            decode_hex_array::<32>(&digest_hex.to_uppercase()).unwrap(),
            digest_bytes
        );
        assert_eq!(
            decode_hex_array::<32>("deadbeef"),
            Err(HexDecodeError::InvalidLength {
                expected: 64,
                actual: 8
            })
        );
        let mut bad_hex = digest_hex;
        bad_hex.replace_range(5..6, "g");
        assert_eq!(
            decode_hex_array::<32>(&bad_hex),
            Err(HexDecodeError::InvalidByte {
                offset: 5,
                byte: b'g'
            })
        );
    }
}
