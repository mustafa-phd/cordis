//! Shared `postcard` binary serialization and strict ASCII hex helpers.

use serde::{Serialize, de::DeserializeOwned};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HexDecodeError {
    InvalidLength { expected: usize, actual: usize },
    OddLength { actual: usize },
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
            Self::InvalidByte { offset, .. } => write!(f, "invalid hex byte at offset {offset}"),
        }
    }
}
impl std::error::Error for HexDecodeError {}

methods! {
    pub fn hex_nibble(b: u8) -> Option<u8> => match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None };
    pub fn encode_postcard[T: Serialize + ?Sized](value: &T) -> Result<Vec<u8>, postcard::Error> => postcard::to_allocvec(value);
    pub fn decode_postcard_lenient[T: DeserializeOwned](bytes: &[u8]) -> Result<T, postcard::Error> => postcard::from_bytes(bytes);
    pub fn decode_postcard[T: DeserializeOwned](bytes: &[u8]) -> Result<T, postcard::Error> => { let (v, rem) = postcard::take_from_bytes(bytes)?; if rem.is_empty() { Ok(v) } else { Err(postcard::Error::DeserializeBadEncoding) } };
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_into(bytes: &[u8], out: &mut [u8]) -> Result<(), HexDecodeError> {
    for (i, &[hi_b, lo_b]) in bytes.as_chunks::<2>().0.iter().enumerate() {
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
    Ok(())
}

pub fn decode_hex_array<const N: usize>(hex: &str) -> Result<[u8; N], HexDecodeError> {
    let b = hex.as_bytes();
    if b.len() != N * 2 {
        return Err(HexDecodeError::InvalidLength {
            expected: N * 2,
            actual: b.len(),
        });
    }
    let mut out = [0u8; N];
    decode_hex_into(b, &mut out)?;
    Ok(out)
}

pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, HexDecodeError> {
    let b = hex.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err(HexDecodeError::OddLength { actual: b.len() });
    }
    let mut out = vec![0u8; b.len() / 2];
    decode_hex_into(b, &mut out)?;
    Ok(out)
}

pub trait PostcardCodec: Serialize + DeserializeOwned {
    methods! {
        fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> => encode_postcard(self);
        fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> => decode_postcard(bytes);
    }
}
impl<T: Serialize + DeserializeOwned> PostcardCodec for T {}
