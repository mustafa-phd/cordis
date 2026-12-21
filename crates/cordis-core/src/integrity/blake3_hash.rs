use std::fmt;

use serde::{Deserialize, Serialize};

use super::error::IntegrityError;

/// Length in bytes of a BLAKE3 digest.
pub const BLAKE3_HASH_LEN: usize = 32;

/// A 32-byte BLAKE3 cryptographic digest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[repr(transparent)]
pub struct Blake3Hash([u8; BLAKE3_HASH_LEN]);

impl Blake3Hash {
    /// The all-zero genesis / sentinel digest.
    pub const ZERO: Self = Self([0u8; BLAKE3_HASH_LEN]);

    /// Construct a digest from raw 32-byte output.
    #[inline]
    pub const fn from_bytes(bytes: [u8; BLAKE3_HASH_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying 32-byte digest.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; BLAKE3_HASH_LEN] {
        &self.0
    }

    /// Construct a digest from a byte slice, rejecting lengths other than 32.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, IntegrityError> {
        let bytes: [u8; BLAKE3_HASH_LEN] =
            slice
                .try_into()
                .map_err(|_| IntegrityError::InvalidLength {
                    kind: "BLAKE3 hash",
                    expected: BLAKE3_HASH_LEN,
                    actual: slice.len(),
                })?;
        Ok(Self(bytes))
    }

    /// Encode this digest as a 64-character lowercase hexadecimal string.
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(BLAKE3_HASH_LEN * 2);
        for &b in &self.0 {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    /// Decode a 64-character hexadecimal string into a [`Blake3Hash`].
    pub fn from_hex(hex: &str) -> Result<Self, IntegrityError> {
        let bytes = hex.as_bytes();
        if bytes.len() != BLAKE3_HASH_LEN * 2 {
            return Err(IntegrityError::InvalidHex(format!(
                "expected {} hex chars, got {}",
                BLAKE3_HASH_LEN * 2,
                bytes.len()
            )));
        }
        let mut out = [0u8; BLAKE3_HASH_LEN];
        let (chunks, _) = bytes.as_chunks::<2>();
        for (i, chunk) in chunks.iter().enumerate() {
            let hi = decode_hex_nibble(chunk[0]).ok_or_else(|| {
                IntegrityError::InvalidHex(format!("invalid hex byte at offset {}", i * 2))
            })?;
            let lo = decode_hex_nibble(chunk[1]).ok_or_else(|| {
                IntegrityError::InvalidHex(format!("invalid hex byte at offset {}", i * 2 + 1))
            })?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl fmt::Debug for Blake3Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Blake3Hash({})", self.to_hex())
    }
}

impl fmt::Display for Blake3Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl AsRef<[u8]> for Blake3Hash {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; BLAKE3_HASH_LEN]> for Blake3Hash {
    #[inline]
    fn from(bytes: [u8; BLAKE3_HASH_LEN]) -> Self {
        Self(bytes)
    }
}

impl From<Blake3Hash> for [u8; BLAKE3_HASH_LEN] {
    #[inline]
    fn from(hash: Blake3Hash) -> Self {
        hash.0
    }
}

/// Incremental pure-Rust BLAKE3 hasher.
#[derive(Clone)]
pub struct Blake3Hasher {
    inner: blake3::Hasher,
}

impl Default for Blake3Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Blake3Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Blake3Hasher").finish_non_exhaustive()
    }
}

impl Blake3Hasher {
    /// Create a new standard BLAKE3 hasher.
    #[inline]
    pub fn new() -> Self {
        Self {
            inner: blake3::Hasher::new(),
        }
    }

    /// Create a new keyed BLAKE3 hasher (MAC / PRF mode).
    #[inline]
    pub fn new_keyed(key: &[u8; BLAKE3_HASH_LEN]) -> Self {
        Self {
            inner: blake3::Hasher::new_keyed(key),
        }
    }

    /// Create a new BLAKE3 key-derivation hasher for a domain-separated `context`.
    #[inline]
    pub fn new_derive_key(context: &str) -> Self {
        Self {
            inner: blake3::Hasher::new_derive_key(context),
        }
    }

    /// Absorb `input` bytes into the hasher.
    #[inline]
    pub fn update(&mut self, input: &[u8]) -> &mut Self {
        self.inner.update(input);
        self
    }

    /// Absorb a length-prefixed byte slice (8-byte little-endian length followed by bytes)
    /// to prevent boundary ambiguity when hashing multiple variable-length fields.
    #[inline]
    pub fn update_len_prefixed(&mut self, input: &[u8]) -> &mut Self {
        self.inner.update(&(input.len() as u64).to_le_bytes());
        self.inner.update(input);
        self
    }

    /// Finalize and return the 32-byte [`Blake3Hash`].
    #[inline]
    pub fn finalize(&self) -> Blake3Hash {
        Blake3Hash(*self.inner.finalize().as_bytes())
    }

    /// Finalize in XOF (extendable-output function) mode and fill `out` with output bytes.
    #[inline]
    pub fn finalize_xof_into(&self, out: &mut [u8]) {
        self.inner.finalize_xof().fill(out);
    }
}

/// Compute the BLAKE3 digest of `data`.
#[inline]
pub fn blake3_hash(data: &[u8]) -> Blake3Hash {
    Blake3Hash(*blake3::hash(data).as_bytes())
}

/// Compute the BLAKE3 digest of a sequence of byte slices concatenated in order.
pub fn blake3_hash_slices(slices: &[&[u8]]) -> Blake3Hash {
    let mut hasher = Blake3Hasher::new();
    for slice in slices {
        hasher.update(slice);
    }
    hasher.finalize()
}

/// Compute a keyed BLAKE3 digest (MAC) of `data` using a 32-byte `key`.
#[inline]
pub fn blake3_keyed_hash(key: &[u8; BLAKE3_HASH_LEN], data: &[u8]) -> Blake3Hash {
    Blake3Hash(*blake3::keyed_hash(key, data).as_bytes())
}

/// Derive a 32-byte key from `context` and `key_material` using BLAKE3 key derivation.
#[inline]
pub fn blake3_derive_key(context: &str, key_material: &[u8]) -> Blake3Hash {
    Blake3Hash(blake3::derive_key(context, key_material))
}

/// Serialize `value` using binary `postcard` and return its BLAKE3 digest.
pub fn blake3_hash_postcard<T: Serialize>(value: &T) -> Result<Blake3Hash, IntegrityError> {
    let bytes = postcard::to_allocvec(value)
        .map_err(|err| IntegrityError::Serialization(err.to_string()))?;
    Ok(blake3_hash(&bytes))
}
