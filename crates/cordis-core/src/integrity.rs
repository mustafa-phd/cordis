//! Post-quantum (FIPS 204 ML-DSA-65) digital signatures, pure-Rust BLAKE3 hashing,
//! and a `postcard`-serializable verifiable hash-chain ledger.
//!
//! Designed to be shared across all Cordis crates (`cordis-spec`,
//! `cordis-package-manager`, `cordis-package-wasm`, `cordis-include`, `cordis-hmr`,
//! `cordis-cli`) with full `wasm32-unknown-unknown` compatibility and zero `unsafe` code.

#[cfg(feature = "pqc")]
use fips204::ml_dsa_65;
#[cfg(feature = "pqc")]
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};
use std::fmt;

const MAX_ML_DSA_65_CONTEXT_LEN: usize = 255;

/// Errors produced by hashing, post-quantum signing/verification, or ledger verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityError {
    /// A fixed-size byte slice did not have the expected length.
    InvalidLength {
        kind: &'static str,
        expected: usize,
        actual: usize,
    },
    /// A hex string could not be decoded into a BLAKE3 hash.
    InvalidHex(String),
    /// A serialized ML-DSA-65 key failed FIPS 204 structural validation.
    InvalidKey(String),
    /// The signing context exceeded the FIPS 204 maximum of 255 bytes.
    ContextTooLong { actual: usize },
    /// ML-DSA-65 key generation or signing failed.
    SigningFailed(String),
    /// ML-DSA-65 signature verification failed.
    VerificationFailed,
    /// Binary `postcard` serialization or deserialization failed.
    Serialization(String),
    /// A ledger entry had an unexpected sequence number.
    SequenceMismatch {
        index: usize,
        expected: u64,
        actual: u64,
    },
    /// A ledger entry's `prev_hash` did not match the preceding entry's `entry_hash`.
    BrokenLink {
        index: usize,
        expected: Blake3Hash,
        actual: Blake3Hash,
    },
    /// A ledger entry's stored `entry_hash` did not match its recomputed BLAKE3 hash.
    EntryHashMismatch {
        index: usize,
        expected: Blake3Hash,
        actual: Blake3Hash,
    },
    /// A digest check failed (e.g., tampered backup content or payload).
    DigestMismatch {
        label: String,
        expected: Blake3Hash,
        actual: Blake3Hash,
    },
}

impl fmt::Display for IntegrityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength {
                kind,
                expected,
                actual,
            } => write!(
                f,
                "invalid {kind} length: expected {expected} bytes, got {actual}"
            ),
            Self::InvalidHex(msg) => write!(f, "invalid hex digest: {msg}"),
            Self::InvalidKey(msg) => write!(f, "invalid ML-DSA-65 key: {msg}"),
            Self::ContextTooLong { actual } => write!(
                f,
                "ML-DSA-65 context length {actual} exceeds maximum {MAX_ML_DSA_65_CONTEXT_LEN}"
            ),
            Self::SigningFailed(msg) => write!(f, "ML-DSA-65 signing failed: {msg}"),
            Self::VerificationFailed => write!(f, "ML-DSA-65 signature verification failed"),
            Self::Serialization(msg) => write!(f, "integrity postcard serialization error: {msg}"),
            Self::SequenceMismatch {
                index,
                expected,
                actual,
            } => write!(
                f,
                "ledger sequence mismatch at entry {index}: expected {expected}, got {actual}"
            ),
            Self::BrokenLink {
                index,
                expected,
                actual,
            } => write!(
                f,
                "broken ledger hash link at entry {index}: expected prev_hash {expected}, got {actual}"
            ),
            Self::EntryHashMismatch {
                index,
                expected,
                actual,
            } => write!(
                f,
                "ledger entry hash mismatch at entry {index}: expected {expected}, got {actual}"
            ),
            Self::DigestMismatch {
                label,
                expected,
                actual,
            } => write!(
                f,
                "BLAKE3 digest mismatch for {label}: expected {expected}, got {actual}"
            ),
        }
    }
}

impl std::error::Error for IntegrityError {}

/// Length in bytes of a BLAKE3 digest.
pub const BLAKE3_HASH_LEN: usize = 32;

/// A 32-byte BLAKE3 cryptographic digest.
#[allow(clippy::derived_hash_with_manual_eq)]
#[derive(Clone, Copy, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[repr(transparent)]
pub struct Blake3Hash([u8; BLAKE3_HASH_LEN]);

impl PartialEq for Blake3Hash {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        blake3::Hash::from(self.0) == blake3::Hash::from(other.0)
    }
}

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
        crate::codec::encode_hex_lower(&self.0)
    }

    /// Decode a 64-character hexadecimal string into a [`Blake3Hash`].
    pub fn from_hex(hex: &str) -> Result<Self, IntegrityError> {
        crate::codec::decode_hex_array::<BLAKE3_HASH_LEN>(hex)
            .map(Self)
            .map_err(|err| match err {
                crate::codec::HexDecodeError::InvalidLength { expected, actual } => {
                    IntegrityError::InvalidHex(format!(
                        "expected {expected} hex chars, got {actual}"
                    ))
                }
                crate::codec::HexDecodeError::InvalidByte { offset, .. } => {
                    IntegrityError::InvalidHex(format!("invalid hex byte at offset {offset}"))
                }
                crate::codec::HexDecodeError::OddLength { actual } => IntegrityError::InvalidHex(
                    format!("expected {} hex chars, got {actual}", BLAKE3_HASH_LEN * 2),
                ),
            })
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

/// Constant-time 32-byte digest comparison backed by `blake3::Hash` equality (`constant_time_eq`).
#[inline]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    blake3::Hash::from(*a) == blake3::Hash::from(*b)
}

struct Blake3Flavor {
    hasher: blake3::Hasher,
}

impl Blake3Flavor {
    #[inline]
    fn new() -> Self {
        Self {
            hasher: blake3::Hasher::new(),
        }
    }
}

impl postcard::ser_flavors::Flavor for Blake3Flavor {
    type Output = Blake3Hash;

    #[inline]
    fn try_push(&mut self, data: u8) -> postcard::Result<()> {
        self.hasher.update(&[data]);
        Ok(())
    }

    #[inline]
    fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
        self.hasher.update(data);
        Ok(())
    }

    #[inline]
    fn finalize(self) -> postcard::Result<Self::Output> {
        Ok(Blake3Hash(*self.hasher.finalize().as_bytes()))
    }
}

/// Serialize `value` using binary `postcard` and return its BLAKE3 digest by streaming
/// directly into `blake3::Hasher` without allocating an intermediate `Vec<u8>`.
pub fn blake3_hash_postcard<T: Serialize>(value: &T) -> Result<Blake3Hash, IntegrityError> {
    postcard::serialize_with_flavor(value, Blake3Flavor::new())
        .map_err(|err| IntegrityError::Serialization(err.to_string()))
}

/// Computes a FIPS 180-4 SHA-256 digest of `data` without external crate dependencies.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress = |state: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(hh);
    };

    let (chunks, rem) = data.as_chunks::<64>();
    for block in chunks {
        compress(&mut h, block);
    }

    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_bits = (data.len() as u64).wrapping_mul(8);
    let pad_len = if rem.len() + 1 + 8 <= 64 { 64 } else { 128 };
    pad[pad_len - 8..pad_len].copy_from_slice(&total_bits.to_be_bytes());

    let first: &[u8; 64] = pad[..64].try_into().expect("64-byte block");
    compress(&mut h, first);
    if pad_len == 128 {
        let second: &[u8; 64] = pad[64..128].try_into().expect("64-byte block");
        compress(&mut h, second);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes a lowercase 64-character hexadecimal FIPS 180-4 SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    crate::codec::encode_hex_lower(&digest)
}

/// Length in bytes of a FIPS 204 ML-DSA-65 public key.
#[cfg(feature = "pqc")]
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;

/// Length in bytes of a FIPS 204 ML-DSA-65 secret key.
#[cfg(feature = "pqc")]
pub const ML_DSA_65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;

/// Length in bytes of a FIPS 204 ML-DSA-65 signature.
#[cfg(feature = "pqc")]
pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;

/// Length in bytes of an ML-DSA-65 key generation or signing seed.
#[cfg(feature = "pqc")]
pub const ML_DSA_65_SEED_LEN: usize = 32;

/// Maximum length in bytes of the FIPS 204 ML-DSA context string.
#[cfg(feature = "pqc")]
pub const ML_DSA_65_MAX_CONTEXT_LEN: usize = MAX_ML_DSA_65_CONTEXT_LEN;

/// A FIPS 204 ML-DSA-65 digital signature (3,309 bytes).
#[cfg(feature = "pqc")]
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa65Signature {
    bytes: Box<[u8; ML_DSA_65_SIGNATURE_LEN]>,
}

#[cfg(feature = "pqc")]
impl MlDsa65Signature {
    /// Construct a signature from a fixed-size byte array.
    pub fn from_bytes(bytes: [u8; ML_DSA_65_SIGNATURE_LEN]) -> Self {
        Self {
            bytes: Box::new(bytes),
        }
    }

    /// Construct a signature from a byte slice, rejecting lengths other than 3,309.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, IntegrityError> {
        let array: [u8; ML_DSA_65_SIGNATURE_LEN] =
            slice
                .try_into()
                .map_err(|_| IntegrityError::InvalidLength {
                    kind: "ML-DSA-65 signature",
                    expected: ML_DSA_65_SIGNATURE_LEN,
                    actual: slice.len(),
                })?;
        Ok(Self::from_bytes(array))
    }

    /// Borrow the fixed-size signature bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_SIGNATURE_LEN] {
        &self.bytes
    }

    /// Borrow the signature as a byte slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

#[cfg(feature = "pqc")]
impl fmt::Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65Signature")
            .field("len", &ML_DSA_65_SIGNATURE_LEN)
            .field("digest", &blake3_hash(self.as_slice()))
            .finish()
    }
}

#[cfg(feature = "pqc")]
impl Serialize for MlDsa65Signature {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bytes(self.as_slice())
    }
}

#[cfg(feature = "pqc")]
impl<'de> Deserialize<'de> for MlDsa65Signature {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = Vec::<u8>::deserialize(deserializer)?;
        Self::try_from_slice(&raw).map_err(serde::de::Error::custom)
    }
}

/// A FIPS 204 ML-DSA-65 public key (1,952 bytes) with cached verification state.
#[cfg(feature = "pqc")]
#[derive(Clone)]
pub struct MlDsa65PublicKey {
    inner: Box<ml_dsa_65::PublicKey>,
}

#[cfg(feature = "pqc")]
impl MlDsa65PublicKey {
    /// Deserialize and validate an ML-DSA-65 public key from its 1,952-byte FIPS 204 encoding.
    pub fn try_from_bytes(bytes: [u8; ML_DSA_65_PUBLIC_KEY_LEN]) -> Result<Self, IntegrityError> {
        let pk = ml_dsa_65::PublicKey::try_from_bytes(bytes)
            .map_err(|err| IntegrityError::InvalidKey(err.to_string()))?;
        Ok(Self {
            inner: Box::new(pk),
        })
    }

    /// Deserialize and validate an ML-DSA-65 public key from a byte slice.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, IntegrityError> {
        let array: [u8; ML_DSA_65_PUBLIC_KEY_LEN] =
            slice
                .try_into()
                .map_err(|_| IntegrityError::InvalidLength {
                    kind: "ML-DSA-65 public key",
                    expected: ML_DSA_65_PUBLIC_KEY_LEN,
                    actual: slice.len(),
                })?;
        Self::try_from_bytes(array)
    }

    /// Encode this public key to its 1,952-byte FIPS 204 representation.
    pub fn to_bytes(&self) -> [u8; ML_DSA_65_PUBLIC_KEY_LEN] {
        (*self.inner).clone().into_bytes()
    }

    /// Return the BLAKE3 key identifier (fingerprint) of this public key.
    pub fn key_id(&self) -> Blake3Hash {
        blake3_hash(&self.to_bytes())
    }

    /// Verify a FIPS 204 ML-DSA-65 `signature` over `message` and `context`.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &MlDsa65Signature, context: &[u8]) -> bool {
        self.inner.verify(message, signature.as_bytes(), context)
    }

    /// Verify a FIPS 204 ML-DSA-65 `signature`, returning [`IntegrityError`] on failure.
    pub fn verify_strict(
        &self,
        message: &[u8],
        signature: &MlDsa65Signature,
        context: &[u8],
    ) -> Result<(), IntegrityError> {
        if context.len() > ML_DSA_65_MAX_CONTEXT_LEN {
            return Err(IntegrityError::ContextTooLong {
                actual: context.len(),
            });
        }
        if self.verify(message, signature, context) {
            Ok(())
        } else {
            Err(IntegrityError::VerificationFailed)
        }
    }
}

#[cfg(feature = "pqc")]
impl PartialEq for MlDsa65PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

#[cfg(feature = "pqc")]
impl Eq for MlDsa65PublicKey {}

#[cfg(feature = "pqc")]
impl fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65PublicKey")
            .field("key_id", &self.key_id())
            .finish()
    }
}

#[cfg(feature = "pqc")]
impl Serialize for MlDsa65PublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bytes(&self.to_bytes())
    }
}

#[cfg(feature = "pqc")]
impl<'de> Deserialize<'de> for MlDsa65PublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = Vec::<u8>::deserialize(deserializer)?;
        Self::try_from_slice(&raw).map_err(serde::de::Error::custom)
    }
}

/// A FIPS 204 ML-DSA-65 secret signing key (4,032 bytes), zeroized on drop.
#[cfg(feature = "pqc")]
#[derive(Clone)]
pub struct MlDsa65SecretKey {
    inner: Box<ml_dsa_65::PrivateKey>,
}

#[cfg(feature = "pqc")]
impl MlDsa65SecretKey {
    /// Deserialize and validate an ML-DSA-65 secret key from its 4,032-byte FIPS 204 encoding.
    pub fn try_from_bytes(bytes: [u8; ML_DSA_65_SECRET_KEY_LEN]) -> Result<Self, IntegrityError> {
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(bytes)
            .map_err(|err| IntegrityError::InvalidKey(err.to_string()))?;
        Ok(Self {
            inner: Box::new(sk),
        })
    }

    /// Deserialize and validate an ML-DSA-65 secret key from a byte slice.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, IntegrityError> {
        let array: [u8; ML_DSA_65_SECRET_KEY_LEN] =
            slice
                .try_into()
                .map_err(|_| IntegrityError::InvalidLength {
                    kind: "ML-DSA-65 secret key",
                    expected: ML_DSA_65_SECRET_KEY_LEN,
                    actual: slice.len(),
                })?;
        Self::try_from_bytes(array)
    }

    /// Encode this secret key to its 4,032-byte FIPS 204 representation.
    pub fn to_bytes(&self) -> [u8; ML_DSA_65_SECRET_KEY_LEN] {
        (*self.inner).clone().into_bytes()
    }

    /// Derive the corresponding [`MlDsa65PublicKey`].
    pub fn public_key(&self) -> MlDsa65PublicKey {
        MlDsa65PublicKey {
            inner: Box::new(self.inner.get_public_key()),
        }
    }

    /// Sign `message` with `context` using the OS CSPRNG (hedged FIPS 204 ML-DSA-65).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
        if context.len() > ML_DSA_65_MAX_CONTEXT_LEN {
            return Err(IntegrityError::ContextTooLong {
                actual: context.len(),
            });
        }
        let sig = self
            .inner
            .try_sign(message, context)
            .map_err(|err| IntegrityError::SigningFailed(err.to_string()))?;
        Ok(MlDsa65Signature::from_bytes(sig))
    }

    /// Sign `message` with `context` using the FIPS 204 deterministic variant (`rnd = 0^32`).
    ///
    /// Works identically on both native targets and `wasm32-unknown-unknown`.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<MlDsa65Signature, IntegrityError> {
        self.sign_with_seed(&[0u8; ML_DSA_65_SEED_LEN], message, context)
    }

    /// Sign `message` with `context` using an explicit 32-byte signing `seed`.
    ///
    /// Works identically on both native targets and `wasm32-unknown-unknown`.
    pub fn sign_with_seed(
        &self,
        seed: &[u8; ML_DSA_65_SEED_LEN],
        message: &[u8],
        context: &[u8],
    ) -> Result<MlDsa65Signature, IntegrityError> {
        if context.len() > ML_DSA_65_MAX_CONTEXT_LEN {
            return Err(IntegrityError::ContextTooLong {
                actual: context.len(),
            });
        }
        let sig = self
            .inner
            .try_sign_with_seed(seed, message, context)
            .map_err(|err| IntegrityError::SigningFailed(err.to_string()))?;
        Ok(MlDsa65Signature::from_bytes(sig))
    }
}

#[cfg(feature = "pqc")]
impl fmt::Debug for MlDsa65SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65SecretKey")
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

/// A FIPS 204 ML-DSA-65 public/secret keypair.
#[cfg(feature = "pqc")]
#[derive(Clone, Debug)]
pub struct MlDsa65Keypair {
    public: MlDsa65PublicKey,
    secret: MlDsa65SecretKey,
}

#[cfg(feature = "pqc")]
impl MlDsa65Keypair {
    /// Generate a fresh ML-DSA-65 keypair using the OS CSPRNG.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Result<Self, IntegrityError> {
        let (pk, sk) = ml_dsa_65::KG::try_keygen()
            .map_err(|err| IntegrityError::SigningFailed(err.to_string()))?;
        Ok(Self {
            public: MlDsa65PublicKey {
                inner: Box::new(pk),
            },
            secret: MlDsa65SecretKey {
                inner: Box::new(sk),
            },
        })
    }

    /// Deterministically derive an ML-DSA-65 keypair from a 32-byte seed (`xi`).
    ///
    /// Works identically on both native targets and `wasm32-unknown-unknown`.
    pub fn from_seed(seed: &[u8; ML_DSA_65_SEED_LEN]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Self {
            public: MlDsa65PublicKey {
                inner: Box::new(pk),
            },
            secret: MlDsa65SecretKey {
                inner: Box::new(sk),
            },
        }
    }

    /// Borrow the public key.
    #[inline]
    pub fn public_key(&self) -> &MlDsa65PublicKey {
        &self.public
    }

    /// Borrow the secret key.
    #[inline]
    pub fn secret_key(&self) -> &MlDsa65SecretKey {
        &self.secret
    }

    /// Consume the keypair into its `(public, secret)` components.
    #[inline]
    pub fn into_parts(self) -> (MlDsa65PublicKey, MlDsa65SecretKey) {
        (self.public, self.secret)
    }
}

const LEDGER_DOMAIN_SEPARATOR: &[u8] = b"cordis:integrity:ledger:v1\0";

/// A single hash-chained entry in an [`IntegrityLedger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    /// Zero-based monotonically increasing sequence number.
    pub seq: u64,
    /// The `entry_hash` of the previous entry, or [`Blake3Hash::ZERO`] for `seq == 0`.
    pub prev_hash: Blake3Hash,
    /// BLAKE3 digest of the transition or artifact payload.
    pub payload_hash: Blake3Hash,
    /// Domain label describing the entry kind (e.g., `"journal.set"`, `"backup.create"`).
    pub kind: String,
    /// Domain-separated BLAKE3 digest binding `(seq, prev_hash, payload_hash, kind)`.
    pub entry_hash: Blake3Hash,
}

impl LedgerEntry {
    /// Compute the canonical domain-separated BLAKE3 hash for a ledger entry.
    pub fn compute_entry_hash(
        seq: u64,
        prev_hash: &Blake3Hash,
        payload_hash: &Blake3Hash,
        kind: &str,
    ) -> Blake3Hash {
        let mut hasher = Blake3Hasher::new();
        hasher
            .update(LEDGER_DOMAIN_SEPARATOR)
            .update(&seq.to_le_bytes())
            .update(prev_hash.as_bytes())
            .update(payload_hash.as_bytes())
            .update_len_prefixed(kind.as_bytes());
        hasher.finalize()
    }

    /// Recompute and check whether `self.entry_hash` matches this entry's fields.
    #[must_use]
    pub fn verify_hash(&self) -> bool {
        Self::compute_entry_hash(self.seq, &self.prev_hash, &self.payload_hash, &self.kind)
            == self.entry_hash
    }
}

/// Append-only, `postcard`-serializable BLAKE3 hash chain for verifiable audit trails.
///
/// - **Append**: O(1)
/// - **Head query**: O(1)
/// - **Indexed lookup by `seq`**: O(1)
/// - **Full chain verification**: O(n)
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IntegrityLedger {
    entries: Vec<LedgerEntry>,
}

/// Alias for [`IntegrityLedger`] emphasizing its hash-chain structure.
pub type HashChain = IntegrityLedger;

impl IntegrityLedger {
    /// Create an empty ledger with head [`Blake3Hash::ZERO`].
    #[inline]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Construct a ledger from raw entries without verifying them.
    ///
    /// Call [`Self::verify`] before trusting entries constructed this way.
    #[inline]
    pub fn from_entries_unverified(entries: Vec<LedgerEntry>) -> Self {
        Self { entries }
    }

    /// Append a new entry with precomputed `payload_hash` in O(1) time.
    pub fn append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> &LedgerEntry {
        let seq = self.entries.len() as u64;
        let prev_hash = self.head();
        let kind = kind.into();
        let entry_hash = LedgerEntry::compute_entry_hash(seq, &prev_hash, &payload_hash, &kind);
        self.entries.push(LedgerEntry {
            seq,
            prev_hash,
            payload_hash,
            kind,
            entry_hash,
        });
        self.entries
            .last()
            .expect("entry was just pushed to ledger")
    }

    /// Hash raw `payload` bytes with BLAKE3 and append a new ledger entry in O(1) chain time.
    pub fn append_bytes(&mut self, kind: impl Into<String>, payload: &[u8]) -> &LedgerEntry {
        self.append(kind, blake3_hash(payload))
    }

    /// Serialize `payload` with `postcard`, hash it with BLAKE3, and append a new ledger entry.
    pub fn append_postcard<T: Serialize>(
        &mut self,
        kind: impl Into<String>,
        payload: &T,
    ) -> Result<&LedgerEntry, IntegrityError> {
        let payload_hash = blake3_hash_postcard(payload)?;
        Ok(self.append(kind, payload_hash))
    }

    /// Return the current head digest in O(1) time ([`Blake3Hash::ZERO`] if empty).
    #[inline]
    pub fn head(&self) -> Blake3Hash {
        self.entries
            .last()
            .map_or(Blake3Hash::ZERO, |entry| entry.entry_hash)
    }

    /// Return the most recent [`LedgerEntry`] in O(1) time, if non-empty.
    #[inline]
    pub fn head_entry(&self) -> Option<&LedgerEntry> {
        self.entries.last()
    }

    /// Return the entry at sequence number `seq` in O(1) time.
    #[inline]
    pub fn get(&self, seq: u64) -> Option<&LedgerEntry> {
        usize::try_from(seq)
            .ok()
            .and_then(|idx| self.entries.get(idx))
    }

    /// Borrow all ledger entries in sequence order.
    #[inline]
    pub fn entries(&self) -> &[LedgerEntry] {
        &self.entries
    }

    /// Consume the ledger and return its raw entries.
    #[inline]
    pub fn into_entries(self) -> Vec<LedgerEntry> {
        self.entries
    }

    /// Number of entries in the ledger.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the ledger contains no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Verify the entire hash chain from genesis to head in O(n) time.
    pub fn verify(&self) -> Result<(), IntegrityError> {
        let mut expected_prev = Blake3Hash::ZERO;
        for (index, entry) in self.entries.iter().enumerate() {
            let expected_seq = index as u64;
            if entry.seq != expected_seq {
                return Err(IntegrityError::SequenceMismatch {
                    index,
                    expected: expected_seq,
                    actual: entry.seq,
                });
            }
            if entry.prev_hash != expected_prev {
                return Err(IntegrityError::BrokenLink {
                    index,
                    expected: expected_prev,
                    actual: entry.prev_hash,
                });
            }
            let computed = LedgerEntry::compute_entry_hash(
                entry.seq,
                &entry.prev_hash,
                &entry.payload_hash,
                &entry.kind,
            );
            if entry.entry_hash != computed {
                return Err(IntegrityError::EntryHashMismatch {
                    index,
                    expected: computed,
                    actual: entry.entry_hash,
                });
            }
            expected_prev = entry.entry_hash;
        }
        Ok(())
    }

    /// Serialize this ledger to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
        postcard::to_allocvec(self).map_err(|err| IntegrityError::Serialization(err.to_string()))
    }

    /// Deserialize a ledger from binary `postcard` bytes and verify its entire hash chain.
    pub fn from_postcard_verified(bytes: &[u8]) -> Result<Self, IntegrityError> {
        let (ledger, trailing): (Self, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|err| IntegrityError::Serialization(err.to_string()))?;
        if !trailing.is_empty() {
            return Err(IntegrityError::Serialization(
                "unexpected trailing bytes after ledger".to_string(),
            ));
        }
        ledger.verify()?;
        Ok(ledger)
    }

    /// Sign the current head state of this ledger with an ML-DSA-65 secret key using the OS CSPRNG
    /// (hedged FIPS 204 ML-DSA-65), returning a detached [`LedgerCheckpoint`] sidecar.
    #[cfg(all(feature = "pqc", not(target_arch = "wasm32")))]
    pub fn sign_checkpoint(
        &self,
        secret_key: &MlDsa65SecretKey,
    ) -> Result<LedgerCheckpoint, IntegrityError> {
        self.verify()?;
        let entry_count = self.entries.len() as u64;
        let head_hash = self.head();
        let key_id = secret_key.public_key().key_id();
        let payload = LedgerCheckpoint::signing_payload(
            LEDGER_CHECKPOINT_VERSION,
            entry_count,
            &head_hash,
            &key_id,
        );
        let signature = secret_key.sign(payload.as_bytes(), LEDGER_CHECKPOINT_CONTEXT)?;
        Ok(LedgerCheckpoint {
            version: LEDGER_CHECKPOINT_VERSION,
            entry_count,
            head_hash,
            key_id,
            signature,
        })
    }

    /// Sign the current head state of this ledger with an ML-DSA-65 secret key using deterministic
    /// FIPS 204 ML-DSA-65 (`rnd = 0^32`), returning a detached [`LedgerCheckpoint`] sidecar.
    ///
    /// Works identically on both native targets and `wasm32-unknown-unknown`.
    #[cfg(feature = "pqc")]
    pub fn sign_checkpoint_deterministic(
        &self,
        secret_key: &MlDsa65SecretKey,
    ) -> Result<LedgerCheckpoint, IntegrityError> {
        self.verify()?;
        let entry_count = self.entries.len() as u64;
        let head_hash = self.head();
        let key_id = secret_key.public_key().key_id();
        let payload = LedgerCheckpoint::signing_payload(
            LEDGER_CHECKPOINT_VERSION,
            entry_count,
            &head_hash,
            &key_id,
        );
        let signature =
            secret_key.sign_deterministic(payload.as_bytes(), LEDGER_CHECKPOINT_CONTEXT)?;
        Ok(LedgerCheckpoint {
            version: LEDGER_CHECKPOINT_VERSION,
            entry_count,
            head_hash,
            key_id,
            signature,
        })
    }

    /// Verify both this ledger's hash chain and a detached [`LedgerCheckpoint`] against `public_key`.
    #[cfg(feature = "pqc")]
    pub fn verify_checkpoint(
        &self,
        checkpoint: &LedgerCheckpoint,
        public_key: &MlDsa65PublicKey,
    ) -> Result<(), IntegrityError> {
        if checkpoint.version != LEDGER_CHECKPOINT_VERSION {
            return Err(IntegrityError::Serialization(format!(
                "unsupported ledger checkpoint version {} (expected {})",
                checkpoint.version, LEDGER_CHECKPOINT_VERSION
            )));
        }
        self.verify()?;
        let actual_count = self.entries.len() as u64;
        if checkpoint.entry_count != actual_count {
            return Err(IntegrityError::SequenceMismatch {
                index: self.entries.len(),
                expected: checkpoint.entry_count,
                actual: actual_count,
            });
        }
        let actual_head = self.head();
        if checkpoint.head_hash != actual_head {
            return Err(IntegrityError::DigestMismatch {
                label: "ledger checkpoint head".to_string(),
                expected: checkpoint.head_hash,
                actual: actual_head,
            });
        }
        if checkpoint.key_id != public_key.key_id() {
            return Err(IntegrityError::VerificationFailed);
        }
        let payload = LedgerCheckpoint::signing_payload(
            checkpoint.version,
            checkpoint.entry_count,
            &checkpoint.head_hash,
            &checkpoint.key_id,
        );
        public_key.verify_strict(
            payload.as_bytes(),
            &checkpoint.signature,
            LEDGER_CHECKPOINT_CONTEXT,
        )
    }
}

/// Current binary format version of [`LedgerCheckpoint`].
#[cfg(feature = "pqc")]
pub const LEDGER_CHECKPOINT_VERSION: u16 = 1;

/// FIPS 204 ML-DSA-65 domain-separation context for integrity ledger checkpoints.
#[cfg(feature = "pqc")]
pub const LEDGER_CHECKPOINT_CONTEXT: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";

/// Detached checkpoint sidecar extension appended to ledger paths (`<ledger>.sig`).
#[cfg(feature = "pqc")]
pub const LEDGER_CHECKPOINT_SIDECAR_EXT: &str = "sig";

#[cfg(feature = "pqc")]
const LEDGER_CHECKPOINT_PAYLOAD_DOMAIN: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";

/// Detached `postcard`-encoded FIPS 204 ML-DSA-65 checkpoint sidecar authenticating
/// the head state of an [`IntegrityLedger`].
#[cfg(feature = "pqc")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerCheckpoint {
    /// Binary format version (must equal [`LEDGER_CHECKPOINT_VERSION`]).
    pub version: u16,
    /// Total number of entries in the ledger at the checkpointed head.
    pub entry_count: u64,
    /// Head BLAKE3 hash of the ledger ([`Blake3Hash::ZERO`] for an empty ledger).
    pub head_hash: Blake3Hash,
    /// 32-byte BLAKE3 fingerprint (`MlDsa65PublicKey::key_id`) of the signing key.
    pub key_id: Blake3Hash,
    /// FIPS 204 ML-DSA-65 signature (3,309 bytes) over the canonical checkpoint payload.
    pub signature: MlDsa65Signature,
}

#[cfg(feature = "pqc")]
impl LedgerCheckpoint {
    /// Compute the canonical domain-separated BLAKE3 payload signed by ML-DSA-65,
    /// binding `(version, entry_count, head_hash, key_id)`.
    pub fn signing_payload(
        version: u16,
        entry_count: u64,
        head_hash: &Blake3Hash,
        key_id: &Blake3Hash,
    ) -> Blake3Hash {
        let mut hasher = Blake3Hasher::new();
        hasher
            .update(LEDGER_CHECKPOINT_PAYLOAD_DOMAIN)
            .update(&version.to_le_bytes())
            .update(&entry_count.to_le_bytes())
            .update(head_hash.as_bytes())
            .update(key_id.as_bytes());
        hasher.finalize()
    }

    /// Serialize this checkpoint to strict binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
        postcard::to_allocvec(self).map_err(|err| IntegrityError::Serialization(err.to_string()))
    }

    /// Deserialize a [`LedgerCheckpoint`] from strict binary `postcard` bytes,
    /// rejecting trailing bytes and unsupported format versions.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
        let (checkpoint, trailing): (Self, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|err| IntegrityError::Serialization(err.to_string()))?;
        if !trailing.is_empty() {
            return Err(IntegrityError::Serialization(format!(
                "unexpected {} trailing byte(s) after ledger checkpoint",
                trailing.len()
            )));
        }
        if checkpoint.version != LEDGER_CHECKPOINT_VERSION {
            return Err(IntegrityError::Serialization(format!(
                "unsupported ledger checkpoint version {} (expected {})",
                checkpoint.version, LEDGER_CHECKPOINT_VERSION
            )));
        }
        Ok(checkpoint)
    }

    /// Return the detached sidecar path `<ledger_path>.sig` for a ledger file.
    pub fn sidecar_path_for(ledger_path: &std::path::Path) -> std::path::PathBuf {
        let mut os = ledger_path.as_os_str().to_os_string();
        os.push(".");
        os.push(LEDGER_CHECKPOINT_SIDECAR_EXT);
        std::path::PathBuf::from(os)
    }
}
