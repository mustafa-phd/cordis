#![forbid(unsafe_code)]

//! BLAKE3 hashing, post-quantum cryptography (FIPS 204 ML-DSA-65 & FIPS 203 ML-KEM-768),
//! revocation-aware trust stores, signed envelopes, and tamper-evident audit ledgers.
//!
//! # Audit Status
//!
//! The `fips204` (FIPS 204 ML-DSA-65) and `fips203` (FIPS 203 ML-KEM-768) crates used under
//! the `pqc` feature implement the NIST post-quantum standards in pure Rust, but have not
//! undergone an independent third-party cryptographic audit. Review their audit status before
//! relying on them for high-assurance production deployments.

use serde::Serialize;
use std::fmt;
use std::path::{Path, PathBuf};

#[cfg(feature = "ledger")]
pub mod ledger;
#[cfg(feature = "pqc")]
pub mod pqc;

#[cfg(feature = "ledger")]
pub use ledger::*;
#[cfg(feature = "pqc")]
pub use pqc::*;

pub const BLAKE3_HASH_LEN: usize = 32;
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
    VerificationFailed,
    BadCiphertext(String),
    RevokedKey(Blake3Hash),
    UntrustedKey(Blake3Hash),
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
    Truncated {
        offset: usize,
    },
    ForgedCheckpoint {
        height: u64,
    },
    Io(String),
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
            Self::InvalidHex(m) => write!(f, "invalid hex digest: {m}"),
            Self::InvalidKey(m) => write!(f, "invalid key: {m}"),
            Self::ContextTooLong { actual } => write!(
                f,
                "ML-DSA-65 context length {actual} exceeds maximum {MAX_ML_DSA_65_CONTEXT_LEN}"
            ),
            Self::SigningFailed(m) => write!(f, "ML-DSA-65 signing failed: {m}"),
            Self::VerificationFailed => f.write_str("ML-DSA-65 signature verification failed"),
            Self::BadCiphertext(m) => write!(f, "invalid ML-KEM-768 ciphertext: {m}"),
            Self::RevokedKey(id) => write!(f, "ML-DSA-65 key {id} is revoked"),
            Self::UntrustedKey(id) => write!(f, "ML-DSA-65 key {id} is not trusted"),
            Self::Serialization(m) => write!(f, "integrity postcard serialization error: {m}"),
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
            Self::LimitExceeded {
                kind,
                limit,
                actual,
            } => write!(f, "{kind} limit exceeded: max {limit}, got {actual}"),
            Self::Truncated { offset } => {
                write!(f, "ledger stream truncated at byte offset {offset}")
            }
            Self::ForgedCheckpoint { height } => {
                write!(f, "forged ledger checkpoint at height {height}")
            }
            Self::Io(m) => write!(f, "integrity I/O error: {m}"),
        }
    }
}

impl std::error::Error for IntegrityError {}

pub(crate) fn to_arr<const N: usize>(
    slice: &[u8],
    kind: &'static str,
) -> Result<[u8; N], IntegrityError> {
    slice.try_into().map_err(|_| IntegrityError::InvalidLength {
        kind,
        expected: N,
        actual: slice.len(),
    })
}

pub(crate) fn ser_err(e: impl fmt::Display) -> IntegrityError {
    IntegrityError::Serialization(e.to_string())
}

pub fn sidecar_path_for(path: &Path, ext: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".");
    os.push(ext);
    PathBuf::from(os)
}

#[inline]
pub fn blake3_hash(d: &[u8]) -> Blake3Hash {
    Blake3Hash(*blake3::hash(d).as_bytes())
}

#[inline]
pub fn blake3_keyed_hash(k: &[u8; BLAKE3_HASH_LEN], d: &[u8]) -> Blake3Hash {
    Blake3Hash(*blake3::keyed_hash(k, d).as_bytes())
}

#[inline]
pub fn blake3_derive_key(c: &str, m: &[u8]) -> Blake3Hash {
    Blake3Hash(blake3::derive_key(c, m))
}

#[inline]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    blake3::Hash::from(*a) == blake3::Hash::from(*b)
}

pub fn blake3_hash_postcard<T: Serialize>(v: &T) -> Result<Blake3Hash, IntegrityError> {
    postcard::serialize_with_flavor(v, Blake3Flavor(blake3::Hasher::new())).map_err(ser_err)
}

pub fn sha256_hex(d: &[u8]) -> String {
    cordis_core::codec::encode_hex_lower(&sha256_bytes(d))
}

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
    let mut h = [
        0x6a09e667u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let compress = |st: &mut [u32; 8], blk: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, c) in blk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*c);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *st;
        for i in 0..64 {
            let t1 = hh
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ ((!e) & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add((a & b) ^ (a & c) ^ (b & c));
            (hh, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
        }
        for (s, v) in st.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *s = s.wrapping_add(v);
        }
    };
    let (chunks, rem) = data.as_chunks::<64>();
    for blk in chunks {
        compress(&mut h, blk);
    }
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let n = if rem.len() + 9 <= 64 { 64 } else { 128 };
    pad[n - 8..n].copy_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for blk in pad[..n].as_chunks::<64>().0 {
        compress(&mut h, blk);
    }
    let mut out = [0u8; 32];
    for (i, w) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
    }
    out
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
        cordis_core::codec::encode_hex_lower(&self.0)
    }

    pub fn from_hex(h: &str) -> Result<Self, IntegrityError> {
        cordis_core::codec::decode_hex_array::<BLAKE3_HASH_LEN>(h)
            .map(Self)
            .map_err(|e| IntegrityError::InvalidHex(e.to_string()))
    }
}

impl fmt::Debug for Blake3Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Blake3Hash({})", self.to_hex())
    }
}

impl PartialEq for Blake3Hash {
    #[inline]
    fn eq(&self, o: &Self) -> bool {
        blake3::Hash::from(self.0) == blake3::Hash::from(o.0)
    }
}

impl fmt::Display for Blake3Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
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
    pub fn new() -> Self {
        Self {
            inner: blake3::Hasher::new(),
        }
    }

    pub fn update(&mut self, i: &[u8]) -> &mut Self {
        self.inner.update(i);
        self
    }

    pub fn update_len_prefixed(&mut self, i: &[u8]) -> &mut Self {
        self.inner.update(&(i.len() as u64).to_le_bytes()).update(i);
        self
    }

    pub fn finalize(&self) -> Blake3Hash {
        Blake3Hash(*self.inner.finalize().as_bytes())
    }
}

struct Blake3Flavor(blake3::Hasher);

impl postcard::ser_flavors::Flavor for Blake3Flavor {
    type Output = Blake3Hash;

    fn try_push(&mut self, b: u8) -> postcard::Result<()> {
        self.0.update(&[b]);
        Ok(())
    }

    fn try_extend(&mut self, b: &[u8]) -> postcard::Result<()> {
        self.0.update(b);
        Ok(())
    }

    fn finalize(self) -> postcard::Result<Blake3Hash> {
        Ok(Blake3Hash(*self.0.finalize().as_bytes()))
    }
}
