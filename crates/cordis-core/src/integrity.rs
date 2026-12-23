//! Post-quantum (FIPS 204 ML-DSA-65) signatures, BLAKE3/SHA-256 hashing, and verifiable hash-chain ledger.

use serde::{Deserialize, Serialize, de::DeserializeSeed};
use std::collections::VecDeque;
use std::fmt;
use std::sync::OnceLock;

const MAX_ML_DSA_65_CONTEXT_LEN: usize = 255;
pub const BLAKE3_HASH_LEN: usize = 32;
pub const DEFAULT_LEDGER_MAX_ENTRIES: usize = 65_536;
const LEDGER_DOMAIN: &[u8] = b"cordis:integrity:ledger:v1\0";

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
            Self::InvalidKey(m) => write!(f, "invalid ML-DSA-65 key: {m}"),
            Self::ContextTooLong { actual } => write!(
                f,
                "ML-DSA-65 context length {actual} exceeds maximum {MAX_ML_DSA_65_CONTEXT_LEN}"
            ),
            Self::SigningFailed(m) => write!(f, "ML-DSA-65 signing failed: {m}"),
            Self::VerificationFailed => f.write_str("ML-DSA-65 signature verification failed"),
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
        }
    }
}

impl std::error::Error for IntegrityError {}

fn to_arr<const N: usize>(slice: &[u8], kind: &'static str) -> Result<[u8; N], IntegrityError> {
    slice.try_into().map_err(|_| IntegrityError::InvalidLength {
        kind,
        expected: N,
        actual: slice.len(),
    })
}

fn ser_err(e: impl fmt::Display) -> IntegrityError {
    IntegrityError::Serialization(e.to_string())
}

fn peek_postcard_seq_len(bytes: &[u8]) -> Option<usize> {
    let mut out = 0usize;
    let mut shift = 0u32;
    for &b in bytes.iter().take(10) {
        let part = usize::from(b & 0x7f);
        let shifted = part.checked_shl(shift)?;
        if (shifted >> shift) != part {
            return None;
        }
        out |= shifted;
        if b & 0x80 == 0 {
            return Some(out);
        }
        shift += 7;
    }
    None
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
    crate::codec::encode_hex_lower(&sha256_bytes(d))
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
#[derive(Clone, Copy, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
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
        crate::codec::encode_hex_lower(&self.0)
    }

    pub fn from_hex(h: &str) -> Result<Self, IntegrityError> {
        crate::codec::decode_hex_array::<BLAKE3_HASH_LEN>(h)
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
impl_default_new!(Blake3Hasher);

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    pub prev_hash: Blake3Hash,
    pub payload_hash: Blake3Hash,
    pub kind: String,
    pub entry_hash: Blake3Hash,
}

impl LedgerEntry {
    fn compute_entry_hash(
        seq: u64,
        prev: &Blake3Hash,
        payload: &Blake3Hash,
        kind: &str,
    ) -> Blake3Hash {
        let mut h = Blake3Hasher::new();
        h.update(LEDGER_DOMAIN)
            .update(&seq.to_le_bytes())
            .update(prev.as_bytes())
            .update(payload.as_bytes())
            .update_len_prefixed(kind.as_bytes());
        h.finalize()
    }

    #[must_use]
    pub fn verify_hash(&self) -> bool {
        Self::compute_entry_hash(self.seq, &self.prev_hash, &self.payload_hash, &self.kind)
            == self.entry_hash
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerDecodeLimits {
    pub max_bytes: usize,
    pub max_entries: usize,
    pub max_kind_bytes: usize,
}

impl LedgerDecodeLimits {
    pub const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;
    pub const DEFAULT_MAX_ENTRIES: usize = DEFAULT_LEDGER_MAX_ENTRIES;
    pub const DEFAULT_MAX_KIND_BYTES: usize = 1024;
}

impl Default for LedgerDecodeLimits {
    fn default() -> Self {
        Self {
            max_bytes: Self::DEFAULT_MAX_BYTES,
            max_entries: Self::DEFAULT_MAX_ENTRIES,
            max_kind_bytes: Self::DEFAULT_MAX_KIND_BYTES,
        }
    }
}

struct BoundedStringSeed<'a> {
    max_bytes: usize,
    limit_err: &'a mut Option<IntegrityError>,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedStringSeed<'_> {
    type Value = String;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<String, D::Error> {
        struct V<'a> {
            max_bytes: usize,
            limit_err: &'a mut Option<IntegrityError>,
        }
        impl<'de> serde::de::Visitor<'de> for V<'_> {
            type Value = String;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded UTF-8 string")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<String, E> {
                if v.len() > self.max_bytes {
                    *self.limit_err = Some(IntegrityError::LimitExceeded {
                        kind: "ledger entry kind bytes",
                        limit: self.max_bytes,
                        actual: v.len(),
                    });
                    return Err(E::custom("kind length exceeds limit"));
                }
                Ok(v.to_owned())
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<String, E> {
                if v.len() > self.max_bytes {
                    *self.limit_err = Some(IntegrityError::LimitExceeded {
                        kind: "ledger entry kind bytes",
                        limit: self.max_bytes,
                        actual: v.len(),
                    });
                    return Err(E::custom("kind length exceeds limit"));
                }
                Ok(v)
            }
        }
        d.deserialize_str(V {
            max_bytes: self.max_bytes,
            limit_err: self.limit_err,
        })
    }
}

struct BoundedEntrySeed<'a> {
    max_kind_bytes: usize,
    limit_err: &'a mut Option<IntegrityError>,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedEntrySeed<'_> {
    type Value = LedgerEntry;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<LedgerEntry, D::Error> {
        struct V<'a> {
            max_kind_bytes: usize,
            limit_err: &'a mut Option<IntegrityError>,
        }
        impl<'de> serde::de::Visitor<'de> for V<'_> {
            type Value = LedgerEntry;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a LedgerEntry")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<LedgerEntry, A::Error> {
                let seq_num: u64 = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                let prev_hash: Blake3Hash = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                let payload_hash: Blake3Hash = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(2, &self))?;
                let kind = seq
                    .next_element_seed(BoundedStringSeed {
                        max_bytes: self.max_kind_bytes,
                        limit_err: self.limit_err,
                    })?
                    .ok_or_else(|| serde::de::Error::invalid_length(3, &self))?;
                let entry_hash: Blake3Hash = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(4, &self))?;
                Ok(LedgerEntry {
                    seq: seq_num,
                    prev_hash,
                    payload_hash,
                    kind,
                    entry_hash,
                })
            }
        }
        d.deserialize_tuple(
            5,
            V {
                max_kind_bytes: self.max_kind_bytes,
                limit_err: self.limit_err,
            },
        )
    }
}

struct BoundedLedgerSeed<'a> {
    limits: LedgerDecodeLimits,
    limit_err: &'a mut Option<IntegrityError>,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedLedgerSeed<'_> {
    type Value = IntegrityLedger;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<IntegrityLedger, D::Error> {
        struct V<'a> {
            limits: LedgerDecodeLimits,
            limit_err: &'a mut Option<IntegrityError>,
        }
        impl<'de> serde::de::Visitor<'de> for V<'_> {
            type Value = IntegrityLedger;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence of LedgerEntry items")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<IntegrityLedger, A::Error> {
                if let Some(hint) = seq.size_hint()
                    && hint > self.limits.max_entries
                {
                    *self.limit_err = Some(IntegrityError::LimitExceeded {
                        kind: "ledger entries",
                        limit: self.limits.max_entries,
                        actual: hint,
                    });
                    return Err(serde::de::Error::custom("entry count exceeds limit"));
                }
                let cap = seq
                    .size_hint()
                    .unwrap_or(0)
                    .min(self.limits.max_entries)
                    .min(1024);
                let mut entries = VecDeque::with_capacity(cap);
                while let Some(entry) = seq.next_element_seed(BoundedEntrySeed {
                    max_kind_bytes: self.limits.max_kind_bytes,
                    limit_err: self.limit_err,
                })? {
                    if entries.len() >= self.limits.max_entries {
                        *self.limit_err = Some(IntegrityError::LimitExceeded {
                            kind: "ledger entries",
                            limit: self.limits.max_entries,
                            actual: entries.len().saturating_add(1),
                        });
                        return Err(serde::de::Error::custom("entry count exceeds limit"));
                    }
                    entries.push_back(entry);
                }
                Ok(IntegrityLedger {
                    entries,
                    max_entries: self.limits.max_entries.max(1),
                    evicted_count: 0,
                    anchor_prev_hash: Blake3Hash::ZERO,
                    contiguous_cache: OnceLock::new(),
                })
            }
        }
        d.deserialize_seq(V {
            limits: self.limits,
            limit_err: self.limit_err,
        })
    }
}

pub struct IntegrityLedger {
    entries: VecDeque<LedgerEntry>,
    max_entries: usize,
    evicted_count: u64,
    anchor_prev_hash: Blake3Hash,
    contiguous_cache: OnceLock<Vec<LedgerEntry>>,
}

impl Default for IntegrityLedger {
    fn default() -> Self {
        Self::with_max_entries(DEFAULT_LEDGER_MAX_ENTRIES)
    }
}

impl Clone for IntegrityLedger {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            max_entries: self.max_entries,
            evicted_count: self.evicted_count,
            anchor_prev_hash: self.anchor_prev_hash,
            contiguous_cache: OnceLock::new(),
        }
    }
}

impl PartialEq for IntegrityLedger {
    fn eq(&self, other: &Self) -> bool {
        self.evicted_count == other.evicted_count
            && self.anchor_prev_hash == other.anchor_prev_hash
            && self.entries == other.entries
    }
}

impl Eq for IntegrityLedger {}

impl fmt::Debug for IntegrityLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntegrityLedger")
            .field("entries", &self.entries)
            .field("max_entries", &self.max_entries)
            .field("evicted_count", &self.evicted_count)
            .finish()
    }
}

impl Serialize for IntegrityLedger {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(self.entries.len()))?;
        for entry in &self.entries {
            seq.serialize_element(entry)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for IntegrityLedger {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut limit_err = None;
        BoundedLedgerSeed {
            limits: LedgerDecodeLimits::default(),
            limit_err: &mut limit_err,
        }
        .deserialize(d)
    }
}

impl IntegrityLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            max_entries: max_entries.max(1),
            evicted_count: 0,
            anchor_prev_hash: Blake3Hash::ZERO,
            contiguous_cache: OnceLock::new(),
        }
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn evicted_count(&self) -> u64 {
        self.evicted_count
    }

    pub fn total_count(&self) -> u64 {
        self.evicted_count.saturating_add(self.entries.len() as u64)
    }

    pub fn append_postcard<T: Serialize>(
        &mut self,
        kind: impl Into<String>,
        payload: &T,
    ) -> Result<&LedgerEntry, IntegrityError> {
        Ok(self.append(kind, blake3_hash_postcard(payload)?))
    }

    pub fn head(&self) -> Blake3Hash {
        self.entries
            .back()
            .map_or(self.anchor_prev_hash, |e| e.entry_hash)
    }

    pub fn get(&self, seq: u64) -> Option<&LedgerEntry> {
        seq.checked_sub(self.evicted_count)
            .and_then(|off| usize::try_from(off).ok())
            .and_then(|i| self.entries.get(i))
    }

    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, LedgerEntry> {
        self.entries.iter()
    }

    pub fn as_slices(&self) -> (&[LedgerEntry], &[LedgerEntry]) {
        self.entries.as_slices()
    }

    pub fn entries(&self) -> &[LedgerEntry] {
        let (front, back) = self.entries.as_slices();
        if back.is_empty() {
            return front;
        }
        self.contiguous_cache
            .get_or_init(|| self.entries.iter().cloned().collect())
            .as_slice()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
        crate::codec::encode_postcard(self).map_err(ser_err)
    }

    pub fn from_postcard_verified(bytes: &[u8]) -> Result<Self, IntegrityError> {
        Self::from_postcard_verified_with_limits(bytes, LedgerDecodeLimits::default())
    }

    pub fn from_postcard_verified_with_limits(
        bytes: &[u8],
        limits: LedgerDecodeLimits,
    ) -> Result<Self, IntegrityError> {
        if bytes.len() > limits.max_bytes {
            return Err(IntegrityError::LimitExceeded {
                kind: "ledger bytes",
                limit: limits.max_bytes,
                actual: bytes.len(),
            });
        }
        if let Some(claimed) = peek_postcard_seq_len(bytes)
            && claimed > limits.max_entries
        {
            return Err(IntegrityError::LimitExceeded {
                kind: "ledger entries",
                limit: limits.max_entries,
                actual: claimed,
            });
        }
        let mut limit_err = None;
        let l = crate::codec::decode_postcard_with_seed(
            BoundedLedgerSeed {
                limits,
                limit_err: &mut limit_err,
            },
            bytes,
        )
        .map_err(|e| {
            limit_err.take().unwrap_or_else(|| match e {
                postcard::Error::DeserializeBadEncoding => IntegrityError::Serialization(
                    "unexpected trailing or malformed bytes after ledger".into(),
                ),
                other => ser_err(other),
            })
        })?;
        l.verify()?;
        Ok(l)
    }

    pub fn append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> &LedgerEntry {
        let _ = self.contiguous_cache.take();
        let seq = self.total_count();
        let prev_hash = self.head();
        let kind = kind.into();
        let entry_hash = LedgerEntry::compute_entry_hash(seq, &prev_hash, &payload_hash, &kind);
        if self.entries.len() >= self.max_entries
            && let Some(evicted) = self.entries.pop_front()
        {
            self.evicted_count = self.evicted_count.saturating_add(1);
            self.anchor_prev_hash = evicted.entry_hash;
        }
        self.entries.push_back(LedgerEntry {
            seq,
            prev_hash,
            payload_hash,
            kind,
            entry_hash,
        });
        self.entries.back().expect("pushed")
    }

    pub fn verify(&self) -> Result<(), IntegrityError> {
        let mut prev = self.anchor_prev_hash;
        for (index, e) in self.entries.iter().enumerate() {
            let expected_seq = self.evicted_count.saturating_add(index as u64);
            if e.seq != expected_seq {
                return Err(IntegrityError::SequenceMismatch {
                    index,
                    expected: expected_seq,
                    actual: e.seq,
                });
            }
            if e.prev_hash != prev {
                return Err(IntegrityError::BrokenLink {
                    index,
                    expected: prev,
                    actual: e.prev_hash,
                });
            }
            let expected =
                LedgerEntry::compute_entry_hash(e.seq, &e.prev_hash, &e.payload_hash, &e.kind);
            if e.entry_hash != expected {
                return Err(IntegrityError::EntryHashMismatch {
                    index,
                    expected,
                    actual: e.entry_hash,
                });
            }
            prev = e.entry_hash;
        }
        Ok(())
    }
}

#[cfg(feature = "pqc")]
mod pqc {
    use super::*;
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, SerDes, Signer, Verifier},
    };

    pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
    pub const ML_DSA_65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;
    pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
    pub const ML_DSA_65_SEED_LEN: usize = 32;
    pub const ML_DSA_65_MAX_CONTEXT_LEN: usize = MAX_ML_DSA_65_CONTEXT_LEN;
    const LEDGER_CHECKPOINT_VERSION: u16 = 1;
    const LEDGER_CHECKPOINT_CONTEXT: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";
    const LEDGER_CHECKPOINT_SIDECAR_EXT: &str = "sig";
    const LEDGER_CHECKPOINT_DOMAIN: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";

    fn check_pqc_ctx(c: &[u8]) -> Result<(), IntegrityError> {
        (c.len() <= ML_DSA_65_MAX_CONTEXT_LEN)
            .then_some(())
            .ok_or(IntegrityError::ContextTooLong { actual: c.len() })
    }

    macro_rules! impl_pqc_serde {
        ($ty:ty, |$s:ident| => $sl:expr) => {
            impl Serialize for $ty {
                fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                    let $s = self;
                    s.serialize_bytes($sl)
                }
            }
            impl<'de> Deserialize<'de> for $ty {
                fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                    Self::try_from_slice(&Vec::<u8>::deserialize(d)?)
                        .map_err(serde::de::Error::custom)
                }
            }
        };
    }

    macro_rules! impl_pqc_key_serdes {
        ($ty:ty, $inner:ty, $len:ident, $label:literal) => {
            impl $ty {
                pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
                    <$inner>::try_from_bytes(to_arr(s, $label)?)
                        .map(|k| Self { inner: Box::new(k) })
                        .map_err(|e| IntegrityError::InvalidKey(e.to_string()))
                }

                pub fn to_bytes(&self) -> [u8; $len] {
                    (*self.inner).clone().into_bytes()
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
            f.debug_struct("MlDsa65Signature")
                .field("len", &ML_DSA_65_SIGNATURE_LEN)
                .field("digest", &blake3_hash(self.as_slice()))
                .finish()
        }
    }

    impl_pqc_serde!(MlDsa65Signature, |s| => s.as_slice());

    #[derive(Clone)]
    pub struct MlDsa65PublicKey {
        inner: Box<ml_dsa_65::PublicKey>,
    }

    impl_pqc_key_serdes!(
        MlDsa65PublicKey,
        ml_dsa_65::PublicKey,
        ML_DSA_65_PUBLIC_KEY_LEN,
        "ML-DSA-65 public key"
    );

    impl MlDsa65PublicKey {
        pub fn key_id(&self) -> Blake3Hash {
            blake3_hash(&self.to_bytes())
        }

        #[must_use]
        pub fn verify(&self, msg: &[u8], sig: &MlDsa65Signature, ctx: &[u8]) -> bool {
            self.inner.verify(msg, sig.as_bytes(), ctx)
        }

        pub fn verify_strict(
            &self,
            msg: &[u8],
            sig: &MlDsa65Signature,
            ctx: &[u8],
        ) -> Result<(), IntegrityError> {
            check_pqc_ctx(ctx)?;
            self.verify(msg, sig, ctx)
                .then_some(())
                .ok_or(IntegrityError::VerificationFailed)
        }
    }

    impl PartialEq for MlDsa65PublicKey {
        fn eq(&self, o: &Self) -> bool {
            self.to_bytes() == o.to_bytes()
        }
    }

    impl Eq for MlDsa65PublicKey {}

    impl fmt::Debug for MlDsa65PublicKey {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MlDsa65PublicKey")
                .field("key_id", &self.key_id())
                .finish()
        }
    }

    impl_pqc_serde!(MlDsa65PublicKey, |s| => &s.to_bytes());

    fn zeroize_bytes(buf: &mut [u8]) {
        buf.fill(0);
        core::hint::black_box(buf);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    #[derive(Clone)]
    pub struct MlDsa65SecretKey(Box<[u8; ML_DSA_65_SECRET_KEY_LEN]>);

    impl Drop for MlDsa65SecretKey {
        fn drop(&mut self) {
            self.0.fill(0);
            core::hint::black_box(&mut self.0);
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
    }

    impl MlDsa65SecretKey {
        pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
            let mut raw = to_arr::<ML_DSA_65_SECRET_KEY_LEN>(s, "ML-DSA-65 secret key")?;
            let res = ml_dsa_65::PrivateKey::try_from_bytes(raw);
            if let Err(e) = res {
                zeroize_bytes(&mut raw);
                return Err(IntegrityError::InvalidKey(e.to_string()));
            }
            let boxed = Box::new(raw);
            zeroize_bytes(&mut raw);
            Ok(Self(boxed))
        }

        pub fn to_bytes(&self) -> [u8; ML_DSA_65_SECRET_KEY_LEN] {
            *self.0
        }

        fn to_private_key(&self) -> Result<ml_dsa_65::PrivateKey, IntegrityError> {
            ml_dsa_65::PrivateKey::try_from_bytes(*self.0)
                .map_err(|e| IntegrityError::InvalidKey(e.to_string()))
        }

        pub fn public_key(&self) -> MlDsa65PublicKey {
            MlDsa65PublicKey {
                inner: Box::new(
                    self.to_private_key()
                        .expect("validated ML-DSA-65 secret key")
                        .get_public_key(),
                ),
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
            check_pqc_ctx(ctx)?;
            self.to_private_key()?
                .try_sign(msg, ctx)
                .map(MlDsa65Signature::from_bytes)
                .map_err(|e| IntegrityError::SigningFailed(e.to_string()))
        }

        pub fn sign_deterministic(
            &self,
            msg: &[u8],
            ctx: &[u8],
        ) -> Result<MlDsa65Signature, IntegrityError> {
            check_pqc_ctx(ctx)?;
            self.to_private_key()?
                .try_sign_with_seed(&[0u8; ML_DSA_65_SEED_LEN], msg, ctx)
                .map(MlDsa65Signature::from_bytes)
                .map_err(|e| IntegrityError::SigningFailed(e.to_string()))
        }
    }

    impl fmt::Debug for MlDsa65SecretKey {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MlDsa65SecretKey")
                .field("bytes", &"[REDACTED]")
                .finish()
        }
    }

    #[derive(Clone, Debug)]
    pub struct MlDsa65Keypair {
        public: MlDsa65PublicKey,
        secret: MlDsa65SecretKey,
    }

    impl MlDsa65Keypair {
        fn from_raw(pk: ml_dsa_65::PublicKey, sk: ml_dsa_65::PrivateKey) -> Self {
            let mut raw = sk.into_bytes();
            let secret = MlDsa65SecretKey(Box::new(raw));
            zeroize_bytes(&mut raw);
            Self {
                public: MlDsa65PublicKey {
                    inner: Box::new(pk),
                },
                secret,
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        pub fn generate() -> Result<Self, IntegrityError> {
            ml_dsa_65::KG::try_keygen()
                .map(|(pk, sk)| Self::from_raw(pk, sk))
                .map_err(|e| IntegrityError::SigningFailed(e.to_string()))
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

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct LedgerCheckpoint {
        pub version: u16,
        pub entry_count: u64,
        pub head_hash: Blake3Hash,
        pub key_id: Blake3Hash,
        pub signature: MlDsa65Signature,
    }

    impl LedgerCheckpoint {
        pub fn signing_payload(
            v: u16,
            n: u64,
            head: &Blake3Hash,
            key_id: &Blake3Hash,
        ) -> Blake3Hash {
            let mut h = Blake3Hasher::new();
            h.update(LEDGER_CHECKPOINT_DOMAIN)
                .update(&v.to_le_bytes())
                .update(&n.to_le_bytes())
                .update(head.as_bytes())
                .update(key_id.as_bytes());
            h.finalize()
        }

        pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
            crate::codec::encode_postcard(self).map_err(ser_err)
        }

        pub fn sidecar_path_for(p: &std::path::Path) -> std::path::PathBuf {
            let mut os = p.as_os_str().to_os_string();
            os.push(".");
            os.push(LEDGER_CHECKPOINT_SIDECAR_EXT);
            std::path::PathBuf::from(os)
        }

        pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
            let cp: Self = crate::codec::decode_postcard(bytes).map_err(|e| match e {
                postcard::Error::DeserializeBadEncoding => IntegrityError::Serialization(
                    "unexpected trailing or malformed bytes in ledger checkpoint".into(),
                ),
                other => ser_err(other),
            })?;
            if cp.version != LEDGER_CHECKPOINT_VERSION {
                Err(IntegrityError::Serialization(format!(
                    "unsupported ledger checkpoint version {}",
                    cp.version
                )))
            } else {
                Ok(cp)
            }
        }
    }

    impl IntegrityLedger {
        #[cfg(not(target_arch = "wasm32"))]
        pub fn sign_checkpoint(
            &self,
            sk: &MlDsa65SecretKey,
        ) -> Result<LedgerCheckpoint, IntegrityError> {
            self.build_cp(sk, |m, c| sk.sign(m, c))
        }

        pub fn sign_checkpoint_deterministic(
            &self,
            sk: &MlDsa65SecretKey,
        ) -> Result<LedgerCheckpoint, IntegrityError> {
            self.build_cp(sk, |m, c| sk.sign_deterministic(m, c))
        }

        fn build_cp(
            &self,
            sk: &MlDsa65SecretKey,
            sign: impl FnOnce(&[u8], &[u8]) -> Result<MlDsa65Signature, IntegrityError>,
        ) -> Result<LedgerCheckpoint, IntegrityError> {
            self.verify()?;
            let entry_count = self.total_count();
            let head_hash = self.head();
            let key_id = sk.public_key().key_id();
            let payload = LedgerCheckpoint::signing_payload(
                LEDGER_CHECKPOINT_VERSION,
                entry_count,
                &head_hash,
                &key_id,
            );
            Ok(LedgerCheckpoint {
                version: LEDGER_CHECKPOINT_VERSION,
                entry_count,
                head_hash,
                key_id,
                signature: sign(payload.as_bytes(), LEDGER_CHECKPOINT_CONTEXT)?,
            })
        }

        pub fn verify_checkpoint(
            &self,
            cp: &LedgerCheckpoint,
            pk: &MlDsa65PublicKey,
        ) -> Result<(), IntegrityError> {
            if cp.version != LEDGER_CHECKPOINT_VERSION {
                return Err(IntegrityError::Serialization(format!(
                    "unsupported ledger checkpoint version {}",
                    cp.version
                )));
            }
            self.verify()?;
            let actual_count = self.total_count();
            if cp.entry_count != actual_count {
                return Err(IntegrityError::SequenceMismatch {
                    index: self.entries.len(),
                    expected: cp.entry_count,
                    actual: actual_count,
                });
            }
            let actual_head = self.head();
            if cp.head_hash != actual_head {
                return Err(IntegrityError::DigestMismatch {
                    label: "ledger checkpoint head".into(),
                    expected: cp.head_hash,
                    actual: actual_head,
                });
            }
            if cp.key_id != pk.key_id() {
                return Err(IntegrityError::VerificationFailed);
            }
            let payload = LedgerCheckpoint::signing_payload(
                cp.version,
                cp.entry_count,
                &cp.head_hash,
                &cp.key_id,
            );
            pk.verify_strict(payload.as_bytes(), &cp.signature, LEDGER_CHECKPOINT_CONTEXT)
        }
    }
}

#[cfg(feature = "pqc")]
pub use pqc::*;
