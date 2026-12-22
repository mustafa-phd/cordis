//! Post-quantum (FIPS 204 ML-DSA-65) signatures, BLAKE3/SHA-256 hashing, and verifiable hash-chain ledger.

#[cfg(feature = "pqc")]
use fips204::ml_dsa_65;
#[cfg(feature = "pqc")]
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};
use std::fmt;

const MAX_ML_DSA_65_CONTEXT_LEN: usize = 255;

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
        }
    }
}

impl std::error::Error for IntegrityError {}

fn slice_to_array<const N: usize>(
    slice: &[u8],
    kind: &'static str,
) -> Result<[u8; N], IntegrityError> {
    slice.try_into().map_err(|_| IntegrityError::InvalidLength {
        kind,
        expected: N,
        actual: slice.len(),
    })
}

pub const BLAKE3_HASH_LEN: usize = 32;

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
    pub const ZERO: Self = Self([0u8; BLAKE3_HASH_LEN]);

    #[inline]
    pub const fn from_bytes(bytes: [u8; BLAKE3_HASH_LEN]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; BLAKE3_HASH_LEN] {
        &self.0
    }

    pub fn try_from_slice(slice: &[u8]) -> Result<Self, IntegrityError> {
        slice_to_array(slice, "BLAKE3 hash").map(Self)
    }

    pub fn to_hex(&self) -> String {
        crate::codec::encode_hex_lower(&self.0)
    }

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
    #[inline]
    pub fn new() -> Self {
        Self {
            inner: blake3::Hasher::new(),
        }
    }

    #[inline]
    pub fn new_keyed(key: &[u8; BLAKE3_HASH_LEN]) -> Self {
        Self {
            inner: blake3::Hasher::new_keyed(key),
        }
    }

    #[inline]
    pub fn new_derive_key(context: &str) -> Self {
        Self {
            inner: blake3::Hasher::new_derive_key(context),
        }
    }

    #[inline]
    pub fn update(&mut self, input: &[u8]) -> &mut Self {
        self.inner.update(input);
        self
    }

    #[inline]
    pub fn update_len_prefixed(&mut self, input: &[u8]) -> &mut Self {
        self.inner.update(&(input.len() as u64).to_le_bytes());
        self.inner.update(input);
        self
    }

    #[inline]
    pub fn finalize(&self) -> Blake3Hash {
        Blake3Hash(*self.inner.finalize().as_bytes())
    }

    #[inline]
    pub fn finalize_xof_into(&self, out: &mut [u8]) {
        self.inner.finalize_xof().fill(out);
    }
}

#[inline]
pub fn blake3_hash(data: &[u8]) -> Blake3Hash {
    Blake3Hash(*blake3::hash(data).as_bytes())
}

pub fn blake3_hash_slices(slices: &[&[u8]]) -> Blake3Hash {
    let mut h = Blake3Hasher::new();
    for s in slices {
        h.update(s);
    }
    h.finalize()
}

#[inline]
pub fn blake3_keyed_hash(key: &[u8; BLAKE3_HASH_LEN], data: &[u8]) -> Blake3Hash {
    Blake3Hash(*blake3::keyed_hash(key, data).as_bytes())
}

#[inline]
pub fn blake3_derive_key(context: &str, key_material: &[u8]) -> Blake3Hash {
    Blake3Hash(blake3::derive_key(context, key_material))
}

#[inline]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    blake3::Hash::from(*a) == blake3::Hash::from(*b)
}

struct Blake3Flavor(blake3::Hasher);

impl postcard::ser_flavors::Flavor for Blake3Flavor {
    type Output = Blake3Hash;

    #[inline]
    fn try_push(&mut self, data: u8) -> postcard::Result<()> {
        self.0.update(&[data]);
        Ok(())
    }

    #[inline]
    fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
        self.0.update(data);
        Ok(())
    }

    #[inline]
    fn finalize(self) -> postcard::Result<Self::Output> {
        Ok(Blake3Hash(*self.0.finalize().as_bytes()))
    }
}

pub fn blake3_hash_postcard<T: Serialize>(value: &T) -> Result<Blake3Hash, IntegrityError> {
    postcard::serialize_with_flavor(value, Blake3Flavor(blake3::Hasher::new()))
        .map_err(|err| IntegrityError::Serialization(err.to_string()))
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
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let compress = |state: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, c) in block.as_chunks::<4>().0.iter().enumerate() {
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
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *s = s.wrapping_add(v);
        }
    };
    let (chunks, rem) = data.as_chunks::<64>();
    for block in chunks {
        compress(&mut h, block);
    }
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let pad_len = if rem.len() + 9 <= 64 { 64 } else { 128 };
    pad[pad_len - 8..pad_len].copy_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    compress(&mut h, pad[..64].try_into().expect("64-byte block"));
    if pad_len == 128 {
        compress(&mut h, pad[64..128].try_into().expect("64-byte block"));
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    crate::codec::encode_hex_lower(&sha256_bytes(data))
}

#[cfg(feature = "pqc")]
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
#[cfg(feature = "pqc")]
pub const ML_DSA_65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;
#[cfg(feature = "pqc")]
pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
#[cfg(feature = "pqc")]
pub const ML_DSA_65_SEED_LEN: usize = 32;
#[cfg(feature = "pqc")]
pub const ML_DSA_65_MAX_CONTEXT_LEN: usize = MAX_ML_DSA_65_CONTEXT_LEN;

#[cfg(feature = "pqc")]
fn check_pqc_context(context: &[u8]) -> Result<(), IntegrityError> {
    if context.len() > ML_DSA_65_MAX_CONTEXT_LEN {
        Err(IntegrityError::ContextTooLong {
            actual: context.len(),
        })
    } else {
        Ok(())
    }
}

#[cfg(feature = "pqc")]
macro_rules! impl_pqc_serde {
    ($ty:ty, |$s:ident| $to_slice:expr) => {
        impl Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let $s = self;
                serializer.serialize_bytes($to_slice)
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = Vec::<u8>::deserialize(deserializer)?;
                Self::try_from_slice(&raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

#[cfg(feature = "pqc")]
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa65Signature {
    bytes: Box<[u8; ML_DSA_65_SIGNATURE_LEN]>,
}

#[cfg(feature = "pqc")]
impl MlDsa65Signature {
    pub fn from_bytes(bytes: [u8; ML_DSA_65_SIGNATURE_LEN]) -> Self {
        Self {
            bytes: Box::new(bytes),
        }
    }

    pub fn try_from_slice(slice: &[u8]) -> Result<Self, IntegrityError> {
        slice_to_array(slice, "ML-DSA-65 signature").map(Self::from_bytes)
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_SIGNATURE_LEN] {
        &self.bytes
    }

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
impl_pqc_serde!(MlDsa65Signature, |s| s.as_slice());

#[cfg(feature = "pqc")]
#[derive(Clone)]
pub struct MlDsa65PublicKey {
    inner: Box<ml_dsa_65::PublicKey>,
}

#[cfg(feature = "pqc")]
impl MlDsa65PublicKey {
    pub fn try_from_bytes(bytes: [u8; ML_DSA_65_PUBLIC_KEY_LEN]) -> Result<Self, IntegrityError> {
        ml_dsa_65::PublicKey::try_from_bytes(bytes)
            .map(|pk| Self {
                inner: Box::new(pk),
            })
            .map_err(|err| IntegrityError::InvalidKey(err.to_string()))
    }

    pub fn try_from_slice(slice: &[u8]) -> Result<Self, IntegrityError> {
        Self::try_from_bytes(slice_to_array(slice, "ML-DSA-65 public key")?)
    }

    pub fn to_bytes(&self) -> [u8; ML_DSA_65_PUBLIC_KEY_LEN] {
        (*self.inner).clone().into_bytes()
    }

    pub fn key_id(&self) -> Blake3Hash {
        blake3_hash(&self.to_bytes())
    }

    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &MlDsa65Signature, context: &[u8]) -> bool {
        self.inner.verify(message, signature.as_bytes(), context)
    }

    pub fn verify_strict(
        &self,
        message: &[u8],
        signature: &MlDsa65Signature,
        context: &[u8],
    ) -> Result<(), IntegrityError> {
        check_pqc_context(context)?;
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
impl_pqc_serde!(MlDsa65PublicKey, |s| &s.to_bytes());

#[cfg(feature = "pqc")]
#[derive(Clone)]
pub struct MlDsa65SecretKey {
    inner: Box<ml_dsa_65::PrivateKey>,
}

#[cfg(feature = "pqc")]
impl MlDsa65SecretKey {
    pub fn try_from_bytes(bytes: [u8; ML_DSA_65_SECRET_KEY_LEN]) -> Result<Self, IntegrityError> {
        ml_dsa_65::PrivateKey::try_from_bytes(bytes)
            .map(|sk| Self {
                inner: Box::new(sk),
            })
            .map_err(|err| IntegrityError::InvalidKey(err.to_string()))
    }

    pub fn try_from_slice(slice: &[u8]) -> Result<Self, IntegrityError> {
        Self::try_from_bytes(slice_to_array(slice, "ML-DSA-65 secret key")?)
    }

    pub fn to_bytes(&self) -> [u8; ML_DSA_65_SECRET_KEY_LEN] {
        (*self.inner).clone().into_bytes()
    }

    pub fn public_key(&self) -> MlDsa65PublicKey {
        MlDsa65PublicKey {
            inner: Box::new(self.inner.get_public_key()),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
        check_pqc_context(context)?;
        self.inner
            .try_sign(message, context)
            .map(MlDsa65Signature::from_bytes)
            .map_err(|err| IntegrityError::SigningFailed(err.to_string()))
    }

    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<MlDsa65Signature, IntegrityError> {
        self.sign_with_seed(&[0u8; ML_DSA_65_SEED_LEN], message, context)
    }

    pub fn sign_with_seed(
        &self,
        seed: &[u8; ML_DSA_65_SEED_LEN],
        message: &[u8],
        context: &[u8],
    ) -> Result<MlDsa65Signature, IntegrityError> {
        check_pqc_context(context)?;
        self.inner
            .try_sign_with_seed(seed, message, context)
            .map(MlDsa65Signature::from_bytes)
            .map_err(|err| IntegrityError::SigningFailed(err.to_string()))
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

#[cfg(feature = "pqc")]
#[derive(Clone, Debug)]
pub struct MlDsa65Keypair {
    public: MlDsa65PublicKey,
    secret: MlDsa65SecretKey,
}

#[cfg(feature = "pqc")]
impl MlDsa65Keypair {
    fn from_raw(pk: ml_dsa_65::PublicKey, sk: ml_dsa_65::PrivateKey) -> Self {
        Self {
            public: MlDsa65PublicKey {
                inner: Box::new(pk),
            },
            secret: MlDsa65SecretKey {
                inner: Box::new(sk),
            },
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Result<Self, IntegrityError> {
        let (pk, sk) = ml_dsa_65::KG::try_keygen()
            .map_err(|err| IntegrityError::SigningFailed(err.to_string()))?;
        Ok(Self::from_raw(pk, sk))
    }

    pub fn from_seed(seed: &[u8; ML_DSA_65_SEED_LEN]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Self::from_raw(pk, sk)
    }

    #[inline]
    pub fn public_key(&self) -> &MlDsa65PublicKey {
        &self.public
    }

    #[inline]
    pub fn secret_key(&self) -> &MlDsa65SecretKey {
        &self.secret
    }

    #[inline]
    pub fn into_parts(self) -> (MlDsa65PublicKey, MlDsa65SecretKey) {
        (self.public, self.secret)
    }
}

const LEDGER_DOMAIN_SEPARATOR: &[u8] = b"cordis:integrity:ledger:v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    pub prev_hash: Blake3Hash,
    pub payload_hash: Blake3Hash,
    pub kind: String,
    pub entry_hash: Blake3Hash,
}

impl LedgerEntry {
    pub fn compute_entry_hash(
        seq: u64,
        prev_hash: &Blake3Hash,
        payload_hash: &Blake3Hash,
        kind: &str,
    ) -> Blake3Hash {
        let mut h = Blake3Hasher::new();
        h.update(LEDGER_DOMAIN_SEPARATOR)
            .update(&seq.to_le_bytes())
            .update(prev_hash.as_bytes())
            .update(payload_hash.as_bytes())
            .update_len_prefixed(kind.as_bytes());
        h.finalize()
    }

    #[must_use]
    pub fn verify_hash(&self) -> bool {
        Self::compute_entry_hash(self.seq, &self.prev_hash, &self.payload_hash, &self.kind)
            == self.entry_hash
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IntegrityLedger {
    entries: Vec<LedgerEntry>,
}

pub type HashChain = IntegrityLedger;

impl IntegrityLedger {
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn from_entries_unverified(entries: Vec<LedgerEntry>) -> Self {
        Self { entries }
    }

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
        self.entries.last().expect("entry was just pushed")
    }

    pub fn append_bytes(&mut self, kind: impl Into<String>, payload: &[u8]) -> &LedgerEntry {
        self.append(kind, blake3_hash(payload))
    }

    pub fn append_postcard<T: Serialize>(
        &mut self,
        kind: impl Into<String>,
        payload: &T,
    ) -> Result<&LedgerEntry, IntegrityError> {
        Ok(self.append(kind, blake3_hash_postcard(payload)?))
    }

    #[inline]
    pub fn head(&self) -> Blake3Hash {
        self.entries
            .last()
            .map_or(Blake3Hash::ZERO, |e| e.entry_hash)
    }

    #[inline]
    pub fn head_entry(&self) -> Option<&LedgerEntry> {
        self.entries.last()
    }

    #[inline]
    pub fn get(&self, seq: u64) -> Option<&LedgerEntry> {
        usize::try_from(seq).ok().and_then(|i| self.entries.get(i))
    }

    #[inline]
    pub fn entries(&self) -> &[LedgerEntry] {
        &self.entries
    }

    #[inline]
    pub fn into_entries(self) -> Vec<LedgerEntry> {
        self.entries
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn verify(&self) -> Result<(), IntegrityError> {
        let mut expected_prev = Blake3Hash::ZERO;
        for (index, e) in self.entries.iter().enumerate() {
            if e.seq != index as u64 {
                return Err(IntegrityError::SequenceMismatch {
                    index,
                    expected: index as u64,
                    actual: e.seq,
                });
            }
            if e.prev_hash != expected_prev {
                return Err(IntegrityError::BrokenLink {
                    index,
                    expected: expected_prev,
                    actual: e.prev_hash,
                });
            }
            let computed =
                LedgerEntry::compute_entry_hash(e.seq, &e.prev_hash, &e.payload_hash, &e.kind);
            if e.entry_hash != computed {
                return Err(IntegrityError::EntryHashMismatch {
                    index,
                    expected: computed,
                    actual: e.entry_hash,
                });
            }
            expected_prev = e.entry_hash;
        }
        Ok(())
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
        postcard::to_allocvec(self).map_err(|err| IntegrityError::Serialization(err.to_string()))
    }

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

    #[cfg(feature = "pqc")]
    fn build_checkpoint(
        &self,
        secret_key: &MlDsa65SecretKey,
        sign: impl FnOnce(&[u8], &[u8]) -> Result<MlDsa65Signature, IntegrityError>,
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
        let signature = sign(payload.as_bytes(), LEDGER_CHECKPOINT_CONTEXT)?;
        Ok(LedgerCheckpoint {
            version: LEDGER_CHECKPOINT_VERSION,
            entry_count,
            head_hash,
            key_id,
            signature,
        })
    }

    #[cfg(all(feature = "pqc", not(target_arch = "wasm32")))]
    pub fn sign_checkpoint(
        &self,
        secret_key: &MlDsa65SecretKey,
    ) -> Result<LedgerCheckpoint, IntegrityError> {
        self.build_checkpoint(secret_key, |m, c| secret_key.sign(m, c))
    }

    #[cfg(feature = "pqc")]
    pub fn sign_checkpoint_deterministic(
        &self,
        secret_key: &MlDsa65SecretKey,
    ) -> Result<LedgerCheckpoint, IntegrityError> {
        self.build_checkpoint(secret_key, |m, c| secret_key.sign_deterministic(m, c))
    }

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

#[cfg(feature = "pqc")]
pub const LEDGER_CHECKPOINT_VERSION: u16 = 1;
#[cfg(feature = "pqc")]
pub const LEDGER_CHECKPOINT_CONTEXT: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";
#[cfg(feature = "pqc")]
pub const LEDGER_CHECKPOINT_SIDECAR_EXT: &str = "sig";
#[cfg(feature = "pqc")]
const LEDGER_CHECKPOINT_PAYLOAD_DOMAIN: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";

#[cfg(feature = "pqc")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerCheckpoint {
    pub version: u16,
    pub entry_count: u64,
    pub head_hash: Blake3Hash,
    pub key_id: Blake3Hash,
    pub signature: MlDsa65Signature,
}

#[cfg(feature = "pqc")]
impl LedgerCheckpoint {
    pub fn signing_payload(
        version: u16,
        entry_count: u64,
        head_hash: &Blake3Hash,
        key_id: &Blake3Hash,
    ) -> Blake3Hash {
        let mut h = Blake3Hasher::new();
        h.update(LEDGER_CHECKPOINT_PAYLOAD_DOMAIN)
            .update(&version.to_le_bytes())
            .update(&entry_count.to_le_bytes())
            .update(head_hash.as_bytes())
            .update(key_id.as_bytes());
        h.finalize()
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
        postcard::to_allocvec(self).map_err(|err| IntegrityError::Serialization(err.to_string()))
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
        let (cp, trailing): (Self, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|err| IntegrityError::Serialization(err.to_string()))?;
        if !trailing.is_empty() {
            return Err(IntegrityError::Serialization(format!(
                "unexpected {} trailing byte(s) after ledger checkpoint",
                trailing.len()
            )));
        }
        if cp.version != LEDGER_CHECKPOINT_VERSION {
            return Err(IntegrityError::Serialization(format!(
                "unsupported ledger checkpoint version {} (expected {})",
                cp.version, LEDGER_CHECKPOINT_VERSION
            )));
        }
        Ok(cp)
    }

    pub fn sidecar_path_for(ledger_path: &std::path::Path) -> std::path::PathBuf {
        let mut os = ledger_path.as_os_str().to_os_string();
        os.push(".");
        os.push(LEDGER_CHECKPOINT_SIDECAR_EXT);
        std::path::PathBuf::from(os)
    }
}
