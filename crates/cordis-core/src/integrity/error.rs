use std::fmt;

use super::blake3_hash::Blake3Hash;
use super::ml_dsa::ML_DSA_65_MAX_CONTEXT_LEN;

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
                "ML-DSA-65 context length {actual} exceeds maximum {ML_DSA_65_MAX_CONTEXT_LEN}"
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
