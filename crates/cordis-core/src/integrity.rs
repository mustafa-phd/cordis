//! Post-quantum (FIPS 204 ML-DSA-65) digital signatures, pure-Rust BLAKE3 hashing,
//! and a `postcard`-serializable verifiable hash-chain ledger.
//!
//! Designed to be shared across all Cordis crates (`cordis-config-core`,
//! `cordis-package-manager`, `cordis-wasm-host`, `cordis-include`, `cordis-hmr`,
//! `cordis-cli`) with full `wasm32-unknown-unknown` compatibility and zero `unsafe` code.

mod blake3_hash;
mod error;
mod ledger;
mod ml_dsa;
mod sha256;

#[cfg(test)]
mod tests;

pub use blake3_hash::{
    BLAKE3_HASH_LEN, Blake3Hash, Blake3Hasher, blake3_derive_key, blake3_hash,
    blake3_hash_postcard, blake3_hash_slices, blake3_keyed_hash,
};
pub use error::IntegrityError;
pub use ledger::{HashChain, IntegrityLedger, LedgerEntry};
pub use ml_dsa::{
    ML_DSA_65_MAX_CONTEXT_LEN, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SECRET_KEY_LEN,
    ML_DSA_65_SEED_LEN, ML_DSA_65_SIGNATURE_LEN, MlDsa65Keypair, MlDsa65PublicKey,
    MlDsa65SecretKey, MlDsa65Signature,
};
pub use sha256::{sha256_bytes, sha256_hex};
