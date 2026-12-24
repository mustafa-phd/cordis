# cordis-integrity

BLAKE3 hashing, post-quantum FIPS 204 ML-DSA-65 signing, revocation-aware `TrustStore`, bounded `postcard` codec, and tamper-evident audit ledgers for Cordis.

## Highlights

- `#![forbid(unsafe_code)]` with `#![no_std]` + `alloc` support when the `std` feature is disabled (`default = ["std", "hash"]`).
- Bounded binary serialization in `codec` (`PostcardCodec`, `encode_postcard`, `decode_postcard`, `decode_postcard_bounded`, `decode_postcard_with_limits`, `DEFAULT_MAX_POSTCARD_BYTES`, `DEFAULT_MAX_POSTCARD_DEPTH`).
- Domain-separated BLAKE3 hashing (`hash` feature: `Blake3Hash`, `Blake3Hasher`, `Blake3HashFlavor`, `blake3_hash`, `constant_time_eq_32`).
- FIPS 204 ML-DSA-65 signing and revocation-aware trust stores (`pqc` feature: `MlDsa65Keypair`, `MlDsa65PublicKey`, `MlDsa65SecretKey`, `MlDsa65Signature`, `TrustStore`, `TrustStoreUpdate`, plus `safe_open` helpers).
- Tamper-evident hash-chained audit ledgers and signed checkpoints (`ledger` feature: `IntegrityLedger`, `LedgerEntry`, `LedgerLimits`, and `LedgerCheckpoint` with `pqc`).

## Verification

```bash
cargo test --locked -p cordis-integrity --all-features --all-targets
```
