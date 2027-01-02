# `crates/cordis-integrity` — Line-by-Line Reference & Bloat Audit

- **Crate**: `cordis-integrity` (`v0.1.0`, edition `2024`, MSRV `1.88`)
- **Safety & Target Posture**: `#![forbid(unsafe_code)]`, `#![cfg_attr(not(feature = "std"), no_std)]` with `extern crate alloc`.
- **Role**: Shared foundational crate for Cordis supplying `no_std`-compatible low-level primitives (SWAR ASCII/hex/varint/Postcard codec, FxHash, `InlineMap`/`HeapTable`, HTTP/SSRF validation, config deserializer, wire envelopes), OS-confined filesystem/POSIX/Unix-socket helpers, BLAKE3 hashing & symmetric key rings, post-quantum cryptography (ML-DSA-65 / ML-KEM-768 with pure-Rust fast FIPS 204 verifier), RFC 9162 Merkle transparency ledger, C2SP signed notes / witnesses / `tlog-tiles`, TUF-style `TrustStore`, and DSSE / in-toto v1 / SLSA v1.0 / VSA attestations.

## Submodule Reference Docs

- [`ref/cordis-integrity/primitives.md`](cordis-integrity/primitives.md) — `ascii`, `fxhash`, `inline_map`, `wire`, `config_de`, `http`, `ssrf`, `fs_confinement`, `posix`, `unix_socket`, `symmetric_key`
- [`ref/cordis-integrity/codec.md`](cordis-integrity/codec.md) — `codec/{mod,depth,varint}.rs`
- [`ref/cordis-integrity/crypto-and-ledger.md`](cordis-integrity/crypto-and-ledger.md) — `hash`, `merkle`, `pqc`, `mldsa65_verify`, `checkpoint`, `witness`, `ledger`
- [`ref/cordis-integrity/trust-store.md`](cordis-integrity/trust-store.md) — `trust_store/{mod,delegation,serde_wire,update}.rs` and `trust_store/metadata/{mod,delegations,seeds,snapshot,state,targets,timestamp}.rs`
- [`ref/cordis-integrity/attestation.md`](cordis-integrity/attestation.md) — `attestation/{mod,dsse,in_toto,json,slsa,value,vsa}.rs`
- [`ref/cordis-integrity/tile.md`](cordis-integrity/tile.md) — `tile/{mod,ledger_store,memory,reader}.rs`, `tile/posix/{mod,commit,recover,wal}.rs`
- [`ref/cordis-integrity/tests-and-benches.md`](cordis-integrity/tests-and-benches.md) — `benches/*` and `tests/suite/*`

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Directory & File Tree

```text
crates/cordis-integrity/
├── Cargo.toml                         (61 lines)  Feature graph, no_std/wasm32/unix deps, benches, test harness
├── README.md                          (18 lines)  Crate overview & feature summary
├── src/
│   ├── lib.rs                         (155 lines) Feature gates, macros (impl_display_error!, impl_seq_seed!), calendar math, sidecar_path_for, re-exports
│   ├── error.rs                       (310 lines) IntegrityError (27 variants), ErrorSlot, BoundedStrSeed, BoundedSeqSeed, Postcard err mapping
│   ├── ascii.rs                       (99 lines)  SWAR byte search, parse_ascii_u64, DEC_DIGITS_LUT, stack int formatters
│   ├── fxhash.rs                      (132 lines) FxHasher, FxBuildHasher, process seed, FxHashMap/FxHashSet
│   ├── inline_map.rs                  (432 lines) HeapTable<K,V> (backward-shift FxHash) + InlineMap<K,V,N>
│   ├── wire.rs                        (168 lines) HttpRequestEnvelope, HttpResponseEnvelope, EntryType, Stats, DirEntry
│   ├── config_de.rs                   (283 lines) ConfigNode trait + ConfigNodeDeserializer (depth, key normalization, dotted paths)
│   ├── http.rs                        (129 lines) RFC 9110 token/field-value/host validators, strict percent-decoding
│   ├── ssrf.rs                        (266 lines) IANA IPv4/IPv6 classification (IpClass), SsrfIpPolicy, normalize_ip
│   ├── fs_confinement.rs              (439 lines) [fs-confinement] CapDir, SafeOpenOptions, symlink-safe traversal, TempFileGuard
│   ├── posix.rs                       (199 lines) [fs-confinement] PosixRoot + 64-stripe Mutex, atomic write, flock, WAL open
│   ├── unix_socket.rs                 (195 lines) [unix+std] Staging-dir bind, stale-socket probe, dev/ino-verified unlink
│   ├── symmetric_key.rs               (177 lines) [hash] SymmetricKey (ZeroizeOnDrop, CT eq) & SymmetricKeyRing rotation
│   ├── codec/
│   │   ├── mod.rs                     (392 lines) Bounded Postcard encode/decode, StackOrVecBuf, hex LUT, W3C traceparent, PostcardCodec
│   │   ├── depth.rs                   (374 lines) DepthState/DepthGuard/DepthWrap, canonical_seed::{TrackSlice, CanonicalState}
│   │   └── varint.rs                  (128 lines) Canonical LEB128 varint u64, WireCursor
│   ├── hash.rs                        (234 lines) [hash] Blake3Hash, Blake3Hasher, Blake3HashFlavor, StackBlake3Hasher<N>
│   ├── merkle.rs                      (168 lines) [hash] RFC 9162 domain-separated hashing, MerkleFrontier, inclusion/consistency verification
│   ├── pqc.rs                         (501 lines) [pqc] ML-DSA-65 & ML-KEM-768 wrappers, SignedEnvelope<B>
│   ├── mldsa65_verify.rs              (358 lines) [pqc] Pure safe Rust FIPS 204 ML-DSA-65 verifier (Keccak LC + Montgomery NTT)
│   ├── checkpoint.rs                  (585 lines) [ledger+pqc] LedgerCheckpoint, VerifyPolicy, C2SP signed notes, witness cosignatures
│   ├── witness.rs                     (317 lines) [c2sp] C2SP tlog-witness protocol, MemoryWitnessStore, PosixWitnessStore, TlogWitness
│   ├── ledger.rs                      (483 lines) [ledger] IntegrityLedger, hash-chained LedgerEntry, bounded eviction, Merkle proofs
│   ├── trust_store/
│   │   ├── mod.rs                     [pqc] KeyRoles, TrustStore (sorted + open-addressing index), permanent revocations, M-of-N thresholds
│   │   ├── delegation.rs              [pqc] O(1) delegation index, path-pattern matching, key authorization
│   │   ├── serde_wire.rs              [pqc] Canonical symmetric Postcard/JSON codec + OptionSeed for TrustStore
│   │   ├── update.rs                  [pqc] TrustStoreUpdate, M-of-N primary signers (sign_multi/add_signature), RootCounterSignature, chain rotation
│   │   └── metadata/                  [pqc] TUF 1.0 repository metadata (split from monolithic metadata.rs)
│   │       ├── mod.rs                 Submodule wiring & TUF metadata re-exports
│   │       ├── delegations.rs         TargetsDelegations, DelegatedRole, DFS terminating & auth-keyed visited semantics
│   │       ├── seeds.rs               Bounded canonical DeserializeSeed implementations for TUF metadata
│   │       ├── snapshot.rs            SnapshotMetadata & rollback/freeze verification
│   │       ├── state.rs               TufState atomic metadata state machine
│   │       ├── targets.rs             TargetsMetadata & Targets-to-Targets delegation resolution
│   │       └── timestamp.rs           TimestampMetadata freshness & expiration checks
│   ├── attestation/
│   │   ├── mod.rs                     [attestation] Dual-format serialize macro, ledger anchoring, strict base64 & bounded seeds
│   │   ├── dsse.rs                    [attestation] DsseEnvelope, PAE, ML-DSA-65 signing/verification
│   │   ├── in_toto.rs                 [attestation] InTotoStatement<P>, ResourceDescriptor, digest/subject validation
│   │   ├── json.rs                    [attestation] Strict JSON parsing/emission helpers for attestation envelopes
│   │   ├── slsa.rs                    [attestation] SlsaProvenanceV1, SlsaProvenancePolicy, RFC 3339 validator
│   │   ├── value.rs                   [attestation] AttestationValue lossless dual JSON/Postcard tree with JSON byte budget
│   │   └── vsa.rs                     [attestation] SlsaVerificationSummaryV1, SlsaVsaPolicy, verify_slsa_vsa_v1_at
│   └── tile/
│       ├── mod.rs                     (411 lines) [ledger] C2SP tlog-tiles paths, data-tile codec, MerkleTileStore trait, stateless proofs
│       ├── ledger_store.rs            (532 lines) [ledger] LedgerTileStore (HashIndex/Memory/External) with ActiveHashTile/ActiveDataTile
│       ├── memory.rs                  (217 lines) [ledger] MemoryTileStore (RwLock, sparse BTreeMap, prefix-digest fast path)
│       ├── reader.rs                  (225 lines) [ledger] TlogTileReader HTTP adapter (200/400/404, immutable vs no-cache)
│       └── posix/
│           ├── mod.rs                 (225 lines) [ledger] PosixTileStore, .write.lock generation counter, active partial cache
│           ├── commit.rs              (270 lines) [ledger] Atomic multi-tile batch commit with rollback & prefix verification
│           ├── recover.rs             (168 lines) [ledger] Crash recovery from WAL + legacy .p/* partials, partial pruning
│           └── wal.rs                 (326 lines) [ledger] Append-only BLAKE3-checksummed postcard WAL frame codec
├── benches/                           (5 files)   common/mod, merkle_and_wal_perf, mldsa65_verify, trust_store_lookup, witness_perf
└── tests/
    ├── fixtures/                      (5 files)   NIST ACVP vectors: mldsa65_acvp_{keygen,siggen,sigver}.json, mlkem768_acvp_{encapdecap,keygen}.json
    └── suite/                         (17 files)  Unified integration test binary (`tests/suite/main.rs`, incl. `mldsa65_acvp.rs`, `mlkem768_acvp.rs`, `tuf_metadata.rs`)
```

### 1.2 Feature Graph (`Cargo.toml:14-23`)

```text
default = ["std", "hash"]
  std             -> enables stdlib collections, SystemTime, unix_socket (on unix), FxHashMap/FxHashSet
  hash            -> dep:blake3, dep:zeroize (enables hash, merkle, symmetric_key)
  fs-confinement  -> std, dep:cap-std (non-wasm32), dep:rustix (unix) (enables fs_confinement, posix)
  pqc             -> std, hash, dep:base64, dep:fips203, dep:fips204 (enables pqc, mldsa65_verify, trust_store)
  ledger          -> std, hash, fs-confinement (enables ledger, tile)
  c2sp            -> ledger, pqc, dep:base64 (enables checkpoint C2SP notes, witness)
  attestation     -> pqc, dep:base64, dep:serde_json (enables attestation/*; ledger anchoring additionally cfg(feature = "ledger"))
```

### 1.3 Cross-Crate Communication Map

`cordis-integrity` sits at the bottom of the Cordis workspace dependency DAG (zero internal workspace dependencies). Every other workspace crate depends on it with tailored feature sets:

| Consumer Crate        | Enabled Features                                              | Primary Modules Consumed                                                                              |
| :-------------------- | :------------------------------------------------------------ | :---------------------------------------------------------------------------------------------------- |
| `cordis-logger`       | `default-features = false`                                    | `codec` (Postcard/hex/varint), `ascii`                                                                |
| `cordis-timer`        | `default-features = false`                                    | `civil_from_days`, `days_from_civil`                                                                  |
| `cordis-package-sdk`  | `default-features = false`                                    | `wire` (`HttpRequestEnvelope`, `HttpResponseEnvelope`), `codec`                                       |
| `cordis-fs`           | `default-features = false` (+ `fs-confinement` under `local`) | `wire` (`EntryType`, `Stats`, `DirEntry`), `fs_confinement`, `codec`                                  |
| `cordis-ssr`          | `default-features = false, features = ["hash"]`               | `hash`, `inline_map`, `http`, `ascii`, `codec`                                                        |
| `cordis-server`       | `hash` + `std`                                                | `codec`, `wire`, `http`, `ssrf`, `inline_map`, `symmetric_key`, `unix_socket`, `ascii`                |
| `cordis-http`         | `default` (`std`, `hash`)                                     | `http`, `ssrf`, `codec`, `hash`                                                                       |
| `cordis-template`     | `default` + `ledger`                                          | `hash`, `ledger`, `codec`, `ascii`, `error`                                                           |
| `cordis-package-wasm` | `pqc`, `ledger`, `c2sp`, `attestation` (optional)             | `pqc`, `trust_store`, `ledger`, `checkpoint`, `witness`, `attestation` (SLSA v1.0), `wire`, `codec`   |
| `cordis-cli`          | `std` (+ `pqc`, `ledger`, `c2sp`, `attestation` optional)     | `pqc`, `trust_store`, `ledger`, `checkpoint`, `witness`, `attestation`, `fs_confinement`, `config_de` |

---

## Part 2 — Root Modules (`src/lib.rs`, `src/error.rs`) & Cross-Cutting Architecture

### 2.1 `src/lib.rs` (lines 1–155)

- **Crate attributes** (`1-3`): `#![forbid(unsafe_code)]`, `#![cfg_attr(not(feature = "std"), no_std)]`, `extern crate alloc;`.
- **Internal macros**:
  - `impl_display_error!` (`11-26`): Generates `Display` and `core::error::Error` for error enums (`PostcardDecodeError`, `VarintError`, `WireCursorError`, `ConfigDecodeError`, `IntegrityError`) with zero boilerplate.
  - `impl_seq_seed!` (`29-62`): Generates `serde::de::DeserializeSeed` + `Visitor` for single-element or fixed-length sequence decoding used in `ledger`, `checkpoint`, `pqc`, and `trust_store`.
- **Calendar helpers** (`65-93`):
  - `civil_from_days(days_since_epoch: i64) -> (i32, u8, u8)` and `days_from_civil(year: i32, month: u32, day: u32) -> i64`: Howard Hinnant's O(1) proleptic Gregorian algorithm (`719_468` epoch shift, 400-year era of `146_097` days). Shared with `cordis-timer` and `attestation::slsa` RFC 3339 validation.
- **Path helper** (`95-100`, `#[cfg(feature = "std")]`):
  - `sidecar_path_for(path: &Path, ext: &str) -> PathBuf`: Appends `.{ext}` to the raw `OsString` (unlike `Path::with_extension`, which replaces an existing extension).
- **Re-exports** (`102-155`): Re-exports `postcard::Error as PostcardError`, `zeroize::Zeroizing` (under `hash`), and flat top-level symbols for every enabled subsystem so consumers can import either `cordis_integrity::Symbol` or `cordis_integrity::submod::Symbol`.

### 2.2 `src/error.rs` (lines 1–310)

- **`IntegrityError`** (`10-143`): 27-variant unified error enum spanning:
  - Length / hex / key / context: `InvalidLength`, `InvalidHex`, `InvalidKey`, `ContextTooLong`
  - Crypto: `SigningFailed`, `KemFailed`, `VerificationFailed`
  - Trust & validity: `UntrustedKey`, `RevokedKey`, `UnauthorizedRole`, `NotYetValid`, `Expired`, `ClockUnavailable`, `OriginMismatch`
  - TrustStore updates: `TrustStoreRollback`, `TrustStoreVersionSkip`, `TrustStoreVersionOverflow`, `TrustStoreExpired`, `MissingRootCounterSignature`, `RootKeyLockout`
  - Serialization & ledger: `Serialization`, `SequenceMismatch`, `BrokenLink`, `EntryHashMismatch`, `DigestMismatch`, `LimitExceeded`, `PolicyViolation`, `Io`
- **`ErrorSlot` & bounded Serde seeds** (`145-310`):
  - Because `postcard::Error` only carries `SerdeDeCustom` (no message string), `ErrorSlot` (`RefCell<Option<IntegrityError>>` + `Cell<Option<StrLimit>>`) threads exact `IntegrityError` variants (especially `LimitExceeded` and `InvalidHex`) out of `DeserializeSeed` visitors.
  - `BoundedStrSeed`, `BoundedSeqSeed`, `de_bounded_str`, `de_bounded_seq`: Enforce byte/element caps during streaming deserialization before allocating unbounded `String`/`Vec`.
  - `map_encode_bounded_err` / `map_decode_err`: Translate `PostcardDecodeError` into `IntegrityError::LimitExceeded` or `IntegrityError::Serialization`, preferring any stashed error in `ErrorSlot`.

---

## Part 3 — Consolidated Exaggerated / Redundant Code Findings

Most findings from the initial audit have been resolved on `main` (63 files, 28,332 lines total; C2SP vkey codecs, cosigned witness checkpoints & monitor reads, SLSA leap-second enforcement, and `RENAME_NOREPLACE` atomic rename hardening were also added):

- **Resolved**: Removed `is_valid_http_header_value` alias, removed `IntegrityLedger::try_append` duplicate, eliminated eager `.clone()` in `src/config_de.rs`, avoided wasted `to_cap_options` builds in `src/fs_confinement.rs`, deduplicated `bench_samples` into `benches/common/mod.rs`, and migrated `cordis-logger` to delegate `civil_from_days` to `cordis-integrity`.

| #   | Location                                                | Category            | Summary & Simplification                                                                                                                         |
| :-- | :------------------------------------------------------ | :------------------ | :----------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | `src/attestation/slsa.rs:30-42` vs `src/ascii.rs:29-35` | Duplicated parser   | `parse_ascii_digits_u32` still re-implements ASCII digit parsing provided by `crate::ascii::parse_ascii_u64` (+ `u32::try_from`).                |
| 2   | `src/codec/mod.rs:251`                                  | Heap alloc option   | `with_encoded_postcard_bounded` still encodes via `encode_postcard_bounded` rather than `StackOrVecBuf` / `StackOrVecFlavor` for small payloads. |
| 3   | `src/trust_store/mod.rs:554`                            | Compatibility alias | `TrustStore::try_extend_from` remains an identical wrapper over `extend_from`.                                                                   |
