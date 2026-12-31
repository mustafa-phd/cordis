# `crates/cordis-integrity` — Benchmarks & Integration Test Suite

Covers all 3 benchmark targets in `benches/` and all 14 integration test modules in `tests/suite/`.

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
benches/
├── merkle_and_wal_perf.rs   (137 lines) [ledger] Merkle inclusion/consistency/root_at & POSIX WAL 255-append perf
├── mldsa65_verify.rs        (84 lines)  [pqc]    Single-threaded & 4-thread ML-DSA-65 unique verification throughput
└── trust_store_lookup.rs    (173 lines) [pqc]    16/128/1024-key lookup, max-capacity digest/serde/rotation/prefix benches

tests/suite/                 (Single unified integration test binary declared in Cargo.toml)
├── main.rs                  (28 lines)   Module wiring & feature/target gates; includes ../../../../tests/common_temp_dir.rs
├── common.rs                (16 lines)   Shared test helpers: kp(seed), sample_hashes, sample_ledger_entries
├── attestation.rs           (1781 lines) [attestation] DSSE PAE, in-toto v1, SLSA v1.0, VSA, AttestationValue, ledger anchoring
├── fs_confinement.rs        (202 lines)  [fs-confinement, !wasm32] Anchor splitting, Windows flags, bounded reads, TempFileGuard, symlink/FIFO rejection
├── integrity.rs             (3640 lines) Core codec, BLAKE3, ledger, ML-DSA-65, ML-KEM-768, SignedEnvelope, TrustStore TUF rotations, C2SP checkpoints
├── perf_boundaries.rs       (374 lines)  Buffer spill boundaries (63/64/65, 255/256/257), 10-byte varints, ML-DSA-65 fast verifier boundaries
├── shared_primitives.rs     (899 lines)  FxHash, HeapTable, InlineMap (ISO 29119 boundaries), DepthWrap, Varint/WireCursor, ConfigDe, HTTP, SWAR, traceparent, calendar
├── ssrf.rs                  (215 lines)  IANA IPv4/IPv6 classification (all 12 IpClass variants) & SsrfIpPolicy matrices
├── symmetric_key.rs         (86 lines)   [hash] SymmetricKey zeroize/redaction/CT-eq & SymmetricKeyRing rotation
├── tile_reader.rs           (298 lines)  [ledger] C2SP path parsing, TlogTileReader HTTP headers/bodies on Memory & POSIX stores
├── tile_store.rs            (3259 lines) [ledger] C2SP tiles, evicted O(log256 N) proofs, POSIX WAL/crash recovery, multi-thread & multi-process races
├── unix_socket.rs           (156 lines)  [unix+std] Safe UDS bind, stale vs active socket, symlink/non-socket rejection, dev/ino-verified cleanup
├── wire_and_depth.rs        (255 lines)  HttpRequestEnvelope, HttpResponseEnvelope, FS DTOs, DepthState/DepthGuard/DepthWrap exact boundaries
└── witness.rs               (660 lines)  [c2sp] C2SP tlog-witness framing, 200/400/403/404/409/422 precedence, CAS races, multi-process split-view prevention
```

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 Benchmarks (`benches/*`)

All 3 benchmarks have `harness = false` in `Cargo.toml`, `#![forbid(unsafe_code)]`, and a fast smoke-test mode when `cfg!(debug_assertions)` without `--bench` so `cargo test --benches` runs quickly in CI.

- **`benches/merkle_and_wal_perf.rs` (137 lines)**:
  - `BenchTempDir` (RAII temp dir with atomic counter), `bench_samples` (warmup + median/min us/op).
  - Benchmarks `IntegrityLedger` at `N = 1_024`, `16_384`, `65_536` (`merkle_inclusion_proof`, `merkle_consistency_proof`, `try_merkle_root_at`, `append_all`), `PosixTileStore` evicted inclusion proofs (`N = 1024`, `max_entries = 64`), and 255 sequential WAL leaf appends.
- **`benches/mldsa65_verify.rs` (84 lines)**:
  - Measures `MlDsa65PublicKey::verify` with 100% disjoint warmup, single-threaded unique messages, and 4-thread barrier-synchronized unique messages at `256B` and `16KB` payloads (validating `OnceLock<Box<ExpandedVerifyKey>>` scalability).
- **`benches/trust_store_lookup.rs` (173 lines)**:
  - `run_case`: Measures `get`, `resolve_key_for_role_at`, and `resolve_key` (50% revoked / 50% missing) at `16`, `128`, and `1024` active keys (`4M` iterations).
  - `run_max_capacity_ops`: Max-capacity (`1024` active + `4095` revoked) benchmarks for `digest`, `to_postcard`, `key_ids_by_prefix` hit/miss (under `ledger`), `verify_signed_update_at`, and `apply_signed_update_at`.

### 2.2 Integration Test Suite (`tests/suite/*`)

- **`main.rs` & `common.rs`**: Consolidate all 12 test modules into one binary to minimize link/compile time; `common_temp_dir.rs` is shared from workspace root `tests/`.
- **`integrity.rs` (3,640 lines)**:
  - Core Postcard/hex codecs, `sidecar_path_for`, `Blake3Hash`/`Blake3Hasher`/`Blake3HashFlavor`, constant-time equality.
  - `IntegrityLedger` append/eviction/tamper/prefix continuity/zero-bound limits/u64::MAX overflow/10-byte canonical varints.
  - `MlDsa65*`, `MlKem768*` (context binding, KDF subkeys, post-zeroize fail-closed, malformed FIPS 203 keys), `SignedEnvelope` negative security cases.
  - `TrustStore` validity windows, permanent revocations, canonical `BTreeMap`/sorted-index invariants, signer names, TUF sequential version updates (rollback/skip/overflow), root rotation cross-signatures, lockout prevention, and atomic offline recovery chains.
  - `LedgerCheckpoint` Postcard + C2SP signed notes (malleability, signature shadowing, witness cosignature policies, `verify_and_normalize`).
- **`tile_store.rs` (3,259 lines)**:
  - C2SP path chunking, evicted inclusion/consistency proofs past `65_536` entries in `<= 6` tile reads, `PosixTileStore` WAL linear append, crash recovery (truncated/corrupt WAL tails), non-fatal partial-dir pruning, multi-level I/O rollback, `attach_tile_store` root verification, symlink rejection, concurrent lock-free reads during multi-stripe writes, `.write.lock` generation invalidation, and real multi-process conflict/promotion convergence via spawned child test workers.
- **`attestation.rs` (1,781 lines)**:
  - DSSE PAE specification vectors, ML-DSA-65 signing/tampering/bounds/multi-key fallback, `ResourceDescriptor` split validation & camelCase algorithms, `SlsaProvenanceV1` & `SlsaProvenancePolicy` (split-entry bypass prevention, `.all()` semantics), `SlsaVerificationSummaryV1` & `SlsaVsaPolicy`, `AttestationValue` dual JSON/Postcard & exact JSON byte budget, and ledger anchoring with Merkle inclusion proofs.
- **`shared_primitives.rs` (899 lines)**:
  - `FxHasher`/`FxBuildHasher`, `HeapTable` (CRUD, backward-shift deletion, hash-directed ops, `map_values`, `IntoIterator`), `InlineMap` (ISO 29119 spill boundaries at `N = 0, 1, 4, 8, 16`), `DepthWrap`, `StackOrVecBuf`, framed Postcard encode, `Varint`/`WireCursor` (32-bit vs 64-bit overflow), `ConfigNodeDeserializer` (camelCase normalization & dotted error paths), HTTP host/authority/LUT/percent-decode, `push_u64`, W3C `traceparent`, `civil_from_days`/`days_from_civil`, and `find_byte_swar`.
- **`witness.rs` (660 lines)**:
  - `AddCheckpointRequest` strict framing, bootstrap/extension/idempotent re-cosign, HTTP status precedence (`400 > 404 > 403 > 409 > 422 > 200`), single-process & multi-process (`posix_witness_multiprocess_worker`) CAS split-view prevention, symlink rejection, and 4-byte prefix collision with revoked tombstones.
- **`perf_boundaries.rs` (374 lines)**:
  - Exact boundary tests for `StackBlake3Hasher` (`63/64/65`, `255/256/257`), 10-byte varints, ML-DSA-65 fast verifier (all context/message lengths, hint tampering, 4-thread concurrent `OnceLock` expansion), and PQC public key macro parity.
- **`tile_reader.rs` (298 lines)**, **`wire_and_depth.rs` (255 lines)**, **`ssrf.rs` (215 lines)**, **`fs_confinement.rs` (202 lines)**, **`unix_socket.rs` (156 lines)**, **`symmetric_key.rs` (86 lines)**:
  - Exhaustive unit and negative-security coverage for each corresponding subsystem.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Duplicated `bench_samples` helper across `benches/merkle_and_wal_perf.rs:31-47` and `benches/trust_store_lookup.rs:8-24`**:
   - Both files define identical warmup + sample-loop + median/min-printing `bench_samples` functions (differing only in `us/op` vs `ns/op` formatting).
   - **Recommendation**: Extract a tiny shared `benches/common.rs` helper (`bench_samples_ns` / `bench_samples_us`) if more benchmarks are added, or leave as-is if keeping each bench file standalone is preferred.
