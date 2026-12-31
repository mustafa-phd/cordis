# `crates/cordis-integrity` — Crypto, Merkle, Checkpoint, Witness & Ledger

Covers 7 core integrity modules:

- `src/hash.rs` (234 lines, `hash`)
- `src/merkle.rs` (168 lines, `hash`)
- `src/pqc.rs` (501 lines, `pqc`)
- `src/mldsa65_verify.rs` (358 lines, `pqc`)
- `src/checkpoint.rs` (585 lines, `ledger + pqc`, C2SP notes under `c2sp`)
- `src/witness.rs` (317 lines, `c2sp`)
- `src/ledger.rs` (478 lines, `ledger`)

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
src/
├── hash.rs            (234 lines) [hash] Blake3Hash, Blake3Hasher, Blake3HashFlavor, StackBlake3Hasher<N>
├── merkle.rs          (168 lines) [hash] RFC 9162 hashing, MerkleFrontier, inclusion/consistency proofs
├── pqc.rs             (501 lines) [pqc]  ML-DSA-65 & ML-KEM-768 types, SignedEnvelope<B>
├── mldsa65_verify.rs  (358 lines) [pqc]  Pure safe Rust FIPS 204 ML-DSA-65 fast verifier
├── checkpoint.rs      (585 lines) [ledger+pqc] LedgerCheckpoint, VerifyPolicy, C2SP signed notes, WitnessCosignature
├── witness.rs         (317 lines) [c2sp] C2SP tlog-witness protocol, Memory/PosixWitnessStore, TlogWitness
└── ledger.rs          (478 lines) [ledger] IntegrityLedger, LedgerEntry, eviction + tile-store integration
```

### Internal Data Flow

1. `hash.rs` provides `Blake3Hash` and `Blake3Hasher` to every cryptographic module (`merkle`, `pqc`, `ledger`, `checkpoint`, `witness`, `trust_store`, `attestation`, `tile`).
2. `pqc.rs` delegates ML-DSA-65 signing/keygen to `fips204::ml_dsa_65` and verification to `mldsa65_verify::ExpandedVerifyKey` (lazily cached inside `MlDsa65PublicKey` via `OnceLock<Box<ExpandedVerifyKey>>`).
3. `ledger.rs` chains `LedgerEntry` hashes via `Blake3Hasher`, maintains RFC 9162 `MerkleFrontier` (`merkle.rs`), and delegates historical proof storage/queries to `tile::ledger_store::LedgerTileStore`.
4. `checkpoint.rs` signs/verifies `IntegrityLedger` state with `pqc` + `trust_store`, supports C2SP signed note framing (`c2sp`), and verifies `WitnessCosignature`s.
5. `witness.rs` consumes `checkpoint.rs` + `merkle::verify_consistency` + `posix::PosixRoot` to implement a split-view-resistant C2SP `tlog-witness`.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/hash.rs` (lines 1–234)

- **Constants & CT equality** (`10-32`): `BLAKE3_HASH_LEN = 32`, `constant_time_eq_32(&[u8; 32], &[u8; 32])` (unrolled XOR fold), `constant_time_eq_bytes(&[u8], &[u8])` (length check + XOR accumulator).
- **`Blake3Hash`** (`34-142`):
  - `#[repr(transparent)] pub struct Blake3Hash([u8; 32])` with `ZERO` constant.
  - Constant-time `PartialEq`/`Eq`; `Ord`/`PartialOrd` on raw bytes (for `BTreeMap`/`TrustStore` sorting); custom `Hash` XOR-folding the 4 `u64` words (since BLAKE3 output is already uniformly distributed).
  - Custom `Serialize`/`Deserialize` wrapping `[u8; 32]` in newtype `"Blake3Hash"` so `codec::depth::CanonicalState` can fast-path read 32 bytes directly.
  - Hex conversions (`to_hex`, `from_hex`), `Display` (lowercase hex), `Debug` (truncated/hex), `try_from_slice`.
- **`Blake3Hasher`** (`144-184`): Wraps `blake3::Hasher` with `new`, `new_keyed(&[u8; 32])`, `update`, `update_len_prefixed(&[u8])` (8-byte LE length + bytes for domain ambiguity prevention), `update_postcard(&T)` (streams Postcard directly through `Blake3HashFlavor` with zero intermediate `Vec<u8>`), `finalize() -> Blake3Hash`.
- **`Blake3HashFlavor`** (`186-214`): 64-byte stack-buffered `postcard::ser_flavors::Flavor` flushing chunks into `&mut Blake3Hasher`.
- **`StackBlake3Hasher<const N: usize>`** (`216-234`): Accumulates small inputs in a `[u8; N]` stack buffer and only spills to `Box<blake3::Hasher>` if total length exceeds `N` (avoids initializing the ~1.9 KiB `blake3::Hasher` struct on the stack for short ledger entries/checkpoints).

### 2.2 `src/merkle.rs` (lines 1–168)

- **RFC 9162 domain separation** (`9-29`):
  - `MERKLE_EMPTY_ROOT = blake3_hash(&[])` (`merkle_empty_root()`).
  - `merkle_leaf_hash(entry_hash)` hashes `[0x00 || entry_hash]` (`33` bytes).
  - `merkle_node_hash(left, right)` hashes `[0x01 || left || right]` (`65` bytes).
  - `MAX_MERKLE_PROOF_LEN = 64` (covers up to $2^{64}$ leaves).
- **`MerkleFrontier`** (`31-89`):
  - Stores `(count: u64, peaks: Vec<Blake3Hash>)` where `peaks.len() == count.count_ones() <= 64`.
  - `push(leaf_hash)`: O(1) amortized append merging right-to-left while `count & (1 << level) != 0`.
  - `root()`: Right-to-left fold of `peaks` (or `merkle_empty_root()` when empty).
- **Proof types & verifiers** (`91-168`):
  - `MerkleInclusionProof { leaf_index, tree_size, hashes }` and `MerkleConsistencyProof { old_size, new_size, hashes }`.
  - `advance_rfc9162`: Shared RFC 9162 bit-twiddling loop (`fn_val`, `sn_val`) used by both `verify_inclusion` and `verify_consistency`.
  - Rejects out-of-range indices, empty-tree proofs, oversized proofs (`> 64`), and leftover/insufficient proof hashes.

### 2.3 `src/pqc.rs` (lines 1–501)

- **Constants** (`14-27`): Exact FIPS 204 ML-DSA-65 (`PK=1952`, `SK=4032`, `SIG=3309`, `SEED=32`, `MAX_CTX=255`) and FIPS 203 ML-KEM-768 (`PK=1184`, `SK=2400`, `CT=1088`, `SS=32`, `SEED=32`) lengths.
- **Macro-generated wrappers** (`29-145`):
  - `impl_pqc_public_key!`: Generates `as_bytes`, `to_bytes`, `key_id()` (BLAKE3 hash of raw PK), `Debug` (prints `key_id`, not 1952 bytes), `PartialEq`/`Eq`, `Serialize`/`Deserialize` (length-checked).
  - `impl_pqc_secret_key!`: Wraps `Option<Zeroizing<Box<[u8; N]>>>` with `Zeroize`, `ZeroizeOnDrop`, redacted `Debug`, `try_to_bytes`, `try_from_slice` — post-zeroize calls fail closed with `IntegrityError::InvalidKey`.
- **ML-DSA-65** (`147-278`):
  - `MlDsa65PublicKey`: Holds `bytes: Box<[u8; 1952]>` + `expanded: OnceLock<Box<ExpandedVerifyKey>>`. `verify` / `verify_strict` use `mldsa65_verify::ExpandedVerifyKey` for ~5-10x faster verification on repeated calls with the same key.
  - `MlDsa65SecretKey` & `MlDsa65Keypair`: `generate()` (non-wasm32 OS RNG), `from_seed(&[u8; 32])`, `sign` (hedged/randomized), `sign_deterministic`. Validates `ctx.len() <= 255` (`ContextTooLong`).
  - `MlDsa65Signature`: `Box<[u8; 3309]>`, Postcard/JSON serde.
- **ML-KEM-768** (`280-392`):
  - `MlKem768PublicKey`, `MlKem768SecretKey`, `MlKem768Ciphertext`, `MlKem768Keypair` (`generate`, `from_seed(d, z)`), `encapsulate` / `decapsulate`.
  - `MlKem768SessionKey`: `ZeroizeOnDrop`, constant-time `PartialEq`, BLAKE3 KDF helpers (`derive_subkey(domain, label)`, `export_secret`, `tag`, `verify_tag`).
- **`SignedEnvelope<B>`** (`394-501`):
  - Generic versioned envelope `{ version: u16, key_id: Blake3Hash, body: B, signature: MlDsa65Signature }`.
  - `sign` / `sign_deterministic`, `verify_signature`, `verify_with_trust_store_for_role{_at}`, `to_postcard` / `from_postcard{_with_max_bytes}` (uses `canonical_seed` decoding to reject non-canonical varints and trailing bytes).

### 2.4 `src/mldsa65_verify.rs` (lines 1–358)

- Pure `#![forbid(unsafe_code)]` implementation of **FIPS 204 Algorithm 3 / Algorithm 8** (`ML-DSA-65`, $q = 8380417$, $k = 6$, $\ell = 5$, $\gamma_1 = 2^{19}$, $\gamma_2 = (q-1)/32$, $\tau = 49$, $\beta = 196$, $\omega = 55$, $c_{\text{tilde}} = 48\text{B}$).
- **Keccak-f[1600] with lane complementing** (`29-145`): Implements `keccak_round_lc` (lanes `1, 2, 8, 12, 17, 20` complemented so $\chi$ uses 1 NOT instead of 5), `ShakeState` supporting both SHAKE128 (rate 168B, matrix $A$ expansion) and SHAKE256 (rate 136B, $\mu$, $tr$, $c$, $w'_1$ hashing).
- **Montgomery NTT / invNTT** (`147-246`): `ZETAS_MONT` table, Cooley-Tukey forward NTT, Gentleman-Sande inverse NTT, `mont_reduce`, `reduce32`, `use_hint` / `high_bits` (`gamma2 = 261888`).
- **`ExpandedVerifyKey`** (`248-358`):
  - Precomputes once per public key: `tr_words` (`SHAKE256(pk, 64)`), `a_hat_mont: [[[i32; 256]; 5]; 6]` (rejection-sampled matrix $\hat{A}$), and `t1_d2_hat_mont: [[i32; 256]; 6]` ($\text{NTT}(t_1 \cdot 2^{13})$).
  - `verify(msg, sig, ctx) -> bool`: Unpacks $\tilde{c}$, $z$ (checks $\|z\|_\infty < \gamma_1 - \beta$), and hint $h$ (checks canonical strictly-increasing indices and zero-padding of unused slots); computes $\mu = \text{SHAKE256}(tr \| 0x00 \| |ctx| \| ctx \| msg)$, $c = \text{SampleInBall}(\tilde{c})$, $w' = \text{NTT}^{-1}(\hat{A}\hat{z} - \hat{c}\cdot \widehat{t_1 2^d})$, applies `use_hint`, packs $w'_1$, and compares $\text{SHAKE256}(\mu \| w'_1, 48) == \tilde{c}$.

### 2.5 `src/checkpoint.rs` (lines 1–585)

- **Constants**: `LEDGER_CHECKPOINT_VERSION = 1`, `DEFAULT_LEDGER_ORIGIN = "cordis/integrity/ledger/v1"`, `MAX_LEDGER_ORIGIN_BYTES = 256`, `MAX_WITNESS_COSIGNATURES = 64`, `CHECKPOINT_SIGNING_CONTEXT = b"cordis:integrity:ledger-checkpoint:v1"`.
- **`LedgerCheckpoint`** (`28-145`): `version`, `key_id`, `origin`, `entry_count`, `head_hash`, `merkle_root`, `signature`, plus private `candidate_signatures` (for C2SP multi-signature disambiguation) and `cosignatures: Vec<WitnessCosignature>`.
- **`VerifyPolicy<'a>`** (`147-215`): Builder specifying signer (`PublicKey` or `TrustStore`), optional `origin`, verification timestamp `at(u64)`, `min_witnesses`, `witness_store`, and `max_witness_skew_secs`.
- **Verification & normalization** (`217-370`):
  - `verify(&VerifyPolicy)` and `verify_and_normalize(&VerifyPolicy)` (mutates checkpoint to keep only verified primary signature + verified distinct witness cosignatures).
  - Checks role (`KeyRoles::CHECKPOINT` for log signer, `KeyRoles::WITNESS` for cosigners), validity windows, revocations, signer-name bindings in `TrustStore`, and witness timestamp skew.
- **C2SP Signed Notes (`#[cfg(feature = "c2sp")]`)** (`372-545`):
  - `to_c2sp_note(signer_name)` / `from_c2sp_note(&str)` / `from_c2sp_note_verified(&str, &VerifyPolicy)`.
  - Strict C2SP note grammar: `<origin>\n<size>\n<base64(merkle_root)>\n[extension lines]\n\n— <name> <base64(4-byte-key-hash || sig)>\n`.
  - Extension line `cordis-head-hash:<64-lower-hex>` binds `head_hash`; rejects duplicate/malformed extension lines, CRLF, non-canonical integers, and signature shadowing.
  - `WitnessCosignature`: C2SP `cosignature/v1\ntime <ts>\n<checkpoint body>` signing/verification.
- **Postcard codec** (`547-585`): Canonical Postcard encode/decode with legacy v1 compatibility in `from_postcard` vs strict 5-field `decode_postcard`.

### 2.6 `src/witness.rs` (lines 1–317, `#[cfg(feature = "c2sp")]`)

- **Wire types** (`19-121`):
  - `TEXT_PLAIN_CONTENT_TYPE`, `TLOG_SIZE_CONTENT_TYPE = "text/x.tlog.size"`.
  - `AddCheckpointRequest { old_size, proof_hashes, checkpoint }`: Parses/formats C2SP `tlog-witness` `old <N>\n<b64 proof hashes>\n\n<signed note>`, rejecting CRLF, non-canonical integers, and `> 64` proof hashes.
  - `AddCheckpointResponse`: `Cosigned` (`200`), `BadRequest` (`400`), `Forbidden` (`403`), `UnknownLog` (`404`), `Conflict { known_size }` (`409`, `text/x.tlog.size`), `Unprocessable` (`422`).
- **State stores** (`123-242`):
  - `WitnessOriginState { tree_size, merkle_root }`, `WitnessAdvanceOutcome` (`Advanced` / `Conflict(WitnessOriginState)`), `WitnessStateStore` trait (`load_origin`, `advance_origin`).
  - `MemoryWitnessStore`: `Mutex<FxHashMap<String, WitnessOriginState>>` with atomic CAS `advance_origin`.
  - `PosixWitnessStore`: Backed by `PosixRoot`; stores per-origin `<blake3(origin)>.state` guarded by `<blake3(origin)>.lock` (`lock_exclusive`) with atomic write-rename-fsync.
- **`TlogWitness<S>`** (`244-317`):
  - `handle_add_checkpoint_at(body, now)` enforces strict C2SP status precedence:
    1. Parse request -> `400`
    2. Lookup configured origin -> `404`
    3. Verify log checkpoint signature against configured key/TrustStore -> `403`
    4. Load stored state; if `old_size != stored.tree_size` -> `409`
    5. Verify consistency (idempotent root equality if `new == old`, reject rollback `new < old`, else `verify_consistency`) -> `422`
    6. Atomic `advance_origin` CAS (if raced -> `409` with latest `known_size`)
    7. Sign & return `WitnessCosignature` -> `200`.

### 2.7 `src/ledger.rs` (lines 1–478, `#[cfg(feature = "ledger")]`)

- **Limits & types** (`15-92`):
  - `DEFAULT_LEDGER_MAX_ENTRIES = 65_536`, `DEFAULT_LEDGER_MAX_BYTES = 16 MiB`, `DEFAULT_LEDGER_MAX_KIND_BYTES = 1024`.
  - `LedgerLimits` (normalizes `max_entries` to `>= 1`).
  - `LedgerEntry { seq, prev_hash, payload_hash, kind, entry_hash }`: Domain-separated BLAKE3 hash over `b"cordis:integrity:ledger:v1\0" || seq || prev_hash || payload_hash || len_prefixed(kind)` using `StackBlake3Hasher<384>`.
- **`IntegrityLedger`** (`94-478`):
  - Holds `entries: VecDeque<LedgerEntry>`, `evicted_count: u64`, `anchor_prev_hash: Blake3Hash`, `evicted_frontier: MerkleFrontier`, `frontier: MerkleFrontier`, `limits: LedgerLimits`, `verified: bool`, `tile_store: LedgerTileStore`.
  - **Append paths**: `append`, `try_append`, `append_postcard` (uses `StackBlake3Hasher<256>`), `append_batch` (validates all kinds & overflow upfront, commits tiles in one batch before mutating in-memory state for atomicity).
  - **Eviction**: When `entries.len() == max_entries`, pops front entry, advances `evicted_count`, `anchor_prev_hash`, and `evicted_frontier`.
  - **Verification & queries**: `verify()`, `verify_prefix(count, hash)`, `verify_prefix_with_root`, `get(seq)`, `get_verified(seq)` (reads evicted entries from tile store's data tiles and proves Merkle inclusion against `merkle_root()`), `merkle_inclusion_proof(seq)`, `merkle_consistency_proof(old_size)`, `merkle_root_at(size)` / `try_merkle_root_at(size)`.
  - **Tile store attachment**: `with_memory_tile_store`, `with_tile_store`, `attach_tile_store` (verifies attached store's root matches `self.merkle_root()` before attaching).
  - **Serialization**: Direct canonical Postcard encoder/decoder (`to_postcard`, `from_postcard_verified{_with_limits,_with_tile_store}`) plus `Serialize`/`Deserialize` for JSON interop.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Identical alias `IntegrityLedger::try_append` (`src/ledger.rs:347-354`)**:
   - `append` and `try_append` both return `Result<&LedgerEntry, IntegrityError>` and have identical bodies (`append` literally just calls `self.try_append(kind, payload_hash)`).
   - **Recommendation**: Keep `append` and deprecate/remove `try_append` to avoid API surface duplication.
