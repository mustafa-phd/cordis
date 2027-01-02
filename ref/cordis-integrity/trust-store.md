# `crates/cordis-integrity` — Trust Store (`src/trust_store/*`)

Covers `src/trust_store/{mod,delegation,serde_wire,update}.rs` and `src/trust_store/metadata/{mod,delegations,seeds,snapshot,state,targets,timestamp}.rs`, gated under `#[cfg(feature = "pqc")]`.

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
src/trust_store/
├── mod.rs         KeyRoles, KeyMeta, TrustStore (sorted storage + open-addressing index), permanent revocations, M-of-N root thresholds
├── delegation.rs  O(1) delegation index, path-pattern matching (`matches_path`), key authorization (`authorizes_key`)
├── serde_wire.rs  Canonical symmetric Postcard/JSON wire codec + OptionSeed
├── update.rs      TrustStoreUpdate, M-of-N primary signers (`sign_multi`, `add_signature`), `RootCounterSignature` (`counter_sign`), monotonic TUF-style sequential & chain rotations
└── metadata/      TUF 1.0 repository metadata (split from monolithic `metadata.rs`)
    ├── mod.rs           Submodule wiring & TUF metadata public exports
    ├── delegations.rs   `TargetsDelegations`, `DelegatedRole` (`paths` & `path_hash_prefixes`), DFS resolution with `terminating` & auth-keyed visited semantics
    ├── seeds.rs         Bounded canonical `DeserializeSeed` implementations
    ├── snapshot.rs      `SnapshotMetadata` rollback/freeze verification
    ├── state.rs         `TufState` verified metadata state container
    ├── targets.rs       `TargetsMetadata` & Targets-to-Targets delegation resolution
    └── timestamp.rs     `TimestampMetadata` freshness & expiration checks
```

### Internal & Cross-Module Communication

- Consumes `hash::Blake3Hash`, `pqc::{MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, SignedEnvelope}`, `codec::{canonical_seed, varint}`, and `error::{ErrorSlot, IntegrityError}`.
- Consumed by:
  - `pqc::SignedEnvelope::verify_with_trust_store_for_role{_at}`
  - `checkpoint::{VerifyPolicy, LedgerCheckpoint::verify, verify_and_normalize}` (including `key_ids_by_prefix` for C2SP 4-byte key hash lookup and `signer_name` binding)
  - `witness::WitnessLogConfig::with_trust_store`
  - `attestation::dsse::DsseEnvelope::verify_with_trust_store_for_role_at`
  - `cordis-package-wasm` & `cordis-cli` for plugin/artifact signature verification and key rotation.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/trust_store/mod.rs` (lines 1–714)

- **Constants & limits** (`20-35`):
  - `DEFAULT_MAX_TRUST_STORE_KEYS = 1_024`, `DEFAULT_MAX_TRUST_STORE_REVOKED = 4_096`, `DEFAULT_MAX_TRUST_STORE_BYTES = 4 MiB`, `MAX_TRUST_STORE_SIGNER_NAME_BYTES = 256`, `MAX_TRUST_STORE_UPDATE_CHAIN = 64`.
- **`KeyRoles`** (`37-115`):
  - Compact `u8` bitflag wrapper: `NONE (0)`, `ROOT (1 << 0)`, `CHECKPOINT (1 << 1)`, `WASM_PLUGIN (1 << 2)`, `WITNESS (1 << 3)`, `OPERATIONAL = CHECKPOINT | WASM_PLUGIN`, `ALL = ROOT | CHECKPOINT | WASM_PLUGIN | WITNESS`.
  - Rejects unknown bits (`from_bits`), implements `BitOr`/`BitAnd`/`contains`/`intersects`.
- **Cache-friendly storage layout** (`117-220`):
  - `KeyMeta { id: Blake3Hash, not_before: Option<u64>, expires_at: Option<u64>, roles: KeyRoles }` (48 bytes, sorted by `id`).
  - `TrustStore` stores parallel sorted arrays `metas: Vec<KeyMeta>` and `keys: Vec<MlDsa65PublicKey>` (keeping large 1952-byte keys out of metadata cache lines during probes/digests), sorted `revoked: Vec<Blake3Hash>`, `signer_names: BTreeMap<Blake3Hash, String>`, `version: u64`, and an open-addressing hash index `index: Vec<u32>`.
  - **Index encoding**: `0` = empty slot; `1..=u32::MAX` without top bit = active index `tag - 1`; `REVOKED_BIT (1 << 31) | idx` = revoked tombstone index. Gives O(1) lookups (~10–20 ns/op at 1024 keys) while keeping canonical sorted order for O(N) deterministic digests and serialization.
- **Insertion, window intersection & permanent revocation** (`222-455`):
  - `insert`, `insert_with_window`, `insert_with_roles`, `insert_with_window_and_roles`, `with_key`.
  - Rejects inserting a revoked key (`InvalidKey`) and rejects inverted windows (`not_before > expires_at`).
  - Re-inserting an existing active key intersects its validity window (`max(not_before)`, `min(expires_at)`) and roles; fails atomically if the intersection is empty.
  - `revoke(id)`: Permanently adds `id` to `revoked` and removes it from active `metas`/`keys` and `signer_names`.
  - `set_signer_name(id, name)` / `signer_name(&id)`: Validates C2SP signer name rules (non-empty, `<= 256` bytes, no whitespace/control chars).
- **Resolution & prefix lookup** (`457-570`):
  - `get(&id)`, `resolve_key(&id)`, `resolve_key_at(&id, now)`, `resolve_key_for_role_at(&id, required_role, now)` (checks revocation -> presence -> role bitmask -> `not_before` -> `expires_at`, returning exact `RevokedKey`/`UntrustedKey`/`UnauthorizedRole`/`NotYetValid`/`Expired`).
  - `key_ids_by_prefix([u8; 4])` (`#[cfg(feature = "ledger")]`): Binary-searches both sorted `metas` and `revoked` for the 4-byte prefix range (with overflow-safe upper bound for `[0xFF; 4]`), merging them in sorted order for C2SP signed note verification.
- **Merge & canonical digest** (`572-714`):
  - `extend_from` / `try_extend_from`: Atomic merge — validates window intersections and capacity before mutating `self`; revocations from either store dominate active keys.
  - `digest(domain: &[u8]) -> Blake3Hash`: Domain-separated BLAKE3 hash over `version`, sorted active `(pk, window, roles)`, sorted `revoked`, and sorted `signer_names`.

### 2.2 `src/trust_store/serde_wire.rs` (lines 1–126)

- **Wire format**: 6-field Postcard/Serde tuple `(keys, revoked, windows, version, roles, signer_names)` with canonical ordering and strict bounds checks via `ErrorSlot` + `BoundedSeqSeed`.
- **Legacy single-key fallback** (`from_postcard`): If `bytes.len() == ML_DSA_65_PUBLIC_KEY_LEN` (raw 1952B key) or decodes as a single Postcard `MlDsa65PublicKey`, wraps it in a single-key `TrustStore` for ergonomic bootstrap configs.
- **`OptionSeed<S>`** (`60-78`): Generic `DeserializeSeed` for `Option<T>` used to decode `(Option<u64>, Option<u64>)` validity windows under `canonical_seed`.

### 2.3 `src/trust_store/update.rs` (lines 1–273)

- **Types**:
  - `TRUST_STORE_UPDATE_VERSION = 1`.
  - `RootCounterSignature { key_id: Blake3Hash, signature: MlDsa65Signature }`.
  - `TrustStoreUpdateBody { version: u64, expires_at: u64, store: TrustStore, root_counter_signatures: Vec<RootCounterSignature> }`.
  - `TrustStoreUpdate = SignedEnvelope<TrustStoreUpdateBody>`.
- **Signing (including M-of-N primary signer)**:
  - `sign` / `sign_deterministic` (single-signer operational/non-root update).
  - `sign_multi` / `sign_multi_deterministic` and `add_signature` / `add_signature_deterministic` (M-of-N multi-signature root updates where `TrustStore::root_threshold` distinct `ROOT` keys must sign; primary signer key ID is bound into `signing_payload` and `counter_signing_payload`).
  - `sign_rotation` / `sign_rotation_deterministic` and `counter_sign` / `counter_sign_deterministic` (root rotation: old root(s) sign the envelope AND each new root signs a proof-of-possession `RootCounterSignature` over `counter_signing_payload`).
- **TUF 1.0 Delegations & O(1) Delegation Index (`delegation.rs` & `metadata/{delegations,targets}.rs`)**:
  - `delegation.rs` maintains an O(1) delegation lookup index for fast `authorizes_key` and `matches_path` checks.
  - `metadata/delegations.rs` and `metadata/targets.rs` implement full TUF 1.0 Targets-to-Targets delegations (`TargetsDelegations`, `DelegatedRole` supporting both `paths` globs and `path_hash_prefixes`).
  - **DFS terminating & auth-keyed visited semantics**: Delegation traversal runs depth-first search keyed by `(role_name, authorizing_key_set_digest)` in the visited set (so reaching the same role name through a different authorizing key set is not falsely pruned) and enforces TUF 1.0 `terminating: true` rules (once a matching terminating delegation is traversed, sibling/subsequent delegations at higher levels are halted even if the target is not found in the terminating subtree).
- **Verification & application (`verify_signed_update_at`, `apply_signed_update_at`, `apply_signed_update_chain_at`)**:
  - **Strict TUF invariants**:
    1. Rejects rollback (`update.version <= current.version` -> `TrustStoreRollback`), version skips (`update.version != current.version + 1` -> `TrustStoreVersionSkip`), and `u64::MAX` overflow (`TrustStoreVersionOverflow`).
    2. Rejects expired updates (`now > update.expires_at` -> `TrustStoreExpired`).
    3. Requires outer signer to hold `KeyRoles::ROOT` in current store (and be within its validity window at `now`, unless verifying intermediate chain links in offline recovery).
    4. **Root lockout prevention**: Target store must retain at least one non-revoked `ROOT` key (`RootKeyLockout`).
    5. **Root rotation counter-signature**: Any newly introduced `ROOT` key in target store must supply a valid `RootCounterSignature` (`MissingRootCounterSignature`).
    6. **Monotonic revocations**: All previously revoked keys in `self` are preserved in the updated store even if omitted from `update.body.store`.
  - `apply_signed_update_chain_at(&[TrustStoreUpdate], now)`: Atomically applies up to `MAX_TRUST_STORE_UPDATE_CHAIN` (64) sequential updates on a staged clone, committing to `self` only if the entire chain succeeds.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Identical alias `TrustStore::try_extend_from` (`src/trust_store/mod.rs:624-626`)**:
   - `extend_from(&mut self, other: TrustStore) -> Result<(), IntegrityError>` and `try_extend_from(&mut self, other: TrustStore) -> Result<(), IntegrityError>` have identical signatures and behavior (`try_extend_from` just delegates to `extend_from`).
   - **Recommendation**: Keep `extend_from` (or `try_extend_from`) and deprecate the duplicate alias.

2. **Local `OptionSeed` in `src/trust_store/serde_wire.rs:60-78` duplicated by `src/attestation/mod.rs:102-140`**:
   - Both modules define nearly identical `OptionSeed` `DeserializeSeed` wrappers.
   - **Recommendation**: Move a single `pub(crate) struct OptionSeed<S>(pub S);` into `src/error.rs` and reuse it in both `trust_store/serde_wire.rs` and `attestation/mod.rs`.
