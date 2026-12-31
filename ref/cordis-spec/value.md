# `cordis-spec::value` Line-by-Line Reference

Covers `crates/cordis-spec/src/value/mod.rs` (242 lines) and `crates/cordis-spec/src/value/object.rs` (350 lines).

---

## Part 1 — Module Hierarchy & Communication

```text
crates/cordis-spec/src/value/
├── mod.rs      # PathSegment, ConfigValue, accessors/From impls, cmp_i64_f64, deep_equal(_budgeted), hash_config_value_budgeted
└── object.rs   # wyhash helpers, SlotTable (open-addressing u32 slot table), SerdeGuard, guarded serde module, ConfigObject (COW Arc<ObjectData>)
```

- `mod.rs` re-exports `pub use object::ConfigObject;` and exposes crate-internal primitives (`I64_MIN_F64`, `SerdeGuard`, `SlotTable`, `f64_as_exact_i64`, `guarded`, `hash_seed`, `hash_str_with_seed`, `unique_hash_seed`, `deep_equal_budgeted`, `hash_config_value_budgeted`) consumed by `schema/mod.rs` and `eval/*`.
- `object.rs` calls back into `super::{eq_loop, eq_objects}` to implement order-independent `PartialEq` for `ConfigObject` without duplicating deep-equality traversal.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### `crates/cordis-spec/src/value/mod.rs`

#### Imports (1–8)

- Internal: `object::{ConfigObject, wymix, I64_MIN_F64, SerdeGuard, SlotTable, f64_as_exact_i64, guarded, hash_seed, hash_str_with_seed, unique_hash_seed}`, `crate::schema::MAX_SCHEMA_DEPTH`.
- External/Std: `serde::{Deserialize, Serialize}`, `std::cmp::Ordering`.

#### Types & Core Methods (10–100)

- **`impl PartialEq for ConfigValue` (10–14):** Delegates to `deep_equal(self, other)` so `Int(42) == Float(42.0)`, `Int(0) == Float(-0.0)`, `Float(NaN) == Float(NaN)`, and objects compare order-independently.
- **`pub enum PathSegment` (15–19):** `Key(String) | Index(usize)`. Used by `ConfigValue::get_path`, `eval/mod.rs` (`RawError`, `push_path`), and `cordis-cli` (`config`, `include`, `commands` diffing).
- **`pub enum ConfigValue` (20–29):** `Null`, `Bool(bool)`, `Int(i64)`, `Float(f64)`, `String(String)`, `Array(#[serde(with = "guarded")] Vec<ConfigValue>)`, `Object(ConfigObject)`.
  - **Why `#[serde(with = "guarded")]` on `Array` (and inside `ConfigObject`'s `Serialize`/`Deserialize`):** Enforces `MAX_SCHEMA_DEPTH` (128) on both serialization and deserialization to prevent stack overflow on malicious deeply nested inputs.
  - **Wire compatibility:** Variant order (`Null=0`, `Bool=1`, `Int=2`, `Float=3`, `String=4`, `Array=5`, `Object=6`) is mirrored by `cordis-package-wasm::wire::config::WireConfigValue`.
- **`ConfigValue` inherent methods (30–75):**
  - `object(entries: impl Into<ConfigObject>) -> Self` (31–33): Ergonomic constructor.
  - `is_null(&self) -> bool` (34–36).
  - `get(&self, key: &str) -> Option<&ConfigValue>` (37–39): Looks up key if `Object`.
  - `spec_id(&self) -> Option<&str>` (40–42): Reads non-empty `"id"` string field (used by Cordis plugin/service specs).
  - `spec_name(&self) -> Option<&str>` (43–45): Reads `"name"` string field.
  - `as_f64(&self) -> Option<f64>` (46–48): Returns `Float` directly or widens `Int` via `as f64`.
  - `pub(super) fn kind_idx(&self) -> usize` (49–59): Maps to `0..=5` (`Null=0`, `Bool=1`, `Int|Float=2`, `String=3`, `Array=4`, `Object=5`). **Why:** Matches the 6-bit kind bitmasks (`1u8 << kind_idx`) in `eval/compile.rs` and `eval/validate.rs`.
  - `kind(&self) -> &'static str` (60–62): Indexes static 6-element table via `kind_idx()`.
  - `get_path(&self, path: &[PathSegment]) -> Option<&ConfigValue>` (63–68): Folds `Key`/`Index` segments with `try_fold`.
  - `get_mut(&mut self, key: &str) -> Option<&mut ConfigValue>` (69–71) & `set_field(&mut self, key, value)` (72–74): Mutate object fields (no-op on non-objects).
- **`impl_cv_accessors!` macro (76–94):** Generates `as_object_ref` (`&ConfigObject`), `as_object` (`&[(String, ConfigValue)]` via `Deref`), `as_array` (`&[ConfigValue]`), `as_str` (`&str`), `as_bool` (`bool`), `as_i64` (`i64`), `as_object_mut` (`&mut ConfigObject`), `as_array_mut` (`&mut Vec<ConfigValue>`).
- **`impl_from_cv!` macro (95–100):** Implements `From<T> for ConfigValue` for `bool`, `i64`, `f64`, `String`, `&str`, `Vec<ConfigValue>`, and `ConfigObject`.

#### Exact Numeric Comparison, Deep Equality & Hashing (101–242)

- **`pub fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering>` (101–108):**
  - Used by `eq_flat` (146), `eval/mod.rs:297` (`check_f64`), and `cordis-template/src/eval/expr/val.rs:6`.
  - **Rationale:** Naive `i as f64` loses precision for `|i| > 2^53`. `I64_MIN_F64` (`-2^63`) and `-I64_MIN_F64` (`+2^63`) are exact in IEEE-754 `f64`. Any finite `f` in `[-2^63, 2^63)` truncates losslessly to `f as i64`, so comparing `i` to `f as i64` and breaking ties with `0.0.partial_cmp(&(f - (f as i64) as f64))` is 100% exact across the entire `i64` + `f64` domain.
- **`pub fn deep_equal(a, b) -> bool` (109–111) & `pub(crate) fn deep_equal_budgeted(a, b, depth, steps) -> Result<bool, bool>` (112–114):**
  - Const-generic `BUDGETED: bool` monomorphizes zero-overhead unbounded equality (`PartialEq`, `deep_equal`) and step/depth-budgeted equality (`eval/mod.rs:365,376`, `eval/validate.rs:444,456,460`).
  - Error payload convention: `Err(true)` = step budget exhausted, `Err(false)` = `MAX_SCHEMA_DEPTH` exceeded.
- **`eq_pair` (115–127), `eq_or_push` (128–137), `eq_flat` (138–152), `eq_objects` (153–184), `eq_loop` (185–210):**
  - **Iterative heap stack (`eq_loop`):** Prevents call-stack overflow on deep values (verified with depth 2,000 in `tests/suite/value.rs:188`).
  - **`eq_flat` fast path:** Handles scalars, empty/mismatched-length containers, and `Arc::ptr_eq` COW object identity in O(1) without allocating the work stack.
  - **`eq_objects` fast path:** Walks matching key-order prefix first (`ys[i].0 == xs[i].0`), then falls back to `y`'s `SlotTable` if indexed (`O(1)` per key) or linear scan if small (`<= 8` entries).
- **`pub(crate) fn hash_config_value_budgeted(v, depth, seed, steps) -> Result<u64, bool>` (211–242):**
  - Used by `eval/mod.rs:375` (`check_unique`), `eval/compile.rs:454` (`Enum` table build), and `eval/validate.rs:455` (`Enum` lookup).
  - **Critical invariant (hash/eq consistency):** `Float(f)` checks `f64_as_exact_i64(f)` and hashes via `hi(i)` (`wymix(0x3002 ^ seed, i as u64)`) so `Int(42)`, `Float(42.0)`, `Int(0)`, and `Float(-0.0)` produce identical hashes. `Float(NaN)` maps to a fixed constant tag (`0x3001`) so `NaN == NaN` hashes consistently. `Object` combines per-entry hashes with commutative `wrapping_add` so key order does not affect the hash.

---

### `crates/cordis-spec/src/value/object.rs`

#### Imports & Constants (1–9)

- Imports: `super::{ConfigValue, eq_loop, eq_objects}`, `crate::schema::{MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES}`, `serde::{Deserialize, Serialize}`, `std::{cell::Cell, ops::Deref, slice, sync::Arc}`.
- Constants:
  - `OBJECT_INDEX_THRESHOLD = 8`: Objects with `<= 8` entries use linear scan (cache-friendly, zero index allocation); `> 8` entries maintain an open-addressing `SlotTable`.
  - `EMPTY_SLOT = u32::MAX` (`0xFFFF_FFFF`).
  - `SLOT_IDX_MASK = 0x00FF_FFFF` (24-bit entry index, up to 16.7M entries).
  - `SLOT_TAG_MASK = 0x7F00_0000` (7-bit top-of-hash fingerprint tag to skip key string comparisons on non-matching probe slots; bit 31 is 0 for occupied slots so `EMPTY_SLOT` is disjoint).
  - `pub(crate) const I64_MIN_F64: f64 = i64::MIN as f64;` (`-2^63`).

#### Numeric & Wyhash Primitives (10–59)

- **`f64_as_exact_i64(f: f64) -> Option<i64>` (10–13):** Returns `Some(f as i64)` iff `f` is finite, in `[-2^63, 2^63)`, and has zero fractional part. Note `-0.0 as i64 == 0` and `0 as f64 == -0.0`, so `-0.0` maps to `Some(0)`.
- **`wymix(a: u64, b: u64) -> u64` (14–18):** 128-bit multiply-xorshift mixing primitive (`(lo) ^ (hi)`).
- **`HASH_SEED` (19), `init_hash_seed` (20–26), `hash_seed` (27–31), `unique_hash_seed` (32–34):**
  - Lazily initializes a process-wide odd random 64-bit seed from `std::hash::RandomState` via `compare_exchange(..., Relaxed, Relaxed)` to defeat HashDoS across `ConfigObject` and compiled schema tables.
  - `unique_hash_seed()` generates a fresh per-call seed for `check_unique` tables so adversarial inputs cannot pre-collide across calls.
- **`hash_str_long` (35–42) & `hash_str_with_seed` (43–59):**
  - Inline fast path for strings `<= 16` bytes (handles `8..=16`, `4..=7`, `1..=3`, and `0` bytes using `first_chunk`/`last_chunk` without unsafe code) and `#[cold]` 16-byte chunked fold for strings `> 16` bytes.

#### `SlotTable` (60–156)

- `pub(crate) struct SlotTable(pub(super) Box<[u32]>);` — compact power-of-two open-addressing linear-probing table storing `(tag << 24) | idx` per slot.
- `with_capacity(entries)` (63–65): Sizes to `ceil(entries * 10 / 7).max(8).next_power_of_two()` (~70% max load factor).
- `set_slot(pos, hash, idx)` (66–69): Encodes top 7 bits of `hash` (`hash >> 57`) into `SLOT_TAG_MASK` and `idx` into `SLOT_IDX_MASK`.
- `get_hashed` (70–73), `build` (74–86), `probe` (87–99), `probe_infallible` (100–104), `lookup_slot` (105–108), `lookup_or_empty` (135–138), `try_lookup_or_empty` (139–155):
  - `probe` is generic over `(S, E)` so both infallible lookups (`Infallible`) and step-budgeted lookups (`try_lookup_or_empty`, used by `check_unique` and `CompiledNode::Enum`) share one linear-probing loop.
- `replace_index(hash, old_idx, new_idx)` (109–120): Updates the slot pointing to `old_idx` after `Vec::swap_remove` moves the last entry into `idx` (O(1) amortized).
- `remove_slot(rem_pos, hash_at)` (121–134): Backward-shift deletion—shifts subsequent entries in the probe chain back into `hole` whenever their circular distance from `ideal` decreases, avoiding tombstones and maintaining O(1) lookup/remove under heavy churn.

#### `SerdeGuard` & `guarded` Module (157–188)

- `thread_local! { static SERDE_STATE: Cell<(usize, usize, usize)> }` (157): Tracks `(depth, active_schema_frames, total_schema_nodes)` per thread.
- `SerdeGuard(bool)` (158–179): RAII guard (`false` = nesting depth counter for `ConfigValue`/`SchemaKind` containers, `true` = schema node counter for `SchemaType::deserialize`).
  - `enter(node, err)` fails closed with `MAX_SCHEMA_NODES` (4,096) or `MAX_SCHEMA_DEPTH` (128), or `"serde guard state unavailable"` if TLS is already torn down.
  - `Drop` decrements `depth` (or `active_schema_frames`, resetting `total_schema_nodes` to `0` when the outermost `SchemaType` frame exits), ensuring panic-safety and clean state across consecutive deserializations (verified by `tests/suite/value.rs:397-430`).
- `mod guarded` (180–188): Serde `#[serde(with = "guarded")]` adapter wrapping `serialize`/`deserialize` in `SerdeGuard::enter(false, ...)`.

#### `ConfigObject` (189–350)

- `struct ObjectData(Vec<(String, ConfigValue)>, SlotTable)` (189–190) and `pub struct ConfigObject(Option<Arc<ObjectData>>)` (195–196).
  - **Why `Option<Arc<ObjectData>>`:** Empty objects are zero-allocation (`None`, 8 bytes); clones are O(1) refcount bumps with Copy-On-Write (`Arc::make_mut` in `data_mut`, lines 233–235).
- `new` (198–200), `with_capacity` (201–203), `as_slice` (204–207), `pos_slot` (208–216), `pos` (217–220), `get` (221–224), `contains_key` (225–228), `ptr_eq` (229–232), `data_mut` (233–235), `from_deduped` (236–244), `get_mut` (245–248).
  - `pos(key, hash)` accepts an optional precomputed hash so `eval_union` tagged-union dispatch avoids re-hashing the discriminator key.
- `from_entries(mut entries)` (249–272): In-place deduplication preserving first-seen key position and last-write-wins value. Uses O($n^2$) scan for `<= 8` entries and `SlotTable` O($n$) dedup for `> 8` entries; drops the `SlotTable` if post-dedup count `<= 8`.
- `insert(key, value)` (273–293): Updates existing key in place or appends; promotes to `SlotTable` once `len > 8` and rehashes when `len * 10 > cap * 7`.
- `remove(key)` (294–315):
  - When unindexed (`<= 8` entries): `Vec::remove(idx)` preserves insertion order.
  - When indexed (`> 8` entries): `Vec::swap_remove(idx)` + `replace_index` + `remove_slot` achieves O(1) amortized deletion; demotes back to `SlotTable::default()` when `len <= 8` and `None` when `len == 0`.
- Trait impls (317–350): `Deref<Target = [(String, ConfigValue)]>`, `From<Vec<(String, ConfigValue)>>`, `IntoIterator for &ConfigObject`, `Serialize`/`Deserialize` (via `guarded` + `from_entries`), and `PartialEq` (via `ptr_eq` fast path or `eq_loop`/`eq_objects`).

---

## Part 3 — Exaggerated / Redundant Code Findings

- **Mild `SlotTable` wrapper layering** — `crates/cordis-spec/src/value/object.rs:70–73, 100–108, 135–138`
  - `get_hashed` calls `lookup_or_empty(...).ok()`, which calls `probe_infallible(...).map(|(_, i)| i)`, while `lookup_slot` calls `probe_infallible(...).ok()`. All are `#[inline(always)]` so there is zero runtime cost, though `get_hashed` and `lookup_slot` are thin 1-line aliases over `probe_infallible`.
- No other exaggerated or redundant code found in `src/value/`.
