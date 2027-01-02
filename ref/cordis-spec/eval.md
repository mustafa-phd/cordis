# `cordis-spec::eval` Line-by-Line Reference

Covers `crates/cordis-spec/src/eval/mod.rs` (812 lines), `crates/cordis-spec/src/eval/compile.rs` (704 lines), `crates/cordis-spec/src/eval/validate.rs` (707 lines), `crates/cordis-spec/src/eval/combinators.rs` (259 lines), and `crates/cordis-spec/src/eval/object.rs` (455 lines).

---

## Part 1 — Module Hierarchy & Communication

```text
crates/cordis-spec/src/eval/
├── mod.rs         # Constants, SchemaError, EvalErr, EvalMode, CompiledMult, check_i64/f64/str/len/unique, CompiledSchema arena structs, public validate/resolve/resolve_owned entry points
├── compile.rs     # tag_of, detect_tag, CompiledSchema::compile_from, Tarjan SCC union kind masks, CSR reverse-graph ancestor propagation, default pre-validation
├── validate.rs    # all_ints_in_range, validate_leaf, eval_val, eval_node, CoW owned evaluation (eval_owned), check_contains
├── combinators.rs # Union/OneOf/AnyOf/AllOf/Discriminated-union/Not/Conditional/Fallback evaluation (split from validate.rs)
└── object.rs      # eval_object_fast/slow, CoW owned object resolution, dependentRequired/dependentSchemas (split from validate.rs)
```

- `mod.rs` owns the arena-allocated `CompiledSchema` data structures (flat `Vec`s indexed by `u32` and `(u32, u32)` `Span`s) and implements `SchemaType::{compiled, compile, validate, resolve, resolve_owned}` and `CompiledSchema::{validate, resolve, resolve_owned}`.
- `compile.rs` lowers a `SchemaType` tree into a `CompiledSchema` arena in O(V + E) time.
- `validate.rs`, `combinators.rs`, and `object.rs` execute validation (`M = ()`), borrowed resolution (`M = Option<ConfigValue>`), and **CoW owned evaluation** (mutating owned `ConfigValue`/`ConfigObject` in-place via copy-on-write without cloning unchanged subtrees) over `CompiledSchema` using const-generic `SILENT: bool` and `M: EvalMode`.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### `crates/cordis-spec/src/eval/mod.rs`

#### Imports & Constants (1–19)

- Internal: `crate::format::check_format`, `crate::schema::{Field, MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, SchemaKind, SchemaType, StringFormat}`, `crate::value::{ConfigObject, ConfigValue, I64_MIN_F64, PathSegment, SlotTable, cmp_i64_f64, deep_equal_budgeted, f64_as_exact_i64, hash_config_value_budgeted, hash_seed, hash_str_with_seed, unique_hash_seed}`.
- External/Std: `serde::{Deserialize, Serialize}`, `std::{cmp::Ordering, collections::HashMap, fmt}`.
- Constants:
  - `MAX_EVAL_STEPS = 16_384`: Per-call step budget preventing exponential blowup on pathological DAGs, huge collections, or uniqueness DoS.
  - `INDEX_THRESHOLD = 8`: Threshold above which `SlotTable` hash indexes are built for object fields, string enums, tagged unions, `Enum` values, and `unique_items`.
  - `NO_IDX = u32::MAX`, `ADDL_OPEN = u32::MAX - 1`: Sentinel node indices (all real node indices are `< MAX_SCHEMA_NODES = 4096 < ADDL_OPEN`).
  - `NUM_INT = 1`, `NUM_MIN = 2`, `NUM_MAX = 4`, `NUM_EMIN = 8`, `NUM_EMAX = 16`: Bitflags in `CompiledNumber::flags`.
  - `MASK_FATAL = 64` (bit 6 of a `u8` kind mask, above the 6 value-kind bits `0..=5`): Marks any node that can produce a fatal error (`UnresolvedRef`, `Limit`, unguarded `Ref` cycle, or `>= MAX_SCHEMA_DEPTH` hop chain) so union kind-mask pruning never skips a fatal branch.

#### Error Representation & Step Accounting (20–138)

- **`pub struct SchemaError { pub path: String, pub message: String }` (20–30):** Public error type with `Display` (`"{path}: {message}"`) and `std::error::Error`.
- **`ErrBody`, `RawError`, `FatalKind`, `EvalErr` (31–58):**
  - `const _: () = assert!(size_of::<Result<(), EvalErr>>() <= 16);` (line 48) — keeps `Result<(), EvalErr>` in two registers on the hot path by boxing `RawError` inside `EvalErr::Mismatch(Option<Box<RawError>>)`.
  - `EvalErr::is_fatal()` (50–57): Returns `true` for `Fatal(_)` and for `Mismatch(Some(b))` whose body is `ErrBody::Fatal(_)` (which happens when `push_seg` attaches path segments to a fatal error while unwinding).
- **`push_path` (59–68) & `into_schema_error` (69–90):**
  - `push_seg` pushes segments in reverse (inner-to-outer) order during unwinding; `push_path` reverses them once on the `#[cold]` error path to build `$.a[0].b`.
  - `ErrBody::Union` formats up to 8 variant reasons joined by `"; "` and appends `"; ... and {t - 8} more"` when `t > 8`.
- **`err_plain`, `push_seg`, `err_key`, `err_idx` (91–111):** When `SILENT == true`, `err_plain` allocates nothing (`EvalErr::Mismatch(None)`) and `err_key`/`err_idx` are no-ops.
- **`step_budget_err`, `consume_steps`, `consume_step` (112–130):** Decrements `*steps` or zeros it and returns `EvalErr::Fatal(FatalKind::StepBudget)`.
- **`push_idx` (131–133) & `eq_span` (134–138):** Arena push helper and byte-slice span equality.

#### Numeric, `multipleOf`, String & Uniqueness Helpers (139–394)

- **`float_int_err` (139–147) & `check_i64` (148–161):** Validates `Int` or exact-integer `Float` against `(min, max, mult)`. Rejects non-finite floats, out-of-`i64`-range floats, fractional floats, and non-positive `multipleOf`.
- **`trait EvalMode` (162–175):** Implemented for `()` (`RESOLVE = false`) and `Option<ConfigValue>` (`RESOLVE = true`).
- **`StackBuf` (176–187) & `decimal_int_divisor(step: f64) -> Option<u64>` (188–216):**
  - Formats `step` in scientific notation (`"{step:e}"`) into a 32-byte stack buffer (zero heap allocation), extracts exact decimal significand `p` and negative power-of-10 exponent `q`, and cancels factors of 2 and 5 to obtain the reduced odd/non-5 integer divisor `p` such that an integer `i` is a decimal multiple of `step` iff `p | |i|` (e.g., `0.1 => 1`, `0.3 => 3`, `0.05 => 1`, `0.35 => 7`).
- **`IntMult` (217–237) & `CompiledMult` (238–291):**
  - Precompiles `f64` `multipleOf` at schema-compile time from IEEE-754 bits `(m_odd, e_adj)`:
    - `e_adj >= 0`: integer step `d = m_odd << e_adj` -> `Any` (`d == 1`), `Mask(d - 1)` (power of 2), `Div(d)`, or `ZeroOnly` (if `d > 2^63`, since no non-zero `i64` can be a multiple).
    - `e_adj < 0 && m_odd == 1`: dyadic fraction $2^{-k}$ -> every integer is a multiple (`Any`).
    - `e_adj < 0 && m_odd > 1`: combines `decimal_int_divisor(step)` with binary `m_odd` (`Any`, `Div`, or `DivOr(d, m_odd)`) so both decimal multiples (e.g. `3` for `0.3`) and exact binary-rational multiples above $2^{53}$ match accurately.
  - `matches_f64`: Checks `f == 0.0`, handles `f / step` overflow via `f % step == 0.0`, otherwise checks `|f - round(f / step) * step| <= min(8 * EPSILON * max(|f|, step), step * 0.25)`.
- **`check_f64` (292–321):** Exact `i64` vs `f64` bound comparison (fast `as f64` when `|i| <= 2^53`, exact `cmp_i64_f64` above $2^{53}$), inclusive/exclusive bound diagnostics, and `CompiledMult` check.
- **`check_str` (322–329):** Fast UTF-8 char-count optimization: skips counting code points when `blen < min_len`, or when `blen <= max_len` and either `min_len <= 1` or `blen >= min_len * 4` (since a UTF-8 char is at most 4 bytes). When needed, counts non-continuation bytes `(b as i8) >= -64`. Then runs `check_format`.
- **`check_str_affixes` (330–348) & `check_len` (349–352):** Prefix/suffix/substring and collection length checks.
- **`budget_err` (353–356) & `check_unique` (357–387):** Consumes `arr.len()` steps; uses O($n^2$) `deep_equal_budgeted` for `arr.len() <= 8` and `SlotTable` + `hash_config_value_budgeted` + `unique_hash_seed()` for `> 8`.
- **`cow_vec` (388–394):** Lazy Copy-On-Write vector materializer used during `resolve()` so unchanged objects/arrays allocate nothing.

#### Compiled Arena Data Structures & Public API (395–555)

- `Span = (u32, u32)`, `CompiledField = (Span, u32, u32)` (name span, schema node id, default index or `NO_IDX`), `CompiledStrSet`, `CompiledEnum`, `CompiledObject`, `DetectedTag`, `find_span` (411–414).
- **`enum CompiledNode` (415–438):** 20 variants, asserted `size_of::<CompiledNode>() <= 16` (line 438). Specializes `Integer32(i32, i32)` (inline bounds, no side-table lookup), `String(u32, u32)` (length-only), `StringConst(Span)` (single literal), `StringEnum(u32)` (`one_of`-only), `StringRule(u32)` (general string constraints), `Object(u32, bool)` (`bool == true` for `Map`), and `Limit(bool)` (`true` = `MaxNodes`, `false` = `MaxDepth`).
- **`pub struct CompiledSchema` (473–538):** Flat arena vectors (`nodes`, `has_defaults`, `numbers`, `mults`, `integers`, `objects`, `obj_lookups`, `bitmasks`, `fields`, `defaults`, `unions`, `union_tags`, `variants`, `str_enums`, `str_rules`, `vals`, `enums`, `tuples`, `strings`, `str_spans`, `dep_reqs`, `dep_schemas`, `conditionals`, `tuple_contains`, `node_names`).
  - `validate(&self, value)` (527–530): Runs `eval_val::<false>(0, value, 0, &mut { MAX_EVAL_STEPS })`.
  - `resolve(&self, value)` (531–537): Fast-paths to `self.validate(value).map(|()| value.clone())` when `!self.has_defaults[0]`.
- **`impl SchemaType` (539–555):** `compiled()` (lazy `OnceLock`), `compile()`, `validate()`, `resolve()`.

---

### `crates/cordis-spec/src/eval/compile.rs`

- **`tag_of(f: &Field) -> Option<&str>` (3–16):** Identifies a required, default-free field whose schema is either `Const(String(s))` or a 1-element `String { one_of: Some([s]), .. }` whose literal `s` also passes all attached length/format/affix constraints (preventing unsound fast-path bypass of unsatisfiable constraints).
- **`detect_tag(variants: &[SchemaType]) -> Option<DetectedTag<'_>>` (17–37):** For unions with `>= 2` `Object` variants, finds the first common discriminator field with unique tag values across all variants; builds a `SlotTable` when `variants.len() >= 8`.
- **String/node allocation helpers (39–59):** `push_str`, `push_str_set`, `push_indexed_str_set`, `alloc_node`.
- **`compile_from(schema: &SchemaType) -> Self` (60–92):**
  1. Pre-allocates arena capacities and compiles root into node `0`. If `MAX_SCHEMA_NODES` is exceeded (`None`), returns a 1-node `CompiledNode::Limit(true)` schema so every evaluation fails closed.
  2. If `has_refs`, runs `propagate_has_defaults()` (O(V + E) reverse-graph worklist).
  3. Runs `compute_union_kind_masks(has_refs)` to populate `all_mask`, per-variant masks, and `unique_by_kind` for untagged unions.
  4. Pre-validates / pre-resolves `defaults` in reverse order under a single shared `MAX_EVAL_STEPS` compile budget (lines 76–90): leaf defaults get `cd.2 = MAX_SCHEMA_DEPTH as u8` (always safe to clone directly at runtime when `child_depth < MAX_SCHEMA_DEPTH`); compound defaults store their resolved value and `sd + 1` as the safe static depth bound.
- **`kind_mask_child` (93–104), `eval_kind_mask` (105–129), `compute_union_kind_masks` (130–214):**
  - Skips entirely if all unions are tagged (`u.tag_idx != NO_IDX`).
  - Without refs: single reverse pass `n-1..=0` (children always have higher indices than parents).
  - With refs: iterative Tarjan SCC (lines 141–200) detects cycles (marking every node in an SCC of size > 1 or self-loop with `63 | MASK_FATAL` and `hops = MAX_SCHEMA_DEPTH`) and computes longest acyclic hop depth `hops[u]` (marking `>= MAX_SCHEMA_DEPTH` with `MASK_FATAL`).
  - Calls `propagate_ancestors::<true, _>` (line 202) to lift `MASK_FATAL` across all container edges (`Object`, `Tuple`, `Not`, `Conditional`, etc.) so fatal errors inside nested subschemas are never pruned by union kind masks.
  - Populates `u.all_mask` and `u.unique_by_kind[0..6]` (O(1) single-variant dispatch when only one variant can match a value kind).
- **`for_each_child<const ALL: bool>` (215–250), `propagate_ancestors` (251–281), `propagate_has_defaults` (282–286):**
  - Builds a Compressed Sparse Row (CSR) reverse adjacency graph (`offsets` + `rev`) and runs a worklist BFS/DFS in O(V + E). `ALL = false` excludes `Not`, `Tuple::contains`, and `Conditional::if_schema` because those never inject defaults; `ALL = true` includes them for fatal-mask propagation.
- **`compile_node` (287–290), `compile_contains` (291–297), `compile_into_slot` (298–488), `compile_variants` (489–500):**
  - Enforces `depth >= MAX_SCHEMA_DEPTH` (`CompiledNode::Limit(false)`) and `MAX_SCHEMA_NODES`.
  - Lowers `Array` into `CompiledNode::Tuple` with `prefix = (0, 0)` and `Map` into `CompiledNode::Object(oid, true)` with `fields = (0, 0)`—unifying array/tuple and object/map execution paths.
  - Tightens `Number` inclusive+exclusive bounds at compile time (`pick`, lines 308–313) and folds `Integer` exclusive bounds (`e + 1` / `e - 1`, with overflow guard `(1, 0)` for `exclusive_min == i64::MAX` or `exclusive_max == i64::MIN`, lines 318–324).
  - Builds per-object 64-bit `req_m` and `def_m` bitmasks (`words = flen.div_ceil(64).max(1)`) and `SlotTable` lookup when `flen > 8`.
  - Handles lexical scoping for `Defs` via an `undo` stack (lines 471–483) that restores shadowed outer definitions after compiling `root`.

---

### `crates/cordis-spec/src/eval/validate.rs`

- **`all_ints_in_range(arr, min, max) -> bool` (3–15):** 8-way unrolled unsigned-range-check (`(n as u64).wrapping_sub(lo) <= span`) for fast bulk integer array validation.
- **`eval_val` (17–23):** Checks `d >= MAX_SCHEMA_DEPTH`, tries `validate_leaf` first, then falls back to `eval_node::<SILENT, ()>`.
- **`find_in_str_set`, `check_str_set`, `check_str_node` (24–46):** String validation helpers.
- **`obj_has_key` (47–51) & `check_dep_req` (52–59):** Checks `dependent_required` using the `seen` bitmask for declared fields (O(1)) and `entries.contains_key` for undeclared fields.
- **`eval_object_fast` (60–81):** Fast path when `slice.len() == fields.len()` and keys appear in canonical `BTreeMap` order. If a key mismatches at index `prefix`, hands off to `eval_object_slow(..., prefix)` (refunding `slice.len()` steps if `prefix == 0`) so already-validated prefix fields are not re-validated.
- **`eval_object_slow` (82–176):**
  - Stack-allocates `[0u64; 4]` (up to 256 fields without heap allocation) and spills to `Vec` only for `> 256` fields.
  - Pre-fills `seen` bits for `0..prefix`, validates remaining entries using an optimistic advancing `cursor` before falling back to `find_span`.
  - Checks missing required fields (`req_m & !seen`, or `(req_m & !def_m) & !seen` in `RESOLVE` mode) and injects missing defaults (`def_m & !seen`), skipping re-evaluation when `child_depth < cd.2` (pre-validated at compile time).
  - Evaluates `dependent_schemas` in a fixed-point loop (up to `ds.len()` passes in `RESOLVE` mode so reverse-ordered default chains converge).
  - If `dep_mutated` in `RESOLVE` mode, re-validates the resolved object against `obj` (`eval_object_slow::<SILENT, ()>`) to ensure defaults injected by `dependent_schemas` respect outer strictness, field constraints, `dependent_required`, and `min_properties`/`max_properties`.
- **`validate_leaf` (177–206) & `check_str_rule_fast` (207–218):** Allocation-free boolean fast path for leaf schemas (`Boolean`, `Optional(Null)`, `Integer32`, `Integer`, `Number`, `String*`).
- **`check_contains` (219–259):** Draft 2020-12 `contains`/`minContains`/`maxContains` with O(1) short-circuits (`min > max`, `min == 0 && max == usize::MAX`, `arr.len() < min`, early exit when `matches >= min && max == usize::MAX`, and early fail when `matches + remaining < min`). Propagates fatal errors.
- **`obj_fast_ok` (260–263), `validate_obj_arr` (264–273), `validate_array_items` (274–285):** Bulk array validation dispatching to `all_ints_in_range`, `validate_obj_arr`, `eval_union`, or `eval_val`.
- **`union_none` (286–312):** Cold diagnostic builder for failed unions/oneOfs; formats up to 8 variant errors, unwrapping `Optional`/`Ref` chains for kind-mismatch messages without re-running mismatched variants.
- **`eval_union` (313–423):**
  1. Tagged-union dispatch (`!at_limit && union.tag_idx != NO_IDX`): hashes discriminator key once, looks up tag value in `tag_set`, includes specialized 2-field (342–351) and 3-field (352–383) fast paths, then falls back to `try_single`.
  2. Unique-kind O(1) dispatch (`union.unique_by_kind[kidx] != NO_IDX`).
  3. Zero-match kind short-circuit (`(union.all_mask & vbit) == 0`).
  4. Filtered variant loop (skips variants with `(mask & vbit) == 0`, enforces `union.exclusive` for `OneOf`, consumes 1 step per additional variant, propagates fatal errors).
- **`eval_node` (424–578):** Iterative tail-call loop (handles `Optional`, `Ref`, and non-resolving `Conditional` branches without growing the Rust call stack):
  - `AllOf` (508–529): In `RESOLVE` mode, threads `cur` through variants and re-validates `variants[..last_changed]` if a later branch injected defaults.
  - `Conditional` (530–561): Evaluates `if_n` silently; in `RESOLVE` mode, if the chosen branch mutated the value, re-evaluates `if_n` and validates against the new branch if the predicate flipped.
  - `Not` (562–572): Evaluates `inner` silently, propagates fatal errors, and flips `Ok` <-> `Err`.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Hand-unrolled 2-field & 3-field tagged-union fast paths** — `crates/cordis-spec/src/eval/validate.rs:360–405`: Duplicates `eval_object_fast` and omits `consume_steps` in the 2-field branch (unlike the 3-field branch). Consolidating into `eval_object_fast` removes ~35 lines and unifies step accounting.
2. **`NUM_INT` plumbing** — `crates/cordis-spec/src/eval/mod.rs:16, 371`, `validate.rs:205`: Exists solely for `SchemaKind::Number { integer: true, .. }`, which duplicates `SchemaKind::Integer`.
