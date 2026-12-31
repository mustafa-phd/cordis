# `cordis-spec` Tests & Benchmarks Line-by-Line Reference

Covers `crates/cordis-spec/tests/perf_bench.rs` (510 lines), `crates/cordis-spec/tests/suite/main.rs` (8 lines), `crates/cordis-spec/tests/suite/value.rs` (530 lines), and `crates/cordis-spec/tests/suite/schema.rs` (3,824 lines).

---

## Part 1 — Directory & File Hierarchy

```text
crates/cordis-spec/tests/
├── perf_bench.rs      # #[ignore] microbenchmarks using ../../../tests/common_bench.rs
└── suite/
    ├── main.rs        # Test binary entry point; loads ../../../../tests/common_cfg_val.rs (cfg_val! macro)
    ├── value.rs       # 5 integration tests covering ConfigObject, ConfigValue, cmp_i64_f64, postcard & SerdeGuard
    └── schema.rs      # 43 integration tests covering every SchemaKind, Draft 2020-12 feature, parity & hardening
```

---

## Part 2 — File-by-File Inventory & Rationale

### `crates/cordis-spec/tests/perf_bench.rs` (Lines 1–510)

- **Imports:** `common_bench::bench`, `std::hint::black_box`, `cordis_spec::schema::{SchemaKind, SchemaType, StringFormat}`, `cordis_spec::value::{ConfigObject, ConfigValue, deep_equal}`.
- **Fixture builders (12–115):** `str_len`, `tagged_union`, `make_rich_schema`, `make_obj_schema`, `make_open_obj_schema`, `tagged_oneof`, `make_obj_val`, `u32_arr`.
- **Benchmarks (all `#[test] #[ignore]`):**
  1. `run_perf_benchmarks` (117–404): Benchmarks small/large `ConfigObject` lookup, `from_entries`, insert/remove churn, `deep_equal` (same & reversed key order), postcard round-trip, `SchemaType::compile` (rich schema, 4,080-node forward/reverse ref chains, 2,000 defaults budget), compiled vs uncompiled `validate`/`resolve` across objects (12, 16, 64, 96, 256, 1024 fields), integer/object/union arrays, tuples, tagged unions (2-field & 3-field), untagged `OneOf`, string enums (32 & 256), and error paths.
  2. `run_multiple_of_benchmarks` (406–455): Benchmarks `multiple_of_i64` and `CompiledMult` (`2.0`, `0.01`, `0.1`, `0.05`, `0.3`) on scalar and 4-field object inputs.
  3. `run_format_and_object_benchmarks` (457–510): Benchmarks all major `StringFormat` LUT/SWAR scanners and object validation across in-order, tail-swapped (partial prefix resume), and reversed key orders (`n = 16, 64, 96, 256`).

### `crates/cordis-spec/tests/suite/main.rs` (Lines 1–8)

- Sets `#![forbid(unsafe_code)]`, pulls in `#[macro_use] pub(crate) mod common_cfg_val;` (`../../../../tests/common_cfg_val.rs` providing `cfg_val!`), and declares `mod schema;` and `mod value;`.

### `crates/cordis-spec/tests/suite/value.rs` (Lines 1–530)

- **Helpers (11–28):** `assert_obj`, `nested_array`, `decode_strict` (rejects trailing postcard bytes), `assert_rt`.
- **Custom human-readable `Serializer` test harness (230–351):** `TestDeErr`, `SerNode`, `TestSer(bool)` (with panic injection flag for RAII drop-safety testing), `HumanFields`, `ser_prim!` macro.
- **Tests:**
  1. `config_object_lifecycle_dedup_large_churn_cow_and_adversarial` (30–154): Empty/insert/overwrite/`get_mut`/COW clone/remove/drain/re-insert, `from_entries` dedup, `with_capacity(256)`, 128-key churn, HashDoS collision strings + 2,048 keys, postcard round-trip, and COW isolation across threshold promotion/demotion.
  2. `config_value_accessors_cmp_deep_equal_and_postcard` (156–228): Accessors, `spec_id`/`spec_name`, `get_path`, `set_field`, `cmp_i64_f64` boundary cases (`i64::MIN`/`MAX`, `±0.0`, `2^53 + 1`, `NaN`, `±Inf`), `deep_equal` at depth 2,000, postcard truncation/corruption/trailing-byte rejection, and depth-128 vs depth-129 `SerdeGuard` boundaries.
  3. `human_readable_serializer_and_serde_depth_guards` (353–431): Verifies `Field::serialize` omits `None` fields in human-readable mode and includes them in binary mode; 8-thread concurrent `SerdeGuard` test; panic-unwinding guard cleanup; TLS-drop-order teardown test (`SerdeOnTlsDrop`).
  4. `config_object_o1_remove_backward_shift_collisions_and_large_scale` (433–511): Verifies backward-shift deletion at ~69% load, COW on indexed remove, demotion across `OBJECT_INDEX_THRESHOLD = 8`, and 4,096-key coprime-stride (157) removal.
  5. `serde_guard_fails_closed_on_depth_and_node_limits` (513–530): Verifies `MAX_SCHEMA_DEPTH` (128) and `MAX_SCHEMA_NODES` (4,096) fail closed and leave TLS guard state clean.

### `crates/cordis-spec/tests/suite/schema.rs` (Lines 1–3,824)

- **Helpers (6–69):** `MAX_SCHEMA_DEPTH`, `MAX_SCHEMA_NODES`, `s_str`, `s_int`, `s_ir`, `wrap_arr`, `wrap_obj`, `wrap_map`, `tagged_variants`, `assert_postcard_rt`, `assert_err_contains`, `assert_err_path_contains`, `check_cases`, `assert_compiled_parity` (checks `SchemaType::{validate, resolve}` == `CompiledSchema::{validate, resolve}` including deterministic object field order).
- **Test inventory (24 tests):**
  1. `primitives_strings_arrays_objects_builders_and_composition` (71–183): Primitives, ranges, UTF-8 string lengths, `one_of`, arrays, 128-field object defaults, `extend`/`merge`/`pick`/`omit`/`partial`/`required` (and non-object no-ops).
  2. `string_format_scanners_and_schema_names` (185–298): All 12 `StringFormat` variants (valid/invalid + `as_str`/`from_name`/postcard/parity).
  3. `numeric_bounds_multiple_of_properties_unique_items_and_all_of` (300–408): Exclusive ranges, `i64::MIN`/`MAX` overflow bounds, `multiple_of_f64`/`i64`, `min_properties`/`max_properties`, `unique_items` (small & hashed, `-0.0`/`0`, reordered objects, post-default duplicates), `AllOf`.
  4. `unions_one_of_defaults_probing_paths_and_ambiguity` (410–593): `Map`, 64-variant tagged unions, deep mixed paths, required-with-default inside unions, no default leakage from failing variants, 8-reason cap, `OneOf` ambiguity on `validate` vs `resolve`.
  5. `depth_limits_and_compound_default_boundaries` (595–656): Exact `MAX_SCHEMA_DEPTH` boundaries across arrays, objects, maps, optionals, unions, and compound defaults.
  6. `recursive_ref_prevalidated_defaults_respect_max_schema_depth` (658–687): Recursive `Ref` + pre-validated leaf/optional/nested defaults at exact depth limits.
  7. `tuples_catchall_const_enum_and_default_injection_bounds` (689–904): Closed/open/rest tuples, `ObjectAdditional::Schema` catchall, `max_properties`/`min_properties` after default injection, `Const` & `Enum` (empty, mixed, 48-element hashed, `kind_mut` invalidation).
  8. `compiled_parity_wide_objects_thresholds_and_ast_mutation_soundness` (906–1233): `Send + Sync` assertion for `CompiledSchema`, 64/65/96/260-field objects (>4 bitmask words), error precedence, all `SchemaKind` variants in one object, `kind_mut` cache invalidation across objects/enums/unions/oneOfs.
  9. `cache_soundness_union_mutation_box_reuse_and_complex_default_parity` (1235–1362): In-place `Union` mutations, `Box<SchemaType>` address reuse, complex default fallback parity.
  10. `dependent_required_and_conditional_draft_2020_12` (1364–1499): `dependent_required` (declared, lenient, >64 fields, with defaults, `merge`/`pick`/`omit`), `Conditional` (`if`/`then`/`else` combinations, no `if` default injection, inside `Union`, postcard, depth guard, `kind_mut`).
  11. `defs_and_ref_recursive_shared_json_schema_limits_and_postcard` (1501–1646): Recursive trees/linked lists/mutual recursion, shared subschemas, lexical shadowing, unresolved refs, direct/mutual cycles, `MAX_SCHEMA_NODES`, postcard, `kind_mut`.
  12. `cache_fingerprint_soundness_in_place_mutation_and_pointer_reuse` (1648–1746): In-place mutations of `one_of`, tagged `Union`, nested `Object`, plus stack/heap pointer reuse.
  13. `fixed_point_kind_masks_step_budget_and_unified_node_limits` (1748–1812): Cyclic `Defs`/`Ref`, 32-node exponential DAG step budget, >4,096 nested nodes failing closed on `{}` and `null`.
  14. `tagged_union_enforces_discriminator_length_and_format_constraints` (1814–1865): Ensures `tag_of` rejects unsatisfiable discriminator constraints.
  15. `bulk_step_budget_enforced_across_collections_and_uniqueness` (1867–1906): Step budget on 16,385-int arrays, 4,000-object arrays, 16,385-key maps/open objects, `unique_items` DoS, and union propagation.
  16. `fast_path_enforces_max_schema_nodes_on_matching_branches_for_validate_and_resolve` (1908–1952): Ensures oversized non-matching union variants / omitted optional fields / empty arrays/maps still fail closed.
  17. `compiled_cache_exact_structural_equality_and_slot_churn` (1954–1981): 128-schema churn, NaN bounds, subtle `kind_mut` updates.
  18. `inline_oncelock_cache_invalidation_mutators_and_concurrency` (1983–2029): `SchemaType: Send + Sync`, `size_of::<OnceLock<Box<CompiledSchema>>>() <= 16`, fluent mutator cache invalidation, 8-thread concurrent lazy init.
  19. `depth_parity_union_oneof_allof_at_max_schema_depth` (2031–2068): Exact `d = 127` vs `d = 128` parity for `Union`/`OneOf`/`AllOf`.
  20. `not_schema_applicator_validation_export_serde_and_limits` (2070–2154): `Not` scalar/object/double negation, inside combinators, default suppression, depth & step-budget limits.
  21. `fatal_error_propagation_across_not_conditional_union_and_oneof` (2156–2227): Verifies `UnresolvedRef`, `MaxNodes`, `MaxDepth`, and `StepBudget` propagate through all speculative combinators.
  22. `check_unique_depth_and_step_budget_hardening` (2229–2280): Depth & step-budget hardening in both small-N and hashed `check_unique`.
  23. `draft_2020_12_contains_min_max_bounds_defaults_export_serde_and_fatal` (2282–2377): `contains`/`minContains`/`maxContains` on `Array` and `Tuple`, post-default evaluation, postcard, fatal propagation.
  24. `const_and_enum_budget_and_kind_mask_hardening` (2379–2453): Kind-mask O(1) rejection on primitive enums, budget/depth enforcement on composite `Const` and `Enum`.
  25. `combinator_per_variant_step_budget_and_kind_bucketed_union_dispatch` (2455–2527): Per-variant step budget in `AllOf`/`Union`/`OneOf`/`union_none`, and O(1) kind filtering on 4,000-variant mixed unions.
  26. `fatal_mask_propagation_and_unguarded_cycles_in_unions` (2529–2613): Unguarded cycles, long acyclic ref chains, `AllOf`/`Conditional` fatal propagation inside unions.
  27. `tagged_union_depth_limit_guard_in_silent_and_non_silent_contexts` (2615–2651): Tagged union at `MAX_SCHEMA_DEPTH - 1` in both silent and non-silent contexts.
  28. `open_tuple_resolution_bounded_to_prefix_length` (2653–2688): 20,000-item open tuple resolves in O(prefix) without hitting step budget.
  29. `string_affix_constraints_validation_unicode_serde_and_tagged_unions` (2690–2751): `starts_with`/`ends_with`/`contains` (ASCII, empty, Unicode, combined, postcard, tagged unions).
  30. `linear_compile_forward_and_reverse_4096_ref_chains` (2753–2820): 4,080-node forward/reverse ref chains, 4,080-node Tarjan SCC ring, compound `has_defaults` propagation.
  31. `shared_compile_budget_across_2000_defaults` (2822–2873): 2,000 leaf defaults and 2,000 expensive non-leaf defaults sharing compile-time budget with lazy runtime fallback.
  32. `union_kind_masks_propagate_nested_object_and_tuple_fatals` (2875–2936): Fatal propagation from nested `Object`/`Tuple`/`Not` through `AllOf`/`Conditional` inside `Union`.
  33. `string_length_builders_min_max_and_non_empty` (2938–2968): `min_len`, `max_len`, `non_empty`, overwrite/inverted bounds, non-string no-ops.
  34. `all_of_resolve_revalidates_earlier_branches_after_default_injection` (2970–3006): Post-default revalidation of earlier `AllOf` branches.
  35. `multiple_of_exact_i64_precision_above_2_pow_53` (3008–3050) & `multiple_of_decimal_integers_and_float_parity` (3052–3102) & `precompiled_multiple_of_boundaries_and_parity` (3211–3360): Comprehensive `CompiledMult` verification (decimal steps, >$2^{53}$, subnormals, `ZeroOnly`, `DivOr`, invalid steps).
  36. `dependent_schemas_draft_2020_12` (3104–3209), `dependent_and_conditional_schema_defaults_revalidated_during_resolve` (3362–3464), `dependent_schemas_resolve_revalidates_outer_and_peer_constraints` (3466–3607): `dependent_schemas` & `Conditional` default revalidation, fixed-point chains, step budget, `merge`/`pick`/`omit`.
  37. `format_lut_boundaries_swar_json_pointer_and_fast_rule_parity` (3609–3710): Boundary tests for LUT classes, SWAR 8-byte `JsonPointer` chunking, UUID positions.
  38. `eval_object_fast_prefix_resume_word_boundaries_errors_and_budgets` (3712–3754): `eval_object_fast` -> `eval_object_slow` prefix handoff across 64-bit word boundaries (`n = 16, 64, 96, 256`).
  39. `uri_and_uri_reference_rfc3986_structural_validation` (3756–3824): Exhaustive RFC 3986 URI and URI-Reference structural matrix.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Duplicate `dependent_schemas` test functions** — `crates/cordis-spec/tests/suite/schema.rs:3362–3464` vs `3466–3607`: Two consecutive test functions verify nearly identical scenarios (strict parent rejection, typed catchall, outer field bounds, `dependent_required` trigger, peer `Not` conflict, reverse-order chain, union fallback). Merging them would cut ~90 lines without losing any coverage.
2. **Stale cache-architecture comments in tests** — `crates/cordis-spec/tests/suite/schema.rs:1274, 1649, 1956`: Comments still reference `COMPILED_CACHE` / `CACHE_SLOTS (64)` / `fingerprint-verified get_or_compile` from before the inline `OnceLock<Box<CompiledSchema>>` refactor.
