# `cordis-spec` Line-by-Line Reference

Pure, `#![forbid(unsafe_code)]`, native + `wasm32-unknown-unknown` specification primitives backing `@cordisjs/spec`: untyped configuration values (`ConfigValue` / `ConfigObject`), declarative JSON Schema Draft 2020-12–aligned schemas (`SchemaType` / `SchemaKind`), an arena-compiled bytecode-style evaluator (`CompiledSchema`), and zero-dependency RFC format scanners (`format.rs`).

## Submodule Reference Index

- [Value Representation (`ref/cordis-spec/value.md`)](./cordis-spec/value.md) — `src/value/mod.rs`, `src/value/object.rs`
- [Schema AST, Builders & JSON Schema Import (`ref/cordis-spec/schema.md`)](./cordis-spec/schema.md) — `src/schema/mod.rs`, `src/schema/builders.rs`, `src/schema/json_schema.rs`
- [Compiler & Evaluator (`ref/cordis-spec/eval.md`)](./cordis-spec/eval.md) — `src/eval/mod.rs`, `src/eval/compile.rs`, `src/eval/validate.rs`, `src/eval/combinators.rs`, `src/eval/object.rs`
- [Test & Benchmark Suite (`ref/cordis-spec/tests.md`)](./cordis-spec/tests.md) — `tests/perf_bench.rs`, `tests/suite/{main,value,schema,any_never_and_fatal,differential_schema,discriminated_unions,json_schema_import}.rs`

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
crates/cordis-spec/
├── Cargo.toml                 # Package manifest: serde (workspace), default std feature, dev-dep postcard
├── README.md                  # Crate overview and native/wasm32 verification commands
├── src/
│   ├── lib.rs                 # Crate root (#![forbid(unsafe_code)]), module declarations & flat re-exports
│   ├── format.rs              # Private RFC/ISO StringFormat scanners (256-byte LUT + SWAR JsonPointer)
│   ├── value/
│   │   ├── mod.rs             # ConfigValue, PathSegment, cmp_i64_f64, deep_equal(_budgeted), hash_config_value_budgeted
│   │   └── object.rs          # ConfigObject (COW Arc<ObjectData> + SlotTable), wyhash, SerdeGuard
│   ├── schema/
│   │   ├── mod.rs             # SchemaType (OnceLock<Box<CompiledSchema>>), SchemaKind (incl. Null), SchemaMeta, Field, StringFormat, TupleRest, ObjectAdditional
│   │   ├── builders.rs        # Fluent builders (ObjectBuilder, ArrayBuilder, TupleBuilder, nullable()) & combinators (one_of_schemas, fallback)
│   │   └── json_schema.rs     # JSON Schema Draft 2020-12 importer (from_json_schema*), untyped type-specific keyword guards (push_guarded)
│   └── eval/
│       ├── mod.rs             # CompiledSchema arena layout, SchemaError, EvalErr, CompiledMult, CoW owned eval entry points
│       ├── compile.rs         # SchemaType -> CompiledSchema compiler, precompiled dep/tag indices, Tarjan SCC kind masks, default pre-eval
│       ├── validate.rs        # Eval engine: zero-copy resolve, CoW owned evaluation (eval_owned), validate_leaf, eval_node, check_contains
│       ├── combinators.rs     # Union/OneOf/AnyOf/AllOf/Discriminated-union/Not/If-Then-Else evaluators (split from validate.rs)
│       └── object.rs          # Fast/slow object validation, CoW owned object resolution, dependentRequired/dependentSchemas (split from validate.rs)
└── tests/
    ├── perf_bench.rs          # Ignored microbenchmark suite (690 lines; uses ../../../tests/common_bench.rs)
    └── suite/
        ├── main.rs            # Integration test harness (12 lines; loads ../../../../tests/common_cfg_val.rs)
        ├── value.rs           # ConfigObject lifecycle/O(1) removal/COW, cmp_i64_f64, postcard, SerdeGuard tests (578 lines)
        ├── schema.rs          # 5,870-line schema validation, resolution, parity, Draft 2020-12, budget & depth tests
        ├── any_never_and_fatal.rs   # Any/Never schemas and fatal InvalidSchema classification tests
        ├── differential_schema.rs   # Seeded differential oracle verifying compiled vs reference evaluation
        ├── discriminated_unions.rs  # Tagged/discriminated union dispatch & O(1) tag lookup tests
        └── json_schema_import.rs    # JSON Schema 2020-12 import & untyped type-specific keyword guard tests
```

### Internal Module Communication

- **`src/lib.rs`** exposes `pub mod schema;` and `pub mod value;`, keeps `mod eval;` and `mod format;` private, and re-exports `CompiledSchema`, `SchemaError`, `ArrayBuilder`, `Field`, `ObjectAdditional`, `ObjectBuilder`, `SchemaKind`, `SchemaType`, `StringFormat`, `TupleBuilder`, `TupleRest`, `ConfigObject`, `ConfigValue`, `PathSegment`, `cmp_i64_f64`, and `deep_equal`.
- **`src/value/*` <-> `src/schema/mod.rs`**: `value/mod.rs` and `value/object.rs` import `MAX_SCHEMA_DEPTH` (128) and `MAX_SCHEMA_NODES` (4,096) from `crate::schema` to enforce identical depth/node ceilings during `deep_equal_budgeted`, `hash_config_value_budgeted`, and `SerdeGuard`. Conversely, `schema/mod.rs` uses `value::ConfigValue`, `value::SerdeGuard`, and `value::guarded` for `Field::default`, `SchemaKind::Const`/`Enum`, and depth-bounded Serde recursion.
- **`src/schema/mod.rs` <-> `src/eval/*`**: `SchemaType` embeds `pub(crate) compiled: OnceLock<Box<CompiledSchema>>`. Calling `SchemaType::validate` or `SchemaType::resolve` (`eval/mod.rs:539-555`) lazily initializes the inline `OnceLock` via `CompiledSchema::compile_from(self)`. Calling `SchemaType::kind_mut()` (`schema/mod.rs:185-188`) clears the cache via `self.compiled.take()`, guaranteeing zero stale-cache soundness bugs on in-place AST mutation.
- **`src/eval/*` -> `src/format.rs`**: `eval/mod.rs` calls `crate::format::check_format(format, s)` inside `check_str` (`eval/mod.rs:328`) and `check_str_rule_fast` (`eval/validate.rs:217`), and `eval/compile.rs` calls `check_str::<true>` in `tag_of` (`eval/compile.rs:8`) to verify constrained discriminator literals at compile time.

### Cross-Crate Usages Across the Workspace

| Consumer Crate                                    | Files                                                                                                                                                                                                                                                                                            | Symbols Used & Role                                                                                                                                                                                                                                                                                                                                              |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cordis-cli` (optional dep via `runtime` feature) | `src/lib.rs`, `src/config/mod.rs`, `src/include/mod.rs`, `src/builder/mod.rs`, `src/commands/mod.rs`, `src/commands/wit_schema.rs`, `src/dev/mod.rs`, `src/runtime/mod.rs`, `src/completions.rs`, `src/json_schema.rs`, `src/wasm_host/{mod,manifest,policy}.rs`, `src/yaml/{mod,patch,dump}.rs` | `ConfigValue`, `ConfigObject`, `PathSegment` for YAML parsing/dumping/patching, config resolution, diffing, completions, and WASM host config passing; `SchemaType`, `SchemaKind`, `ObjectAdditional`, `TupleRest` for JSON Schema Draft 2020-12 export (`json_schema.rs`) and WIT/WASM manifest validation (`commands/wit_schema.rs`, `wasm_host/manifest.rs`). |
| `cordis-http`                                     | `src/lib.rs:171-200`, `tests/suite/core.rs`                                                                                                                                                                                                                                                      | `SchemaType`, `ObjectBuilder` to construct static `config_schema() -> &'static SchemaType` for HTTP client configuration.                                                                                                                                                                                                                                        |
| `cordis-server`                                   | `src/lib.rs:113-141`, `tests/suite/{fixes_and_features,unix_socket}.rs`                                                                                                                                                                                                                          | `SchemaType`, `ObjectBuilder`, `ConfigValue` for static server `config_schema()`.                                                                                                                                                                                                                                                                                |
| `cordis-template`                                 | `src/service/render.rs`, `src/service/render/eval/expr/val.rs`, `tests/suite/cache_and_ssr.rs`                                                                                                                                                                                                   | `SchemaType` for template service `config_schema()`; `cmp_i64_f64` for exact `i64` vs `f64` numeric comparison in template expressions without precision loss above $2^{53}$.                                                                                                                                                                                    |
| `cordis-package-wasm` (optional dep)              | `src/manifest/{mod,schema,signature}.rs`, `src/runtime/engine.rs`, `src/wire/config.rs`, `wit/wire-format.md`, `tests/perf_bench.rs`, `tests/suite/abi_manifest_and_signatures.rs`                                                                                                               | `ConfigValue` for manifest config defaults, signature canonicalization, and host-guest encoding (`WireConfigValue` is wire-compatible with `ConfigValue`); `SchemaType`, `SchemaKind`, `ObjectBuilder` for `decl_wasm_manifest_schema()`.                                                                                                                        |

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### `crates/cordis-spec/Cargo.toml` (Lines 1–21)

- **Package metadata (1–8):** Inherits `version`, `edition`, `rust-version`, `license`, `repository` from workspace `Cargo.toml`.
- **Features (10–12):** `default = ["std"]`, `std = ["serde/std"]`. Allows `no_std`-adjacent or minimal feature builds while keeping `serde` workspace-pinned.
- **Dependencies (14–15):** Single runtime dependency: `serde = { workspace = true }` (with derive features from workspace). Zero regex, zero hashbrown, zero chrono, zero url crates—keeping binary size and compile time minimal for `wasm32-unknown-unknown`.
- **Dev-dependencies (17–18):** `postcard = { workspace = true }` for strict binary wire round-trip and depth/node-guard tests.
- **Lints (20–21):** `workspace = true` (inherits workspace clippy/rustc lints).

### `crates/cordis-spec/README.md` (Lines 1–15)

- Summarizes `#![forbid(unsafe_code)]`, `wasm32-unknown-unknown` support, flat public re-exports, and verification commands (`cargo test --locked -p cordis-spec --all-targets`, `cargo check --locked -p cordis-spec --target wasm32-unknown-unknown`).

### `crates/cordis-spec/src/lib.rs` (Lines 1–10)

- **Line 1:** `#![forbid(unsafe_code)]` — crate-wide memory-safety guarantee.
- **Lines 3–6:** Declares private `eval` and `format` modules and public `schema` and `value` modules.
- **Lines 8–10:** Re-exports the complete public surface at crate root so downstream crates can import either `cordis_spec::SchemaType` or `cordis_spec::schema::SchemaType`.

### `crates/cordis-spec/src/format.rs` (Lines 1–288)

- **Imports (1–2):** `crate::schema::StringFormat`, `std::net::{Ipv4Addr, Ipv6Addr}`.
- **Bitflag constants (4–12):**
  - `F_ALPHA = 1 << 0`, `F_DIGIT = 1 << 1`, `F_ALNUM = F_ALPHA | F_DIGIT`, `F_HEX = 1 << 2`, `F_HOST = 1 << 3`, `F_SCHEME = 1 << 4`, `F_EMAIL = 1 << 5`, `F_URI_REG = 1 << 6`, `F_URI_DELIM = 1 << 7`.
  - **Why:** Packs all 8 ASCII character classes needed by Email, Hostname, UUID, URI, and URI-Reference into a single `u8` bitmask per byte, replacing branching `matches!` cascades in hot loops with one O(1) table lookup.
- **`LUT: [u8; 256]` (14–48):**
  - `const`-evaluated 256-byte lookup table; indices `128..256` remain `0` so non-ASCII bytes automatically fail every ASCII-only class test without an explicit `< 128` check.
  - Populates: ASCII letters (`F_ALPHA | F_HOST | F_SCHEME | F_EMAIL | F_URI_REG`), ASCII digits (`F_DIGIT | F_HEX | F_HOST | F_SCHEME | F_EMAIL | F_URI_REG`), `a..=f | A..=F` (`F_HEX`), `-` (`F_HOST | F_SCHEME | F_EMAIL | F_URI_REG`), `+`, `.` (`F_SCHEME | F_EMAIL | F_URI_REG`), RFC 5322 atext specials (`F_EMAIL`), RFC 3986 unreserved/sub-delims (`F_URI_REG`), and URI scheme/component delimiters `: / ? #` (`F_URI_DELIM`).
- **`pub(super) fn check_format(format: StringFormat, s: &str) -> bool` (50–67):**
  - Dispatches all 12 `StringFormat` variants. Called by `eval/mod.rs:328` (`check_str`) and `eval/validate.rs:217` (`check_str_rule_fast`).
  - `Ipv4` / `Ipv6` delegate directly to `std::net::{Ipv4Addr, Ipv6Addr}::from_str` (exact RFC compliance, zero extra code).
  - `DateTime` checks `b.len() >= 20`, 10-byte `is_date_prefix(b)`, `'T'`/`'t'` separator at byte 10, and `is_time(&b[11..])`.
  - `Date` checks `b.len() == 10 && is_date_prefix(b)`.
- **`is_email(b: &[u8]) -> bool` (68–82):**
  - Splits on first `@`. Local part must be `1..=64` bytes (RFC 5321), cannot start or end with `.`, every byte must have `F_EMAIL`, and consecutive dots (`..`) are rejected via `prev_dot`. Domain part delegates to `is_hostname_impl(d, true)` (requiring at least one `.`).
- **`is_uuid(b: &[u8]) -> bool` (83–94):**
  - Enforces exact 36-byte canonical `8-4-4-4-12` layout (`b[8]`, `b[13]`, `b[18]`, `b[23]` == `b'-'`), then folds `acc &= LUT[c as usize]` across all 32 hex bytes without early branches (`acc != 0` iff every byte had `F_HEX`).
- **`dec2(b: &[u8], i: usize) -> Option<u8>` (95–98):**
  - Bounds-checked 2-digit ASCII decimal parser used by date/time/timezone parsers.
- **`is_date_prefix(b: &[u8]) -> bool` (99–104):**
  - Validates `YYYY-MM-DD`, computes Gregorian leap year (`(y % 4 == 0 && y % 100 != 0) || y % 400 == 0` via `is_multiple_of`), and checks `1 <= d <= max_d` against the 13-element month-length table.
- **`is_time(b: &[u8]) -> bool` (105–115):**
  - RFC 3339 full-time: `HH:MM:SS` (`00..=23`, `00..=59`, `00..=60` allowing leap second `:60`), optional `.digits+` (rejecting bare `.` via `i != 9`), followed by `Z`/`z` or `[+-]HH:MM` (`00..=23`, `00..=59`).
- **`is_duration(b: &[u8]) -> bool` (116–158):**
  - RFC 3339 / ISO 8601 duration: must start with `P`, non-empty remainder. Either `P<digits>W` (week duration, mutually exclusive with `YMD`/`T`), or strictly ordered date units (`Y`, `M`, `D` tracked monotonically by `date_idx`) and optional `T` followed by strictly ordered non-empty time units (`H`, `M`, `S` tracked by `time_idx`). Rejects empty `P`, `PT`, `P1DT`, fractional seconds, and out-of-order/duplicate units.
- **`is_json_pointer(b: &[u8]) -> bool` (159–182):**
  - RFC 6901: empty string is valid; otherwise must start with `/`. Uses an 8-byte SWAR (SIMD Within A Register) loop (`x = chunk ^ [b'~'; 8]`; `(x.wrapping_sub(0x0101...) & !x & 0x8080...) != 0` detects any zero byte, i.e., any `~`) to skip clean 8-byte chunks in O(n/8) operations, then validates every `~` is followed by `0` or `1`.
- **`is_scheme(b: &[u8]) -> bool` (183–185):**
  - RFC 3986 `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )` via `F_ALPHA` and `F_SCHEME`.
- **`is_pct_encoded(b: &[u8], i: usize) -> bool` (186–189) & `is_pct_chars` (190–204):**
  - Checks `%HEXHEX` and scans slices where each byte is `F_URI_REG`, satisfies `allow_extra(c)`, or begins a valid 3-byte percent-encoding.
- **`is_ip_literal(inner: &[u8]) -> bool` (205–211):**
  - Supports RFC 3986 IPvFuture (`v<HEX+>.<unreserved|sub-delims|:>+`) and IPv6 (`str::from_utf8` + `Ipv6Addr` parse).
- **`is_authority(auth: &[u8]) -> bool` (212–231):**
  - Optional `userinfo@` (validated with `is_pct_chars(..., |c| c == b':')`), followed by either `[IP-literal](:digits*)?` or `reg-name(:digits*)?`. Rejects duplicate `@`, unbalanced brackets, and non-digit ports.
- **`is_uri_after_scheme(mut b: &[u8]) -> bool` (232–268):**
  - Optional `//authority` up to `/`/`?`/`#`, followed by path (pchar + `/`), optional `?query` (pchar + `/` + `?`), and optional `#fragment` (pchar + `/` + `?`). Rejects second `#` and unescaped `[`/`]`.
- **`is_uri(b: &[u8]) -> bool` (269–275) & `is_uri_reference(b: &[u8]) -> bool` (276–283):**
  - `is_uri` requires `scheme:` followed by `is_uri_after_scheme`. `is_uri_reference` checks if the first delimiter in `: / ? #` is `:`; if so, validates as `scheme:after_scheme`, else validates as relative reference via `is_uri_after_scheme`.
- **`is_hostname_impl(b: &[u8], require_dot: bool) -> bool` (284–306):**
  - RFC 1034/1123 hostname: total length `1..=253`, each `.`-separated label `1..=63` bytes, starting and ending with `F_ALNUM`, interior bytes in `F_HOST` (`[A-Za-z0-9-]`), no trailing dot, and optional dot requirement (`true` for email domains, `false` for standalone hostnames like `localhost`).

---

## Part 3 — Exaggerated / Redundant Code Findings (`crates/cordis-spec/`)

All five findings from the initial audit have been resolved on `main`:

- **Resolved**: `is_uri` in `src/format.rs` now delegates to `is_scheme`; redundant `NUM_INT` and `SchemaKind::Number.integer` were removed; `SchemaType::one_of_schemas`, `SchemaKind::Null`, `nullable()`, `fallback()`, CoW owned evaluation (`eval_owned`), and JSON Schema Draft 2020-12 import (`src/schema/json_schema.rs`, guarding untyped type-specific keywords via `push_guarded` with `guard_object`/`guard_array`/`SchemaType::string`/`SchemaType::number`) were added; `validate.rs` was modularized into `combinators.rs` and `object.rs`; stale `COMPILED_CACHE` comments in `tests/suite/schema.rs` were cleaned up.
- No active production bloat findings remain in `crates/cordis-spec/` (22 files, 14,506 lines).
