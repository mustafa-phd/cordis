# `cordis-spec::schema` Line-by-Line Reference

Covers `crates/cordis-spec/src/schema/mod.rs` (581 lines), `crates/cordis-spec/src/schema/builders.rs` (406 lines), and `crates/cordis-spec/src/schema/json_schema.rs` (857 lines).

---

## Part 1 — Module Hierarchy & Communication

```text
crates/cordis-spec/src/schema/
├── mod.rs          # MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, StringFormat, TupleRest, ObjectAdditional, SchemaKind (incl. Null), SchemaType, Field, macros
├── builders.rs     # SeqBounds, ArrayBuilder, TupleBuilder, ObjectBuilder, nullable(), fallback(), SchemaType constructors/mutators/combinators/name()
└── json_schema.rs  # JSON Schema Draft 2020-12 importer (SchemaType::from_json_schema*), untyped type-specific keyword guards (push_guarded + guard_object/guard_array/SchemaType::string/SchemaType::number)
```

- `mod.rs` defines the AST (`SchemaKind`), the cache-bearing wrapper (`SchemaType`), and helper macros (`builder_setters!`, `schema_mutators!`) which are lexically scoped into `mod builders;`.
- `json_schema.rs` imports Draft 2020-12 JSON Schema objects (`ConfigObject`) into `SchemaType`, enforcing `MAX_SCHEMA_DEPTH`/`MAX_SCHEMA_NODES`, resolving `$defs`/`$ref` pointers, and guarding type-specific keywords (`properties`/`required`/`minProperties`/etc., `items`/`prefixItems`/`minItems`/etc., `minLength`/`maxLength`/`format`, `minimum`/`maximum`/`multipleOf`) on **untyped** schemas via `push_guarded` (`guard_object()`, `guard_array()`, `SchemaType::string`, `SchemaType::number`) so non-matching value types pass through untouched per JSON Schema 2020-12 semantics.
- `mod.rs` re-exports `pub use crate::eval::SchemaError;` and `pub use builders::{ArrayBuilder, ObjectBuilder, TupleBuilder};`.
- `eval/mod.rs` adds `compile()`, `validate()`, `resolve()`, and CoW `resolve_owned()` onto `SchemaType` using `SchemaType::compiled: OnceLock<Box<CompiledSchema>>`.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### `crates/cordis-spec/src/schema/mod.rs`

#### Imports & Constants (1–9)

- Internal: `crate::eval::{CompiledSchema, SchemaError}`, `crate::value::{ConfigValue, SerdeGuard, guarded}`.
- External/Std: `serde::{Deserialize, Serialize}`, `std::collections::BTreeMap`, `std::fmt`, `std::sync::OnceLock`.
- **`pub(crate) const MAX_SCHEMA_DEPTH: usize = 128;`** (8): Shared recursion ceiling for compilation, runtime validation/resolution, `deep_equal_budgeted`, `hash_config_value_budgeted`, and `SerdeGuard`.
- **`pub(crate) const MAX_SCHEMA_NODES: usize = 4_096;`** (9): Shared node ceiling for `CompiledSchema::compile_from` and `SchemaType::deserialize` (`SerdeGuard::enter(true, ...)`).

#### Enums & Macros (10–173)

- **`string_formats!` macro & `pub enum StringFormat` (10–34):**
  - 12 variants (`#[serde(rename_all = "kebab-case")]`): `Email` (`"email"`), `Uri` (`"uri"`), `Uuid` (`"uuid"`), `DateTime` (`"date-time"`), `Date` (`"date"`), `Ipv4` (`"ipv4"`), `Ipv6` (`"ipv6"`), `Hostname` (`"hostname"`), `Time` (`"time"`), `Duration` (`"duration"`), `JsonPointer` (`"json-pointer"`), `UriReference` (`"uri-reference"`).
  - Generates `pub const fn as_str(self) -> &'static str` and `pub fn from_name(name: &str) -> Option<Self>`.
- **`open_closed_enum!` macro (35–44):**
  - Defines `TupleRest` and `ObjectAdditional` with variants `Closed`, `Open`, `Schema(#[serde(with = "guarded")] Box<SchemaType>)`.
  - `pub(crate) fn as_opt(&self) -> Option<Option<&SchemaType>>`: Maps `Open => None`, `Closed => Some(None)`, `Schema(s) => Some(Some(s))` for concise compilation in `eval/compile.rs:392,439`.
- **`pub enum SchemaKind` (45–173):**
  - `#[serde(rename = "SchemaType")]` preserves wire compatibility with the original unboxed enum name.
  - 18 variants covering JSON Schema Draft 2020-12:
    1. `Boolean` (48)
    2. `Number { min, max, integer, exclusive_min, exclusive_max, multiple_of }` (49–59)
    3. `String { min_len, max_len, one_of, format, starts_with, ends_with, contains }` (60–72)
    4. `Array { items, max_items, min_items, unique_items, contains, min_contains, max_contains }` (73–87)
    5. `Object { fields: BTreeMap<String, Field>, additional: ObjectAdditional, min_properties, max_properties, dependent_required: BTreeMap<String, Vec<String>>, dependent_schemas: BTreeMap<String, SchemaType> }` (88–100) — `BTreeMap` guarantees deterministic field order for compilation, error reporting, and JSON Schema export.
    6. `Union { variants }` (101–104) — `anyOf` semantics.
    7. `Optional { inner }` (105–108) — allows `Null` or `inner`.
    8. `Map { values, min_properties, max_properties }` (109–116) — homogeneous string-keyed dictionary.
    9. `Integer { min, max, exclusive_min, exclusive_max, multiple_of }` (117–126) — exact 64-bit signed integer bounds.
    10. `OneOf { variants }` (127–130) — exclusive disjunction (must match exactly 1 variant).
    11. `AllOf { variants }` (131–134) — conjunction.
    12. `Tuple { prefix_items, rest, min_items, max_items, unique_items, contains, min_contains, max_contains }` (135–151).
    13. `Const(ConfigValue)` (152).
    14. `Enum(Vec<ConfigValue>)` (153).
    15. `Conditional { if_schema, then_schema, else_schema }` (154–161).
    16. `Ref(String)` (162).
    17. `Defs { defs: BTreeMap<String, SchemaType>, root: Box<SchemaType> }` (163–168).
    18. `Not { inner }` (169–172).
  - Every recursive child field uses `#[serde(with = "guarded")]` so deserialization/serialization enforces `MAX_SCHEMA_DEPTH`.

#### `SchemaType` Wrapper & Traits (174–222)

- **`pub struct SchemaType { kind: SchemaKind, pub(crate) compiled: OnceLock<Box<CompiledSchema>> }` (174–177):**
  - Boxing `CompiledSchema` keeps `OnceLock<Box<CompiledSchema>>` at 16 bytes (verified in `tests/suite/schema.rs:1987`) and avoids bloating AST nodes that are never compiled directly.
  - `const fn new(kind)` (179–181): Enables `pub const fn` constructors (`boolean`, `string`, `integer`, `number`, etc.).
  - `kind(&self)` (182–184), `kind_mut(&mut self)` (185–188, calls `self.compiled.take()` to invalidate cache before handing out `&mut SchemaKind`), `into_kind(self)` (189–191).
- Trait impls:
  - `From<SchemaKind>` (193–197), `Clone` (198–202, starts with fresh `OnceLock::new()` so clones don't share mutable/stale state), `PartialEq` (203–207, compares `self.kind == other.kind`), `Debug` (208–212, transparent to `SchemaKind`), `Serialize` (213–217, transparent to `SchemaKind`), `Deserialize` (218–222, wraps `SchemaKind::deserialize` in `SerdeGuard::enter(true, ...)` to enforce `MAX_SCHEMA_NODES`).

#### `Field` & Macros (223–268)

- **`builder_setters!` macro (223–227):** Generates `pub fn $m(mut self, ...) -> Self` fluent setters.
- **`pub struct Field { pub schema, pub required, pub default, pub description }` (228–245):**
  - `Field::new(schema, required)`, `with_default`, `with_description`.
- **`impl Serialize for Field` (246–257):**
  - **Why custom `Serialize`:** In human-readable formats (`s.is_human_readable() == true`), omits `default` and `description` when `None` for clean YAML/JSON output; in binary formats (e.g. `postcard`, where `is_human_readable() == false`), always emits all 4 fields so positional binary decoding never desynchronizes.
- **`schema_mutators!` macro (258–265):** Generates fluent `SchemaType` mutators that call `self.kind_mut()` (invalidating `OnceLock`), match the target `SchemaKind` variant(s), set `*field = Some(val.into())`, and silently no-op on mismatched variants.

---

### `crates/cordis-spec/src/schema/builders.rs`

#### Imports & Helpers (1–29)

- Imports: `super::{Field, ObjectAdditional, SchemaKind, SchemaType, StringFormat, TupleRest}`, `crate::value::ConfigValue`, `std::collections::{BTreeMap, HashSet}`.
- `merge_dep_reqs(map, trigger, reqs)` (5–8): Appends required field names to `dependent_required[trigger]` while deduplicating (preserves insertion order).
- `struct SeqBounds` (9–17) & `seq_builder_setters!` macro (18–29): Shared `min_items`, `max_items`, `unique_items`, `contains`, `min_contains`, `max_contains` state and setters for both `ArrayBuilder` and `TupleBuilder`.

#### Builders (30–124)

- **`ArrayBuilder` (30–41):** Wraps `items: SchemaType` + `SeqBounds`; `build(self) -> SchemaType` produces `SchemaKind::Array`.
- **`TupleBuilder` (42–59):** Wraps `prefix_items`, `rest` (defaults to `TupleRest::Closed`), and `SeqBounds`; provides `closed()`, `open()`, `rest(schema)`, all `seq_builder_setters!`, and `build()`.
- **`ObjectBuilder` (60–124):**
  - Tracks `fields`, `additional` (defaults to `ObjectAdditional::Closed`), `min_properties`, `max_properties`, `dependent_required`, `dependent_schemas`, and `last: Option<String>`.
  - `field(name, schema, required)` (71–75), `required_field` (93–95), `optional_field` (96–98), `field_with_default` (99–101).
  - `mod_last` (76–79), `with_default` (80–82), `with_description` (83–85): Modify the most recently inserted field (no-op if no field was added yet). Used by `cordis-http/src/lib.rs:200` and `cordis-server/src/lib.rs:141`.
  - `strict()`, `lenient()`, `catchall(schema)`, `min_properties(min)`, `max_properties(max)` (86–92).
  - `dependent_required` (102–105), `dependent_schema` (106–109), `dependent_schemas` (110–113), `build()` (114–123).

#### `SchemaType` Constructors, Combinators & Metadata (125–304)

- **Const primitive constructors (126–158):** `boolean()`, `string()`, `string_format(fmt)`, `number()`, `integer()`, `integer_range(min, max)`, `number_range(min, max)`, `integer_exclusive_range(emin, emax)`, `number_exclusive_range(emin, emax)` (backed by private `const fn int_bounds` / `num_bounds`).
- **Container & combinator constructors (159–224):** `array`, `map`, `object`, `tuple`, `one_of` (string enum), `literal` (`Const`), `enum_values` (`Enum`), `union`, `all_of`, `not` (`#[allow(clippy::should_implement_trait)]`), `conditional`, `ref_def`, `defs`, `with_def`, `with_defs` (merges into existing `SchemaKind::Defs` or wraps `self`), `optional`, `partial`, `required`.
- **Fluent mutators via `schema_mutators!` (225–243):** `min_len`, `max_len`, `with_format`, `starts_with`, `ends_with`, `contains`, `exclusive_min_f64`, `exclusive_max_f64`, `multiple_of_f64`, `exclusive_min_i64`, `exclusive_max_i64`, `multiple_of_i64`, `min_properties`, `max_properties`, plus `non_empty()` (`self.min_len(1)`).
- **Object schema algebra (244–283):**
  - `extend(extra)` (244–249): Extends `fields` on `SchemaKind::Object`.
  - `merge(other)` (250–261): Combines two `Object` schemas—right-hand `fields`, `additional`, `dependent_schemas` win; `min_properties`/`max_properties` prefer `other` if `Some`, else keep `self`; `dependent_required` merges via `merge_dep_reqs`.
  - `pick(keys)` / `omit(keys)` / `filter_fields(keys, keep)` (262–277): Filters `fields`, prunes `dependent_required` (dropping both removed triggers and removed required targets, and dropping entries whose target list becomes empty), and prunes `dependent_schemas`.
  - `set_required(req)` (278–283): Sets `f.required = req` on all fields (backing `partial()` and `required()`).
- **`pub fn name(&self) -> &'static str` (284–303):** Human-readable type name used in `"expected {name}, got {kind}"` error messages (`"boolean"`, `"number"`, `"string"`, `"array"`, `"object"`, `"union"`, `"oneOf"`, `"allOf"`, `"optional"`, `"map"`, `"const"`, `"enum"`, `"conditional"`, `"ref"`, `"defs"`, `"not"`).

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **`SchemaKind::Number { integer: true, .. }` overlaps with `SchemaKind::Integer`** — `crates/cordis-spec/src/schema/mod.rs:49–59, 117–126` and `src/schema/builders.rs:138–140`: No builder constructs `Number { integer: true }`, creating redundant runtime branches in `eval/`.
2. **Missing `SchemaType` constructor for `SchemaKind::OneOf`** — `crates/cordis-spec/src/schema/builders.rs:179–181`: `SchemaType::one_of` builds a string enum (`SchemaKind::String { one_of: Some(...) }`), leaving `SchemaKind::OneOf` without a builder method.
