# `crates/cordis-template/`: Intermediate Representation, Builder & Wire Validator

Covers:

- `crates/cordis-template/src/ir/mod.rs` (469 lines)
- `crates/cordis-template/src/ir/build.rs` (522 lines)
- `crates/cordis-template/src/ir/validate.rs` (434 lines)

---

## Part 2: Detailed File-by-File Reference

### 1. `crates/cordis-template/src/ir/mod.rs`

Defines the compile-time AST/IR (`IrOp`, `ExprNode`), the compact execution bytecode (`ExecProgram`, `ExecOp`, `ExprInstr`, `BlockBatch`), the clean-HTML streaming state machine (`CleanHtmlValidator`, `TemplateChunkFlags`), BLAKE3 content hashing, and postcard serialization.

#### Constants & Hard Limits (L14-27)

- `TEMPLATE_HASH_DOMAIN: &[u8] = b"cordis-template-ir-v5\0";` — domain-separated BLAKE3 prefix for `CompiledTemplate::hash`.
- `DEFAULT_MAX_SOURCE_BYTES = 1024 * 1024` (1 MiB)
- `MAX_POSTCARD_BYTES = 16 * 1024 * 1024` (16 MiB)
- `MAX_TEMPLATE_OPS = 65_536`
- `MAX_EXPR_NODES = 65_536`
- `MAX_EXPR_ARITY = 1024`
- `MAX_EXPR_STACK = 2048`
- `MAX_EXEC_BUILD_DEPTH = 128`
- `MAX_BATCH_OPS = 64` (straight-line batching threshold)

#### Value & Expression Types (L29-125)

- **`TemplateValue` (L29-42)**: `Null | Bool(bool) | Int(i64) | Float(f64) | String(String) | List(Vec<TemplateValue>) | Object(BTreeMap<String, TemplateValue>)` (`Serialize`/`Deserialize`, `PartialEq`, `From` impls).
- **`BinOp` / `UnaryOp` / `EscapeContext` / `SanitizedAttrKind`** (L44-89).
- **`ExprId = u32`**, **`ExprNode` (L91-125)**: Arena-allocated AST nodes (`Lit`, `Props`, `Prop`, `Local`, `CspNonce`, `Unary`, `Binary`, `Ternary`, `Member`, `Index`, `Call`, `Array`, `Object`).
- `pub type Expr = ExprNode;` (L93) — _unused legacy alias; see Part 3_.

#### High-Level IR & Execution Program (L127-350)

- **`Frontmatter` (L127-134)**: `imports: Vec<(String, String)>`, `bindings: Vec<(u32, ExprId, SourceSpan)>`, `prop_schema: BTreeMap<String, Option<TemplateValue>>`.
- **`PropArg` (L168-172)** & **`IrOp` (L174-205)**: `StaticHtml`, `TextExpr`, `RawHtml`, `CspNonceAttr`, `SanitizedAttr`, `GuardedAttr`, `Cond`, `Loop`, `ComponentCall`, `SlotOutlet`.
- **`PoolSpan = (u32, u32)`**: `(offset, len)` byte slice into `ExecProgram::pool: String` (single contiguous UTF-8 string pool eliminating per-op `String` heap allocations).
- **`ExprInstr` (L214-243)**: Stack-VM bytecode instructions:
  - `PushNull`, `PushBool(bool)`, `PushInt(i64)`, `PushFloat(f64)`, `PushStr(PoolSpan)`, `PushProps`, `LoadProp(PoolSpan)`, `LoadLocal(u32)`, `LoadCspNonce`, `Unary(UnaryOp)`, `Binary(BinOp)`, `Jump(u32)`, `JumpIfFalse(u32)`, `JumpIfTrue(u32)`, `JumpIfNotNull(u32)`, `Member(PoolSpan)`, `Index`, `Call(PoolSpan, u16)`, `MakeArray(u16)`, `MakeObject(u16)`.
- **`ExecOp` (L275-315)**:
  - `StaticHtml(PoolSpan)`
  - `WriteLocal { slot: u32, context: EscapeContext, span: u32 }` (specialized zero-VM-dispatch fast op)
  - `WriteProp { name: PoolSpan, context: EscapeContext, span: u32 }` (specialized zero-VM-dispatch fast op)
  - `WriteLocalField { slot: u32, field: PoolSpan, context: EscapeContext, span: u32 }` (fast struct/map field read)
  - `WriteLocalFieldTernary(TernaryFieldExec)` (fused `item.flag ? "a" : "b"` pre-rendered string fast op)
  - `TextExpr { prog_idx: u32, context: EscapeContext, span: u32 }`
  - `RawHtml { prog_idx: u32, span: u32 }`
  - `CspNonceAttr`
  - `SanitizedAttr { kind: SanitizedAttrKind, prefix: PoolSpan, quote: u8, prog_idx: u32, span: u32 }`
  - `GuardedAttr { prefix: PoolSpan, quote: u8, ops: Range<u32>, span: u32 }`
  - `Cond { cond_prog: u32, then_ops: Range<u32>, else_ops: Range<u32>, span: u32 }`
  - `Loop { iter_prog: u32, item_slot: u32, idx_slot: Option<u32>, body_ops: Range<u32>, else_ops: Range<u32>, span: u32 }`
  - `ComponentCall(u32)` (index into `ExecProgram::components: Vec<FastComponentCall>`)
  - `SlotOutlet { name: PoolSpan, fallback_ops: Range<u32>, span: u32 }`
- **`BlockBatch` (L317-325)**: Pre-computed metadata for straight-line op ranges (no control flow, no components, no slots, no `RawHtml`) enabling `exec_straight_line` to charge fuel in a single upfront check and pre-reserve output buffer bytes.
- **`TemplateChunkFlags` (L327-340)** & **`CleanHtmlValidator` (L342-425)**:
  - Tracks whether an `ExecProgram`'s rendered chunks are certified `CLEAN` (guaranteed not to contain unescaped `</template>` breakout sequences or leave the HTML scanner in a broken tag/attribute state) so out-of-order streaming Suspense chunks can skip redundant `</template>` escaping scans.
  - Tracks HTML tokenizer state (`Data`, `TagOpen`, `TagName`, `BeforeAttrName`, `AttrName`, `AfterAttrName`, `BeforeAttrValue`, `AttrValueDouble`, `AttrValueSingle`, `AttrValueUnquoted`, `Comment`, `RawText`) across static HTML and dynamic ops.
- **`CompiledTemplate` (L427-469)**:
  - `{ program: Arc<ExecProgram>, hash: Blake3Hash }`.
  - `compute_hash(program)`: Encodes via postcard and hashes with `TEMPLATE_HASH_DOMAIN`.
  - `to_postcard()` / `from_postcard()` / `from_postcard_with_limits(bytes, max_bytes)`: Encodes/decodes `ExecProgram` and **always runs `validate::validate_exec_program`** before constructing `CompiledTemplate`.
- **`ComponentLibrary`**: `HashMap<String, Arc<CompiledTemplate>>` alias for resolved component graphs.

---

### 2. `crates/cordis-template/src/ir/build.rs`

Lowers `Frontmatter` + `Vec<IrOp>` + `Vec<ExprNode>` into a validated `ExecProgram`.

- **`ExecBuilder` (L18-522)**:
  - **String Interning (`intern`, L39-52)**: Deduplicates strings into `pool: String` via `pool_map: HashMap<String, PoolSpan>` returning `(offset, len)` spans.
  - **Span Packing (`pack_span`, L54-56)**: Encodes `(line, col)` into `u32` (or stores in `spans: Vec<SourceSpan>` table indexed by `u32`).
  - **Expression Bytecode Compiler (`compile_expr`, L75-248)**:
    - Translates `ExprNode` tree into linear `Vec<ExprInstr>` with short-circuit jumps for `&&` (`JumpIfFalse`), `||` (`JumpIfTrue`), `??` (`JumpIfNotNull`), and `?:` (`JumpIfFalse` + `Jump`), patching jump targets in-place.
    - Tracks exact maximum stack depth and fuel cost per expression program.
    - Specializes simple expressions (`Local`, `Prop`, `Member(Local, field)`, `Ternary(Member(Local, field), LitStr, LitStr)`) into dedicated `ExecOp` fast variants (`WriteLocal`, `WriteProp`, `WriteLocalField`, `WriteLocalFieldTernary`) that bypass the expression VM loop completely!
  - **Op Lowering & Straight-Line Batching (`lower_ops`, L250-480)**:
    - Recursively lowers `IrOp` slices into flat `ExecProgram::ops: Vec<ExecOp>` using index ranges (`Range<u32>`).
    - Coalesces adjacent `StaticHtml` ops.
    - Detects straight-line runs of leaf ops and emits `BlockBatch` metadata (total static bytes, fuel cost, dynamic op count) for `eval/ops/mod.rs::exec_straight_line`.
    - Tracks `has_slots`, `has_components`, `has_csp_nonce`, `local_count`, and `CleanHtmlValidator` state across `WriteLocalFieldTernary` (L336-350), `GuardedAttr` (L376-392), `Cond`/`Loop`/`SlotOutlet`/`ComponentCall` (L403-453) to certify `TemplateChunkFlags`.
  - **Component Call Lowering (L455-510)**:
    - Builds `FastComponentCall` with `FastPropArg` (`Static`, `Local`, `Prop`, `Expr`), `has_dup_props` flag, optional `prop_order`, and named/default slot op ranges.

---

### 3. `crates/cordis-template/src/ir/validate.rs`

Defense-in-depth verifier for untrusted postcard-deserialized `ExecProgram` payloads (preventing crafted bytecode from causing panics, out-of-bounds slices, infinite fuel-free loops, exponential DAG blowup, or `CleanHtmlValidator` spoofing).

- **`validate_exec_program(prog: &ExecProgram) -> Result<(), TemplateError>` (L16-434)**:
  1. **Pool & Span Bounds (L30-65)**: Checks every `PoolSpan` is within `prog.pool.len()` and starts/ends on valid UTF-8 char boundaries (`is_char_boundary`), and every span index is in bounds of `prog.spans`.
  2. **Expression Bytecode CFG & Fuel-Credit Proof (`validate_expr_prog`, L67-185)**:
     - Verifies every jump target is within the expression program and strictly forward (guaranteeing acyclic expression CFGs — no infinite loops inside expressions).
     - Abstractly simulates stack height at every instruction (verifying no stack underflow, no overflow past `MAX_EXPR_STACK`, exact stack height = 1 at exit, and consistent stack heights at join points).
     - Computes **CFG fuel credits** (3 credits per normal instruction, 1 credit per control-flow instruction) and verifies recorded metadata matches.
  3. **Op-Tree DAG & Visit-Count Validation (`validate_op_range`, L187-434)**:
     - Enforces recursion depth `<= MAX_EXEC_BUILD_DEPTH` and total visited ops `<= MAX_TEMPLATE_OPS` (prevents exponential op-range sharing / DAG bomb attacks where overlapping `Range<u32>` slices reference the same ops exponentially).
     - Re-validates every `ExecOp`: `local_slot < local_count`, `prog_idx < expr_progs.len()`, valid `quote` byte (`b'"'` or `b'\''`), valid `FastComponentCall` indices and `prop_order` permutation.
     - Re-verifies every `BlockBatch` (range bounds, only straight-line leaf ops, exact fuel cost and static byte count).
     - Re-runs `CleanHtmlValidator` from scratch over the entire program and rejects any payload that claims `TemplateChunkFlags::CLEAN` when the re-computed validator state is dirty!

---

## Part 3: Exaggerated / Redundant Code Notes (`ir/`)

1. **Unused Public Alias (`src/ir/mod.rs:93`)**: `pub type Expr = ExprNode;` is never referenced anywhere in `crates/`.
2. **Duplicated `CleanHtmlValidator` Logic (`src/ir/build.rs` vs `src/ir/validate.rs`)**:
   - `build.rs:336-350` and `validate.rs:235-244` duplicate the exact ternary pre-rendered string clean-HTML scan loop.
   - `build.rs:376-392` and `validate.rs:323-339` duplicate the exact 17-line `GuardedAttr` `pq_str` + quote snapshot/feed/restore block.
   - `build.rs:403-453` and `validate.rs:263-303, 351-360, 388-401` duplicate identical `Cond`, `Loop`, `SlotOutlet`, and `ComponentCall` validator snapshot/restore/dirty checks.
   - **Recommendation**: Move these 3 patterns into helper methods on `CleanHtmlValidator` in `src/ir/mod.rs` so `build.rs` and `validate.rs` share a single source of truth and cannot drift.
