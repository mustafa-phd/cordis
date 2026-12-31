# `crates/cordis-template/`: Evaluation Engine, Expression VM & HTML Sanitization

Covers:

- `crates/cordis-template/src/service/render/eval/mod.rs` (459 lines)
- `crates/cordis-template/src/service/render/eval/html.rs` (228 lines)
- `crates/cordis-template/src/service/render/eval/expr/host.rs` (69 lines)
- `crates/cordis-template/src/service/render/eval/expr/mod.rs` (316 lines)
- `crates/cordis-template/src/service/render/eval/expr/val.rs` (388 lines)
- `crates/cordis-template/src/service/render/eval/ops/mod.rs` (314 lines)
- `crates/cordis-template/src/service/render/eval/ops/leaf.rs` (150 lines)
- `crates/cordis-template/src/service/render/eval/ops/component.rs` (251 lines)

---

## Part 2: Detailed File-by-File Reference

### 1. `crates/cordis-template/src/service/render/eval/mod.rs`

Core runtime state, resource budgeting, segmented async output buffer, and component call caching.

#### Resource Budgeting & Cancellation: `VmBudget` (L24-138)

- Fields: `fuel_remaining: u64`, `fuel_limit: u64`, `cancel_floor: u64`, `loop_limit: usize`, `depth: usize`, `depth_limit: usize`, `alloc_remaining: usize`, `alloc_limit: usize`, `stack_limit: usize`, `cancel: Option<Arc<AtomicBool>>`, `abort_signal: Option<AbortSignal>`.
- **Strided Cancellation (`CANCEL_CHECK_STRIDE = 64`)**: Rather than issuing an atomic load on every instruction, `charge_fuel(cost, span)` compares `fuel_remaining` against `cancel_floor`; only when `fuel_remaining <= cancel_floor` does it poll `cancel` (`AtomicBool::load(Ordering::Acquire)`) and `abort_signal` (`is_aborted()`), then lowers `cancel_floor` by 64. This amortizes atomic polling overhead across 64 fuel units while keeping cancellation responsive.
- `check_cancel(span)` (explicit check at render/loop/async boundaries), `charge_alloc(bytes, span)`, `enter_depth(span)` / `exit_depth()`, `check_loop_iter(count, span)`.

#### Segmented Async Output: `Seg` & `SegBuf` (L140-210)

- **`Seg`**:
  - `Ready { html: String, clean: bool }` — synchronous rendered HTML chunk (tagged with `CleanHtmlValidator` cleanliness).
  - `Pending { name: String, fallback: String, fallback_clean: bool, props_bytes: Vec<u8>, is_resolver: bool }` — deferred async slot or `TemplateSlotResolverService` boundary.
- **`SegBuf`**: Accumulates `Vec<Seg>` during evaluation, coalescing consecutive `Seg::Ready` writes into the tail `String` (preserving `clean &= chunk_clean`), while tracking total byte count against `max_output_bytes`.

#### Component Resolution & Call Caching: `ResolvedPlan` & `CachedCall` (L212-340)

- **`ResolvedPlan`**: Precomputed prop-index mapping (`Vec<Option<usize>>` from caller prop order to callee's `prop_schema` indices) and slot-name mapping, avoiding repeated `HashMap<&str, ...>` string hashing during component calls inside hot loops.
- **`CachedCall` (32-entry direct-mapped cache)**: Indexed by `(caller_prog_ptr ^ comp_idx) & 31` inside `Eval`, caching `(target_template, ResolvedPlan)` so repeated `<Card ... />` invocations in `{#each}` loops execute in O(1) without map lookups.

#### Evaluator Driver: `Eval<'a>` (L342-459)

- Holds `budget: VmBudget`, `ctx: &'a RenderContext`, `csp_nonce: Option<&'a str>`, `expr_stack: Vec<FastVal>` (reusable VM stack), `call_cache: [Option<CachedCall>; 32]`, `async_slot_count: usize`, `max_slots: usize`.
- Entrypoints:
  - `eval_sync(tpl, props, ctx, csp_nonce) -> Result<String, TemplateError>` — evaluates directly into a single `String` (errors if an async slot is encountered or renders fallback in sync mode).
  - `eval_segments(tpl, props, ctx, csp_nonce) -> Result<SegBuf, TemplateError>` — evaluates into `SegBuf` for async/streaming rendering.

---

### 2. `crates/cordis-template/src/service/render/eval/html.rs`

Contextual output escaping and runtime sanitization (matching compile-time rules in `compiler/attrs.rs`).

- **`escape_html_text(s, out)` (L12-32)**: Escapes `&`, `<`, `>`, `"`, `'` with fast byte-scan (`memchr`-style loop copying clean slices in bulk).
- **`escape_attr_quoted(s, quote, out)` (L34-54)** & **`escape_attr_unquoted(s, out)` (L56-74)**: Contextual escaping for double/single-quoted and unquoted dynamic attributes.
- **`is_safe_url(raw: &str) -> bool` (L76-120)**:
  - Strips ASCII control chars/whitespace, decodes leading scheme (case-insensitive), permits relative URLs (`/...`, `./...`, `../...`, `#...`, `?....`, no colon before `/`/`?`/`#`) and allowlisted schemes (`http`, `https`, `mailto`, `tel`).
  - Explicitly rejects `javascript:`, `vbscript:`, `data:`, `blob:`, `file:`, and protocol-relative `//` where disallowed.
- **`sanitize_style(raw: &str) -> Option<String>` (L122-176)**:
  - Strips CSS comments (`/* ... */`), rejects dangerous constructs (`expression(`, `url(`, `@import`, `-moz-binding`, `behavior:`, `javascript:`, unescaped `</style>`), and returns sanitized declarations.
- **`is_blocked_fragment_id(val: &str) -> bool` (L178-228)**:
  - Case-insensitive blocklist preventing DOM clobbering on `id` / `name` attributes (e.g., `document`, `window`, `location`, `self`, `top`, `parent`, `frames`, `length`, `domain`, `cookie`, `body`, `head`, `forms`, `images`, `links`, `scripts`, `__proto__`, `constructor`, `prototype`).

---

### 3. `crates/cordis-template/src/service/render/eval/expr/host.rs`

Host function registry and bounded postcard RPC helper.

- **Callback Types (L11-15)**:
  - `HostFn = Arc<dyn Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>`
  - `HostRefFn = Arc<dyn Fn(&[&TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>` (zero-clone reference slice variant)
  - `HostPostcardFn = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync>` (used by WASM guest helpers)
- **`HostEntry` (L17-22)**: `Slice(HostFn) | Ref(HostRefFn) | Postcard { func: HostPostcardFn, max_payload_bytes: usize }`.
- **`HostRegistry` (L24-42)**: `HashMap<String, HostEntry>` wrapper with `insert`, `get`, `remove`, `contains_key`.
- **`call_postcard_host(func, args, max_payload_bytes, budget, span)` (L44-69)**:
  - Enforces **both** `VmBudget::alloc_remaining` (returning `VmErrorKind::AllocationLimitExceeded`) and `max_payload_bytes` (returning `VmErrorKind::HostCallFailed`) on request encoding and response decoding via `cordis_integrity::codec::with_encoded_postcard_bounded` and `decode_postcard_bounded`.

---

### 4. `crates/cordis-template/src/service/render/eval/expr/val.rs`

Zero-copy value representation and compact inline local-variable storage for the expression VM.

- **`FastVal<'a>` (L18-62)**:
  - `Null | Bool(bool) | Int(i64) | Float(f64) | Str(&'a str) | OwnedStr(String) | Borrowed(&'a TemplateValue) | Owned(TemplateValue)`.
  - Avoids cloning `TemplateValue::String` / `List` / `Object` on every prop/local read; `into_cow_budgeted(budget, span)` materializes `Cow<'a, TemplateValue>` while charging `VmBudget` for any heap allocation.
  - `is_truthy()`, `eq_val()`, `cmp_val()`, `write_escaped(context, out, budget, span)`.
- **`SlotVal<'a>` & `InlineSlots<'a>` (L64-185)**:
  - Stores local variables (`const` frontmatter bindings + `{#each}` item/index vars) in a fixed inline stack array `[SlotVal; 8]` for templates with `<= 8` locals, spilling to `Vec<SlotVal>` only for `> 8` locals. Eliminates per-render heap allocation for typical templates.
- **`Props<'a>` & `MappedProps<'a>` (L187-388)**:
  - Abstracts top-level `&HashMap<String, TemplateValue>` vs child component `MappedProps` (indexed directly by `ResolvedPlan` without constructing an intermediate `HashMap`), plus prop-schema default fallback lookup.

---

### 5. `crates/cordis-template/src/service/render/eval/expr/mod.rs`

Stack-based bytecode virtual machine for `ExprInstr`.

- **`eval_expr(prog, instrs, env, hosts, csp_nonce, stack, budget, span) -> Result<FastVal, TemplateError>` (L18-316)**:
  - Charges upfront fuel for straight-line segments and checks `stack_limit`.
  - Executes `Push*`, `LoadProp`, `LoadLocal`, `LoadCspNonce` (yields `FastVal::Str(nonce)` or `FastVal::Null`), `Unary` (`!`, `-`, `+`), `Binary` (`+` numeric or budgeted string concat, `-`, `*`, `/`, `%`, `==`, `!=`, `<`, `<=`, `>`, `>=`), short-circuit `Jump*`, `Member` (object field lookup or `.length` on string/list), `Index` (list integer index or object string key), `MakeArray`, `MakeObject`, and `Call`.
  - **`ExprInstr::Call` (L274-300)**:
    - Fast paths for 0-arg and 1-arg `HostEntry::Slice`, and 0-arg / `<= 8`-arg stack-allocated `[Cow; 8]` array for `HostEntry::Ref` (zero heap allocation).
    - Delegates `HostEntry::Postcard` to `call_postcard_host`.
- **`eval_truthy(...)`**: Convenience wrapper calling `eval_expr` and returning `FastVal::is_truthy()`.

---

### 6. `crates/cordis-template/src/service/render/eval/ops/mod.rs`

Template op execution loop, straight-line batch fast path, and attribute/CSP-nonce emitters.

- **`Eval::exec_ops(frame, range, slot_scope, out)` (L22-145)**:
  - Checks if `range` matches a precomputed `BlockBatch`; if so, dispatches to **`exec_straight_line`** (L147-198), which charges total batch fuel once, pre-reserves `static_bytes` in `out`, and runs a tight match loop over leaf ops (`StaticHtml`, `WriteLocal`, `WriteProp`, `WriteLocalField`, `WriteLocalFieldTernary`, `TextExpr`, `CspNonceAttr`).
  - Otherwise executes full `ExecOp` dispatch: `Cond`, `Loop` (with `loop_limit` + `enter_depth`/`exit_depth` + `else_ops` on empty iterable), `RawHtml`, `SanitizedAttr`, `GuardedAttr`, `ComponentCall`, `SlotOutlet`.
- **`emit_csp_nonce` (L200-210)**: Appends ` nonce="<nonce>"` when `csp_nonce` is `Some`.
- **`emit_sanitized_attr` (L212-254)**: Evaluates attribute expression, validates URL (`is_safe_url`) or sanitizes CSS (`sanitize_style`), and emits `prefix + quote + escaped + quote` only if safe.
- **`emit_guarded_attr` (L256-314)**: Evaluates dynamic `id`/`name` parts into a temporary buffer, checks `is_blocked_fragment_id`, and drops the entire attribute if it matches a DOM-clobbering global.

---

### 7. `crates/cordis-template/src/service/render/eval/ops/leaf.rs`

Specialized leaf emitters bypassing full expression VM setup.

- **`emit_text_expr` (L12-45)**: Evaluates expression bytecode and writes escaped value into `out` while charging `VmBudget` for output growth.
- **`emit_local` / `emit_prop` / `emit_local_field` (L47-100)**: Direct slot/prop/object-field lookup and contextual escaping without touching `expr_stack`.
- **`emit_local_field_ternary` (L102-128)**: Directly checks truthiness of `local[slot].field` and writes the pre-escaped `then_str` or `else_str` from the string pool.
- **`emit_raw_html` (L130-150)**: Evaluates expression, converts to string, marks `SegBuf` tail `clean = false`, and appends unescaped HTML.

---

### 8. `crates/cordis-template/src/service/render/eval/ops/component.rs`

Component invocation and `<slot>` routing (caller slots, async slots, and external `TemplateSlotResolverService`).

- **`exec_component_call` (L18-130)**:
  - Looks up target `CompiledTemplate` in `Eval::call_cache` (32-entry direct-mapped cache) or falls back to `ctx.components` and populates `ResolvedPlan`.
  - Evaluates component props via fast inline arrays (`props.len() <= 4` at L213-219, `props.len() <= 8` at L220-226, or budgeted `Vec` fallback at L227-230; duplicate props handled at L231-251).
  - Enters `VmBudget::enter_depth`, binds child frontmatter `const` locals, constructs `SlotScope` (lazy single-use slot execution vs buffered multi-use slot capture), and calls `eval_child`.
- **`exec_slot_outlet` (L132-200)**:
  - Resolution precedence:
    1. Caller-supplied slot content in `SlotScope` (named or `"default"`).
    2. Registered `AsyncSlotFn` in `ctx.async_slots` (emits `Seg::Pending { is_resolver: false, ... }`, enforcing `max_slots_per_template`).
    3. `TemplateSlotResolverService` in `ctx.slot_resolver` when `has_provider_for(name)` is true: serializes merged props + `prop_schema` defaults into postcard bytes (charging `VmBudget` via `with_encoded_postcard_bounded`; empty props -> empty slice) and emits `Seg::Pending { is_resolver: true, ... }`.
    4. Inline `<slot>fallback</slot>` ops.

---

## Part 3: Exaggerated / Redundant Code Notes (`eval/`)

1. **Repetitive `.map_err(...)` Closure (`src/service/render/eval/expr/mod.rs:278-295`)**: `ExprInstr::Call` repeats `.map_err(|m| vm_err(VmErrorKind::HostCallFailed(m), sp))` 6 times across `HostEntry::Slice` and `HostEntry::Ref` arms. Extracting the error mapping once after the `Slice`/`Ref` dispatch (or into a 1-line helper) removes the repetition.
2. **Copy-Pasted 4-Slot vs 8-Slot Prop Loops (`src/service/render/eval/ops/component.rs:213-226`)**: The `props.len() <= 4` and `props.len() <= 8` branches are identical 5-line loops differing only in the array size (`4` vs `8`). A small generic helper `eval_inline_props<const N: usize>(&mut self, ...)` eliminates the duplication while preserving identical monomorphized codegen.
