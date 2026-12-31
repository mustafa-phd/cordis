# `crates/cordis-template/`: Errors, Expression Compiler & HTML Template Compiler

Covers:

- `crates/cordis-template/src/error.rs` (127 lines)
- `crates/cordis-template/src/expr.rs` (316 lines)
- `crates/cordis-template/src/compiler/mod.rs` (593 lines)
- `crates/cordis-template/src/compiler/attrs.rs` (346 lines)
- `crates/cordis-template/src/compiler/tags.rs` (112 lines)

---

## Part 2: Detailed File-by-File Reference

### 1. `crates/cordis-template/src/error.rs`

- **`SourceSpan` (L8-16)**: `{ pub line: u32, pub col: u32 }` (1-indexed line/column, `Serialize`/`Deserialize`, `Copy`).
- **`VmErrorKind` (L18-52)**: Structured runtime VM error taxonomy:
  - `FuelExhausted { limit: u64 }`, `LoopLimitExceeded { limit: usize }`, `DepthLimitExceeded { limit: usize }`, `AllocationLimitExceeded { limit: usize }`, `StackOverflow { limit: usize }`, `Cancelled`, `UnknownHostFunction(String)`, `HostCallFailed(String)`, `InvalidOperation(String)`.
  - **`redacted_label(&self) -> &'static str` (L54-68)**: Returns a safe, constant error code string (e.g., `"TEMPLATE_FUEL_EXHAUSTED"`, `"TEMPLATE_CANCELLED"`, `"TEMPLATE_HOST_CALL_FAILED"`) suitable for returning across untrusted WASM RPC boundaries (used by `crates/cordis-package-wasm/src/bridges/ssr/rpc.rs:312`).
- **`VmLimits` (L70-103)**:
  - `max_fuel: u64` (default `500_000`), `max_loop_iterations: usize` (default `10_000`), `max_depth: usize` (default `64`), `max_allocations: usize` (default `16 * 1024 * 1024`), `max_stack: usize` (default `256`).
  - `Default` + `Serialize`/`Deserialize` (`#[serde(default)]` on every field).
- **`TemplateError` (L105-127)**: `thiserror::Error` enum:
  - `Parse { message: String, span: SourceSpan }`
  - `SourceTooLarge { size: usize, limit: usize }`
  - `Vm { kind: VmErrorKind, span: SourceSpan }`
  - `Render(String)`
  - `Cache(String)`
  - `Codec(String)`
  - `Overloaded`
  - Convenience constructors: `TemplateError::parse`, `TemplateError::vm`.

---

### 2. `crates/cordis-template/src/expr.rs`

Compiles frontmatter (`import`, `const`) and template expressions into a flat `Vec<ExprNode>` arena (`ExprId = u32`), enforcing compile-time node/arity/depth caps (`MAX_EXPR_NODES = 65_536`, `MAX_EXPR_ARITY = 1024`, `MAX_EXPR_STACK = 2048`).

#### Scope Resolution: `ScopeTable` (L12-46)

- Tracks lexical local variable frames (`Vec<Vec<String>>`) for frontmatter `const` bindings and `{#each items as item, idx}` loop scopes.
- `push_frame()`, `pop_frame()`, `bind(name) -> u32` (returns flat local slot index), `resolve(name) -> Option<u32>` (searches innermost-to-outermost so loop variables shadow outer bindings).

#### Frontmatter Parser: `compile_frontmatter_into` (L48-117)

- Parses line-oriented frontmatter between `---` delimiters:
  - Skips blank lines and `//` line comments.
  - **`import Name from './path.cordis'`**: Validates PascalCase component identifier, single/double-quoted path literal, optional trailing `;`, rejects duplicate imports, records `(name, path)` in `Frontmatter::imports`.
  - **`const name = <expr>`**: Validates identifier (`is_valid_ident`, rejecting reserved `$nonce` and keywords), compiles RHS expression via `compile_expr_into`, binds `name` in `ScopeTable`, records `(slot, expr_id, span)` in `Frontmatter::bindings`.
  - Rejects unknown statements with precise `SourceSpan`.

#### Expression Parser: `ExprParser` & `compile_expr_into` (L119-316)

- Hand-written recursive-descent / precedence-climbing parser operating over byte slices with explicit recursion depth guard (`MAX_EXPR_STACK` / `MAX_EXEC_BUILD_DEPTH`).
- **Precedence levels (lowest to highest)**:
  1. Ternary `cond ? then_expr : else_expr` (`parse_ternary`)
  2. Nullish coalescing `a ?? b` (`parse_nullish`)
  3. Logical OR `a || b` (`parse_or`)
  4. Logical AND `a && b` (`parse_and`)
  5. Equality `==`, `!=` (`parse_eq`)
  6. Comparison `<`, `<=`, `>`, `>=` (`parse_cmp`)
  7. Additive `+`, `-` (`parse_add`)
  8. Multiplicative `*`, `/`, `%` (`parse_mul`)
  9. Unary `!`, `-`, `+` (`parse_unary`)
  10. Postfix member access `.field`, bracket index `[expr]`, and host function call `fn(a, b, ...)` (`parse_postfix`)
  11. Primary literals (`null`, `true`, `false`, integer/float numbers, single/double-quoted strings with escape sequences `\n`, `\r`, `\t`, `\\`, `\"`, `\'`, `\u{...}`), `$nonce` (`ExprNode::CspNonce`), `props` (`ExprNode::Props`), identifiers (resolved via `ScopeTable` to `ExprNode::Local(slot)` or implicit prop `ExprNode::Prop(name)`), array literals `[...]`, object literals `{k: v, ...}`, and parenthesized `(expr)`.
- **Key invariants**:
  - `$nonce` is read-only: cannot be bound in `const` or `{#each}` (enforced by identifier validation).
  - Function calls only allow bare identifier callees (disallowing arbitrary computed calls) and enforce `MAX_EXPR_ARITY`.
  - Every `ExprNode` is appended to the shared `exprs: &mut Vec<ExprNode>` arena with `push_node` checking `MAX_EXPR_NODES`.

---

### 3. `crates/cordis-template/src/compiler/mod.rs`

#### Public Entrypoint: `TemplateCompiler` (L19-74)

- Struct `{ max_source_bytes: usize }` (default `DEFAULT_MAX_SOURCE_BYTES = 1024 * 1024`).
- `compile(&self, source: &str) -> Result<CompiledTemplate, TemplateError>`
- `compile_with_props(&self, source: &str, prop_schema: BTreeMap<String, Option<TemplateValue>>) -> Result<CompiledTemplate, TemplateError>`
- Pipeline:
  1. Checks `source.len() <= self.max_source_bytes` (`TemplateError::SourceTooLarge`).
  2. `split_frontmatter(source)` splits leading `---\n...\n---` block (preserving accurate line/column offsets for body).
  3. Compiles frontmatter via `compile_frontmatter_into`.
  4. Runs single-pass `Scanner` over template body to produce `Vec<IrOp>` + `Vec<ExprNode>`.
  5. Lowers to `ExecProgram` via `ir::build::build_exec_program` and wraps in `CompiledTemplate` with BLAKE3 digest.

#### HTML/SVG/MathML Foreign Namespace Tracking: `ForeignNsTracker` (L76-152)

- Tracks nested `<svg>` and `<math>` foreign namespaces alongside HTML integration points (`<foreignObject>`, `<desc>`, `<title>` in SVG; `<mi>`, `<mo>`, `<mn>`, `<ms>`, `<mtext>`, and `<annotation-xml encoding="text/html|application/xhtml+xml">` in MathML) and HTML breakout tags (`<p>`, `<br>`, `<font color|face|size>`, `<b>`, `<div>`, etc., plus `</p>`, `</br>` close-tag breakouts).
- Tracks `foreign_raw` stack for `<script>`/`<style>` inside foreign namespaces so raw-text scanning and CSP nonce injection match WHATWG HTML5 parsing rules (preventing mXSS and quote-breakout interpolations).
- Controls whether `<![CDATA[...]]>` is parsed as foreign CDATA (requiring `]]>`) vs HTML bogus comment (closing at the first `>`, matching `cordis_ssr::scan_markup_decl_in`).

#### Single-Pass Template Scanner: `Scanner<'a>` (L154-593)

- State: `src`, `bytes`, `i`, `base_line`, `scope: ScopeTable`, `exprs: Vec<ExprNode>`, `imports: HashMap<String, String>`, `ns: ForeignNsTracker`, `raw_text: Option<&'static str>`, `in_noscript: usize`, `op_count: usize`, `depth: usize`.
- **Line/Column Tracking**: `sp(&self, off)` computes 1-based `(line, col)` lazily on error or op emission.
- **Block & Construct Dispatch (`scan_until`, L220-415)**:
  - **HTML Comments & Markup Declarations (`<!...`)**: Handles `<!-- ... -->`, `<!DOCTYPE ...>`, and `<![CDATA[...]]>` (foreign-namespace-aware).
  - **Template Blocks (`{#if}`, `{:else if}`, `{:else}`, `{/if}`, `{#each items as item, idx}`, `{/each}`)**:
    - Compiles condition/iterable expressions, pushes loop scope frame for `{#each}`, recurses with depth guard (`MAX_EXEC_BUILD_DEPTH`), and emits `IrOp::Cond` / `IrOp::Loop`.
    - Validates `item` and optional `idx` identifiers (rejecting `$nonce` and duplicates).
  - **Raw HTML (`{@html expr}`)**: Emits `IrOp::RawHtml` (never receives auto-CSP nonce).
  - **Text Interpolation (`{expr}`)**: Emits `IrOp::TextExpr { context: EscapeContext::HtmlText }` (suppressed inside HTML raw-text `<script>`/`<style>`/`<textarea>`/`<title>` and `foreign_raw`).
  - **Component Tags (`<PascalCase ...>`)**: Delegates to `tags.rs::scan_component_tag` to parse props/directives and optional children/named slots, emitting `IrOp::ComponentCall`.
  - **Slot Outlets (`<slot ...>`)**: Delegates to `tags.rs::scan_slot_tag`, emitting `IrOp::SlotOutlet`.
  - **Standard HTML Start/End Tags**:
    - Detects raw-text elements (`script`, `style`, `textarea`, `title`, `xmp`, `iframe`, `noembed`, `noframes`), `<noscript>` tracking, and foreign namespace transitions.
    - Delegates attribute scanning to `attrs.rs::scan_html_attrs`, including automatic CSP nonce planning (`NoncePlan`) for `<script>` and `<style>` tags (except inside `<textarea>`, `<noscript>`, or raw text).
- **Op-Count Cap**: `check_op_limit` enforces `MAX_TEMPLATE_OPS` during compilation to bound compile-time memory and CPU.

---

### 4. `crates/cordis-template/src/compiler/attrs.rs`

Responsible for HTML start-tag attribute lexing, security classification, static/dynamic sanitization, and CSP nonce planning.

#### Attribute Classification: `AttrKind` (L12-46)

- `classify_attr(tag_lower, attr_lower) -> AttrKind`:
  - `AttrKind::Blocked`: Any `on*` event handler (`onclick`, `onerror`, etc.) or `srcdoc`. Completely stripped at compile time (returns early at L148-153).
  - `AttrKind::Url`: `href`, `src`, `action`, `formaction`, `xlink:href`, `poster`, `data`, `cite`, `background`, `ping`, `srcset` (or `content` on `<meta http-equiv="refresh">`).
  - `AttrKind::Style`: `style` attribute -> CSS sanitization (`SanitizedAttrKind::Style`).
  - `AttrKind::GuardedId`: `id` and `name` -> DOM-clobbering protection (`is_blocked_fragment_id` for globals like `document`, `window`, `location`, `self`, `top`, `parent`, `frames`, `__proto__`, `constructor`, `prototype`, etc.).
  - `AttrKind::Normal`: All other attributes.

#### CSP Nonce Planning: `NoncePlan` (L48-106)

- Determines whether a `<script>` or `<style>` start tag needs automatic `IrOp::CspNonceAttr` injection:
  - `NoncePlan::None`: Explicit static/dynamic `nonce` attribute already present unconditionally on the tag (case-insensitive, e.g. `nonce="..."` or `NONCE="..."`), or tag is not eligible (`<noscript>`/`<textarea>`).
  - `NoncePlan::Always`: No `nonce` attribute anywhere in the tag -> emits `IrOp::CspNonceAttr` unconditionally before `>`.
  - `NoncePlan::Single` / `NoncePlan::Fallback`: When `nonce` appears conditionally inside `{#if}`/`{:else if}`/`{#each}` in attribute position, tracks branch coverage so `IrOp::CspNonceAttr` is injected only on paths that did not emit an explicit `nonce`, guaranteeing zero duplicate `nonce=` attributes.

#### Attribute Scanning: `scan_html_attrs` & `scan_attr_dynamic` (L108-346)

- Rejects bare quotes (`"`/`'`) in attribute-name position with `TemplateError::Parse` (prevents attribute-state desync / mXSS).
- Handles quoted (`"..."`, `'...'`), unquoted (`a=b`), boolean (`disabled`), and dynamic `{expr}` attribute values.
- **Static fast-path**: For static `AttrKind::Url`, validates via `is_safe_url` at compile time (dropping unsafe `javascript:`/`vbscript:`/`data:` URLs); for static `AttrKind::Style`, sanitizes CSS at compile time; for static `AttrKind::GuardedId`, HTML-decodes entities and strips blocked DOM-clobbering IDs at compile time.
- **Dynamic path**: Emits `IrOp::SanitizedAttr { kind: SanitizedAttrKind::Url | Style, ... }` or `IrOp::GuardedAttr { prefix, quote, parts, span }` so runtime values are validated after expression evaluation.
- **Unquoted dynamic attribute (`data-a={expr}`)**: Automatically wraps output in double quotes (`EscapeContext::AttrUnquoted` -> quotes emitted cleanly) so whitespace or special chars in `expr` cannot break out of the attribute.

---

### 5. `crates/cordis-template/src/compiler/tags.rs`

Parses `<Component ...>` and `<slot ...>` tags.

- **`ComponentAttrVal<'a>` (L75-79)**: `BoolTrue` (shorthand `<Comp active />`), `Static(&'a str)`, or `Expr { src: &'a str, offset: usize }`.
- **`scan_component_attrs` (L81-112)**: Lexes attribute names and values (`"..."`, `'...'`, `{...}`, or boolean shorthand) up to `>` or `/>`, tracking balanced braces inside `{...}` expressions.
- **`scan_component_tag` (L10-58)**:
  - Resolves component name against `Frontmatter::imports` (rejecting unknown components at compile time).
  - Compiles attribute values into `Vec<(String, PropArg)>` (`PropArg::Static` or `PropArg::Expr`).
  - If not self-closing, scans child body up to `</Comp>`, partitioning direct children with `slot="name"` into named slot vectors and remaining children into the `"default"` slot.
- **`scan_slot_tag` (L60-73)**:
  - Parses optional static `name="..."` attribute (rejecting dynamic `<slot name={...}>` with a clear parse error at L42).
  - Defaults to `"default"`. If not self-closing, scans fallback body up to `</slot>` and emits `IrOp::SlotOutlet { name, fallback, span }`.

---

## Part 3: Exaggerated / Redundant Code Notes (Compiler & Expr)

1. **Unreachable `AttrKind::Blocked` Match Arm (`src/compiler/attrs.rs:183`)**: `AttrKind::Blocked` returns early at lines 148-153, so the combined arm `AttrKind::Normal | AttrKind::Blocked =>` at line 183 contains a dead `AttrKind::Blocked` pattern. Simplifying to `AttrKind::Normal =>` removes the dead branch.
