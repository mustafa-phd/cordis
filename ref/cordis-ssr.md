# `cordis-ssr` — Line-by-Line Codebase Reference

`crates/cordis-ssr/` is Cordis's zero-`unsafe` (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`-compatible HTML5 Server-Side Rendering (SSR), streaming Suspense, Partial Prerendering (PPR), head hoisting, CSP3 nonce injection, islands hydration, and HTML5/URL/CSS sanitization crate.

- **Total scope:** 34 files, 24,656 lines (`src/` = 28 files / 10,243 lines, `tests/` = 4 files / 14,360 lines, `Cargo.toml` + `README.md` = 2 files / 53 lines).
- **Safety invariant:** `#![forbid(unsafe_code)]` at crate root (`src/lib.rs:2`). All performance optimizations (SWAR `u64` masks, `memchr`, fixed-size stacks, iterative tree traversals) are 100% safe Rust.
- **Feature flags (`Cargo.toml:9-12`):**
  - `default = ["runtime", "json"]`
  - `json = ["dep:serde_json"]` — enables `TemplateValue::from_json_str` / `to_json_string` / `TryFrom<serde_json::Value>` and `HeadElement`/`FragmentResponse` JSON helpers.
  - `runtime = ["serde/std", "dep:base64", "dep:bytes", "dep:futures-util", "dep:memchr", "dep:getrandom", "dep:tokio"]` — enables the full SSR rendering, escaping, sanitization, HTML5 scanner, head hoisting, streaming, PPR, and embedded JS runtimes. Without `runtime`, the crate compiles as `#![no_std]` + `alloc` exposing only wire-safe DTOs (`fragment`, `value`) and HTTP helpers (`http`) for WASM guest cartridges.

---

## Submodule Reference Index

Detailed **Part 2** inventories (imports, every constant/type/struct/enum/trait/macro/function/method, workspace call sites, and line-by-line rationale) are organized by architectural subsystem:

| Reference File                                                                 | Covered Source Files                                                                                                                                          |  Lines |
| ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------- | -----: |
| [`ref/cordis-ssr/core.md`](./cordis-ssr/core.md)                               | `Cargo.toml`, `README.md`, `src/lib.rs`, `src/error.rs`, `src/html.rs`, `src/value.rs`, `src/fragment.rs`                                                     |  1,007 |
| [`ref/cordis-ssr/escape-and-sanitize.md`](./cordis-ssr/escape-and-sanitize.md) | `src/escape.rs`, `src/sanitize.rs`, `src/http.rs`                                                                                                             |  1,414 |
| [`ref/cordis-ssr/head-and-response.md`](./cordis-ssr/head-and-response.md)     | `src/head.rs`, `src/response.rs`                                                                                                                              |  1,228 |
| [`ref/cordis-ssr/scan.md`](./cordis-ssr/scan.md)                               | `src/scan/mod.rs`, `src/scan/entities.rs`, `src/scan/ns.rs`, `src/scan/html5/{mod,attr,clean,template}.rs`                                                    |  2,377 |
| [`ref/cordis-ssr/stream.md`](./cordis-ssr/stream.md)                           | `src/stream/mod.rs`, `src/stream/engine.rs`, `src/stream/blocking.rs`, `src/stream/in_order.rs`, `src/stream/splice.rs`, `src/{defer,island,swap}_runtime.js` |  2,522 |
| [`ref/cordis-ssr/stream-walk-and-ppr.md`](./cordis-ssr/stream-walk-and-ppr.md) | `src/stream/walk/{mod,emit,modes}.rs`, `src/stream/ppr/{mod,state}.rs`                                                                                        |  1,768 |
| [`ref/cordis-ssr/tests.md`](./cordis-ssr/tests.md)                             | `tests/perf_bench.rs`, `tests/ssr_tests/{main,escape_and_sanitize,render_and_streaming}.rs`                                                                   | 14,360 |

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Complete Directory & File Tree

```text
crates/cordis-ssr/                            (34 files, 24,656 lines)
├── Cargo.toml                                (38 lines)    Crate manifest, no_std/runtime/json features, dependencies
├── README.md                                 (15 lines)    High-level crate overview
├── src/                                      (28 files, 10,243 lines)
│   ├── lib.rs                                (44 lines)    Crate root: #![no_std], #![forbid(unsafe_code)], module tree & re-exports
│   ├── error.rs                              (118 lines)   [runtime] SsrError enum, Display/Error/From impls, format_size_limit_error
│   ├── escape.rs                             (536 lines)   [runtime] SWAR/16-byte SIMD HTML text/attr, JS string, script-JSON, and URL-path escaping
│   ├── fragment.rs                           (237 lines)   [no_std + runtime ext] Wire DTOs (HeadElement, HtmlNode, FragmentBody/Request/Response) + postcard decode & IntoHtml
│   ├── head.rs                               (524 lines)   [runtime] HeadCollector, RootAttrCollector, LinkHeaderSet, PageInfo, RenderHead, head/style dedup & precedence
│   ├── html.rs                               (316 lines)   [runtime] Html AST enum, Element builder, ClientDirective, IntoHtml, constructors (h, document, island, suspense, blocking, defer_data, typed_chunk)
│   ├── http.rs                               (205 lines)   [no_std] RFC 8288 Link header formatter & HTML-limited bot/crawler User-Agent detector
│   ├── response.rs                           (704 lines)   [runtime] ResponseMeta, RenderOptions, NoncePolicy, ErrorMode, StreamingMode, AbortController/AbortSignal, CSP3 nonce gen/validation
│   ├── sanitize.rs                           (673 lines)   [runtime] HTML tag/attr classification, URL/srcset/CSS/fragment-ID sanitizers, SWAR CSS scanner
│   ├── value.rs                              (219 lines)   [no_std + json ext] TemplateValue dynamic data model with iterative Drop & depth-bounded JSON bridge
│   ├── defer_runtime.js                      (63 lines)    [runtime embedded] Client $cordisD / $cordisDE / $cordisData deferred-data promise runtime
│   ├── island_runtime.js                     (251 lines)   [runtime embedded] Client <cordis-island> custom element & $cordisIslands Proxy hydration runtime
│   ├── swap_runtime.js                       (207 lines)   [runtime embedded] Client $cordisRC OOO suspense swap, head dedup/precedence, root attr merge & ARIA live region
│   ├── scan/                                 (7 files, 2,377 lines) [runtime]
│   │   ├── mod.rs                            (628 lines)   memchr wrappers, ForeignNsTracker, HTML5 tag/attr/close-tag/markup-decl scanners, raw tag close
│   │   ├── entities.rs                       (121 lines)   Named & numeric HTML5 entity decoding (strict & lenient)
│   │   ├── ns.rs                             (390 lines)   HTML/SVG/MathML namespace stack (FixedStack & Vec), integration points, foreign breakouts
│   │   └── html5/                            (4 files, 1,238 lines) [runtime]
│   │       ├── mod.rs                        (736 lines)   Unified Html5Scanner state machine (text, rawtext, rcdata, plaintext, script-escaped, foreign, template, attrs)
│   │       ├── attr.rs                       (121 lines)   Html5Scanner attribute-value & tag-end scanning helpers
│   │       ├── clean.rs                      (291 lines)   CleanHtmlValidator / CleanHtmlScanState / TemplateChunkFlags (zero-copy template fast path)
│   │       └── template.rs                   (90 lines)    TemplateScanner for OOO <template> breakout & nonce-context tracking
│   └── stream/                               (10 files, 3,769 lines) [runtime]
│       ├── mod.rs                            (419 lines)   Public render/stream/prepare APIs, StreamCore, InFlightQueue, script helpers, byte-stream adapters
│       ├── blocking.rs                       (256 lines)   Frontier-based parallel blocking() wave resolver (OOO & in-order pre-pass)
│       ├── engine.rs                         (449 lines)   StreamEngine state machine driving Poll<Option<Result<String, SsrError>>> across OOO & in-order
│       ├── in_order.rs                       (547 lines)   InOrderState FIFO segment buffer, deferred head flush, head/root-attr splicing, pre-flush fast slots
│       ├── splice.rs                         (330 lines)   Head close & <html>/<body> start-tag splicing, linear multi-attr merging, CSP nonce injection
│       ├── ppr/                              (2 files, 777 lines) [runtime]
│       │   ├── mod.rs                        (454 lines)   PPR prerender_to_postponed, resume_postponed_stream, prepare_resumed_stream, nonce splicing
│       │   └── state.rs                      (323 lines)   PostponedState, PostponedSlot, BLAKE3 keyed-MAC signed envelope, structural & HTML5 nonce validation
│       └── walk/                             (3 files, 991 lines) [runtime]
│           ├── mod.rs                        (497 lines)   Iterative Html AST walker (rec_walk), depth/budget enforcement, head/island/suspense/blocking/defer handling
│           ├── emit.rs                       (174 lines)   Element open/close/attr emission, style dedup/precedence, nonce injection, island preload hoisting
│           └── modes.rs                      (320 lines)   WalkMode trait + BufferedWalk, OooWalk, InOrderWalk, BlockingWalk, PprWalk implementations
└── tests/                                    (4 files, 14,360 lines)
    ├── perf_bench.rs                         (946 lines)   Micro/macro performance benchmarks (ignored by default)
    └── ssr_tests/                            (3 files, 13,414 lines)
        ├── main.rs                           (658 lines)   Shared Node.js VM harness, mock DOM helpers, core AST/fragment/value tests
        ├── escape_and_sanitize.rs            (2,378 lines) 44 tests for escaping, URL/CSS/srcset/attr sanitization, entities, and scanners
        └── render_and_streaming.rs           (10,378 lines) 149 tests for streaming, head hoisting, CSP nonces, islands, defer, PPR, bot mode, abort, and Node VM JS runtimes
```

### 1.2 Internal Module Communication & Data Flow

```text
                    ┌─────────────────────────────────────────────────────┐
                    │               Public Facade (src/lib.rs)            │
                    └───────┬─────────────────────────┬───────────────────┘
                            │                         │
          ┌─────────────────▼───────────┐   ┌─────────▼────────────────────────┐
          │   No-Std Core (always on)   │   │   Runtime SSR Core (runtime)     │
          │  • value.rs (TemplateValue) │   │  • html.rs (Html AST, Element)   │
          │  • fragment.rs (Wire DTOs)  │   │  • error.rs (SsrError)           │
          │  • http.rs (Link, Bot UA)   │   │  • response.rs (RenderOptions,   │
          └─────────────────────────────┘   │    ResponseMeta, AbortSignal)    │
                                            └─────────┬────────────────────────┘
                                                      │
         ┌────────────────────────────────────────────┼────────────────────────────────────────┐
         ▼                                            ▼                                        ▼
┌──────────────────────┐                  ┌───────────────────────┐                ┌───────────────────────┐
│  escape.rs           │                  │  scan/                │                │  head.rs              │
│  • SWAR/SIMD escape  │◄─────────────────│  • mod.rs (memchr,    │───────────────►│  • HeadCollector      │
│  • script JSON       │                  │    tag/attr scanners) │                │  • RootAttrCollector  │
│  • URL path          │                  │  • entities.rs        │                │  • LinkHeaderSet      │
└──────────┬───────────┘                  │  • ns.rs (SVG/MathML) │                │  • RenderHead hooks   │
           │                              │  • html5/ (unified    │                └───────────┬───────────┘
           ▼                              │    HTML5 state mach., │                            │
┌──────────────────────┐                  │    CleanHtmlValidator,│                            │
│  sanitize.rs         │                  │    TemplateScanner)   │                            │
│  • classify_attr     │◄─────────────────┴───────────┬───────────┘                            │
│  • URL/srcset/CSS    │                              │                                        │
└──────────┬───────────┘                              ▼                                        │
           │            ┌──────────────────────────────────────────────────────────────┐       │
           └───────────►│                      stream/                                 │◄──────┘
                        │  • walk/{mod,emit,modes}.rs  (Iterative AST -> HTML + slots) │
                        │  • blocking.rs               (Parallel blocking() frontier)  │
                        │  • splice.rs                 (Head/root-attr/nonce splicing) │
                        │  • in_order.rs               (FIFO ordered streaming)        │
                        │  • engine.rs                 (StreamEngine Poll state mach.) │
                        │  • ppr/{mod,state}.rs        (Static prelude + BLAKE3 MAC)   │
                        │  • mod.rs                    (render_to_string / stream APIs)│
                        └─────────────────────────────┬────────────────────────────────┘
                                                      │ include_str!
                                                      ▼
                        ┌──────────────────────────────────────────────────────────────┐
                        │  Embedded Client JS Runtimes                                 │
                        │  • swap_runtime.js   ($cordisRC OOO swap + head/attr merge)  │
                        │  • island_runtime.js (<cordis-island> + $cordisIslands)      │
                        │  • defer_runtime.js  ($cordisD / $cordisDE / $cordisData)    │
                        └──────────────────────────────────────────────────────────────┘
```

Key internal communication invariants:

1. **`html.rs` -> `stream/walk/*`:** `Html` is a pure data AST (plus boxed `Future`s in `Suspense`/`Blocking`/`DeferData`). `stream/walk/mod.rs::rec_walk` executes a single iterative traversal parameterized by `WalkMode` (`BufferedWalk`, `OooWalk`, `InOrderWalk`, `BlockingWalk`, `PprWalk`) so escaping, sanitization, head hoisting, style dedup, island preload hoisting, and HTML5 context tracking are 100% consistent across all rendering modes.
2. **`scan/html5/*` -> `stream/walk/*`, `stream/splice.rs`, `stream/ppr/state.rs`:** `Html5Scanner` is the single source of truth for HTML5 tokenizer state (`Text`, `RawText`, `RcData`, `Plaintext`, `ScriptData*`, foreign SVG/MathML namespaces, `<template>` nesting). It guarantees CSP nonces, OOO `<template>` slots, and head-hoisting splices are never injected into inert, rawtext, comment, or foreign-script contexts.
3. **`head.rs` -> `stream/splice.rs` & `stream/engine.rs`:** `HeadCollector` and `RootAttrCollector` collect elements/attributes hoisted from arbitrary body depth; `splice.rs` merges them into `</head>`, `<html>`, and `<body>` before emitting the shell; `LinkHeaderSet` deduplicates and synthesizes RFC 8288 `Link` headers (using `http.rs::format_link_header`) for HTTP 103 Early Hints / response headers.
4. **`response.rs` -> `stream/*`:** `RenderOptions` carries timeouts, byte/depth/fanout budgets, `NoncePolicy`, `ErrorMode`, `StreamingMode`, `AbortSignal`, bootstrap scripts, and lifecycle callbacks (`on_shell_ready`, `on_shell_error`, `on_all_ready`, `on_error`).

### 1.3 Cross-Crate Communication Across the Workspace

| Crate                     | Relationship                                                                            | Key Imported Symbols & Purpose                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ------------------------- | --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **`cordis-http`**         | **Upstream dependency** (always enabled, `no_std`)                                      | `cordis-ssr/src/http.rs` re-exports `is_valid_http_token` and `is_valid_http_field_value`; `response.rs` uses them to validate HTTP header names/values and `ResponseMeta`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| **`cordis-integrity`**    | **Upstream dependency** (always enabled, `no_std`)                                      | Used in `head.rs` (`blake3_hash` for `<style>` content-hash dedup keys) and `stream/ppr/state.rs` (`blake3_keyed_hash`, `ct_eq` for signed PPR envelopes).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| **`cordis-template`**     | **Primary downstream consumer** (`Cargo.toml:18`)                                       | Heaviest consumer in the workspace. Uses: (1) `TemplateValue`, `DEFAULT_MAX_JSON_DEPTH` (re-exported in `lib.rs`, used across `expr.rs`, `ir/*`, `eval/*`); (2) HTML5 scanners (`ForeignNsTracker`, `scan_tag_open_with`, `scan_html_attr_with`, `scan_close_tag*`, `scan_markup_decl_in`, `find_raw_tag_close`, `find_byte*`, `find_closing_brace`, `scan_unquoted_bytes`, `html_tag_name_len`, `is_void_tag`, `is_raw_text_tag`, `decode_entities*`) in `compiler/{mod,attrs,tags}.rs`; (3) `classify_attr`, `AttrKind`, `visit_sanitized_{url,srcset,style}_attr`, `is_blocked_fragment_id`, `write_escaped_{text,attr}` in `ir/*` & `eval/html.rs`; (4) `CleanHtmlValidator`, `CleanHtmlScanState`, `TemplateChunkFlags`, `scan_clean_html_chunk`, `typed_chunk` for zero-copy verified template chunks; (5) `Html`, `RenderOptions`, `RenderHead`, `PageInfo`, `AbortController`/`AbortSignal`, `ErrorMode`, `NoncePolicy`, `SsrError`, `FALLBACK`, `prepare_stream_with_options`, `render_stream_with_options`, `render_to_string_with_options`, `try_suspense_with_fallback` in `render.rs`, `server.rs`, `service.rs`. |
| **`cordis-server`**       | **Downstream consumer** (optional `ssr` feature, `Cargo.toml:17,28`)                    | `src/response/mod.rs:468-525` & `src/response/into.rs:212`: integrates `PreparedStream` (`IntoResponse`), `Html`, `RenderOptions`, `prepare_stream_with_options`, `into_box_byte_stream`, `is_valid_csp_nonce`, applying `ResponseMeta` headers, status, cookies, and CSP/Link headers onto `HttpResponse`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| **`cordis-package-wasm`** | **Downstream consumer** (optional `ssr` & `bridge-ssr` features, `Cargo.toml:13,21,45`) | `src/wire/services/mod.rs:17` re-exports `no_std` wire DTOs (`DEFAULT_MAX_JSON_DEPTH`, `FragmentBody`, `FragmentRequest`, `FragmentResponse`, `HeadElement`, `HtmlNode`, `TemplateValue`) for WASM guest cartridges (`tests/e2e_guest`). `src/bridges/ssr/mod.rs:12,417-456` uses `Html`, `IntoHtml`, `RenderOptions`, `escape_text`, `render_to_string_with_options`, `HeadElement`, `render_head_elements`, `is_safe_head_element` on the host bridge.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| **`cordis-cli`**          | **Downstream consumer** (optional `ssr` feature, `Cargo.toml:12,39,62`)                 | `src/runtime/mod.rs:378-384`: wires `wasm_bridges::SsrBridge` into a `cordis_ssr::RenderHead` service registered as `"std:ssr"`, converting guest `SsrHeadElement`s via `IntoHtml::into_html`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |

---

## Part 3 — Exaggerated / Redundant / Dead Code Findings

All findings below were verified line-by-line against `crates/cordis-ssr/` and workspace-wide `rg` searches.

### 1. Dead Enum Variant: `AttrScanError::UnquotedQuote` Is Never Constructed

- **Location:** `crates/cordis-ssr/src/scan/mod.rs:579` (enum definition) and `src/scan/mod.rs:608-627` (`scan_html_attr_with`).
- **Evidence:** `AttrScanError` defines `UnquotedQuote(usize)`, and `cordis-template/src/compiler/attrs.rs:320` carries a match arm for it. However, `scan_html_attr_with` accepts `"` and `'` inside unquoted attribute values (per HTML5 tokenizer spec) and never returns `Err(AttrScanError::UnquotedQuote(_))`. A workspace-wide search confirms zero construction sites.
- **Recommendation:** Remove `AttrScanError::UnquotedQuote` (and its dead arm in `cordis-template/src/compiler/attrs.rs:320`), or if strict quote rejection is desired for component props, gate it via a flag in `scan_html_attr_with`.

### 2. Duplicated HTML Escapable-Byte Predicates & Parallel Dispatch Mechanisms

- **Location:** `crates/cordis-ssr/src/escape.rs:33-52` (`swar_html_mask`, `TEXT_ESC_LUT`, `ATTR_ESC_LUT`, `is_esc_byte`) vs `src/escape.rs:83-104` (`HtmlTextSpec`, `HtmlAttrSpec`), plus `src/escape.rs:117-151` (`simd_dirty_16`, `find_in_dirty_chunk_16`, `find_dirty_simd_16`) and `src/escape.rs:441-462` (`escape_script_json`).
- **Evidence:**
  - `TEXT_ESC_LUT` and `ATTR_ESC_LUT` (512 bytes of static tables) + `is_esc_byte` duplicate the exact branchless bitmask predicates already encoded in `HtmlTextSpec::is_dirty` and `HtmlAttrSpec::is_dirty`.
  - `swar_html_mask<const ATTR: bool>` duplicates `EscapeSpec::swar_mask` via a parallel const-generic mechanism instead of using `EscapeSpec`.
  - `simd_dirty_16` / `find_in_dirty_chunk_16` / `find_dirty_simd_16` are generic over `S: EscapeSpec`, yet are only ever instantiated for `JsStringSpec` (`escape.rs:341`). Meanwhile, `escape_script_json` (`escape.rs:441-462`) re-implements a third bespoke SWAR scan loop instead of implementing `EscapeSpec`.
- **Recommendation:** Unify HTML text/attr escaping on `EscapeSpec` (eliminating `TEXT_ESC_LUT`, `ATTR_ESC_LUT`, `is_esc_byte`, and `swar_html_mask`), either specialize `find_dirty_simd_16` for `JsStringSpec` (or use it for HTML too if benchmarks warrant it), and express `escape_script_json` via `EscapeSpec`.

### 3. Duplicated CSS Sanitization Blocklist Across Fast and Slow Paths

- **Location:** `crates/cordis-ssr/src/sanitize.rs:92-149` (`CssTokenMatcher`) vs `src/sanitize.rs:172-191` & `218-243` (`is_blocked_css_func`, `is_blocked_css_colon`, `check_css_special`).
- **Evidence:** The exact set of blocked CSS functions (`url`, `image`, `image-set`, `expression`, `-webkit-image-set`, `src`, `cross-fade`, `-webkit-cross-fade`), colon schemes (`data`, `vbscript`, `behavior`, `javascript`), at-rules (`@import`, `@charset`), and `-moz-binding` is encoded twice: once in `CssTokenMatcher::feed` (for escape-decoding slow path) and once in `is_blocked_css_func` / `is_blocked_css_colon` / `check_css_special` (for the SWAR fast path). Any security blocklist update must be manually synchronized in two separate places.
- **Recommendation:** Factor the blocklist predicates (`is_blocked_css_func`, `is_blocked_css_colon`, `is_blocked_css_at_rule`) into a single set of slice/token helpers invoked by both `check_css_special` and `CssTokenMatcher::feed`.

### 4. Attribute Classification Predicates Partially Bypass `classify_attr`

- **Location:** `crates/cordis-ssr/src/sanitize.rs:26-29` (`is_reserved_cordis_attr`), `481-504` (`classify_attr`), `583-585` (`is_event_handler_attr`), `591-593` (`is_srcdoc_attr`).
- **Evidence:** `is_url_attr`, `is_dom_id_attr`, `is_srcset_attr`, and `is_style_attr` all delegate to `classify_attr(n)`, keeping policy centralized. In contrast, `is_event_handler_attr` and `is_srcdoc_attr` duplicate the `on*` / `srcdoc` checks inline, and `classify_attr` at line 500 duplicates `is_reserved_cordis_attr` (`n.len() >= 12 && n[..12].eq_ignore_ascii_case("data-cordis-")`) instead of calling it.
- **Recommendation:** Have `classify_attr` call `is_reserved_cordis_attr`, `is_event_handler_attr`, and `is_srcdoc_attr` (or vice versa) so there is a single source of truth for blocked attribute rules.

### 5. Duplicated `currentScript` Self-Removal Snippet Across Rust & Embedded JS

- **Location:** `crates/cordis-ssr/src/stream/mod.rs:37` (`SCRIPT_SELF_REMOVE`), `src/defer_runtime.js:3-8` (`rm`), and `src/swap_runtime.js:2-13,142,205` (`gC`).
- **Evidence:** `SCRIPT_SELF_REMOVE` repeats the exact DOM-clobbering-safe `Object.getOwnPropertyDescriptor(Document.prototype, 'currentScript').get.call(document)` removal logic already implemented inside `defer_runtime.js` (`rm`) and `swap_runtime.js` (`gC`). Furthermore, `write_defer_runtime` (`stream/mod.rs:144`) appends `SCRIPT_SELF_REMOVE` _after_ `defer_runtime.js`'s IIFE even though `defer_runtime.js` already defines `rm` inside its IIFE.
- **Recommendation:** Have `defer_runtime.js` and `island_runtime.js` self-remove at the end of their own IIFEs (reusing their existing `Document.prototype` descriptor lookup), leaving `SCRIPT_SELF_REMOVE` only for short inline data/swap call snippets.

### 6. Single-Element Tuple Parameter in `stream_from_engine`

- **Location:** `crates/cordis-ssr/src/stream/mod.rs:360`, called at `src/stream/mod.rs:405` and `src/stream/ppr/mod.rs:447`.
- **Evidence:** `fn stream_from_engine(res: Result<StreamEngine, SsrError>, opts_cbs: (&RenderOptions,)) -> HtmlStream` wraps a single `&RenderOptions` in a 1-tuple `(&RenderOptions,)` with no ergonomic or type-level benefit (likely a leftover from removing a second tuple element).
- **Recommendation:** Simplify the signature to `fn stream_from_engine(res: Result<StreamEngine, SsrError>, opts: &RenderOptions) -> HtmlStream`.

### 7. Duplicated Static Nonce Counting Loop in `PostponedState`

- **Location:** `crates/cordis-ssr/src/stream/ppr/state.rs:112-123` (`count_static_nonce_offsets`) vs `src/stream/ppr/state.rs:205-224` (`validate_inner`).
- **Evidence:** Both functions perform the exact same linear two-pointer scan over `nonce_offsets` and `ordered_spans` to count offsets outside slot spans. `validate_inner` duplicates the loop solely to add the `if FULL && o >= slot_start && o < slot_end` boundary rejection.
- **Recommendation:** Replace both with a single `count_static_nonce_offsets<const REJECT_OVERLAP: bool>(...) -> Result<usize, SsrError>` helper.

### 8. Duplicated Branch Body in `split_prelude_with_spans`

- **Location:** `crates/cordis-ssr/src/stream/ppr/mod.rs:317-351`.
- **Evidence:** `if let Some(n) = active_nonce { ... } else { ... }` duplicates the entire loop iterating over `state.ordered_spans`, tracking `pos`, pushing `Seg::Raw` + `Seg::Slot`, and pushing the trailing slice. `splice_slice_nonces` already handles `nonce: None` as a fast slice copy.
- **Recommendation:** Collapse both branches into a single loop that calls `splice_slice_nonces` when `active_nonce.is_some()` or pushes `prelude[pos..start].to_owned()` otherwise via a tiny local helper closure.

### 9. Duplicated `LinkHeaderSet` Synthesis in `StreamEngine::init_ooo_core`

- **Location:** `crates/cordis-ssr/src/stream/engine.rs:346-352` vs `crates/cordis-ssr/src/stream/mod.rs:230-240` (`StreamCore::synthesize_links_with`).
- **Evidence:** `init_ooo_core` manually instantiates a temporary `LinkHeaderSet::default()`, feeds `core.head_collector.elements()`, and calls `core.opts.response.add_link_header(...)` — duplicating `StreamCore::synthesize_links_with` without populating `core.emitted_links` (which is only safe because `init_ooo_core` runs before `apply_bootstrap_links`, but risks drift if link-header rules change).
- **Recommendation:** Extract a free helper `synthesize_links_into(resp: &mut ResponseMeta, emitted: &mut LinkHeaderSet, nodes: &[Html])` and call it from both `StreamCore::synthesize_links_with` and `init_ooo_core`.

### 10. Repeated Attribute-Budget + `write_attr` Pattern for Style Dedup Attributes

- **Location:** `crates/cordis-ssr/src/stream/walk/mod.rs:312-337` vs `src/stream/walk/emit.rs:168-173` (`write_one_elem_attr`).
- **Evidence:** The `data-cordis-sk` and `data-cordis-p` / `precedence` attribute emission blocks in `walk/mod.rs` repeat the identical `check_budget_add(o, ..., max_bytes)` -> `write_attr(o, name, v)` -> `check_budget(o, max_bytes)` sequence twice inline instead of calling a shared helper.
- **Recommendation:** Reuse a single `emit_trusted_attr(o, name, val, max_bytes)` helper in `walk/emit.rs`.
