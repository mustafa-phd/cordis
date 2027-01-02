# `cordis-ssr` — Line-by-Line Codebase Reference

`crates/cordis-ssr/` is Cordis's zero-`unsafe` (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`-compatible HTML5 Server-Side Rendering (SSR), streaming Suspense & `SuspenseList`, Partial Prerendering (PPR), Server Actions, encrypted Server Islands, head hoisting, CSP3 nonce injection, import map validation/splicing, islands hydration, and HTML5/URL/CSS sanitization crate.

- **Total scope:** 42 files (`src/` = 31 files including 3 embedded JS runtimes, `tests/` = 9 files, `Cargo.toml` + `README.md` = 2 files).
- **Safety invariant:** `#![forbid(unsafe_code)]` at crate root (`src/lib.rs:2`). All performance optimizations (SWAR `u64` masks, `memchr`, fixed-size stacks with spill, iterative tree traversals) are 100% safe Rust.
- **Feature flags (`Cargo.toml:9-12`):**
  - `default = ["runtime"]`
  - `json = ["dep:serde_json"]` — enables `TemplateValue::from_json_str` / `to_json_string` / `TryFrom<serde_json::Value>`, `defer_json` / `try_defer_json`, and `HeadElement`/`FragmentResponse` JSON helpers.
  - `runtime = ["serde/std", "cordis-integrity/std", "dep:base64", "dep:bytes", "dep:chacha20poly1305", "dep:futures-util", "dep:memchr", "dep:getrandom", "dep:tokio"]` — enables the full SSR rendering, escaping, sanitization, HTML5 scanner, head hoisting, Server Actions, encrypted Server Islands, streaming (`SuspenseList`, `InOrder`, OOO), PPR, and embedded JS runtimes. Without `runtime`, the crate compiles as `#![no_std]` + `alloc` exposing wire-safe DTOs (`fragment`, `value`) and HTTP helpers (`http`) for WASM guest cartridges.

---

## Submodule Reference Index

Detailed **Part 2** inventories (imports, every constant/type/struct/enum/trait/macro/function/method, workspace call sites, and line-by-line rationale) are organized by architectural subsystem:

| Reference File                                                                 | Covered Source Files                                                                                                                                                                                 |
| ------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`ref/cordis-ssr/core.md`](./cordis-ssr/core.md)                               | `Cargo.toml`, `README.md`, `src/lib.rs`, `src/error.rs`, `src/html.rs`, `src/value.rs`, `src/fragment.rs`, `src/action.rs`, `src/server_island.rs`                                                   |
| [`ref/cordis-ssr/escape-and-sanitize.md`](./cordis-ssr/escape-and-sanitize.md) | `src/escape.rs`, `src/sanitize.rs`, `src/http.rs`                                                                                                                                                    |
| [`ref/cordis-ssr/head-and-response.md`](./cordis-ssr/head-and-response.md)     | `src/head.rs`, `src/response.rs`                                                                                                                                                                     |
| [`ref/cordis-ssr/scan.md`](./cordis-ssr/scan.md)                               | `src/scan/mod.rs`, `src/scan/entities.rs`, `src/scan/ns.rs`, `src/scan/html5/{mod,attr,clean}.rs`                                                                                                    |
| [`ref/cordis-ssr/stream.md`](./cordis-ssr/stream.md)                           | `src/stream/mod.rs`, `src/stream/engine.rs`, `src/stream/blocking.rs`, `src/stream/in_order.rs`, `src/stream/splice.rs`, `src/{defer,island,swap}_runtime.js`                                        |
| [`ref/cordis-ssr/stream-walk-and-ppr.md`](./cordis-ssr/stream-walk-and-ppr.md) | `src/stream/walk/{mod,emit,modes}.rs`, `src/stream/ppr/{mod,state}.rs`                                                                                                                               |
| [`ref/cordis-ssr/tests.md`](./cordis-ssr/tests.md)                             | `tests/perf_bench.rs`, `tests/ssr_tests/{main,escape_and_sanitize,html5_mxss_corpus,render_and_streaming,render_equivalence,server_actions,server_islands,suspense_list}.rs`                         |

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Complete Directory & File Tree

```text
crates/cordis-ssr/                            (42 files)
├── Cargo.toml                                Crate manifest, no_std/runtime/json features (default=["runtime"]), dependencies
├── README.md                                 High-level crate overview
├── src/                                      (31 files)
│   ├── lib.rs                                Crate root: #![no_std], #![forbid(unsafe_code)], module tree & re-exports, __internal
│   ├── action.rs                             [runtime] Server Actions: ActionRegistry, ActionPayload, ActionOutcome, ActionResponse, ActionError, FormData, action_form, DEFAULT_MAX_ACTION_BODY_BYTES (256 KiB)
│   ├── error.rs                              [runtime] SsrError, DeferredError, Display/Error/From impls, format_size_limit_error
│   ├── escape.rs                             [runtime] Unified EscapeSpec SWAR/16-byte SIMD HTML text/attr, JS string, script-JSON, and URL-path escaping
│   ├── fragment.rs                           [no_std + runtime ext] Wire DTOs (HeadElement, HtmlNode, FragmentBody/Request/Response) + postcard decode & IntoHtml
│   ├── head.rs                               [runtime] HeadCollector, RootAttrCollector, LinkHeaderSet, PageInfo, RenderHead, head/style/script preinit dedup & precedence
│   ├── html.rs                               [runtime] Html AST enum (incl. SuspenseList(RevealOrder, Option<SuspenseListTail>, Vec<Html>), ServerIsland), Element builder, ClientDirective, VerifiedHtmlChunk
│   ├── http.rs                               [no_std] RFC 8288 Link header formatter (LinkHeaderOptions), HTTP token/field-value validators, HTML-limited bot/crawler UA detector
│   ├── response.rs                           [runtime] ResponseMeta, SsrHeaderSink, RenderOptions (with import_map, BootstrapScript SRI/crossorigin), NoncePolicy, ErrorMode, ErrorRedaction, StreamingMode, AbortController/AbortSignal
│   ├── sanitize.rs                           [runtime] HTML tag/attr classification, URL/srcset/CSS/fragment-ID sanitizers, little-endian SWAR CSS scanner
│   ├── server_island.rs                      [runtime] Encrypted Server Islands: ServerIslandRegistry, ServerIslandResponse, ServerIslandSlots, XChaCha20Poly1305 prop encryption/decryption with expiry & key rotation
│   ├── value.rs                              [no_std + json ext] TemplateValue dynamic data model with iterative Drop & depth-bounded JSON bridge
│   ├── defer_runtime.js                      [runtime embedded] Client $cordisD / $cordisDE / $cordisData deferred-data promise runtime (self-removing)
│   ├── island_runtime.js                     [runtime embedded] Client <cordis-island> custom element & $cordisIslands Proxy hydration runtime (interaction hydration, disconnect/reconnect reset, unmount hooks)
│   ├── swap_runtime.js                       [runtime embedded] Client $cordisRC OOO suspense swap, head dedup/precedence, root attr merge & ARIA live region
│   ├── scan/                                 (6 files) [runtime]
│   │   ├── mod.rs                            memchr wrappers, ForeignNsTracker, DocMarkers (incl. import_map_pos), HTML5 tag/attr/close-tag/markup-decl scanners, raw tag close
│   │   ├── entities.rs                       Named & numeric HTML5 entity decoding (strict & lenient)
│   │   ├── ns.rs                             HTML/SVG/MathML namespace stack (NsStack/CopyStack spilling past inline capacity, foreign_base predicates), integration points, foreign breakouts
│   │   └── html5/                            (3 files) [runtime]
│   │       ├── mod.rs                        Unified Html5Scanner state machine (text, rawtext, rcdata, plaintext, script-escaped, foreign, template, attrs) + TemplateScanner
│   │       ├── attr.rs                       Html5Scanner attribute-value & tag-end scanning helpers
│   │       └── clean.rs                      CleanHtmlValidator / CleanHtmlScanState / TemplateChunkFlags (sealed verified HTML trust boundary)
│   └── stream/                               (10 files) [runtime]
│       ├── mod.rs                            Public render/stream/prepare APIs, SsrHeaderSink dispatch, StreamCore, InFlightQueue, combined island+defer script helpers, byte-stream adapters
│       ├── blocking.rs                       Frontier-based parallel blocking() wave resolver (OOO & in-order pre-pass)
│       ├── engine.rs                         StreamEngine state machine: O(1) SuspenseListState (frontier + ready_count), abort_strict settling held SuspenseList slots, OOO & in-order polling
│       ├── in_order.rs                       InOrderState FIFO segment buffer, deferred head flush & in-order head drain, head/root-attr splicing, pre-flush fast slots
│       ├── splice.rs                         Head close, <html>/<body> start-tag, and single-pass import_map splicing with zero-alloc StrictJsonVal JSON validator & CSP nonce injection
│       ├── ppr/                              (2 files) [runtime]
│       │   ├── mod.rs                        PPR prerender_to_postponed, resume_postponed_stream, prepare_resumed_stream, single-pass nonce & import_map splicing
│       │   └── state.rs                      PostponedState (with import_map_pos), PostponedSlot, BLAKE3 keyed-MAC signed envelope, structural & HTML5 nonce validation
│       └── walk/                             (3 files) [runtime]
│           ├── mod.rs                        Iterative Html AST walker (rec_walk, incl. iterative SuspenseList walk), depth/budget enforcement, head/island/server-island/suspense/blocking/defer handling
│           ├── emit.rs                       Element open/close/attr emission, write_budgeted_attr, style dedup/precedence, nonce injection, island preload hoisting
│           └── modes.rs                      WalkMode trait + BufferedWalk, OooWalk, InOrderWalk, BlockingWalk, PprWalk implementations
└── tests/                                    (9 files)
    ├── perf_bench.rs                         Micro/macro performance benchmarks (ignored by default)
    └── ssr_tests/                            (8 files)
        ├── main.rs                           Shared Node.js VM harness, mock DOM helpers, core AST/fragment/value tests
        ├── escape_and_sanitize.rs            Escaping, URL/CSS/srcset/attr sanitization, entities, and scanners
        ├── html5_mxss_corpus.rs              HTML5 / mXSS / foreign-namespace security corpus tests
        ├── render_and_streaming.rs           Streaming, head hoisting, import maps, preinit scripts, error digests, CSP nonces, islands, defer, PPR, bot mode, abort, Node VM JS runtimes
        ├── render_equivalence.rs             Differential equivalence tests across buffered, OOO, in-order, and PPR render modes
        ├── server_actions.rs                 ActionRegistry dispatch, FormData/JSON/URL-encoded payloads, body limits, error handling
        ├── server_islands.rs                 Encrypted Server Islands, expiry/key rotation, byte-budget enforcement before encryption
        └── suspense_list.rs                  SuspenseList reveal order (Forwards/Backwards/Together), tail modes, resilience, and abort_strict held-slot settling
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
| **`cordis-integrity`**    | **Upstream dependency** (always enabled, `no_std`; `std` under `runtime`)               | Used in `head.rs` (`blake3_hash` for `<style>` content-hash dedup keys), `stream/ppr/state.rs` (`blake3_keyed_hash`, `ct_eq` for signed PPR envelopes), and `server_island.rs` (`SymmetricKey`, `SymmetricKeyRing` for encrypted Server Islands). (`http.rs` implements `is_valid_http_token` / `is_valid_http_field_value` directly with no `cordis-http` dependency.) |
| **`cordis-template`**     | **Primary downstream consumer** (`Cargo.toml:18`)                                       | Heaviest consumer in the workspace. Uses: (1) `TemplateValue`, `DEFAULT_MAX_JSON_DEPTH` (re-exported in `lib.rs`, used across `expr.rs`, `ir/*`, `eval/*`); (2) HTML5 scanners (`ForeignNsTracker`, `scan_tag_open_with`, `scan_html_attr_with`, `scan_close_tag*`, `scan_markup_decl_in`, `find_raw_tag_close`, `find_byte*`, `find_closing_brace`, `scan_unquoted_bytes`, `html_tag_name_len`, `is_void_tag`, `is_raw_text_tag`, `decode_entities*`) in `compiler/{mod,attrs,tags}.rs`; (3) `classify_attr`, `AttrKind`, `visit_sanitized_{url,srcset,style}_attr`, `is_blocked_fragment_id`, `write_escaped_{text,attr}` in `ir/*` & `eval/html.rs`; (4) `CleanHtmlValidator`, `CleanHtmlScanState`, `TemplateChunkFlags`, `VerifiedHtmlChunk`, `scan_clean_html_chunk`, `typed_chunk` for zero-copy verified template chunks; (5) `Html`, `RenderOptions`, `RenderHead`, `PageInfo`, `AbortController`/`AbortSignal`, `ErrorMode`, `NoncePolicy`, `SsrError`, `FALLBACK`, `prepare_stream_with_options`, `render_stream_with_options`, `render_to_string_with_options`, `try_suspense_with_fallback` in `render.rs`, `server.rs`, `service.rs`. |
| **`cordis-server`**       | **Downstream consumer** (optional `ssr` feature, `Cargo.toml:17,28`)                    | `src/response/mod.rs`, `src/response/into.rs`, `src/server/actions.rs`, `src/server/mod.rs`: integrates `PreparedStream` (`IntoResponse`), `Html`, `RenderOptions`, `ActionRegistry` (`server_action_handler`), `ServerIslandRegistry` (`server_island_handler`), `prepare_stream_with_options`, `into_box_byte_stream`, `is_valid_csp_nonce`, applying `ResponseMeta` headers, status, cookies, Early Hints, and CSP/Link headers onto `HttpResponse`. |
| **`cordis-package-wasm`** | **Downstream consumer** (optional `ssr` & `bridge-ssr` features, `Cargo.toml:13,21,45`) | `src/wire/services/mod.rs:17` re-exports `no_std` wire DTOs (`DEFAULT_MAX_JSON_DEPTH`, `FragmentBody`, `FragmentRequest`, `FragmentResponse`, `HeadElement`, `HtmlNode`, `TemplateValue`) for WASM guest cartridges (`tests/e2e_guest`). `src/bridges/ssr/mod.rs:12,417-456` uses `Html`, `IntoHtml`, `RenderOptions`, `escape_text`, `render_to_string_with_options`, `HeadElement`, `render_head_elements`, `is_safe_head_element` on the host bridge.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| **`cordis-cli`**          | **Downstream consumer** (optional `ssr` feature, `Cargo.toml:12,39,62`)                 | `src/runtime/mod.rs:378-384`: wires `wasm_bridges::SsrBridge` into a `cordis_ssr::RenderHead` service registered as `"std:ssr"`, converting guest `SsrHeadElement`s via `IntoHtml::into_html`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |

---

## Part 3 — Exaggerated / Redundant / Dead Code Findings

All 10 prior audit findings have been **resolved** on `origin/main` (PRs `#2540`, `#2547`, `#2553`, `#2563`, `#2602`, `#2614`, `#2630`, `#2637`, `#2641`):

- Dead `AttrScanError::UnquotedQuote` removed (`scan/mod.rs`).
- `TEXT_ESC_LUT`, `ATTR_ESC_LUT`, and `swar_html_mask` unified onto `EscapeSpec` (`escape.rs`).
- CSS sanitization blocklist predicates shared across fast/slow paths (`sanitize.rs`).
- `classify_attr` calls `is_event_handler_attr` and `is_reserved_cordis_attr` (`sanitize.rs:491`).
- `defer_runtime.js` self-removes cleanly; `SCRIPT_SELF_REMOVE` is used only for inline/island snippets; `swap_runtime.js` formatted cleanly (`276` lines).
- Single-element tuple `opts_cbs: (&RenderOptions,)` removed (`stream/mod.rs`).
- `count_static_nonce_offsets<const CHECK_BOUNDARY: bool>` unified (`stream/ppr/state.rs:112`).
- `split_prelude_with_spans` collapsed into a single loop (`stream/ppr/mod.rs:317-350`).
- `StreamCore::synthesize_links_into` unified and shared with `StreamEngine::init_ooo_core` (`stream/mod.rs:235`, `stream/engine.rs:357`).
- `write_budgeted_attr` helper extracted for style dedup/precedence attributes (`stream/walk/mod.rs:333, 342`).
- `SsrHeaderSink` trait added (`response.rs`, `stream/mod.rs:377`), eliminating downstream `RefCell` closure workarounds.
- `scan/html5/template.rs` merged into `scan/html5/mod.rs`.

### Key Wave 15–22 Enhancements Verified at `HEAD`

- **O(1) `SuspenseList` & `abort_strict` Held-Slot Settling (`src/stream/engine.rs`, `src/stream/walk/mod.rs`)**: `SuspenseList` walks iteratively and tracks reveal progress via `SuspenseListState` (`frontier` + `ready_count` for O(1) reveal advancement across `Forwards`/`Backwards`/`Together` orders). During `ErrorMode::Strict` failures, `abort_strict` settles any held `SuspenseList` slots so the stream terminates cleanly without orphaned placeholders.
- **Server Actions (`src/action.rs`)**: Provides `ActionRegistry`, `ActionPayload` (`FormData`, URL-encoded, JSON, raw), `ActionOutcome`, `ActionResponse`, `ActionError`, `action_form`, `SERVER_ACTION_ID_HEADER`, and `DEFAULT_MAX_ACTION_BODY_BYTES` (256 KiB).
- **Encrypted Server Islands (`src/server_island.rs`)**: Provides `ServerIslandRegistry`, `ServerIslandResponse`, `ServerIslandSlots`, and XChaCha20-Poly1305 prop encryption/decryption (`encrypt_server_island_props_with_expiry`, `decrypt_server_island_payload_at`) with expiry checks, key rotation (`SymmetricKeyRing`), and output byte-budget enforcement prior to encryption.
- **Zero-Alloc Import Map Validation (`src/stream/splice.rs`, `src/response.rs`, `src/stream/ppr/`)**: `StrictJsonVal` (`serde::de::Visitor`) validates `RenderOptions::import_map` JSON without allocating an intermediate `serde_json::Value` AST, and splices `<script type="importmap">` in a single pass alongside head/nonce splicing (including PPR preludes via `import_map_pos`).

**Open findings:** None.
