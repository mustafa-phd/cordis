# `cordis-ssr` — Integration Tests & Performance Benchmarks Reference

This document provides **Part 2** (structure, harness architecture, coverage inventory, and rationale) for the 4 test/benchmark files in `crates/cordis-ssr/tests/` (14,360 lines total):

- `crates/cordis-ssr/tests/perf_bench.rs`
- `crates/cordis-ssr/tests/ssr_tests/main.rs`
- `crates/cordis-ssr/tests/ssr_tests/escape_and_sanitize.rs`
- `crates/cordis-ssr/tests/ssr_tests/render_and_streaming.rs`

---

## 1. `crates/cordis-ssr/tests/perf_bench.rs` (946 lines)

### Imports & Configuration

- Registered as `[[test]] name = "perf_bench"` in `Cargo.toml:36-38`.
- All benchmark functions are marked `#[ignore]` so `cargo test -p cordis-ssr` stays fast; run explicitly via `cargo test -p cordis-ssr --test perf_bench --release -- --ignored --nocapture`.

### Benchmark Coverage

- **Escaping microbenchmarks:** `escape_text`, `escape_attr`, `escape_js_string`, `escape_script_json` on clean vs dirty payloads (small 32B, medium 4KB, large 64KB) measuring SWAR/16-byte SIMD throughput (MB/s).
- **Sanitization microbenchmarks:** `is_safe_css` (clean SWAR fast path vs escape-heavy slow path), `sanitize_url_attr`, `sanitize_srcset_attr`, `classify_attr`.
- **HTML5 scanning & splicing:** `find_head_close`, `Html5Scanner`, `CleanHtmlValidator`, `splice_head_and_root_attrs`.
- **End-to-end rendering & streaming:** `render_to_string`, OOO streaming, in-order streaming, 100+ concurrent Suspense boundaries (`InFlightQueue` small vs spilled), and PPR `prerender_to_postponed` + `from_signed_bytes` + `resume_postponed_stream`.

---

## 2. `crates/cordis-ssr/tests/ssr_tests/main.rs` (658 lines)

### Submodules & Shared Test Harness

- Declares `mod escape_and_sanitize;` and `mod render_and_streaming;`.
- **Node.js VM Harness (`run_node_vm` / `createIslandEnv` / mock `Document`):** Spawns `node` with a sandboxed `vm` context (when `node` is installed on the host, skipped on `wasm32`) to execute the actual embedded `SWAP_RUNTIME_BODY`, `ISLAND_RUNTIME_BODY`, and `DEFER_RUNTIME_BODY` JavaScript against simulated DOM trees, `TreeWalker`, `MutationObserver`/`IntersectionObserver`, `matchMedia`, `requestIdleCallback`, and DOM-clobbering attacks (`<form id="head">`, `<img name="currentScript">`).
- **Core unit tests (3 tests):** Verifies `Html` AST builders, `FragmentRequest`/`FragmentResponse` postcard round-trips, `TemplateValue` JSON/truthiness conversions, and `is_safe_head_element` filtering.

---

## 3. `crates/cordis-ssr/tests/ssr_tests/escape_and_sanitize.rs` (2,378 lines, 44 tests)

### Coverage Breakdown

- **HTML text & attribute escaping:** All 5 HTML entities (`&`, `<`, `>`, `"`, `'`), SWAR 8-byte alignment boundaries (lengths 0..64), multi-byte UTF-8 preservation, `Cow::Borrowed` zero-alloc guarantee.
- **JS string & script-JSON escaping:** Quotes, backslashes, ASCII control chars `0x00..0x1F`, U+2028/U+2029 line terminators, `</script>` and `<!--` script-data-escaped breakouts.
- **URL & `srcset` sanitization:** Scheme allowlist (`http`, `https`, `mailto`, `tel`), relative URLs, whitespace/control-char obfuscation (`\tjava\nscript:`), `data:`/`vbscript:`/`blob:`/`file:` rejection, comma-in-URL `srcset` parsing, width/pixel-density descriptors.
- **CSS sanitization:** `url()`, `image()`, `image-set()`, `-webkit-image-set()`, `cross-fade()`, `expression()`, `src()`, `@import`, `@charset`, `-moz-binding`, `javascript:`/`data:`/`vbscript:`/`behavior:`, CSS hex escapes (`\75 rl(`), CSS comments (`u/**/rl(`), `<` (`</style>` breakout) rejection, SWAR fast-path vs slow-path equivalence.
- **Attribute & tag validation:** `classify_attr`, `is_valid_tag_name`, `is_valid_attr_name`, `is_reserved_cordis_attr`, `is_blocked_fragment_id`, `is_safe_module_url`.
- **HTML5 entities & scanners:** `decode_entities` / `decode_entities_strict` (including Windows-1252 C1 table & surrogates), `scan_markup_decl_in` (foreign vs HTML CDATA), `find_raw_tag_close`, `scan_tag_open_with`, `scan_html_attr_with`, `scan_close_tag*`.

---

## 4. `crates/cordis-ssr/tests/ssr_tests/render_and_streaming.rs` (10,378 lines, 149 tests)

### Major Test Groups

1. **Out-of-Order & In-Order Streaming Equivalence:** Prefix/reverse completion order, nested & sibling Suspense, 1,024 concurrent boundaries (`InFlightQueue` small -> large spillover), FIFO wakeups, `StreamingMode::Auto` bot User-Agent downgrade.
2. **Error Boundaries, Timeouts & Cancellation:** `ErrorMode::Fallback` vs `Strict`, custom `error_fallback`, `render_timeout` / `boundary_timeout` / `shell_timeout` under `#[tokio::test(start_paused = true)]`, absolute-deadline `TimeoutFuture`, `AbortController`/`AbortSignal` mid-render cancellation, waker migration & deregistration, `on_error` / `on_shell_ready` / `on_shell_error` / `on_all_ready` lifecycle hooks.
3. **Head Hoisting, Style Dedup & Root Attributes:** `<title>`/`<meta>`/`<link>`/`<style>` deduplication (OpenGraph, charset, http-equiv, preload, BLAKE3 `<style>` hash & explicit `data-cordis-sk`), style precedence buckets (`data-cordis-p` server + `swap_runtime.js`), shell-wins vs deferred-wave protection, `<html>`/`<body>` attribute hoisting & linear multi-attr splicing, `SmallMap` > 16 spillover, RFC 8288 `Link` header synthesis & dedup.
4. **CSP3 Nonces & HTML5 Context Security:** `NoncePolicy::Strict` vs `Disabled`, `is_valid_csp_nonce` CSP3 grammar, `try_generate_csp_nonce` CSPRNG uniqueness & custom `nonce_generator`, auto-nonce injection on `<script>`/`<style>`, suppression inside RAWTEXT/RCDATA/comment/foreign-SVG/MathML/`<noscript>`/`<template>`/sticky `<plaintext>`, `</head>` spoofing defense, OOO `<template>` breakout detection, `CleanHtmlValidator` seal contract.
5. **Blocking Waves & `prepare_stream`:** Parallel frontier resolution, `max_blocking_depth` (128) enforcement without polling wave 129, shared `render_timeout` deadline across blocking + suspense, blocking inside suspense loading/error fallbacks.
6. **Islands, Deferred Data & Node.js VM Runtime Verification:** `<cordis-island>` (`load`, `idle` + timeout, `visible` + rootMargin, `media`, `only`), eager `modulepreload` hoisting & inert-context suppression, `defer_data` JSON XSS quoting & malformed JSON rejection, full Node.js VM execution of `swap_runtime.js`, `island_runtime.js`, and `defer_runtime.js` under DOM clobbering.
7. **Partial Prerendering (PPR):** `prerender_to_postponed` -> `to_bytes`/`from_bytes` & `to_signed_bytes`/`from_signed_bytes` (BLAKE3 MAC + key rotation) -> `resume_postponed_stream` / `prepare_resumed_stream`, OOO & bot in-order resumption, splice-boundary offset preservation, forged nonce-offset rejection (foreign CDATA, comments, nested scripts), duplicate slot key rejection, script-free in-order resume without nonce.
8. **DoS & Resource Limits:** `max_output_bytes` (including pre-encode island props & in-order `ready_map` buffering), `max_walk_depth` (64 direct -> iterative unwinding), `max_suspense_boundaries`, `ResponseMeta` header count/size caps, `TemplateValue` iterative `Drop`.
