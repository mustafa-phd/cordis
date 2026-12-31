# `cordis-ssr` — Core Manifest, Entrypoint, Error, AST, Value & Fragment Reference

This document provides **Part 2** (dependencies, complete symbol inventory, workspace usage sites, and line-by-line rationale) for the core foundation files of `crates/cordis-ssr/`:

- `crates/cordis-ssr/Cargo.toml`
- `crates/cordis-ssr/README.md`
- `crates/cordis-ssr/src/lib.rs`
- `crates/cordis-ssr/src/error.rs`
- `crates/cordis-ssr/src/html.rs`
- `crates/cordis-ssr/src/value.rs`
- `crates/cordis-ssr/src/fragment.rs`

---

## 1. `crates/cordis-ssr/Cargo.toml` (38 lines)

### Dependencies & Features

| Section                            | Items                                                                                                                                                                                                                                                                                                                                | Rationale                                                                                                                                                                                                         |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `[package]` (lines 1-7)            | `name = "cordis-ssr"`, `version/edition/license/rust-version.workspace = true`                                                                                                                                                                                                                                                       | Inherits workspace metadata and MSRV.                                                                                                                                                                             |
| `[features]` (lines 9-12)          | `default = ["runtime", "json"]`; `json = ["dep:serde_json"]`; `runtime = ["serde/std", "dep:base64", "dep:bytes", "dep:futures-util", "dep:memchr", "dep:getrandom", "dep:tokio"]`                                                                                                                                                   | Enables `#![no_std]` + `alloc` compilation for WASM guest cartridges (`cordis-package-wasm` imports with `default-features = false`) while keeping full async streaming SSR as the default for server/CLI crates. |
| `[dependencies]` (lines 14-27)     | `cordis-http` (`default-features = false`), `cordis-integrity`, `serde` (`default-features = false`, `alloc`, `derive`), `postcard` (`default-features = false`, `alloc`), `serde_json` (opt), `base64` (opt), `bytes` (opt), `futures-util` (opt), `memchr` (opt), `getrandom` (opt), `tokio` (opt: `macros`, `rt`, `sync`, `time`) | Minimal `no_std` core (`cordis-http`, `cordis-integrity`, `serde`, `postcard`); runtime-only deps cover base64 CSP nonces & island props, byte streaming, SIMD byte search, OS CSPRNG, and Tokio timers/futures.  |
| `[dev-dependencies]` (lines 29-31) | `tokio` (`full`, `test-util`), `serde_json`, `postcard`                                                                                                                                                                                                                                                                              | `test-util` enables `#[tokio::test(start_paused = true)]` deterministic timeout tests.                                                                                                                            |
| `[[test]]` (lines 33-38)           | `ssr_tests` (`tests/ssr_tests/main.rs`), `perf_bench` (`tests/perf_bench.rs`)                                                                                                                                                                                                                                                        | Consolidates all integration tests into a single binary (`ssr_tests`) to minimize compile/link overhead, plus an ignored benchmark harness.                                                                       |

---

## 2. `crates/cordis-ssr/README.md` (15 lines)

Concise crate overview summarizing `#![forbid(unsafe_code)]`, `#![no_std]` + `alloc` support, HTML5/CSS/URL sanitization, streaming Suspense, head hoisting, CSP3 nonces, islands, PPR, and `cargo test -p cordis-ssr`.

---

## 3. `crates/cordis-ssr/src/lib.rs` (44 lines)

### Crate Attributes & Imports

- `#![no_std]` (line 1), `#![forbid(unsafe_code)]` (line 2), `extern crate alloc;` (line 3), `#[cfg(feature = "runtime")] extern crate std;` (line 4).
- Always-compiled modules: `fragment`, `http`, `value`.
- `#[cfg(feature = "runtime")]` modules: `error`, `escape`, `head`, `html`, `response`, `sanitize`, `scan`, `stream`.

### Public Re-exports (lines 18-43)

Re-exports the flat public API so downstream crates (`cordis-template`, `cordis-server`, `cordis-package-wasm`, `cordis-cli`) import directly from `cordis_ssr::*`:

- **Always available:** `fragment::{FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode}`, `http::{format_link_header, is_html_limited_bot, is_valid_http_field_value, is_valid_http_token}`, `value::{DEFAULT_MAX_JSON_DEPTH, TemplateValue}`.
- **`runtime`-gated:** All types/functions from `error`, `escape`, `fragment::{decode_postcard, is_safe_head_element, render_head_elements}`, `head`, `html`, `response`, `sanitize`, `scan`, and `stream`.

### Rationale

Flat re-exports hide internal submodule splits (`scan/html5/*`, `stream/walk/*`, `stream/ppr/*`) while preserving strict `#![no_std]` isolation for WASM guests.

---

## 4. `crates/cordis-ssr/src/error.rs` (118 lines, `#[cfg(feature = "runtime")]`)

### Imports

- `std::fmt`, `std::io`, `std::time::Duration` (line 1).

### Symbols & Workspace Usage

| Symbol                                                                                                                                                | Kind            | Lines  | Used In                                                                                                                                                         |
| ----------------------------------------------------------------------------------------------------------------------------------------------------- | --------------- | ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SsrError`                                                                                                                                            | `pub enum`      | 3-17   | `stream/*`, `response.rs`, `head.rs`, `fragment.rs`, `cordis-server/src/response/mod.rs`, `cordis-template/src/{render,eval/mod,server}.rs`                     |
| `SsrError::Render` / `Timeout` / `BoundaryTimeout` / `Cancelled` / `LimitExceeded` / `Nonce` / `InvalidConfig` / `Serialization` / `Postponed` / `Io` | Variants        | 5-16   | Categorized failure modes distinguishing timeouts, cancellation, DoS limits, CSP nonce failures, config errors, serialization errors, and PPR integrity errors. |
| `SsrError::is_timeout`                                                                                                                                | `pub fn`        | 20-22  | `stream/engine.rs`, `stream/blocking.rs`, tests                                                                                                                 |
| `SsrError::is_cancelled`                                                                                                                              | `pub fn`        | 23-25  | `stream/engine.rs`, `stream/blocking.rs`, `cordis-template/src/eval/mod.rs`                                                                                     |
| `SsrError::is_limit_exceeded`                                                                                                                         | `pub fn`        | 26-28  | `stream/*`, tests                                                                                                                                               |
| `SsrError::is_nonce`                                                                                                                                  | `pub fn`        | 29-31  | `stream/*`, tests                                                                                                                                               |
| `SsrError::message`                                                                                                                                   | `pub fn`        | 32-44  | Internal/external diagnostics                                                                                                                                   |
| `SsrError::clone_for_observer`                                                                                                                        | `pub(crate) fn` | 45-58  | `response.rs::RenderOptions::notify_error` (clones error without `Clone` bound on `io::Error` by stringifying `Io`).                                            |
| `format_size_limit_error`                                                                                                                             | `pub fn`        | 60-66  | `stream/walk/*`, `stream/ppr/*`, `head.rs`, `response.rs`                                                                                                       |
| `Display`, `std::error::Error`, `From<String>`, `From<&str>`, `From<io::Error>`, `From<fmt::Error>`, `From<Box<dyn Error + Send + Sync>>`             | Trait impls     | 68-118 | Ergonomic `?` propagation throughout `cordis-ssr` and `cordis-template`.                                                                                        |

### Line-by-Line Rationale

- **Lines 45-58 (`clone_for_observer`):** `SsrError::Io(io::Error)` prevents deriving `Clone` on `SsrError`, yet `on_error` observers receive `&SsrError` while strict mode still needs to return the error. `clone_for_observer` preserves every typed variant and converts `Io(e)` into `Io(io::Error::new(e.kind(), e.to_string()))`.
- **Lines 60-66 (`format_size_limit_error`):** Formats human-readable byte-limit messages (`"{what} ({actual} bytes) exceeds maximum ({max} bytes)"`) consistently across output, prelude, header, and attribute budgets.

---

## 5. `crates/cordis-ssr/src/html.rs` (316 lines, `#[cfg(feature = "runtime")]`)

### Imports

- `crate::{error::SsrError, scan::TemplateChunkFlags}` (line 1).
- `std::{borrow::Cow, fmt, future::Future, pin::Pin, sync::Arc}` (line 2).

### Symbols & Workspace Usage

| Symbol                           | Kind         | Lines   | Used In                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| -------------------------------- | ------------ | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `BoxHtmlFuture`                  | `pub type`   | 4       | `Pin<Box<dyn Future<Output = Result<Html, SsrError>> + Send>>` — used by `Suspense`, `Blocking`, `HeadFuture`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `BoxDataFuture`                  | `pub type`   | 5       | `Pin<Box<dyn Future<Output = Result<String, SsrError>> + Send>>` — used by `DeferData`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `ClientDirective`                | `pub enum`   | 7-15    | `Load`, `Idle { timeout_ms: Option<u64> }`, `Visible { root_margin: Option<Cow<'static, str>> }`, `Media(Cow<'static, str>)`, `Only`. Used in `Html::Island` and `stream/walk/mod.rs`.                                                                                                                                                                                                                                                                                                                                                                                          |
| `ClientDirective::as_attr_value` | `pub fn`     | 17-25   | `stream/walk/mod.rs` — maps directive to `"load"`, `"idle"`, `"visible"`, `"media"`, `"only"`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `ClientDirective::is_eager`      | `pub fn`     | 26-28   | `stream/walk/emit.rs` — determines whether an island's `module_url` is hoisted as `<link rel="modulepreload">`. Only `Load` is eager.                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `Html`                           | `pub enum`   | 30-79   | Core SSR AST used across `stream/*`, `head.rs`, `fragment.rs`, `cordis-server`, `cordis-template`, `cordis-package-wasm`, `cordis-cli`.                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `Html` variants                  | Variants     | 32-78   | `Empty`, `Text(Cow<'static, str>)`, `Raw(Cow<'static, str>)`, `TypedChunk { html: Cow<'static, str>, flags: TemplateChunkFlags }`, `Element(Box<Element>)`, `Fragment(Vec<Html>)`, `Doctype`, `Head(Vec<Html>)`, `HtmlAttrs(Vec<(Cow<'static, str>, Cow<'static, str>)>)`, `BodyAttrs(Vec<(Cow<'static, str>, Cow<'static, str>)>)`, `Island { name, props_json, client, module_url, fallback, children }`, `Suspense { fallback, error_fallback, future }`, `Blocking { error_fallback, future }`, `DeferData { key, future }`, `Postponed { key, fallback, error_fallback }`. |
| `Element`                        | `pub struct` | 81-87   | `{ tag: Cow<'static, str>, attrs: Vec<(Cow<'static, str>, Cow<'static, str>)>, children: Vec<Html>, self_closing: bool }`.                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `Element` methods                | `pub fn`     | 89-162  | `new`, `attr`, `bool_attr`, `attrs`, `child`, `children`, `text`, `raw`, `class`, `id`, `style`, `href`, `src`, `rel`, `r#type`, `name`, `content`, `defer`, `async_script`, `crossorigin`, `integrity`, `into_html`.                                                                                                                                                                                                                                                                                                                                                           |
| `IntoHtml`                       | `pub trait`  | 164-166 | Implemented for `Html`, `Element`, `String`, `&'static str`, `Cow<'static, str>`, `Vec<Html>`, `Option<T: IntoHtml>`, `HeadElement`, `HtmlNode`, `FragmentBody`, `FragmentResponse`.                                                                                                                                                                                                                                                                                                                                                                                            |
| `Html` constructors & helpers    | `pub fn`     | 184-316 | `h`, `text`, `raw`, `typed_chunk`, `doctype`, `fragment`, `document`, `head`, `html_attrs`, `body_attrs`, `island`, `island_with_module`, `island_client_only`, `suspense`, `suspense_with_fallback`, `try_suspense`, `try_suspense_with_fallback`, `blocking`, `try_blocking`, `try_blocking_with_fallback`, `defer_data`, `try_defer_data`, `postponed`, `postponed_with_fallback`, `FALLBACK` (`"<!--cordis-err-->"`), plus `Drop for Html` (iterative) and `Debug for Html`.                                                                                                |

### Line-by-Line Rationale

- **Boxed `Element` (`Html::Element(Box<Element>)`, line 41):** Keeps `size_of::<Html>()` small so `Vec<Html>` fragments stay cache-friendly.
- **`Html::TypedChunk` (lines 37-40):** Carries pre-verified `TemplateChunkFlags` produced by `cordis-template` via `CleanHtmlValidator`. When flags prove a chunk contains no `<script>`, `<style>`, `</head>`, rawtext/foreign transitions, etc., `stream/walk/` skips scanning it entirely (zero-copy fast path).
- **Iterative `Drop for Html` (lines 275-305):** Prevents stack overflow when dropping deeply nested `Html::Element` / `Html::Fragment` / `Html::Head` / `Html::Island` / `Html::Suspense` trees (e.g., 10,000+ deep trees constructed from untrusted data or recursion).
- **`FALLBACK` constant (`"<!--cordis-err-->"`):** Minimal, valid HTML comment emitted by `ErrorMode::Fallback` when no custom `error_fallback` is provided, preventing broken markup or sensitive error leakage.

---

## 6. `crates/cordis-ssr/src/value.rs` (219 lines, `#![no_std]` + `alloc`, optional `json`)

### Imports

- `alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec}` (line 1).
- `core::fmt` (line 2).
- `serde::{Deserialize, Serialize}` (line 3).

### Symbols & Workspace Usage

| Symbol                    | Kind                   | Lines   | Used In                                                                                                                                                                                                                                        |
| ------------------------- | ---------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DEFAULT_MAX_JSON_DEPTH`  | `pub const usize = 64` | 6       | Re-exported by `cordis-template` and `cordis-package-wasm`; caps JSON-to-`TemplateValue` nesting depth to prevent stack exhaustion.                                                                                                            |
| `TemplateValue`           | `pub enum`             | 8-18    | `Null`, `Bool(bool)`, `Int(i64)`, `Float(f64)`, `String(String)`, `List(Vec<TemplateValue>)`, `Map(BTreeMap<String, TemplateValue>)`. Used throughout `cordis-template` (`expr`, `ir`, `eval`, `service`) and `cordis-package-wasm` wire DTOs. |
| `TemplateValue` accessors | `pub fn`               | 20-72   | `is_null`, `as_bool`, `as_i64`, `as_f64`, `as_str`, `as_list`, `as_map`, `is_truthy`, `type_name`.                                                                                                                                             |
| `Drop for TemplateValue`  | `impl Drop`            | 74-92   | Iterative stack-based drop for `List` and `Map` to prevent stack overflow on deeply nested values (verified by `template_value_iterative_drop_handles_deep_nesting`).                                                                          |
| `From` impls              | `impl From`            | 94-127  | `bool`, `i64`, `i32`, `usize`, `f64`, `String`, `&str`, `Vec<TemplateValue>`, `BTreeMap<String, TemplateValue>`, `Option<T>`.                                                                                                                  |
| `json` feature methods    | `pub fn` / `TryFrom`   | 129-219 | `from_json_value_with_max_depth`, `from_json_str`, `from_json_str_with_max_depth`, `to_json_value`, `to_json_string`, `TryFrom<serde_json::Value>`.                                                                                            |

### Line-by-Line Rationale

- **`BTreeMap` for `Map` (line 17):** Provides deterministic key ordering across `no_std` targets and postcard/JSON serialization without requiring `std::collections::HashMap` or random hash seeds.
- **`is_truthy` (lines 48-57):** Follows JavaScript/template truthiness (`Null` -> false, `Bool(b)` -> `b`, `Int(n)` -> `n != 0`, `Float(f)` -> `f != 0.0 && !f.is_nan()`, `String(s)` -> `!s.is_empty()`, `List(l)` -> `!l.is_empty()`, `Map(m)` -> `!m.is_empty()`).
- **Depth-bounded JSON conversion (lines 130-195):** Rejects JSON inputs deeper than `max_depth` (default 64) before recursing, and handles `serde_json::Number` integer vs float distinction (`as_i64` before `as_f64`, rejecting non-finite floats on serialization).

---

## 7. `crates/cordis-ssr/src/fragment.rs` (237 lines, `#![no_std]` + `runtime` submodule)

### Imports

- `alloc::{string::String, vec::Vec}` (line 1); `serde::{Deserialize, Serialize}` (line 2); `crate::value::TemplateValue` (line 3).
- Inside `#[cfg(feature = "runtime")] mod runtime` (line 103): `crate::{error::SsrError, html::{Element, Html, IntoHtml}, sanitize::{classify_attr, is_safe_css, is_safe_url, sanitize_srcset_attr, AttrKind}}`.

### Symbols & Workspace Usage

| Symbol                                                                           | Kind                        | Lines   | Used In                                                                                                                                                                                                                                                                                                                                                               |
| -------------------------------------------------------------------------------- | --------------------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `HeadElement`                                                                    | `pub enum`                  | 6-30    | `Title(String)`, `Meta { name, property, http_equiv, charset, content }`, `Link { rel, href, r#as, r#type, crossorigin, media, integrity, sizes }`, `Style { css, key, precedence }`, `Script { src, inline, r#type, defer, async_attr, crossorigin, integrity }`, `Base { href, target }`, `Raw(String)`. Re-exported by `cordis-package-wasm::wire::services::ssr`. |
| `HtmlNode`                                                                       | `pub enum`                  | 32-44   | `Text(String)`, `Raw(String)`, `Element { tag, attrs, children }`, `Fragment(Vec<HtmlNode>)`. Serializable AST for WASM guests.                                                                                                                                                                                                                                       |
| `FragmentBody`                                                                   | `pub enum`                  | 46-52   | `Html(String)` (pre-rendered HTML) or `Nodes(Vec<HtmlNode>)`.                                                                                                                                                                                                                                                                                                         |
| `FragmentRequest`                                                                | `pub struct`                | 54-62   | `{ component, props: TemplateValue, path, headers, query }`. Sent from host to WASM SSR cartridge.                                                                                                                                                                                                                                                                    |
| `FragmentResponse`                                                               | `pub struct`                | 64-73   | `{ body: FragmentBody, head: Vec<HeadElement>, status: Option<u16>, headers: Vec<(String, String)> }`. Returned by WASM SSR cartridge.                                                                                                                                                                                                                                |
| `FragmentResponse::html` / `nodes` / `with_head` / `with_status` / `with_header` | `pub fn`                    | 75-101  | Ergonomic guest-side constructors.                                                                                                                                                                                                                                                                                                                                    |
| `decode_postcard`                                                                | `pub fn` (`runtime`)        | 110-112 | Decodes postcard-serialized wire payloads into `T: DeserializeOwned`, mapping errors to `SsrError::Serialization`.                                                                                                                                                                                                                                                    |
| `is_safe_head_element`                                                           | `pub fn` (`runtime`)        | 114-150 | Used by `cordis-package-wasm/src/bridges/ssr/mod.rs:456` to filter untrusted guest head elements: rejects `HeadElement::Raw`, `HeadElement::Script`, `HeadElement::Base`, dangerous `http-equiv` (only allows safe subset or blocks `refresh`/`set-cookie`/`content-security-policy`), unsafe CSS in `Style`, and unsafe URLs in `Link`.                              |
| `IntoHtml` for `HeadElement`, `HtmlNode`, `FragmentBody`, `FragmentResponse`     | `impl IntoHtml` (`runtime`) | 152-227 | Converts wire DTOs into `Html` AST nodes with full attribute/style/key/precedence preservation (`data-cordis-sk`, `data-cordis-p`). Used by `cordis-cli/src/runtime/mod.rs:384` and `cordis-package-wasm`.                                                                                                                                                            |
| `render_head_elements`                                                           | `pub fn` (`runtime`)        | 229-236 | Used by `cordis-package-wasm/src/bridges/ssr/mod.rs:421` to render a slice of `HeadElement`s into a single HTML string.                                                                                                                                                                                                                                               |

### Line-by-Line Rationale

- **Split between `#![no_std]` DTOs and `runtime` conversion (lines 1-101 vs 103-237):** WASM guest plugins only need `serde` + `postcard` to construct `FragmentResponse` and `HeadElement`; they never pull in Tokio, `memchr`, or HTML5 sanitizers. On the host, `cordis-package-wasm` validates untrusted guest head elements with `is_safe_head_element` before converting via `IntoHtml`.
- **`is_safe_head_element` (lines 114-150):** Enforces defense-in-depth at the WASM guest trust boundary: untrusted cartridges cannot inject `<script>`, `<base>` (which hijacks relative URLs), `Raw` HTML, `http-equiv="refresh"`/`content-security-policy`, unsafe `javascript:` link hrefs, or `url()`/`@import` CSS payloads.
