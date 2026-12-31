# `cordis-ssr` — HTML5 Scanner, Entities, Namespaces & Clean-HTML Reference

This document provides **Part 2** (dependencies, complete symbol inventory, workspace usage sites, and line-by-line rationale) for the entire `crates/cordis-ssr/src/scan/` subsystem (7 files, 2,377 lines, all `#[cfg(feature = "runtime")]`):

- `crates/cordis-ssr/src/scan/mod.rs`
- `crates/cordis-ssr/src/scan/entities.rs`
- `crates/cordis-ssr/src/scan/ns.rs`
- `crates/cordis-ssr/src/scan/html5/mod.rs`
- `crates/cordis-ssr/src/scan/html5/attr.rs`
- `crates/cordis-ssr/src/scan/html5/clean.rs`
- `crates/cordis-ssr/src/scan/html5/template.rs`

---

## 1. `crates/cordis-ssr/src/scan/mod.rs` (628 lines)

### Imports

- Submodules: `mod entities; mod html5; mod ns;` (lines 1-3).
- Public re-exports from submodules: `entities::{decode_entities, decode_entities_strict}`, `html5::{CleanHtmlScanState, CleanHtmlValidator, Html5Scanner, TemplateChunkFlags, TemplateScanner, find_head_close, scan_clean_html_chunk, scan_html5_chunk}`, `ns::{ForeignNs, NsScope}`.
- Internal `ns::{FixedNsScope, FixedStack}`.
- External: `memchr::{memchr, memchr2, memchr3}` (SIMD-accelerated byte search).

### Symbols & Workspace Usage

| Symbol                                                                                                               | Kind                                   | Lines   | Used In                                                                                                                                                                                                                                                                                                                                                                 |
| -------------------------------------------------------------------------------------------------------------------- | -------------------------------------- | ------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `find_byte` / `find_byte2` / `find_byte3`                                                                            | `pub fn`                               | 14-24   | Thin wrappers over `memchr::{memchr, memchr2, memchr3}` returning `Option<usize>`. Used across `scan/html5/*`, `stream/splice.rs`, `cordis-template/src/{error,expr,compiler/mod,compiler/attrs}.rs`.                                                                                                                                                                   |
| `find_closing_brace`                                                                                                 | `pub fn(&[u8]) -> Option<usize>`       | 26-80   | Balances `{ ... }` while skipping single/double/template-literal JS strings and `//` / `/* */` comments. Used by `cordis-template/src/compiler/{mod,attrs,tags}.rs` for `{expr}` interpolation.                                                                                                                                                                         |
| `scan_unquoted_bytes`                                                                                                | `pub fn(&[u8]) -> usize`               | 82-112  | Scans unquoted attribute/expression tokens stopping on whitespace, `>`, `/`, `{`, etc. Used by `cordis-template/src/{expr,compiler/mod}.rs`.                                                                                                                                                                                                                            |
| `ForeignNsTracker`                                                                                                   | `pub struct`                           | 115-155 | Zero-allocation wrapper around `FixedNsScope` (64-deep fixed stacks) exposing `enter_open`, `enter_close`, `is_foreign`, `save_template`, `restore_template`. Used by `cordis-template/src/compiler/mod.rs:83,115` to track SVG/MathML foreign content during template compilation.                                                                                     |
| `html_tag_name_len`                                                                                                  | `pub fn(&[u8]) -> usize`               | 157-170 | Length of ASCII HTML tag name (`[A-Za-z][A-Za-z0-9:-]*`). Used in `scan/html5/*` and `cordis-template/src/compiler/mod.rs`.                                                                                                                                                                                                                                             |
| `scan_markup_decl_in`                                                                                                | `pub fn(&str, bool) -> Option<usize>`  | 172-245 | Scans HTML5 markup declarations starting at `<!`: comments (`<!-- ... -->`, including abrupt `<!-->` / `<!--->`), `<!DOCTYPE ...>`, and `<![CDATA[ ... ]]>` (honoring `in_foreign`: CDATA only closes at `]]>` in foreign content, otherwise bogus comment closing at `>`). Used by `scan/html5/mod.rs`, `stream/splice.rs`, and `cordis-template/src/compiler/mod.rs`. |
| `find_raw_tag_close`                                                                                                 | `pub fn(&[u8], &str) -> Option<usize>` | 247-310 | Finds closing `</tag>` in RAWTEXT/RCDATA/script content (case-insensitive, followed by whitespace, `/`, or `>`), with special HTML5 script-data-escaped (`<!-- ... <script> ... </script> ... -->`) handling for `<script>`. Used by `scan/html5/mod.rs` and `cordis-template/src/compiler/mod.rs`.                                                                     |
| `CloseTagScan` / `scan_close_tag` / `scan_close_tag_status` / `scan_close_tag_exact` / `scan_close_tag_exact_status` | `pub enum` & `pub fn`                  | 312-435 | Parses HTML5 closing tags (`</name ...>`), distinguishing valid close, malformed close, and EOF-without-`>`. Used by `cordis-template/src/compiler/{mod,tags}.rs`.                                                                                                                                                                                                      |
| `TagOpenError` / `scan_tag_open_with`                                                                                | `pub enum` & `pub fn`                  | 437-565 | Scans `<tag ...>` open tags up to `>` or `/>`, delegating attribute scanning and supporting template `{...}` expression skips via callback. Used by `cordis-template/src/compiler/{mod,tags}.rs`.                                                                                                                                                                       |
| `HtmlAttr` / `AttrScanError` / `scan_html_attr_with`                                                                 | `pub struct`, `pub enum`, `pub fn`     | 567-628 | Parses a single HTML5 attribute (`name`, optional `=`, quoted `'...'`/`"..."` or unquoted value). **Note:** `AttrScanError::UnquotedQuote(usize)` (line 579) is never constructed (see Part 3 Finding #1). Used by `cordis-template/src/compiler/{attrs,tags}.rs`.                                                                                                      |

### Line-by-Line Rationale

- **HTML5 CDATA `in_foreign` rule (`scan_markup_decl_in`):** Per WHATWG HTML5 §13.2.5.42, `<![CDATA[...]]>` is only a CDATA section inside foreign (SVG/MathML) content; in HTML namespace it is a bogus comment ending at the first `>`. Getting this wrong allows `</head>` or `</script>` spoofing via `<![CDATA[></head>]]>`.

---

## 2. `crates/cordis-ssr/src/scan/entities.rs` (121 lines)

### Imports

- `std::borrow::Cow`.

### Symbols & Workspace Usage

| Symbol                                                           | Kind                           | Lines  | Used In                                                                                                                                                                                                                                       |
| ---------------------------------------------------------------- | ------------------------------ | ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `decode_entities`                                                | `pub fn(&str) -> Cow<'_, str>` | 10-25  | Lenient HTML5 entity decoder (named + decimal `&#...;` + hex `&#x...;`, replacing NUL/surrogates/out-of-range with U+FFFD or Windows-1252 C1 mappings). Used by `cordis-template/src/compiler/attrs.rs` and `sanitize` tests.                 |
| `decode_entities_strict`                                         | `pub fn(&str) -> Cow<'_, str>` | 27-42  | Strict semicolon-required entity decoder used for attribute value inspection in `cordis-template/src/compiler/attrs.rs`.                                                                                                                      |
| `decode_entity_at` / `lookup_named_entity` / `decode_numeric_cp` | `fn` (private)                 | 44-121 | Zero-alloc entity parser supporting common HTML5 named entities (`amp`, `lt`, `gt`, `quot`, `apos`, `nbsp`, `colon`, `tab`, `newline`, etc.) and numeric code points with HTML5 §13.2.5.80 replacement table (`0x80..=0x9F` -> Windows-1252). |

---

## 3. `crates/cordis-ssr/src/scan/ns.rs` (390 lines)

### Imports

- `std::vec::Vec`.

### Symbols & Workspace Usage

| Symbol                                                                                   | Kind                  | Lines   | Used In                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ---------------------------------------------------------------------------------------- | --------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `NS_HTML` (`0`), `NS_SVG` (`1`), `NS_MATH` (`2`)                                         | `pub(super) const u8` | 5-7     | Compact 1-byte namespace tags.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `ForeignNs`                                                                              | `pub enum`            | 9-14    | `Svg`, `Math`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `is_mathml_text_ip` / `is_html_ip` / `is_foreign_breakout_tag` / `is_font_breakout_attr` | `pub(super) fn`       | 16-161  | Exact WHATWG HTML5 §13.2.6.5 foreign-content rules: MathML text integration points (`mi`, `mo`, `mn`, `ms`, `mtext`), HTML integration points (`svg:foreignObject`, `svg:desc`, `svg:title`, `math:annotation-xml` with `encoding="text/html"` or `"application/xhtml+xml"`), and HTML breakout tags (`b`, `big`, `blockquote`, `body`, `br`, `center`, `code`, `dd`, `div`, `dl`, `dt`, `em`, `embed`, `h1`..`h6`, `head`, `hr`, `i`, `img`, `li`, `listing`, `menu`, `meta`, `nobr`, `ol`, `p`, `pre`, `ruby`, `s`, `small`, `span`, `strong`, `strike`, `sub`, `sup`, `table`, `tt`, `u`, `ul`, `var`, plus `<font>` with `color`/`face`/`size`). |
| `Stack<T>`                                                                               | `pub(super) trait`    | 163-188 | Generic stack abstraction (`push`, `pop`, `last`, `last_mut`, `len`, `is_empty`, `clear`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `FixedStack<T>`                                                                          | `pub(super) struct`   | 190-218 | Stack-allocated `[T; 64]` with saturating overflow counter, used by `FixedNsScope` / `ForeignNsTracker` for zero-heap-alloc template compilation.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `NsScope<S, R>`                                                                          | `pub(super) struct`   | 220-390 | Tracks nested foreign namespace frames (`(ns, depth)`) and `<template>` save/restore stack (`(saved_ns, saved_ip, saved_depth)`). Instantiated as `FixedNsScope` (in `ForeignNsTracker`) and `VecNsScope` (in `Html5Scanner`).                                                                                                                                                                                                                                                                                                                                                                                                                       |

### Line-by-Line Rationale

- **HTML integration point & `<template>` save/restore:** Inside `<svg><foreignObject><div>...</div></foreignObject></svg>`, `<div>` is in the HTML namespace even though `<svg>` is on the stack; `<script>` inside `<svg>` is a foreign script (no HTML5 `<!--` escaping), whereas `<script>` inside `<svg><foreignObject>` is an HTML script. `NsScope` models this accurately so CSP nonces and `</head>` scanning never desynchronize from browsers.

---

## 4. `crates/cordis-ssr/src/scan/html5/mod.rs` (736 lines)

### Imports

- `super::{entities, find_byte, find_byte2, find_byte3, html_tag_name_len, ns::{NS_HTML, NS_MATH, NS_SVG, NsScope, is_font_breakout_attr, is_foreign_breakout_tag, is_html_ip, is_mathml_text_ip}, scan_markup_decl_in}`.
- Submodules: `mod attr; pub(crate) mod clean; pub(crate) mod template;`.

### Symbols & Workspace Usage

| Symbol                                                                                                                               | Kind                            | Lines   | Used In                                                                                                                                                                                                                                                                                                                           |
| ------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ScanMode`                                                                                                                           | `pub(crate) enum`               | 18-36   | Tokenizer states: `Data`, `TagOpen`, `EndTagOpen`, `TagName`, `BeforeAttrName`, `AttrName`, `AfterAttrName`, `BeforeAttrVal`, `AttrValDouble`, `AttrValSingle`, `AttrValUnquoted`, `RawText`, `RcData`, `ScriptData`, `ScriptDataEscaped`, `ScriptDataDoubleEscaped`, `Plaintext` (sticky EOF), `Comment`, `MarkupDecl`, `Cdata`. |
| `Html5Event`                                                                                                                         | `pub(crate) enum`               | 38-55   | Events emitted to callbacks: `OpenTag`, `CloseTag`, `HeadClose(usize)`, `ScriptOrStyleNoncePos(usize)`, `RawTextEnter`, `RawTextExit`, `TemplateEnter`, `TemplateExit`.                                                                                                                                                           |
| `Html5Scanner`                                                                                                                       | `pub(crate) struct`             | 57-120  | Full streaming (chunk-boundary-safe) HTML5 tokenizer + `NsScope` + `<template>` depth + `<noscript>` depth + `plaintext` sticky flag + partial tag/attr/close-tag buffers across chunk splits.                                                                                                                                    |
| `Html5Scanner::new` / `in_inert_context` / `suppresses_nonce` / `suppresses_slot` / `is_plaintext` / `in_foreign` / `template_depth` | `pub(crate) fn`                 | 122-210 | Context predicates queried by `stream/walk/*`, `stream/splice.rs`, `stream/in_order.rs`, and `stream/ppr/state.rs`.                                                                                                                                                                                                               |
| `Html5Scanner::scan` / `scan_with`                                                                                                   | `pub(crate) fn`                 | 212-690 | Advances tokenizer across arbitrary `&str` chunk splits, using `memchr` (`find_byte`/`find_byte2`/`find_byte3`) to skip bulk text and rawtext at SIMD speed, tracking exact byte offsets for `</head>` and `<script`/`<style` nonce insertion points.                                                                             |
| `find_head_close`                                                                                                                    | `pub fn(&str) -> Option<usize>` | 692-715 | Returns byte offset of the first non-inert, non-foreign, non-script, non-comment `</head>` tag. Used by `stream/splice.rs`, `stream/in_order.rs`, `cordis-template/tests`.                                                                                                                                                        |
| `scan_html5_chunk`                                                                                                                   | `pub(crate) fn`                 | 717-736 | Convenience wrapper driving `Html5Scanner::scan_with`.                                                                                                                                                                                                                                                                            |

### Line-by-Line Rationale

- **Chunk-boundary safety:** Streaming SSR splits HTML arbitrarily between `Html::Raw`, `Html::Text`, and `Html::Element` chunks (e.g., `"<scr"` followed by `"ipt>"` or `"<!--"` split across chunks). `Html5Scanner` retains its exact `ScanMode` and buffered partial match state across chunks so split-chunk attacks cannot smuggle `</script>`, `</template>`, or `</head>`.
- **Sticky `Plaintext` state:** Per HTML5, once `<plaintext>` opens, the rest of the document until EOF is raw text with no closing tag. `Html5Scanner` enters `ScanMode::Plaintext` permanently, causing `stream/walk/*` to suppress all subsequent nonces, slots, and head hoisting.

---

## 5. `crates/cordis-ssr/src/scan/html5/attr.rs` (121 lines)

### Imports

- `super::{Html5Scanner, ScanMode}` and `crate::scan::{find_byte, find_byte2, ns::is_font_breakout_attr}`.

### Symbols & Rationale

- `Html5Scanner::scan_attr_state` (lines 10-121): Handles `BeforeAttrName`, `AttrName`, `AfterAttrName`, `BeforeAttrVal`, `AttrValDouble`, `AttrValSingle`, `AttrValUnquoted`, and self-closing `/>` detection.
- Specifically tracks `encoding` on `<annotation-xml>` (to detect HTML integration points in MathML), `color`/`face`/`size` on `<font>` (for foreign breakout detection), and `nonce` presence on `<script>`/`<style>` (to avoid injecting duplicate `nonce=` attributes).

---

## 6. `crates/cordis-ssr/src/scan/html5/clean.rs` (291 lines)

### Imports

- `super::Html5Scanner` and `crate::scan::find_byte`.

### Symbols & Workspace Usage

| Symbol                  | Kind              | Lines   | Used In                                                                                                                                                                                                                                                                                                                                                                                                               |
| ----------------------- | ----------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `TemplateChunkFlags`    | `pub struct(u16)` | 10-65   | Bitflag summary of a pre-verified HTML chunk: `HAS_HEAD_CLOSE`, `HAS_SCRIPT_OR_STYLE`, `HAS_RAWTEXT_OR_RCDATA`, `HAS_FOREIGN`, `HAS_TEMPLATE`, `HAS_COMMENT_OR_DECL`, `HAS_PLAINTEXT`, `HAS_ROOT_TAG`, `HAS_NOSCRIPT`, `VERIFIED_SEAL` (sealed token proving validation came from `CleanHtmlValidator`). Used by `Html::TypedChunk`, `stream/walk/mod.rs`, and `cordis-template/src/{ir/*,eval/*,render,service}.rs`. |
| `CleanHtmlScanState`    | `pub struct`      | 67-110  | Wraps `Html5Scanner` to incrementally scan static template chunks during `cordis-template` IR compilation (`ir/build.rs`, `ir/validate.rs`).                                                                                                                                                                                                                                                                          |
| `CleanHtmlValidator`    | `pub struct`      | 112-235 | Validates an entire sequence of template chunks, producing sealed `TemplateChunkFlags` per chunk. If a chunk is clean (`flags.is_clean_text_only()`), `stream/walk/mod.rs` bypasses `Html5Scanner` at runtime in O(1).                                                                                                                                                                                                |
| `scan_clean_html_chunk` | `pub fn`          | 237-291 | Scans a single chunk against `CleanHtmlScanState`, updating flags and returning whether the chunk is safe for the zero-scan fast path.                                                                                                                                                                                                                                                                                |

### Line-by-Line Rationale

- **Sealed contract (`VERIFIED_SEAL`):** Prevents callers from forging `TemplateChunkFlags::EMPTY` on unverified HTML to bypass `Html5Scanner` nonce/slot safety checks. Tested by `verified_chunk_and_clean_html_validator_seal_contract`.

---

## 7. `TemplateScanner` (merged into `crates/cordis-ssr/src/scan/html5/mod.rs`)

> `src/scan/html5/template.rs` was merged into `src/scan/html5/mod.rs` (866 lines) on `origin/main`.

### Symbols & Workspace Usage

| Symbol            | Kind                | Used In                                                                                                                                                                                                                                                                                                                                                                                                         |
| ----------------- | ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `TemplateScanner` | `pub(crate) struct` | Thin specialization over `Html5Scanner` used by `stream/walk/` and `stream/engine.rs` for OOO `<template id="cordis-c-N">...</template>` chunks. Tracks `<template>` nesting depth, rawtext/foreign/comment/script states, and detects any breakout attempt (`</template>` at depth 0, unclosed comments/rawtext/script-escaped states at slot end) so OOO swap chunks cannot corrupt the surrounding document. |

### Line-by-Line Rationale

- Out-of-order Suspense wraps resolved HTML inside `<template id="cordis-t-N">...</template>`. If the resolved content contains an unbalanced `</template>` or leaves an unclosed `<!--` or `<script>`, it would break out of the `<template>` wrapper and execute arbitrary markup or swallow the `$cordisRC(N)` swap script. `TemplateScanner` detects these states in real time during walk and fails/falls back safely.
