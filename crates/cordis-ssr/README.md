# cordis-ssr

Escaped-by-default streaming server-side HTML renderer with out-of-order Suspense and binary `postcard` fragment envelopes for Cordis.

## Highlights

- `#![no_std]` + `alloc` core (`#![forbid(unsafe_code)]`) exporting `FragmentRequest`, `FragmentResponse`, `FragmentBody`, `HeadElement`, `HtmlNode`, and `TemplateValue` even when `default-features = false`.
- Full streaming renderer enabled by the `runtime` feature (default): `Html`, `IntoHtml`, `ClientDirective`, `RenderHead`, `PageInfo`, `RenderOptions`, `ResponseMeta`, `StreamingMode`, `ErrorMode`, `NoncePolicy`, `PreparedStream`, and `SsrError`.
- Optional `#![no_std]` + `alloc` RFC 8259 JSON serialization for `TemplateValue` (`TemplateValue::to_json_string`, `defer_json`, `try_defer_json`) and validated `<script type="importmap">` support (`RenderOptions::import_map`, `RenderOptions::with_import_map`) gated behind the opt-in `json` feature (disabled by default, backed by `serde_json` with bounded depth `DEFAULT_MAX_JSON_DEPTH`).

## Verification

```bash
cargo test --locked -p cordis-ssr --all-targets
```
