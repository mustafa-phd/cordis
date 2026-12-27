# cordis-ssr

Escaped-by-default streaming server-side HTML renderer with out-of-order Suspense and binary `postcard` fragment envelopes for Cordis.

## Highlights

- `#![no_std]` + `alloc` core (`#![forbid(unsafe_code)]`) exporting `FragmentRequest`, `FragmentResponse`, `FragmentBody`, `HeadElement`, `HtmlNode`, and `TemplateValue` even when `default-features = false`.
- Full streaming renderer enabled by the `runtime` feature (default): `Html`, `IntoHtml`, `ClientDirective`, `RenderHead`, `PageInfo`, `RenderOptions`, `ResponseMeta`, `StreamingMode`, `ErrorMode`, `NoncePolicy`, `PreparedStream`, and `SsrError`.
- Unconditional `serde_json` interoperability for `TemplateValue` (including `TemplateValue::to_json_string` under `#![no_std]` + `alloc`).

## Verification

```bash
cargo test --locked -p cordis-ssr --all-targets
```
