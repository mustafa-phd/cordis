# cordis-template

Astro-style declarative template plugin crate (`std:template`) for Cordis with single-pass compilation, bounded expression evaluation, O(1) caching, and HMR invalidation.

## Highlights

- `#![forbid(unsafe_code)]`, compiles on native targets and `wasm32-unknown-unknown`.
- `TemplateCompiler`, `compile_expression`, `CompiledTemplate`, `ComponentLibrary`, `HostRegistry`, `VmLimits`, and `VmBudget`.
- `TemplateService` (`TEMPLATE_SERVICE_NAME = "std:template"`), `TemplateConfig`, `config_schema`, `TemplateRequest`, `TemplateResponse`, `TemplateInterceptMeta`, `TemplateCache` (`TemplateId`, `CacheStatus`, `CacheUpdateOutcome`), `template_component`, and `template_component_with_config`.
- Sync, async, and streaming rendering (`render_to_string`, `render_to_string_async`, `render_stream`, `render_via_ssr_document_stream_async`, `RenderContext`, `TemplateStream`), async slot resolution (`TemplateSlotResolver`, `TemplateSlotResolverService`, `SERVICE_TEMPLATE_SLOT_RESOLVER`), `TemplateWatcher` (`TemplateWatchOptions`, `TemplateWatchInvalidation`, `TemplateWatchEviction`) on native targets, and `mount_template_route` / `mount_template_stream_route` behind the `server` feature.

## Verification

```bash
cargo test --locked -p cordis-template --all-features --all-targets
```
