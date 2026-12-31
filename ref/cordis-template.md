# `crates/cordis-template/` Reference Documentation

`cordis-template` is Cordis's declarative, SSR-first, `#![forbid(unsafe_code)]` HTML template engine supporting both native (`tokio` + `cordis-fs` + optional `cordis-server`) and `wasm32-unknown-unknown` targets. It provides a single-pass HTML/template compiler, a compact postcard-serializable and self-validating IR/bytecode VM (`ExecProgram`), a budgeted stack-based evaluator with contextual XSS/DOM-clobbering/CSP-nonce defenses, synchronous/asynchronous/streaming rendering (integrating with `cordis-ssr` Suspense and `RenderHead`), a content-addressed BLAKE3 dependency-aware cache (`TemplateCache` + 64-shard `ResolvedCache`), a `cordis-core` DI service (`TemplateService`), optional `cordis-server` HTTP route mounting, and a native filesystem HMR watcher (`TemplateWatcher`).

---

## Part 1: Directory, File & Branch Hierarchy + Communication

### Complete Directory & File Tree (`crates/cordis-template/`)

```text
crates/cordis-template/                          (32 files, 17,669 lines total)
├── Cargo.toml                           (36L)   Crate manifest; feature `server` -> `cordis-server` (ssr); native vs wasm32 deps
├── README.md                            (16L)   High-level architecture summary and public API overview
├── src/
│   ├── lib.rs                           (22L)   `#![forbid(unsafe_code)]`, module declarations (`error`, `ir`, `cache`, `service`), target/feature cfg gates, public re-exports
│   ├── error.rs                        (127L)   `SourceSpan`, `VmErrorKind` (with redacted labels & digest alignment), `VmLimits`, `TemplateError`
│   ├── ir/
│   │   ├── mod.rs                      (531L)   `CompiledTemplate`, `ExecProgram`, `ExecOp`, `ExprInstr`, `BlockBatch`, `TernaryFieldExec`, `CleanHtmlValidator`, `TemplateChunkFlags`, BLAKE3 hashing, postcard codec
│   │   ├── build.rs                    (506L)   `ExecBuilder` lowering `IrOp` + `ExprNode` into `ExecProgram`, bytecode compilation, straight-line batching, `CleanHtmlValidator` certification
│   │   ├── validate.rs                 (489L)   Post-deserialization wire verifier: bounds, UTF-8 spans, CFG fuel-credit proof, DAG op-visit count, batch cost & `CleanHtmlValidator` re-certification
│   │   └── compiler/
│   │       ├── mod.rs                  (611L)   `TemplateCompiler`, `Scanner` single-pass HTML/template lexer & block parser (`{#if}`, `{#each}`, `{@html}`, `{expr}`, raw-text, foreign SVG/MathML namespaces)
│   │       ├── expr.rs                 (327L)   Frontmatter parser (`import`, `const`), `ScopeTable`, Pratt/precedence `ExprParser` -> `Vec<ExprNode>`
│   │       ├── attrs.rs                (346L)   HTML attribute classification (`AttrKind` -> `SanitizedAttrKind`), static/dynamic URL/CSS/ID/name sanitization, `NoncePlan` CSP nonce injection
│   │       └── tags.rs                 (115L)   Component start-tag (`<Comp ...>`) and `<slot>` attribute/prop parser (`ComponentAttrVal`, `PropArg`)
│   ├── cache/
│   │   ├── path.rs                      (60L)   Pure-lexical path normalization (`normalize_path`, `resolve_import_path`, `normalize_namespace_str`)
│   │   ├── evict.rs                    (288L)   `WaitingDeps` bounded FIFO queue, `overflowed_parents` tracking, CLOCK eviction (`MAX_CLOCK_SECOND_CHANCES=8`), unbound-slot pruning
│   │   ├── resolved.rs                 (484L)   64-shard `ResolvedCache` (`ShardSlot`, lock-free `ArcSwapOption`, singleflight `resolve_lock`, `FifoMap` scoped entries, delta-patched `all: ArcSwapOption<ResolvedGraph>`)
│   │   ├── watcher.rs                  (274L)   [cfg(not(wasm32))] `TemplateWatcher`, async watcher filtering non-template events & gating canonicalize refreshes, symlink/root-confined HMR invalidation
│   │   └── mod.rs                      (559L)   `TemplateCache`, `TemplateId`, `TemplateArtifact`, `TemplateEntry`, `DirIndex` (native-only lazy directory prefix index), `IntegrityLedger` sync, `compile_and_insert`/`reload_source`/`remove_path`/`invalidate_dir`
│   ├── service.rs                      (701L)   `TemplateService` (`std:template`), `TemplateConfig`/`TemplateConfigRaw`/`config_schema`, `TemplateInterceptMeta`, `PermitPool`, RCU host/slot registries, fallible `collect_head_nodes`, `CallableService`, `template_component*`
│   └── service/
│       ├── render.rs                   (480L)   `RenderContext`, `TemplateSlotResolver`/`TemplateSlotResolverService`, `TemplateStream`, sync/async/streaming entrypoints & flat-pending fast paths
│       ├── server.rs                   (255L)   [cfg(all(feature="server", not(wasm32)))] `mount_template_route`, `mount_template_stream_route`, fallible `maybe_collect_head`, `AbortOnDrop`, `GuardedTemplateStream`
│       └── render/
│           └── eval/
│               ├── mod.rs              (483L)   `VmBudget` (fuel + 64-stride `cancel_floor`, loop/depth/alloc caps), `Seg`/`SegBuf`, `Eval` driver, `ResolvedPlan` prop/slot mapping, `CachedCall` 32-entry direct-mapped call cache
│               ├── html.rs             (269L)   Contextual HTML/attr/raw-text escaping, URL scheme validation (`is_safe_url`), CSS `style` sanitization (`sanitize_style`), DOM-clobbering `id`/`name` guard (`is_blocked_fragment_id`)
│               ├── expr/
│               │   ├── host.rs          (68L)   `HostFn`, `HostRefFn`, `HostPostcardFn`, `HostEntry`, `HostRegistry`, `call_postcard_host`
│               │   ├── mod.rs          (321L)   `eval_expr` stack VM, `eval_truthy`, `eval_binary`, `eval_index`, budgeted coercion/concatenation, host function dispatch
│               │   └── val.rs          (390L)   `FastVal`, `SlotVal`, `InlineSlots`, `EvalEnv`, `Props`/`MappedProps`, zero-copy value borrowing & budgeted materialization
│               └── ops/
│                   ├── mod.rs          (333L)   `Eval::exec_ops`, `exec_straight_line` fast path, `eval_to_buf`, `emit_csp_nonce`, `emit_guarded_attr`, `emit_sanitized_attr`
│                   ├── leaf.rs         (187L)   Leaf text/local/prop/ternary emitters (`emit_text_expr`, `emit_local_field_ternary`, `emit_raw_html`)
│                   └── component.rs    (260L)   `exec_component_call`, `exec_component_inline_props<const N>`, `eval_child`, single-use vs buffered multi-use `SlotScope`, `exec_slot_outlet`
└── tests/
    └── suite/
        ├── main.rs                     (299L)   Integration test crate root, shared fixtures (`MemWatcherHarness`, HTTP `inject_bytes`/`inject_stream`, `start_server_with_templates`, `extract_csp_nonce`)
        ├── declarative_engine.rs      (2563L)   Compiler, expression VM, escaping/XSS, CSP nonce, components/slots, postcard wire fuzzing (`Wire*` mirror structs), budget/limit & error tests
        ├── cache_and_ssr.rs           (5354L)   `TemplateCache`, CLOCK/FIFO eviction, `WaitingDeps`, `ResolvedCache` concurrency, `TemplateWatcher`, `TemplateService`, `RenderHead`, `TemplateSlotResolver`, HTTP routes, timeouts, bootstrap scripts
        ├── perf_bench.rs               (596L)   Micro/macro benchmarks & regression thresholds for compile, eval, streaming, cache invalidation, and sharded resolution
        └── sanitization_parity.rs      (319L)   HTML/CSS/URL sanitization parity tests against `cordis-ssr`
```

### Internal Architecture & Data Flow

```text
  Template Source (.cordis / .astro)
        │
        ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ 1. Compilation  (compiler/{mod,attrs,tags}.rs + expr.rs)            │
  │    split_frontmatter -> compile_frontmatter_into (imports, consts)  │
  │    Scanner -> HTML/raw-text/SVG/MathML + AttrKind + NoncePlan       │
  │    -> Frontmatter + Vec<IrOp> + Vec<ExprNode>                       │
  └──────────────────────────────────┬──────────────────────────────────┘
                                     ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ 2. IR Lowering & Wire Validation  (ir/{mod,build,validate}.rs)      │
  │    ExecBuilder -> ExecProgram (string pool, ExecOp, ExprInstr,      │
  │      BlockBatch, TernaryFieldExec, CleanHtmlValidator flags)        │
  │    CompiledTemplate = Arc<ExecProgram> + BLAKE3(domain v5)          │
  │    Postcard decode -> ir/validate.rs (bounds, UTF-8, CFG fuel, DAG) │
  └──────────────────────────────────┬──────────────────────────────────┘
                                     ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ 3. Cache & Resolution  (cache/{mod,evict,resolved,path}.rs)         │
  │    TemplateCache: Blake3Hash -> Artifact, TemplateId -> Entry       │
  │      + CLOCK eviction + WaitingDeps/overflowed_parents + DirIndex   │
  │      + IntegrityLedger + 64-shard ResolvedCache (ArcSwap + RCU)     │
  │    TemplateWatcher (watcher.rs) -> remove_path / invalidate_dir     │
  └──────────────────────────────────┬──────────────────────────────────┘
                                     ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ 4. Evaluation  (eval/{mod,html}.rs, eval/expr/*, eval/ops/*)        │
  │    VmBudget (fuel, cancel_floor=64, loops, depth, allocs)           │
  │    Eval: exec_straight_line / exec_ops / eval_expr (FastVal stack)  │
  │      + 32-entry CachedCall + ResolvedPlan + SlotScope               │
  │    Output -> String (sync) or SegBuf (Seg::Ready | Seg::Pending)    │
  └──────────────────────────────────┬──────────────────────────────────┘
                                     ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ 5. Rendering, Service & HTTP  (render.rs, service.rs, server.rs)    │
  │    render.rs: SSR bypass / flat-pending FuturesUnordered /          │
  │      cordis_ssr Suspense + TemplateStream                           │
  │    service.rs: TemplateService (std:template), PermitPool,          │
  │      RCU HostRegistry + AsyncSlotMap, TemplateInterceptMeta         │
  │    server.rs: mount_template_route / mount_template_stream_route,   │
  │      concurrent RenderHead + body, AbortOnDrop, GuardedTemplateStream│
  └─────────────────────────────────────────────────────────────────────┘
```

### Cross-Crate Communication Map

| External Crate        | Direction                                                 | Integration Points & Exact Call Sites                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| --------------------- | --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `cordis-core`         | Upstream dep                                              | `Context`, `Service`, `Scoped<TemplateService>`, `CallableService`, `Component`, `Disposable`, `ServiceError` (`src/service.rs`, `src/server.rs`, `src/watcher.rs`). Service registered under `TEMPLATE_SERVICE_NAME = "std:template"`; slot resolver under `SERVICE_TEMPLATE_SLOT_RESOLVER = "std:template:slot-resolver"`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `cordis-config`       | Upstream dep                                              | `Schema`, `SchemaNode` used by `config_schema()` in `src/service.rs:140-173` for declarative `TemplateConfig` validation.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `cordis-ssr`          | Upstream dep                                              | `RenderOptions`, `NoncePolicy`, `ErrorMode`, `StreamingMode`, `AbortSignal`, `RenderHead`, `PageInfo`, `ResponseMeta`, `DocumentStream`, `Html`, `FALLBACK`, `DEFAULT_RENDER_TIMEOUT`, `validate_nonce`, `validate_bootstrap_urls`, `find_head_close`, `scan_markup_decl_in`, `is_bot_user_agent` (`src/render.rs`, `src/service.rs`, `src/server.rs`, `src/compiler/mod.rs`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `cordis-integrity`    | Upstream dep                                              | `Blake3Hash`, `IntegrityLedger`, `encode_postcard`, `decode_postcard_with_limits`, `decode_postcard_bounded`, `with_encoded_postcard_bounded` (`src/ir/mod.rs`, `src/cache/mod.rs`, `src/eval/expr/host.rs`, `src/eval/ops/component.rs`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `cordis-fs`           | Upstream dep (native only)                                | `Watcher`, `WatchEvent`, `WatchEventKind`, `WatchOptions` (`src/watcher.rs`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `cordis-server`       | Optional upstream dep (`feature = "server"`, native only) | `Server`, `Request`, `Response`, `Body`, `Headers`, `StatusCode` (`src/server.rs`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `cordis-cli`          | Downstream consumer                                       | - **Runtime & Preloading**: `crates/cordis-cli/src/runtime/mod.rs:195-264,353-389,408,445,551-596` parses `TemplateConfig`, implements `TemplateSlotResolver` (`SsrBridgeSlotResolver`), registers `SERVICE_TEMPLATE_SLOT_RESOLVER`, preloads `.cordis`/`.astro` via `is_template_path`, mounts routes via `mount_template_route`/`mount_template_stream_route`.<br>- **Service Registry & Ledger**: `crates/cordis-cli/src/runtime/services.rs:12-67` & `boot.rs:212` track `TemplateService` instances and snapshot unified `IntegrityLedger`.<br>- **HMR**: `crates/cordis-cli/src/hmr/{mod,watch,reload}.rs` attaches `TemplateWatcher::attach_with_options` (`TemplateWatchEviction::OnRemoveOnly`), disposes stale watchers, reloads modified templates using `max_source_bytes()` / `DEFAULT_MAX_SOURCE_BYTES`.<br>- **Manifest & Include Scoping**: `crates/cordis-cli/src/wasm_host/manifest.rs:11,85` merges `cordis_template::config_schema()`; `crates/cordis-cli/src/include/{mod,spawn}.rs` attaches `TemplateInterceptMeta` namespace scopes. |
| `cordis-package-wasm` | Downstream consumer                                       | - **SSR Bridge & Scoped Helpers**: `crates/cordis-package-wasm/src/bridges/ssr/mod.rs:174-197` tracks `Scoped<TemplateService>` identity.<br>- **WASM RPC Rendering**: `crates/cordis-package-wasm/src/bridges/ssr/rpc.rs:94-100,289-312` checks `TEMPLATE_SERVICE_NAME` capability, normalizes namespace via `TemplateService::normalize_namespace`, decodes postcard props into `HashMap<String, TemplateValue>`, and calls `TemplateService::render_scoped_with_permit_and_cancel_with_scope` with `VmErrorKind::Cancelled.redacted_label()`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |

---

## Index to Submodule Reference Documents

1. **[`ref/cordis-template/service-and-root.md`](cordis-template/service-and-root.md)** — `Cargo.toml`, `README.md`, `src/lib.rs`, `src/service.rs`
2. **[`ref/cordis-template/compiler-and-expr.md`](cordis-template/compiler-and-expr.md)** — `src/error.rs`, `src/ir/compiler/expr.rs`, `src/ir/compiler/mod.rs`, `src/ir/compiler/attrs.rs`, `src/ir/compiler/tags.rs`
3. **[`ref/cordis-template/ir.md`](cordis-template/ir.md)** — `src/ir/mod.rs`, `src/ir/build.rs`, `src/ir/validate.rs`
4. **[`ref/cordis-template/eval.md`](cordis-template/eval.md)** — `src/service/render/eval/mod.rs`, `src/service/render/eval/html.rs`, `src/service/render/eval/expr/{host,mod,val}.rs`, `src/service/render/eval/ops/{mod,leaf,component}.rs`
5. **[`ref/cordis-template/render-and-server.md`](cordis-template/render-and-server.md)** — `src/service/render.rs`, `src/service/server.rs`
6. **[`ref/cordis-template/cache-and-watcher.md`](cordis-template/cache-and-watcher.md)** — `src/cache/{path,evict,resolved,watcher,mod}.rs`
7. **[`ref/cordis-template/tests.md`](cordis-template/tests.md)** — `tests/suite/{main,declarative_engine,cache_and_ssr,perf_bench,sanitization_parity}.rs`

---

## Part 3: Consolidated Exaggerated / Redundant Code Findings

All 8 production code findings from the prior audit have been **resolved** on `origin/main` (PRs `#2540`, `#2547`, `#2563`, `#2569`, `#2600`, `#2630`, `#2637`, `#2641`): dead inner `wasm32` cfg in `cache/watcher.rs` removed, dead `has_head_hooks` API removed, unused `pub type Expr` alias removed, unreachable `AttrKind::Blocked` match arm removed, `ExprInstr::Call` error mapping consolidated (`let host_err = ...`), `exec_component_inline_props<const N>` extracted for `4` and `8`, and redundant path confinement check cleaned up.

Only 1 intentional test-only trade-off remains noted:

| #   | Severity                | Location                                                                                         | Finding                                                                                                                                                       | Status                                            |
| --- | ----------------------- | ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| 1   | **Test-Only Trade-off** | `tests/suite/declarative_engine.rs`, `tests/suite/perf_bench.rs`, `tests/suite/cache_and_ssr.rs` | `declarative_engine.rs` mirrors `Wire*` structs matching `ir/mod.rs` for white-box postcard fuzzing, and `perf_bench.rs`/`cache_and_ssr.rs` copy `fnv_shard`. | Intentional black-box integration test trade-off. |
