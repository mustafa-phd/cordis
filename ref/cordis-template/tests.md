# `crates/cordis-template/`: Integration Test & Benchmark Suite

Covers:

- `crates/cordis-template/tests/suite/main.rs` (294 lines)
- `crates/cordis-template/tests/suite/declarative_engine.rs` (2,399 lines)
- `crates/cordis-template/tests/suite/cache_and_ssr.rs` (4,959 lines)
- `crates/cordis-template/tests/suite/perf_bench.rs` (548 lines)

---

## Part 2: Detailed File-by-File Reference

### 1. `crates/cordis-template/tests/suite/main.rs`

Unified integration test crate root declaring `mod cache_and_ssr; mod declarative_engine; mod perf_bench;` and exporting shared fixtures:

- **Compilation & Prop Helpers (L15-55)**: `compile(src)`, `props(pairs)`, `no_nonce_opts()`, `assert_parse_err(src, needle)`, `collect_stream(stream)`.
- **`MemWatcherHarness` (`#[cfg(not(target_arch = "wasm32"))]`, L57-120)**: In-memory `cordis_fs::Watcher` (`mem://...`) attached to `TemplateWatcher` with a thread-safe `Mutex<Vec<TemplateWatchInvalidation>>` sink and `emit(url, kind)` / `take_events()` helpers for deterministic HMR testing without OS filesystem flakiness.
- **HTTP Server Test Helpers (`#[cfg(all(feature = "server", not(target_arch = "wasm32")))]`, L122-294)**:
  - `start_server_with_templates(cfg) -> (Context, Server, Arc<TemplateService>)`
  - `get_req(path)`, `inject_bytes(&server, path) -> (u16, Headers, String)`, `inject_stream(&server, path) -> (u16, Headers, String)`
  - `decode_body_str(content_type, bytes)`, `extract_csp_nonce(csp_header) -> String`.

---

### 2. `crates/cordis-template/tests/suite/declarative_engine.rs`

Comprehensive unit/integration suite for the compiler, expression VM, escaping/sanitization, components/slots, resource budgets, and postcard wire validation:

- **Wire Fuzzing Mirror Types (L37-156)**: `WireProgram`, `WireOp`, `WireExprInstr`, `WireFastComponentCall`, `WireFastPropArg`, etc. — mirror the postcard serialization layout of `src/ir/mod.rs` so tests can craft malicious/corrupted `ExecProgram` byte payloads (out-of-bounds pool spans, non-UTF-8 char boundaries, backward jumps / cyclic expression CFGs, stack underflow/overflow, DAG op-range exponential sharing bombs, forged `BlockBatch` fuel costs, forged `TemplateChunkFlags::CLEAN` flags) and verify `CompiledTemplate::from_postcard` rejects every single one.
- **Compiler & Frontmatter Tests**: `import` validation, `const` bindings, scoping & shadowing, invalid identifiers, reserved `$nonce`, source size limits (`SourceTooLarge`), parse error `SourceSpan` accuracy.
- **Expression VM Tests**: Precedence, short-circuit `&&`/`||`/`??`/`?:`, arithmetic/comparison/equality, string concatenation, member/index access, `.length`, array/object literals, host functions (`HostFn`, `HostRefFn`, `HostPostcardFn`).
- **Security & Escaping Tests**: HTML text escaping, quoted/unquoted attribute escaping, `on*`/`srcdoc` attribute blocking, URL scheme allowlisting (`javascript:`/`vbscript:`/`data:` stripped), CSS `style` sanitization (`expression(`, `url(`, `@import`), DOM-clobbering `id`/`name` blocking (static & dynamic), `{@html}` opt-out, raw-text elements (`<script>`, `<style>`, `<textarea>`, `<title>`).
- **Components & Slots Tests**: Props passing (0, <=4, <=8, >8, duplicate props), default & named `<slot>`, single-use vs multi-use slot buffering, prop schema defaults, recursive component depth limit (`DepthLimitExceeded`).
- **VM Budget & Cancellation Tests**: `FuelExhausted`, `LoopLimitExceeded`, `DepthLimitExceeded`, `AllocationLimitExceeded`, `StackOverflow`, cooperative `AtomicBool` cancellation, and `VmErrorKind::redacted_label()`.

---

### 3. `crates/cordis-template/tests/suite/cache_and_ssr.rs`

End-to-end tests for caching, sharded resolution, HMR watching, `TemplateService`, `RenderHead`, `TemplateSlotResolver`, async/streaming rendering, and HTTP route mounting:

- **Cache & Eviction (L1-1100, L2837-2984, L3172-3518, L4004-4070)**:
  - BLAKE3 deduplication, `IntegrityLedger` sync, dependency invalidation, `TemplateCache::reload_source`, sequence-tagged CLOCK eviction & second-chance survival after thousands of hot reloads.
  - `WaitingDeps` bounded FIFO overflow, `overflowed_parents` relinking and partial vs full resolution pruning, mid-loop unbound stub pruning with pre-existing & duplicate imports.
  - `DirIndex` lazy initialization, component-boundary matching, `.cordis` directory edge cases, relative root eviction.
  - 64-shard `ResolvedCache` cross-shard concurrency under simultaneous invalidations, delta-patching of `resolved.all`, multithreaded hot-reload consistency.
- **Watcher & HMR**: `TemplateWatcher` `Immediate` vs `OnRemoveOnly` eviction, symlink root confinement, `CreateDir`/`RemoveDir` invalidation of `overflowed_parents`, `WaitingDeps` survival across watcher events.
- **Service, Scoping & Host Helpers (L1100-2300, L3519-4003, L4071-4130)**:
  - `TemplateConfig` JSON deserialization & `config_schema()`, `PermitPool` concurrency limiting & `Overloaded`, `TemplateInterceptMeta` monotonic namespace intersection and path escape rejection.
  - Scoped vs global `HostPostcardFn` isolation (collision-free namespaces like `foo-bar`, `foo_bar`, `foo/bar`, `foo.bar`), shadowing, unregister cleanup, and `VmBudget` enforcement on postcard request/response & slot props serialization.
  - `TemplateSlotResolver` `Ok(Some)` / `Ok(None)` / `Err` distinction across sync, async, flat-pending, SSR, and streaming paths; typed error preservation past 64 failing slots.
- **CSP Nonces, Bootstrap Scripts, Foreign Namespaces & HTTP Routes (L2300-2836, L2985-3171, L4131-4959)**:
  - Per-request CSP nonce rotation, `$nonce` read-only binding, conditional `NoncePlan` in `{#if}`/`{#each}`, explicit nonce preservation, fail-closed missing/invalid nonce & custom `nonce_generator`.
  - Bootstrap scripts/modules/inline content validation, deduplicated `Link` preload headers, `TemplateResponse` JSON/postcard backwards compatibility.
  - Foreign SVG/MathML breakouts (`<p>`, `<font color|face|size>`, `</p>`, `</br>`), HTML integration points (`<foreignObject>`, `<annotation-xml encoding="text/html">`), malformed foreign close tags, and non-foreign `<![CDATA[...]]>` mXSS bogus-comment closing matching `cordis_ssr::find_head_close`.
  - Mounted HTTP buffered & streaming routes: inline fast path, concurrent `RenderHead` + async slot execution (verified with `tokio::sync::Barrier`), strict error cancellation & deadline abort (`render_timeout_ms: 0` disables timeout; default preserves 5s), cooperative cancel during head collection, and single invocation of `on_shell_ready`/`on_all_ready`.

---

### 4. `crates/cordis-template/tests/suite/perf_bench.rs`

Self-contained benchmark suite (`#[ignore]` or guarded timing tests) measuring:

- Compilation throughput, postcard round-trip + validation latency.
- Sync/async/streaming render throughput (straight-line batch fast path, component call cache hit rate, `{#each}` loops).
- 64-shard `ResolvedCache` concurrent read/invalidation scaling (includes local `fnv_shard` helper at L364-367).
- Cache hot-reload and directory invalidation latency.

---

## Part 3: Exaggerated / Redundant Code Notes (`tests/`)

1. **Test-Local Duplication (Intentional Trade-off)**:
   - `tests/suite/declarative_engine.rs:37-156` duplicates `Wire*` structs mirroring `src/ir/mod.rs` to construct invalid postcard payloads without exposing internal wire types publicly.
   - `tests/suite/perf_bench.rs:364-367` and `tests/suite/cache_and_ssr.rs:2919-2922` each duplicate the 4-line `fnv_shard` hash from `src/cache/resolved.rs:249-252` to construct cross-shard test paths.
   - Both are acceptable trade-offs for black-box integration tests; they only warrant extraction if wire schema or shard-hashing changes become frequent.
