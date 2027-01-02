# `cordis-core::events` — Sync/Async Dispatch, Bail, Cascade & Context API

> Parent index: [`../cordis-core.md`](../cordis-core.md)  
> Companion module doc: [`events-core.md`](./events-core.md) (`mod.rs`, `types.rs`, `wildcard.rs`, `store.rs`, `bus.rs`, `trace.rs`)

Covers the five dispatch and public-API files under `crates/cordis-core/src/events/`:

- `src/events/sync_dispatch.rs` (753 lines)
- `src/events/async_dispatch.rs` (689 lines)
- `src/events/bail.rs` (245 lines)
- `src/events/cascade.rs` (384 lines)
- `src/events/context_api.rs` (362 lines)

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### Module Layout (`src/events/` — Dispatch & API Half)

```text
crates/cordis-core/src/events/
├── sync_dispatch.rs  # FastSync/MonoSyncBatch packing, SyncDispatch trait (SyncModeDispatch &
│                     # MutSyncModeDispatch), TLS fast-path emit_sync, scoped/unscoped/chunk8
│                     # panic-resuming loops, merged wildcard sync fast path, emit_collect_sync
├── async_dispatch.rs # Zero-allocation poll_fn state machine (drive_fast_fut / FastFut),
│                     # emit_async_seq, emit_async_parallel_fast, emit_mut_async_in_scope,
│                     # parallel_collect_fast, and traced/wildcard slow paths (run_async_loop)
├── bail.rs           # WaitWhenState + wait_when predicate waiters, run_bail_loop! macro,
│                     # run_fast_bail_sync / bail_inner, poll_fast_bail_async / bail_async_fast
├── cascade.rs        # Generic middleware onion runner (run_cascade / CascadeState),
│                     # FastCascadeState + 1/2/3-layer specialized fast paths in Context::cascade_async,
│                     # traced/capped slow path (cascade_async_slow) with duplicate next() guards
└── context_api.rs    # RootHandle and Context public event APIs (inspect, trace, emit*, bail*,
                      # wait_for*, subscribe, report_error, register_entry, impl_event_registrations!)
```

### Internal & Cross-Crate Communication

- **Within `src/events/`**:
  - `context_api.rs` is the sole public entry point on `Context` and `RootHandle`. It delegates:
    - Sync emits -> `EventBus::emit_sync`, `EventBus::emit_collect_sync`, `EventBus::emit_sync_core::<E, MutSyncModeDispatch>` (`sync_dispatch.rs`).
    - Async emits -> `EventBus::emit_async_seq`, `EventBus::emit_async_parallel_fast`, `EventBus::emit_mut_async_in_scope`, `EventBus::parallel_collect_fast` (`async_dispatch.rs`).
    - Bail & predicate waiters -> `bail::wait_when`, `Context::bail_inner`, `Context::bail_async_fast` (`bail.rs`).
    - Middleware cascades -> `Context::cascade_async`, `Context::cascade_async_slow` (`cascade.rs`).
    - Registration -> `Context::register_entry` creates `HookEntry`, attaches it to `Fiber::attach_event_hook`, wires optional `AbortSignal`, and inserts into `EventShard` or `WildcardRegistry`.
- **With other `cordis-core` modules**:
  - `crate::fiber`: `Context::register_entry` calls `fiber.attach_event_hook(...)` so every listener is tracked as a fiber effect and automatically disposed when the owning fiber unloads; `Context::subscribe` wraps `EventSubscriber::subscribe` in `self.effect(...)` returning `EffectOutput::children(...)`.
  - `crate::utils`: Uses `AggregateError`, `CoreError`, `AbortSignal`, `catch_sync`, `catch_async_call`, `catch_async_res`, `catch_future_panic`, `poll_async_unit`, `poll_async_box_err`, `await_poll_step`, `wait_with`, `DropGuard`, `hash_str_const`, and `lock::lock`.
  - `crate::service`: `cascade::run_cascade` is `pub(crate)` and also reused outside `events` (e.g., async service/middleware layering where onion-style `next()` deduplication is required).

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 1. `src/events/sync_dispatch.rs`

#### Helper Structs & Panic-Resuming Unscoped Loops

- **`FastDispatchCtx<'a>`** (lines 22–28): Bundles `name`, `snap`, `dispose_epoch`, and `scope` to avoid passing 4 arguments down into `run_fast_auto` / `run_fast_many`.
- **`Progress<'a>`** (lines 30–39): Tiny RAII drop guard (`*self.out = self.next` in `Drop`). Rationale: in `run_unscoped_sync_loop`, keeping the loop cursor in a local register inside the `catch_unwind` closure avoids writing to the outer `mut next_i` on every iteration, while `Drop` guarantees `next_i` is still updated if a listener panics mid-loop so `run_unscoped_sync_resume` resumes at the exact next listener.
- **`run_unscoped_sync_loop<const CHUNK8: bool>` & `run_unscoped_sync_resume`** (lines 41–123):
  - Executes the first listener without a `dispose_epoch` check (it was just validated before entering), then checks `disp_ep.load(Ordering::Relaxed) != ep` before each subsequent listener to detect mid-emit disposal in O(1) (falling back to `#[cold] check_entry_alive_cold` only if a disposal actually happened during dispatch).
  - When `CHUNK8 == true` (used by `MonoSyncBatch`), uses `rest.as_chunks::<8>()` to unroll batches of 8 listeners for better branch prediction and instruction pipelining.
  - On panic, `run_unscoped_sync_resume` (`#[cold] #[inline(never)]`) catches subsequent panics in a `while next_i < fns.len()` loop and aggregates all errors/panics into `Box<AggregateError>` so one panicking listener never starves downstream listeners.
- **`MonoSyncBatch<P, O, F>` & `pack_fast_sync`** (lines 166–205):
  - Specializes `FastSync` into `One`, `Two`, `Mono` (when all listeners share the exact same closure type `SyncListener<F, O>`, enabling static dispatch and `CHUNK8` unrolling with zero vtable calls), or `Many` (heterogeneous trait objects).

#### `SyncDispatch<E>` Trait & Mode Implementations

- **`SyncDispatch<E>`** (lines 207–221): Abstracts `SyncModeDispatch` (`Arg<'a> = &'a E::Payload`) and `MutSyncModeDispatch` (`Arg<'a> = &'a mut E::Payload`) over `run_fast`, `run_merged_fast`, `run_wild_fast`, `run_entries`, and `run_traced`.
- **`SyncModeDispatch`** (lines 223–295):
  - `run_fast`: Checks `(shard.dispose_epoch.load(Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch` in a single comparison — simultaneously verifying both that all listeners are unscoped AND that no disposal occurred since the snapshot was taken. Specializes `One`, `Two`, `Many`, and `Mono` (bypassing `FiberErrorReport` checks via compile-time `TypeId` comparison). Falls back to `run_fast_auto` when scoped or after a mid-snapshot disposal.
  - `run_merged_fast` / `run_wild_fast`: Dispatches pre-packed `MergedSyncFast` (interleaved exact + wildcard steps sorted by priority) and `WildSyncFast` via `run_packed_sync_loop` without rebuilding entry lists.
- **`MutSyncModeDispatch`** (lines 297–335):
  - Threads `(&mut E::Payload, EventControl)` through listeners, stopping early when `control.is_propagation_stopped()` becomes `true` (`const STOPPABLE: bool = true`) and returning `usize::from(stopped)` so `emit_mut` can return `Result<bool, AggregateError>`.

#### Entry Points & TLS Fast Path

- **`EventBus::emit_sync`** (lines 578–613):
  - Ultra-hot path for `Context::emit`: wraps execution in `SyncDepthGuard::with_depth(E::NAME, ...)` to guard against infinite sync recursion (`MAX_SYNC_EMIT_DEPTH = 64`), loads `shard.version`, checks `c.sync_slots[evt_tls_idx(self.id, nh)]` (`ver`, `bus_id`, `TypeId::of::<E>()`, and `wild_ep` if `WILD_ACTIVE_BIT` is set), upgrades the `Weak<PaddedLease<TypedFastSync<E::Payload>>>`, and dispatches directly on `FastSync::{One, Two, Many, Mono}` without touching `ArcSwap` or shard locks.
  - On miss, calls `#[cold] emit_sync_tls_miss` (lines 526–576), which sweeps dropped buses if `EVENT_TLS_DROP_GEN` changed, checks `shard.fast_snap`, handles active wildcards via `snap.with_wild_merged_sync`, populates the TLS slot when `ver1 == ver2 && snap.all_unscoped()`, and falls back to `emit_sync_miss_fast` -> `emit_sync_miss` (tracing, uncached wildcards, or cold shard lookup).
- **`EventBus::emit_sync_core`** (lines 469–487): Generic entry point used by `emit_mut`.
- **`EventBus::emit_collect_sync` / `run_fast_collect_sync` / `run_sync_collect`** (lines 638–751):
  - Collects `Vec<E::Output>` from all matching sync listeners. If `E::Output == ()`, delegates directly to `SyncModeDispatch::run_fast` and reconstructs unit values; otherwise uses `snap.output_fast::<TypedSync<P, O>>` with `FastSlice::One` specialization and panic-resuming loop.

---

### 2. `src/events/async_dispatch.rs`

#### Zero-Allocation `FastFut` State Machine (`drive_fast_fut`)

- **`FastFut<'a, In, Out, Pending>`** (lines 25–29): 3-state enum (`Start(Option<In>)`, `Pending(Pending)`, `Slow(BoxFuture<'a, Out>)`).
- **`EventBus::drive_fast_fut`** (lines 185–215):
  - Returns `impl Future<Output = Out> + 'a` via `std::future::poll_fn` with **zero heap allocation** when all listeners complete on the first poll (e.g., `PollStep::Ready`).
  - On first poll (`Start`), attempts `EVENT_TLS` -> `try_fast_snap_tls`. If `try_fast` returns `Ok(done)`, resolves immediately; if `Err(Box<Pend>)`, transitions to `Pending`; on TLS/fast miss (tracing, wildcards, capped/once listeners), transitions to `#[cold] start_slow_fut` (`BoxFuture`).
  - This single driver powers all 4 async emit modes (`emit_mut_async_in_scope`, `emit_async_seq`, `emit_async_parallel_fast`, `parallel_collect_fast`) as well as `bail_async_fast` in `bail.rs`.

#### Async Dispatch Modes

- **`emit_mut_async_in_scope` & `poll_fast_mut_async`** (lines 217–279):
  - Sequentially passes ownership of `E::Payload` and `EventControl` through `MutAsyncMode` listeners (`FastSlice::One`, `Two`, or `Many`). Stops immediately on error or `control.is_propagation_stopped()`.
  - Slow path: `emit_mut_async_slow` -> `run_mut_async_entries::<TRACED, E>` (lines 117–172), supporting sync wildcards, capped/once listeners, and full `TraceAcc` reporting (recording `SkipReason::PriorError` / `PropagationStopped`).
- **`emit_async_seq` & `poll_fast_async_seq`** (lines 281–364):
  - Sequential `AsyncMode` dispatch with `FastSlice::One` and `Two` fast paths. Avoids cloning `Arc<P>` on the final listener (`fast[last](payload, cx)` moves `payload` directly instead of `Arc::clone`).
  - Collects all errors into `AggregateError` without short-circuiting.
- **`emit_async_parallel_fast` & `poll_fast_async_par`** (lines 367–437):
  - Bounded-concurrency `AsyncMode` dispatch (`limit = concurrency.max(1)`). Polls listeners inline via `PollStep`; only allocates a `FuturesUnordered` (`ParFuts`) lazily when a listener returns `PollStep::Pending`. Backpressures whenever `fu.len() >= limit`.
- **`parallel_collect_fast` / `poll_fast_collect_start` / `poll_fast_collect`** (lines 440–568):
  - Collects `Vec<E::Output>` in **registration order** even under concurrent execution by pre-allocating `outputs: Vec<Option<E::Output>>` indexed by `slot`.
  - `poll_fast_collect_start` optimizes the synchronous-ready common case by pushing directly into `Vec<E::Output>` and only promoting to `Vec<Option<E::Output>>` + `FuturesUnordered` if a listener actually yields `Poll::Pending`.
- **`run_async_loop` & slow paths** (lines 570–688):
  - Shared slow-path engine for `run_async_entries` and `run_async_collect`. Handles both sequential (`limit == 1`) and concurrent (`limit > 1` with `FuturesUnordered`) execution, sync + async wildcards (`dispatch_async`), `OnceGuard` cleanup, and per-listener `TraceSpan` timing.

---

### 3. `src/events/bail.rs`

#### Predicate Event Waiters

- **`WaitWhenState<T, P>` & `wait_when`** (lines 24–61):
  - Implements `Context::wait_for_when` and `Context::wait_for_async_when` on top of `crate::utils::wait_with`.
  - Evaluates predicate `P` inside `catch_sync`; on `Ok(true)` or predicate error/panic, marks `matched = true` (`SeqCst`), sends the value over the `oneshot::Sender` (if still present), and self-disposes its own `Disposable` via a `Weak<EffectEntry>` stored in `OnceLock`.
  - Uses a `SeqCst` fence between `disp.set(...)` and `matched.load(SeqCst)` in `wait_when` (lines 56–58) to close the race where the predicate fires on another thread before `disp` is stored.

#### Sync & Async Bail Dispatch

- **`run_bail_loop!` macro** (lines 63–80): Shared traced/untraced loop for `run_bail_sync_entries` and `bail_async_inner` using `TraceAcc::bail_prepare` and `TraceAcc::bail_step`, returning the first `Ok(Some(R))` or `Err(CoreError)`.
- **`run_fast_bail_sync` & `bail_inner`** (lines 87–173):
  - Guards recursion via `SyncDepthGuard::enter()`, checks TLS fast snap when `!TRACED`, and specializes `FastSlice::One`, `Two`, and `Many` under `catch_unwind` with `dispose_epoch` checks.
- **`poll_fast_bail_async`, `bail_async_fast`, & `bail_async_inner`** (lines 175–244):
  - Uses `EventBus::drive_fast_fut` for zero-allocation async bail when listeners resolve immediately (`Poll::Ready(Ok(None))` continues, `Poll::Ready(Ok(Some(r)))` or `Err(e)` short-circuits), moving `Arc<P>` without cloning on the last listener.

---

### 4. `src/events/cascade.rs`

#### Generic Onion Runner (`run_cascade`)

- **`CascadeCalled` (`Result<AtomicU64, Box<[AtomicBool]>>`)**, **`new_cascade_called`**, **`cascade_mark_dup`** (lines 25–41):
  - Tracks whether each layer's `next()` callback has been invoked more than once. Uses a single lock-free `AtomicU64` bitmask for up to 64 layers (zero extra heap allocation) and spills to `Box<[AtomicBool]>` only for >64 layers.
- **`cascade_invoke_inner`** (lines 43–50): Invokes the terminal `inner` closure inside `catch_sync`, returning `"inner already consumed"` if called twice.
- **`CascadeState` / `cascade_step` / `pub(crate) fn run_cascade`** (lines 52–95):
  - Recursively constructs `AsyncNext<O>` closures that advance `idx`, skipping layers where `run(layer, &make_next)` returns `None`. When reaching the end, uses `Arc::try_unwrap(state)` to extract `inner` without locking if no outer closure retained a clone of `state`.

#### Fast & Slow Cascade Execution on `Context`

- **`Context::cascade_async`** (lines 162–283):
  - Queries `EVENT_TLS` via `try_fast_snap_tls`. When unscoped and no `FiberErrorReport` / disposal occurred, specializes **1, 2, and 3 layers** (`FastSlice::One`, `Two`, and `Many` with `len == 3`) directly with lightweight `Mutex<Option<...>>` single-shot `next` closures — avoiding `FastCascadeState` and `CascadeCalled` allocation for the most common HTTP/middleware stack depths!
  - For 4+ layers or scoped listeners, allocates `FastCascadeState` and drives `fast_cascade_step_inner` (lines 106–145).
  - Wraps the resulting future in `AssertUnwindSafe(fut).catch_unwind()` so panics inside async middleware convert cleanly to `CoreError::Panic`.
- **`Context::cascade_async_slow`** (lines 285–382):
  - Handles tracing (`TRACED = true`), capped/once cascade layers (cleaned up via `DropGuard` wrapping `OnceGuard`), and type-mismatch reporting.
  - When traced, wraps every layer's `next` in a `tracked` closure that flips `next_called: AtomicBool` so the tracer accurately records `stopped_by` whenever a layer returns `Ok(...)` without calling `next()`, and catches panics to record the failure in `TraceSpan` before `resume_unwind` (which `catch_future_panic` converts to `CoreError`).

---

### 5. `src/events/context_api.rs`

#### Public API Surfaces

- **`impl_ctx_inspect!(of_common)`** (lines 27–42): Shared typed helpers (`has_hooks_of`, `listener_count_of`, `listeners_of`, `remove_all_listeners_of`) expanded on both `RootHandle` and `Context`.
- **`impl RootHandle`** (lines 44–64): Admin-only event bus controls — `trace_events`, `has_any_hooks`, `has_hooks`, `listener_count`, `event_names`, `listeners`, `all_listeners`, `remove_all_listeners`, `set_max_listeners_hook`, `clear_max_listeners_hook`, `set_event_trace_limit`, `clear_event_trace`, `set_max_listeners`, `set_event_tracing`, `set_event_listener_observer`, `clear_event_listener_observer`.
- **`impl Context`** (lines 65–361):
  - Scoped inspection (`has_hooks`, `listener_count`, `event_names`, `listeners`, `all_listeners`, `remove_all_listeners`, `listener_priority`, `event_trace_report`, `has_any_hooks`, `is_event_tracing_enabled`, `max_listeners`, `has_event_listener_observer`, `event_trace_limit`), filtering results via `caller_fiber()` when `!self.inner.is_root_admin`.
  - Dispatchers: `emit`, `emit_with`, `emit_traced`, `emit_collect`, `emit_mut`, `emit_mut_with`, `emit_mut_traced`, `emit_async`, `emit_async_with`, `emit_async_traced`, `emit_async_parallel`, `emit_async_parallel_with`, `emit_async_parallel_traced`, `serial_collect`, `parallel_collect`, `emit_mut_async`, `emit_mut_async_with`, `emit_mut_async_traced`, `bail`, `bail_with` (lazy payload construction: checks `check_can_emit::<E>()` and `has_lazy::<E>(true)` before invoking `make_payload`, skipping payload allocation on zero-listener hot paths such as `cordis-timer` veto checks), `bail_traced`, `bail_async`, `bail_async_traced`, `cascade_async_traced`. Listeners execute in ascending numeric `priority` order (**lower number runs first**, ties broken by registration/`prepend` order).
  - Waiters & error reporting: `wait_for`, `wait_for_default`, `wait_for_when`, `wait_for_async`, `wait_for_async_default`, `wait_for_async_when`, `on_error`, `report_error` (emits `ErrorEvent` if any ancestor listener exists and depth limit is not hit; otherwise falls back to `eprintln!`).
  - Batch subscription: `subscribe<S: EventSubscriber>` runs `subscriber.subscribe(&mut reg)` inside `self.effect(..., Some("subscribe"))`, grouping all registered handles into a single `EffectOutput::children` disposable.
  - Registration internals: `reg_sync` (constructs `SyncListener<F, O>` + `pack_fast_sync` + optional `bail` closure when `Output != ()`), `reg_async` (via `reg_with_bail`), `reg_sync_mut`, `reg_async_mut`, `reg_cascade`, `reg_wildcard`, `reg_wildcard_async`, and `register_entry` (lines 289–359).
  - **`register_entry` invariants**:
    1. Rejects `options.global` on non-root contexts.
    2. Short-circuits `effective_max == Some(0)` or pre-aborted `AbortSignal` by dropping the handler and returning an already-disposed `Disposable`.
    3. Increments `bus.delta_live(wild_bits, true)` **before** attaching to the fiber (rolling back via `inspect_err` if fiber attachment fails) so `has_any_hooks()` is never falsely negative during concurrent mount.
    4. Uses a `SeqCst` fence after wiring `AbortSignal::on_abort_scoped` (line 342) to close the race where the entry is disposed concurrently with abort subscription setup.
    5. Checks `max_listeners` on shard/wildcard insertion and fires `bus.warn_max_listeners` if exceeded.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Hand-unrolled 3-layer fast path in `Context::cascade_async` duplicates `FastCascadeState` logic**
   - **Location**: `crates/cordis-core/src/events/cascade.rs` (lines 197–227)
   - **Issue**: `cascade_async` has a 30-line hand-written specialization for `FastSlice::Many(slice) if slice.len() == 3` with nested `Arc<Mutex<Option<...>>>` closures (`snap1`/`slot1`/`next1` -> `snap2`/`slot2`/`next2`), duplicating the `is_alive()` + `downcast_ref` + `make_terminal_next` checks already performed by `FastSlice::Two` and `FastCascadeState`.
   - **Recommendation**: Benchmark whether the 3-layer specialization still provides measurable gain over `FastCascadeState` (which already uses a single `Arc` and inline `AtomicU64` bitmask) or factor a tiny recursive helper for small fixed-depth chains so `Two` and `len == 3` do not duplicate downcast/liveness boilerplate.

2. **Repeated `Box::new(())` downcast hack for `unit_output` across `sync_dispatch.rs` and `async_dispatch.rs`**
   - **Location**: `crates/cordis-core/src/events/sync_dispatch.rs` (lines 641, 740) and `crates/cordis-core/src/events/async_dispatch.rs` (lines 85–87)
   - **Issue**: `async_dispatch.rs` defines `fn unit_output<O: 'static>() -> Option<O> { (Box::new(()) as Box<dyn Any>).downcast::<O>().ok().map(|b| *b) }`, while `sync_dispatch.rs` open-codes the exact same expression twice (`lines 641` and `740`). Note that `Box::new(())` does not heap-allocate because `()` is zero-sized, so the pattern is safe and zero-cost, just duplicated.
   - **Recommendation**: Move `unit_output<O: 'static>()` to `src/events/types.rs` (as `pub(super)`) and call it from both `sync_dispatch.rs` and `async_dispatch.rs`.

3. **Repeated `FuturesUnordered` drain loop in `poll_fast_async_par` and `poll_fast_collect`**
   - **Location**: `crates/cordis-core/src/events/async_dispatch.rs` (lines 376–383, 397–404, 453–460, 492–499)
   - **Issue**: Both `poll_fast_async_par` and `poll_fast_collect` duplicate their `while fu.len() >= limit` backpressure loop and final `loop { match fu.poll_next_unpin(cx) { ... } }` drain loop verbatim within each function.
   - **Recommendation**: Extract a small inline helper `drain_futs_until(cx, fu, min_len, on_item)` so backpressure (`min_len = limit`) and final drain (`min_len = 0`) share one loop body.

4. **Redundant `Box<AggregateError>` boxing/unboxing across `EventBus` -> `Context` boundary**
   - **Location**: `crates/cordis-core/src/events/sync_dispatch.rs` (return types `Result<_, Box<AggregateError>>`) and `crates/cordis-core/src/events/context_api.rs` (lines 183, 187, 199: `.map_err(|e| *e)`)
   - **Issue**: `emit_sync`, `emit_collect_sync`, and `emit_sync_core` box `AggregateError` to keep the `Result` small on the fast path, which is sound, but `Context::emit`, `emit_collect`, and `emit_mut` immediately unbox it (`.map_err(|e| *e)`). Meanwhile `emit_async_*` returns unboxed `Result<_, AggregateError>` directly. This is intentional for keeping `emit_sync` register-sized, though `sync_dispatch.rs` also boxes/re-boxes via `.map_err(Box::new)` on cold paths (lines 288, 326, 689, 693, 698, 709).
   - **Recommendation**: Document this ABI trade-off explicitly in `sync_dispatch.rs` so future contributors don't accidentally remove the boxing on the hot path or add unnecessary re-boxing on cold paths.
