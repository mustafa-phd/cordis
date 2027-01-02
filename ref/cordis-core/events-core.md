# `cordis-core::events` — Core Bus, Types, Storage, Wildcards & Tracing

> Parent index: [`../cordis-core.md`](../cordis-core.md)  
> Companion module doc: [`events-dispatch.md`](./events-dispatch.md) (`sync_dispatch.rs`, `async_dispatch.rs`, `bail.rs`, `cascade.rs`, `context_api.rs`)

Covers the six foundational files under `crates/cordis-core/src/events/`:

- `src/events/mod.rs` (117 lines)
- `src/events/types.rs` (691 lines)
- `src/events/wildcard.rs` (591 lines)
- `src/events/store.rs` (949 lines)
- `src/events/bus.rs` (323 lines)
- `src/events/trace.rs` (244 lines)

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### Module Layout (`src/events/` — Core Half)

```text
crates/cordis-core/src/events/
├── mod.rs            # Submodule declarations, internal macros (impl_ctx_fwd!, dispatch_traced!,
│                     # impl_reg_pair!, impl_event_registrations!), and public re-exports
├── types.rs          # Constants, thread-local shard lease cache (EVENT_TLS), SyncDepthGuard,
│                     # FastSync/SyncBatch, Scope, sealed EventMode markers, EventKey & event_key!,
│                     # EventOptions, ErrorEvent/WildcardEvent, tracing DTOs, EventSubscriptions
├── wildcard.rs       # WildcardSeg/WildcardKey parser & delimited matcher, WildcardRegistry
│                     # (64-shard prefix index + 2x64 resolve cache + deferred dirty flush)
├── store.rs          # HookSlot/HookHandler/HookEntry, TopicBuckets, WildSnapCache, SnapLeaseTable,
│                     # 64-byte HookSnap (+ Box<HookSnapCold>), FastShard, 64-byte-aligned EventShard
├── bus.rs            # OnceGuard, EventBus (64 EventShards + WildcardRegistry + live_hooks +
│                     # max_listeners + observer + trace_state), TLS fast-snap lookup, wild-count CAS
└── trace.rs          # TraceAcc<const TRACED: bool>, session lifecycle, max-listeners warning,
                      # listener enumeration, scope-filtered DispatchReport & EventTraceReport
```

### Internal & Cross-Crate Communication

- **Within `src/events/`**:
  - `mod.rs` defines four internal `macro_rules!` helpers (`impl_ctx_fwd!`, `dispatch_traced!`, `impl_reg_pair!`, `impl_event_registrations!`) consumed by `context_api.rs`, `sync_dispatch.rs`, `async_dispatch.rs`, `bail.rs`, and `cascade.rs`.
  - `bus.rs` owns `EventBus`, which aggregates 64 `EventShard`s (from `store.rs`), one `WildcardRegistry` (from `wildcard.rs`), and tracing/observer state (from `types.rs`).
  - `store.rs` provides the wait-free read-side snapshot hierarchy (`EventShard` -> `FastShard` -> `HookSnap` -> `FastSync` / `HookSnapCold`) and the write-side `pending_inserts` + `TopicBuckets` + `WildSnapCache`.
  - `trace.rs` extends `EventBus` with `start_trace_session`, `listeners`, `all_live_listeners`, `warn_max_listeners`, and `build_trace_report`, using `TraceAcc<const TRACED: bool>` so untraced hot paths compile away all trace bookkeeping.
- **With other `cordis-core` modules**:
  - `crate::context`: `Context` owns `Arc<EventBus>` and delegates registration/emit/trace APIs via `context_api.rs`; `store.rs` and `bus.rs` reuse `crate::context::PaddedLease<T>`.
  - `crate::fiber`: `HookEntry` stores `owner: Weak<Fiber>` and `Scope` (`IdPath` from `fiber::scope`) for ancestor/descendant visibility checks (`Scope::hears`), automatic listener disposal on fiber teardown, and ancestor-only `FiberErrorReport` routing.
  - `crate::utils`: Uses `hash_str_u64` / `hash_str_usize` for shard selection (`hash & 63`), `SingleOrMap` for sparse per-topic maps, `smallvec::SmallVec`, `parking_lot::Mutex` / `RwLock`, and `hashbrown::HashMap`.
- **Cross-crate consumers**:
  - `cordis-cli`, `cordis-fs`, `cordis-http`, `cordis-logger`, `cordis-package-wasm`, `cordis-server`, `cordis-template`, and `cordis-timer` all register and emit typed `EventKey`s via `Context` (`on`, `once`, `emit`, `emit_async`, `bail`, `waterfall`, `EventSubscriptions`) and subscribe to `ErrorEvent` / `WildcardEvent`.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 1. `src/events/mod.rs`

#### Dependencies & Submodules

- Declares 10 submodules: `mod async_dispatch; mod bail; mod bus; mod cascade; mod context_api; mod store; mod sync_dispatch; mod trace; mod types; mod wildcard;`.
- Public re-exports from `types`: `AsyncCascadeMode`, `AsyncMode`, `AsyncWildcardEvent`, `DispatchReport`, `ErrorEvent`, `EventControl`, `EventKey`, `EventListenerKind`, `EventListenerObserver`, `EventMode`, `EventOptions`, `EventSubscriber`, `EventSubscriptions`, `EventTraceReport`, `EventTraceSession`, `FiberErrorReport`, `ListenerEvent`, `ListenerInfo`, `ListenerTrace`, `MaxListenersWarning`, `MutAsyncMode`, `MutSyncMode`, `SkipReason`, `SkippedListener`, `SyncMode`, `TraceSpan`, `WildcardEvent`.
- Crate-internal re-exports: `pub(crate) use bus::EventBus;`, `pub(crate) use cascade::run_cascade;`, `pub(crate) use store::HookEntry;`, `pub(crate) use types::Scope;`.

#### Macros & Rationale

- **`impl_ctx_fwd!`**: Generates `Context` pass-through methods that forward directly to `self.bus.<method>(...)` with `#[inline]`. Eliminates boilerplate across `context_api.rs` while preserving identical signatures and doc attributes.
- **`dispatch_traced!`**: Checks `self.is_traced()` once at the dispatch entry point and branches to a `const TRACED: bool` generic helper (`dispatch_fn::<false>` vs `dispatch_fn::<true>`). Rationale: monomorphizing on `TRACED` lets LLVM completely eliminate `TraceAcc` allocations, `TraceTimer` calls, and skip-reason recording on the 99.9% untraced fast path.
- **`impl_reg_pair!`**: Generates paired `<method>` (default `EventOptions`) and `<method>_with` (explicit `EventOptions`) registration methods so every registration surface (`on`, `once`, `on_async`, `once_async`, etc.) stays symmetric.
- **`impl_event_registrations!`**: Expands the full matrix of registration methods on both `Context` and `EventSubscriptions` via a single macro invocation, ensuring identical names, bounds, and option handling.

---

### 2. `src/events/types.rs`

#### Constants & Bit Layouts

| Constant                       | Value        | Rationale                                                                                                                                           |
| ------------------------------ | ------------ | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EVENT_SHARDS`                 | `64`         | Power-of-two shard count for `EventBus::shards`; `hash & 63` avoids modulo and spreads contention across 64 cache-line-aligned shards.              |
| `TRACE_ACTIVE_BIT`             | `1u64 << 62` | Bit in `EventShard::version` indicating an active `EventTraceSession`. Checked alongside `WILD_ACTIVE_BIT` in a single atomic load on the hot path. |
| `WILD_ACTIVE_BIT`              | `1u64 << 61` | Bit in `EventShard::version` indicating at least one sync wildcard listener exists on the bus.                                                      |
| `ASYNC_WILD_ACTIVE_BIT`        | `1u64 << 60` | Bit in `EventShard::version` indicating at least one async wildcard listener exists on the bus.                                                     |
| `SHARD_NONEMPTY_BIT`           | `1u64`       | Lowest bit of `EventShard::version` (or version flags) used to distinguish empty vs populated shards without touching the snapshot table.           |
| `UNSCOPED_BIT`                 | `1u64 << 63` | High bit in packed scope tags marking a global/root listener that hears all scopes in O(1).                                                         |
| `WILD_EP_SYNC_TAG`             | `1u64 << 63` | Tag bit separating sync vs async wildcard epoch keys in the resolve cache.                                                                          |
| `WILD_PREFIX_SHARDS`           | `64`         | Number of first-segment hash shards in `WildcardRegistry::prefix_maps`.                                                                             |
| `MAX_WILD_CACHE_PER_SHARD`     | `64`         | Hard cap per wildcard resolve-cache shard to bound memory under unbounded dynamic topic names.                                                      |
| `MAX_WILDCARD_PATTERN_BYTES`   | `512`        | DoS guard limiting wildcard pattern length during parsing.                                                                                          |
| `MAX_WILDCARD_SEGMENTS`        | `64`         | DoS guard limiting segment count in a wildcard pattern.                                                                                             |
| `MAX_WILDCARD_MULTI_SEGMENTS`  | `16`         | DoS guard limiting `**` backtracking segments to prevent exponential matching blowup.                                                               |
| `STATE_DEAD`                   | `0`          | Sentinel in `HookEntry::remaining` indicating a permanently disposed listener.                                                                      |
| `STATE_UNBOUNDED`              | `usize::MAX` | Sentinel in `HookEntry::remaining` indicating an unlimited (`on`) listener (as opposed to `once`/capped `1..usize::MAX`).                           |
| `DEFAULT_MAX_TRACE_DISPATCHES` | `4096`       | Default ring/cap for recorded `DispatchReport`s in `EventTraceSession` so long-running traces cannot OOM.                                           |
| `MAX_SYNC_EMIT_DEPTH`          | `64`         | Re-entrancy guard for synchronous emits (`SyncDepthGuard`) to prevent stack overflow on cyclic event chains.                                        |
| `EVENT_TLS_SLOTS`              | `64`         | Direct-mapped thread-local cache size in `EventTlsState` (indexed by `(bus_id.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ shard_idx) & 63`).              |

#### Thread-Local Fast-Path Cache & Re-entrancy Guard

- **`EVENT_TLS_DROP_GEN: AtomicU64`**: Global generation counter incremented in `EventBus::drop`. Each thread's `EventTlsState` checks this counter on cache miss and calls `sweep_dropped()` to release `Weak` / `Arc` references to dropped buses so thread-local storage never leaks dropped `EventShard` snapshots.
- **`EventTlsState` (`EVENT_TLS`)**: Holds two 64-entry direct-mapped arrays: `slots` (general `HookSnap` leases) and `sync_slots` (dedicated sync-emit leases). `lease_shard` validates `bus_id`, `shard_idx`, and `version` in a single atomic load; on match it returns a cloned `Arc` without touching the shared `SnapLeaseTable`, avoiding cross-core cache-line bouncing on read-heavy emits.
- **`SyncDepthGuard`**: Uses a `Cell<usize>` TLS counter (`SYNC_EMIT_DEPTH`) with `enter()`, `with_depth()`, `is_at_limit()`, and `depth_err()`. Decrements via `Drop` so even unwinding panics restore the depth counter cleanly.

#### Fast Sync Dispatch Representations

- **`SyncEmitFn`**: Type-erased function pointer / `Arc<dyn Fn(&dyn Any) -> Result<(), CordisError> + Send + Sync>` used for synchronous dispatch.
- **`SyncListener` & `SyncBatch`**: Flat, contiguous structs storing the function handle, packed `scope_tag`, and optional `HookEntry` reference for capped/once listeners.
- **`FastSlice<T>`**: Thin `Arc<[T]>` wrapper avoiding extra indirection on hot loops.
- **`FastSync`**: Specialized enum (`One`, `Two`, `Many`, `Mono`) that eliminates slice iteration overhead and dynamic dispatch when a topic has 1–2 listeners or a single monomorphic handler.
- **`TraceTimer`**: Wraps `std::time::Instant` on native targets and compiles to a zero-sized no-op struct on `wasm32` where `Instant::now()` is unsupported.

#### Scope, EventMode, EventKey & EventOptions

- **`Scope`**: Newtype over `IdPath` (`crate::fiber::scope::IdPath`). `Scope::hears(&self, emitter: &Scope) -> bool` checks in O(1) (via prefix/ancestor path comparison) whether a listener in `self` is allowed to receive an event emitted from `emitter`.
- **Sealed `EventMode` trait & marker types**: `SyncMode`, `AsyncMode`, `AsyncCascadeMode`, `MutSyncMode`, `MutAsyncMode`. Sealed via private `sealed::Sealed` so external crates cannot invent unsupported dispatch modes while `EventKey<T, M>` enforces mode-safe emit/subscribe pairing at compile time.
- **`EventControl`**: Enum (`Continue`, `Bail`) returned by bail/waterfall listeners to short-circuit propagation.
- **`EventKey<T, M = SyncMode>` & `event_key!` macro**: Zero-sized (except `&'static str` name) typed topic token carrying payload type `T` and dispatch mode `M`. `event_key!` declares `pub const` keys ergonomically.
- **Built-in event payloads & keys**:
  - `FiberErrorReport` + `ErrorEvent` (`"error"`): Reports fiber/listener errors upward; delivered only to ancestor scopes (enforced in `HookEntry::allows_payload`).
  - `WildcardEvent` (`SyncMode`) and `AsyncWildcardEvent` (`AsyncMode`): Payloads delivered to wildcard subscribers with `(topic, payload)`.
  - `MaxListenersWarning`, `ListenerEvent`, `EventListenerObserver`: Diagnostic hooks fired when a topic exceeds `max_listeners` or when listeners are added/removed.
- **`EventOptions`**: Builder struct with private `Option`-backed fields (`prepend: Option<bool>`, `global: Option<bool>`, `priority: Option<i32>`, `label: Option<Arc<str>>`, `max_calls: Option<usize>`, `signal: Option<AbortSignal>`). Using `Option<T>` instead of a separate bitmask lets `EventSubscriptions::merge_options` cleanly distinguish an explicitly set `false`/`0` from an unset default (`o.priority.or(d.priority)`). **Numeric priority ordering**: `EventBus` orders listeners by **ascending `i32` priority — lower numeric priority runs first** (default `0`; e.g., `-10` executes before `0`, which executes before `10`). Ties at the same priority preserve registration order (`prepend: true` inserts at the front of that priority's `Chain`, `prepend: false` appends at the back), and when merging exact and wildcard listeners (`merge_by_priority_filtered`), exact listeners run before wildcard listeners at equal priority (`exact[i].priority <= wild[j].priority`).
- **`TraceSpan` & Tracing DTOs**:
  - `TraceSpan`: RAII guard for async/sync spans; if dropped before explicit completion, records a `"cancelled"` status so dropped futures are visible in traces.
  - `EventListenerKind`, `ListenerInfo`, `SkipReason`, `ListenerTrace`, `SkippedListener`, `DispatchReport`, `EventTraceReport`, `EventTraceSession`, `TracerState`: Full structured observability types returned by `trace_events()` / `inspect`.
- **`EventSubscriber` & `EventSubscriptions`**: Scoped batch subscription builder. Accumulates `DisposeHandle`s and merges default `EventOptions` per group; implements `Drop` in LIFO order if the caller drops the builder without committing it into a fiber scope, preventing leaked listeners on early `?` returns.

---

### 3. `src/events/wildcard.rs`

#### Pattern Grammar & Parsing

- **`WildcardSeg`**: `Literal(Box<str>)`, `Single` (`*`), `Multi` (`**`).
- **`WildcardKey`**:
  - `CatchAll` (`**` or `*` depending on delimiter-less catch-all).
  - `SingleAny` (`*` matching any single-segment topic).
  - `Delimited { delim: u8, segs: Box<[WildcardSeg]> }`.
- **`parse_wildcard_pattern(pattern: &str) -> Result<WildcardKey, CordisError>`**:
  - Enforces `MAX_WILDCARD_PATTERN_BYTES` (512), `MAX_WILDCARD_SEGMENTS` (64), and `MAX_WILDCARD_MULTI_SEGMENTS` (16).
  - Detects the single delimiter among `.`, `/`, `:`; rejects mixed delimiters and empty segments (leading, trailing, or consecutive delimiters) to guarantee canonical matching.
  - Collapses consecutive `**` segments into a single `WildcardSeg::Multi` to eliminate redundant backtracking states.
- **`matches_delimited(topic: &str, delim: u8, segs: &[WildcardSeg]) -> bool`**:
  - Iterative two-pointer + star-bookmark segment matcher (linear time for single-`*` and `Literal`, bounded backtracking for `**` capped at 16 multi-segments). Zero heap allocations during matching.

#### `WildcardRegistry`

- **`#[repr(align(64))]`**: Cache-line aligned to avoid false sharing with adjacent `EventBus` fields.
- **Indexing structure**:
  - `prefix_maps: [Mutex<...>; 64]` with `prefix_mask: AtomicU64`: Patterns whose first segment is a `Literal` are bucketed by `hash(first_seg) & 63`. On emit, if the bit for the topic's first segment is `0` in `prefix_mask`, the shard is skipped with zero lock acquisition.
  - `other_pats: [Mutex<...>; 3]` with `other_mask: AtomicU8`: Patterns starting with `*` or `**` partitioned by delimiter (`.`, `/`, `:`), similarly guarded by a 3-bit atomic presence mask.
  - `catch_all` & `single_any`: Dedicated fast buckets for global catch-all and single-segment wildcards.
- **Deferred dirty flush & version bit**:
  - Mutations set the odd bit of `version: AtomicU64` instead of rebuilding caches under every write lock.
  - `flush_dirty()` runs lazily on the next read when `version & 1 == 1`, coalescing bursts of registrations/removals into a single cache invalidation and bumping `version` to the next even number.
- **2x64 Resolve Cache (`resolve_cache: [[WildCacheShard; 64]; 2]`)**:
  - Partitioned by sync (`0`) vs async (`1`) and `topic_hash & 63`, capped at `MAX_WILD_CACHE_PER_SHARD` (64) entries per shard. Caches the resolved `Arc<[Arc<HookEntry>]>` (and `WildSnapCache`) for concrete topic names so repeated emits to the same topic avoid re-running pattern matching.

---

### 4. `src/events/store.rs`

#### Hook Storage & Entry Lifecycle

- **`HookSlot` & `HookHandler`**: Encapsulates the concrete handler variant (sync, async, cascade, mut-sync, mut-async, wildcard) plus topic metadata and priority.
- **`HookEntry`**:
  - Stores `id: u64`, `topic: Arc<str>`, `scope: Scope`, `owner: Weak<Fiber>`, `priority: i32`, `remaining: AtomicUsize`, `handler: HookHandler`, and `global: bool`.
  - **`allows_payload(&self, emitter_scope: &Scope, is_error_report: bool) -> bool`**: For normal events, delegates to `self.global || self.scope.hears(emitter_scope)`. For `FiberErrorReport` (`ErrorEvent`), strictly enforces ancestor-only delivery so sibling/child fibers cannot intercept unrelated error reports.
  - **`claim_capped(&self) -> bool`**: Atomically decrements `remaining` via a `fetch_update` / `try_update` CAS loop: returns `true` immediately for `STATE_UNBOUNDED`, returns `false` for `STATE_DEAD`, and decrements `n -> n - 1` (triggering disposal when reaching `0`) without underflow under concurrent emits.
- **`TopicBuckets`**:
  - Four-state enum (`Empty`, `One`, `OnePrio`, `Multi(usize, BTreeMap<i32, Chain<Arc<HookEntry>>>)`) optimizing memory and sorting for the common 1-listener and single-priority cases, only allocating a `BTreeMap<i32, Chain<Arc<HookEntry>>>` when multiple distinct priorities coexist on the same topic. Iterating `BTreeMap` in ascending key order guarantees **lower numeric priority runs first** (with `prepend: true` pushing to the front of the priority bucket's `Chain` and `prepend: false` pushing to the back).
- **`pack_scope_tags`**: Packs listener scope identity + `UNSCOPED_BIT` into compact `u64` tags for branch-minimal scope filtering during sync dispatch.

#### Snapshot Hierarchy & Memory Layout

- **`WildSnapCache`**: Lazily constructs the packed `FastSync` slice on the **second** hit (`sync_seen: AtomicBool`) rather than the first, avoiding wasted packing work for one-shot or ephemeral dynamic topics.
- **`SnapLeaseTable<T>`**: 16-shard array of `PaddedLease<T>` (`crate::context::PaddedLease`) that distributes `Arc::clone` refcount/lock contention across 16 cache lines when multiple reader threads miss TLS simultaneously.
- **`HookSnap` + `Box<HookSnapCold>`**:
  - Compile-time invariant: `const _: () = assert!(std::mem::size_of::<HookSnap>() <= 64);`.
  - Hot fields (`sync_fast: Option<FastSync>`, scope tags, flags) live inline in a single 64-byte cache line; cold fields (async listeners, metadata, `TopicBuckets` clone) are boxed in `HookSnapCold` so sync emits never pull cold data into L1 cache.
- **`FastShard`**:
  - `Single(Arc<str>, Arc<HookSnap>)`: Zero-hash fast path when a shard contains only one active topic.
  - `Table(Box<[Option<(u64, Arc<str>, Arc<HookSnap>)>]>)`: Open-addressed power-of-2 hash table storing precomputed `u64` hashes for single-probe topic lookup with zero `HashMap` overhead.
- **`EventShard` (`#[repr(align(64))] #[repr(C)]`)**:
  - Carefully ordered fields placing `fast_snap` and `version: AtomicU64` (packing `TRACE_ACTIVE_BIT`, `WILD_ACTIVE_BIT`, `ASYNC_WILD_ACTIVE_BIT`, `SHARD_NONEMPTY_BIT`, and an even monotonic version counter) on the first cache line.
  - Write path appends into `pending_inserts` and sets the odd dirty bit; `flush_pending()`, `flush_topic()`, and `repopulate_fast_snap()` lazily materialize `FastShard` and update `dispose_epoch` on the next read or structural mutation.

---

### 5. `src/events/bus.rs`

#### `OnceGuard` & `EventBus`

- **`OnceGuard`**: Small RAII guard ensuring `once` listeners that panic or fail mid-dispatch still clean up their slot and notify observers deterministically.
- **`EventBus`**:
  - Owns `id: u64` (globally unique per bus instance, used as TLS cache key), `shards: Box<[EventShard; 64]>`, `wildcards: WildcardRegistry`, `live_hooks: AtomicUsize`, `max_listeners: AtomicUsize`, `listener_observer: RwLock<Option<Arc<dyn EventListenerObserver>>>`, and `trace_state: RwLock<Option<Arc<TracerState>>>`.
  - **`Drop` impl**: Atomically increments `EVENT_TLS_DROP_GEN` so every thread lazily purges cached `FastShard` leases belonging to this bus.

#### Fast Snapshot Lookup & Wildcard Flag Synchronization

- **`try_fast_snap_tls` / `try_fast_snap_tls_miss` / `try_fast_snap_miss`**:
  - Hot path checks `EVENT_TLS` first (`bus_id`, `shard_idx`, `version` match -> direct `FastShard` lookup).
  - On TLS miss, refreshes from `EventShard::snap` via `SnapLeaseTable` (flushing `pending_inserts` if the version's dirty bit is set).
- **`str_eq_fast(a: &str, b: &str) -> bool`**: Compares `a.len() == b.len()` and `a.as_ptr() == b.as_ptr()` first; because `EventKey` topics are `&'static str`, pointer equality succeeds in 2 instructions before falling back to a `#[cold]` byte comparison.
- **`fast_entry_eligible`**: Determines whether a topic's listeners qualify for the `FastSync` zero-allocation dispatch path (no wildcard/trace interference, standard sync handlers).
- **`delta_wild_count`**:
  - Maintains sync/async wildcard listener counts with a lock-free CAS fast path when transitioning `n > 0 -> n + 1` or `n > 1 -> n - 1`.
  - Only acquires the transition lock on the `0 <-> 1` edge, where it atomically sets or clears `WILD_ACTIVE_BIT` / `ASYNC_WILD_ACTIVE_BIT` across all 64 `EventShard::version` words so emitters detect wildcard presence in their single existing version load.
- **`emit_meta_event` / `emit_meta_event_slow`**: Emits `NewListenerEvent` and `RemoveListenerEvent` meta-events when `has_meta_targets` is true. If a meta-event listener returns an error or panics, `emit_meta_event_slow` enters a thread-local re-entrancy guard (`IN_META_ERROR_REPORT`) and routes `CoreError::Aggregate(err)` to `ErrorEvent` via `ctx.report_error(...)`, `entry.disposable.report_error(&entry.scope, ...)` (via `WeakDispose`), or `self.root_error_reporter`, falling back to `eprintln!` only if already inside meta-error reporting or if no reporter is available.
- **`dispose_hook` & `remove_all_listeners`**: Marks `HookEntry::remaining = STATE_DEAD`, removes the entry from its shard/wildcard registry, bumps `dispose_epoch`, decrements `live_hooks`, and invokes `EventListenerObserver` / `RemoveListenerEvent` if installed.

---

### 6. `src/events/trace.rs`

#### Zero-Cost Tracing Accumulator

- **`TraceAcc<'a, const TRACED: bool>`**:
  - When `TRACED == false`, every method (`record_invoked`, `record_skipped`, `finish`) is a compile-time no-op eliminated by dead-code elimination.
  - When `TRACED == true`, records `ListenerTrace` (duration via `TraceTimer`, outcome, priority) and `SkippedListener` (`SkipReason`: scope mismatch, dead/capped, bailed, etc.) and appends the completed `DispatchReport` to `TracerState` up to `max_dispatches`.

#### Bus Observability & Session Methods

- **`start_trace_session`**: Installs a new `TracerState`, sets `TRACE_ACTIVE_BIT` across all 64 shards, and returns an `EventTraceSession` RAII guard that clears `TRACE_ACTIVE_BIT` on stop/drop.
- **`record_skipped_trace`**: Records a dispatch that matched zero listeners or was skipped before invocation when tracing is active.
- **`listeners` / `all_live_listeners` / `listener_priority`**: Inspects live listeners on a specific topic or across all 64 shards + `WildcardRegistry`, returning `ListenerInfo` snapshots for `Context::inspect()`.
- **`warn_max_listeners`**: Checks per-topic listener count against `max_listeners` (when non-zero) and notifies the observer / emits `MaxListenersWarning`.
- **`filter_dispatch_report` & `build_trace_report`**: Filters captured `DispatchReport`s by `caller_fiber`'s ancestor path so a scoped caller only observes dispatches visible within its fiber subtree, then assembles `EventTraceReport`.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Hardcoded golden-ratio hash constant instead of `crate::utils::HASH_GOLDEN_RATIO`**
   - **Location**: `crates/cordis-core/src/events/types.rs` (line 58)
   - **Issue**: `EventTlsState` slot indexing hardcodes `0x9e37_79b9_7f4a_7c15` inline even though `crate::utils::HASH_GOLDEN_RATIO` already defines this exact constant for the crate.
   - **Recommendation**: Import and reuse `crate::utils::HASH_GOLDEN_RATIO` so all hash-mixing sites stay centralized.

2. **Duplicated weak-sweep loop in `EventTlsState::sweep_dropped`**
   - **Location**: `crates/cordis-core/src/events/types.rs` (lines 105–120)
   - **Issue**: `sweep_dropped()` contains two nearly identical loops — one over `self.slots` and one over `self.sync_slots` — performing the exact same `weak.take()` -> `strong_count() > 0` check -> slot reset.
   - **Recommendation**: Extract a tiny generic helper `fn sweep_slot_array<T>(slots: &mut [TlsSlot<T>; EVENT_TLS_SLOTS])` (or a trait/method on the slot type) to eliminate the duplicated sweep logic.

3. **Double-match `std::mem::take` idiom in `TopicBuckets::remove` and `remove_where`**
   - **Location**: `crates/cordis-core/src/events/store.rs` (lines 260–263 and 294–297)
   - **Issue**: In the `Self::One` match arm, the code matches `Self::One` and then immediately runs a second `match std::mem::take(self) { Self::One(_, e) => Some(e), _ => None }` with an unreachable wildcard arm (same redundant pattern noted in `SingleOrMap::remove` in `utils.md`).
   - **Recommendation**: Replace the inner `match` with `if let Self::One(_, e) = std::mem::take(self)` or `unreachable!()` only where statically guaranteed, or factor out a small `take_one(&mut self)` helper.

4. **Resolved**: `EventOptions` now stores private `Option<T>` fields (`prepend: Option<bool>`, `global: Option<bool>`, `priority: Option<i32>`, etc.) constructed via builder methods, eliminating the asymmetric `explicit` bitmask override issue.

5. **Continued reliance on `crate::context::PaddedLease<T>` instead of unified `CachePadded<T>`**
   - **Location**: `crates/cordis-core/src/events/store.rs` (`SnapLeaseTable`) and `crates/cordis-core/src/events/bus.rs`
   - **Issue**: Reuses `crate::context::PaddedLease<T>`, which duplicates the 64-byte alignment wrapper already provided by `crate::utils::CachePadded<T>` (cross-referenced in [`core-runtime.md`](./core-runtime.md) and [`service.md`](./service.md)).
   - **Recommendation**: Consolidate `PaddedLease<T>` onto `CachePadded<RwLock<Option<Arc<T>>>>` (or `CachePadded<Mutex<...>>`) in `src/utils/`.
