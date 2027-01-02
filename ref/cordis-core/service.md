# `cordis-core` Reference: `src/service/`

## Part 1 — Directory, File & Branch Hierarchy + Communication

`crates/cordis-core/src/service/` implements the wait-free sharded typed & named service registry, explicit `Scoped<T>` handles, multi-mode factories (eager, lazy, transient, scoped — sync and async), multi-services, priority decorators, service aliases, contention retry, and 2-way set-associative thread-local caching.

```text
crates/cordis-core/src/service/
├── mod.rs        (261 lines) — `impl_service!` macro, `Service`, `CallableService`, `Scoped<T>`,
│                               `CombinedLease<T>`, `ServiceChangePayload`, `ServiceEvent`, `resolve_intercept_internal`
├── binding.rs    (298 lines) — `CopyInlineVec`, `BindingChain`, `SlotData`, `ServiceBinding`, `SlotEntry`, `TypedEntry` (split from `registry.rs`)
├── bucket.rs     ( 83 lines) — `SortedRealmEntry`, `RealmBucket`, `RealmBucketRegistry<B>` (shared ArcSwap bucket base)
├── alias.rs      (324 lines) — Slot write/remove, type-slot maintenance, watcher/contender updates,
│                               reverse-alias graph, alias cycle check & chain resolution, `unregister_binding_with_detach`
├── decorator.rs  (301 lines) — `DecoratorRegistry`, `DecoratorBucket`, eager recomposition & `StaleEager` recovery,
│                               `Context::decorate*` APIs
├── facade.rs     (345 lines) — `Context::{provide*, set_service, set_named, service*, get_service*, with_service*}` public facade (split from `registry.rs`)
├── init.rs       (795 lines) — `InitCoordinator` (sync single-flight + Condvar + cycle check + Tokio flavor guard),
│                               `AsyncInitCoordinator` (async single-flight + task-local chain + BFS cycle check),
│                               `FactorySlot`, `LazySlot`, `ScopeStore` (`drain_lifecycle` `pop_front` rollback safety), `TRANSIENT_STACK`
├── keyed.rs      (231 lines) — Keyed service locator (`ServiceLocator`) & per-key registration/resolution helpers
├── multi.rs      (316 lines) — `MultiRegistry`, `MultiBucket` (cached `fast_typed_slice`), `Context::provide_multi*`
│                               & `multi_services*` / `with_multi_services` APIs
├── overrides.rs  (176 lines) — Sharded subtree service overrides & ancestor check fallback (split from `registry.rs`)
├── registry.rs   (255 lines) — `ServiceRegistryInner` (128 shards), `snapshot_services`, `resolve_provider_fiber_id`
├── resolve.rs    (688 lines) — Wait-free TLS fast path (`try_resolve_typed_fast`, `check_combined_slot`),
│                               typed/named sync & async resolution, lazy promotion (`promote_lazy_slot`),
│                               `lookup_slot`, bound-dependency fallback
└── tls.rs        (371 lines) — `SvcTlsCache` (32 sets x 2 ways), 16-shard lease tables, drop-epoch sweeps (split from `registry.rs`)
```

### Internal & Cross-Crate Communication

- **`context.rs` <-> `service/*`:** `RootState` owns `services: Arc<ServiceRegistryInner>`. `ContextInner` owns `scoped_instances: Option<Arc<ScopeStore>>` (created by `with_child_scope`) and `isolate_named` (read for `RealmId`). `Context::scoped_exec_ctx` creates execution contexts for scoped factories.
- **`reflect.rs` <-> `service/*`:** `prepare_slot_lookup` calls `reflect::resolve_admission` and converts `AdmResolution` into `TlsCacheMeta`; `resolve_intercept_internal` calls `reflect::check_admission`.
- **`fiber/*` <-> `service/*`:** Providing a service calls `Fiber::validate_provide_snapshot` (cycle check + declared-provide enforcement) and `Fiber::attach_provider`. Unregistering calls `Fiber::remove_provision`, wakes contenders (`Fiber::retry_contender`), notifies watchers (`Fiber::trigger_reevaluate`), and awaits `ServiceBinding::wait_dependents_empty()`. `TypedEntry::weak_lease_for` registers child combined-lease backrefs via `Fiber::attach_child_combined`.
- **`events/*` <-> `service/*`:** `ServiceEvent` (`"service"`) is emitted via `ctx.emit_with::<ServiceEvent>(...)` whenever a service is provided, updated (`set_service`/`set_named`), lazily materialized, decorated, or unregistered by a ready fiber.
- **Cross-crate consumers:** `cordis-fs`, `cordis-http`, `cordis-logger`, `cordis-server`, `cordis-template`, `cordis-timer`, `cordis-cli`, `cordis-package-wasm` all implement `Service` (and `CallableService` in `cordis-logger` and `cordis-template`), provide services via `Context::provide*`, and consume them via `Scoped<T>` / `Context::service*` / `get_service`.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/service/mod.rs` (191 lines)

#### Imports & Dependencies

- Internal: submodules `alias`, `bucket`, `decorator`, `init`, `multi`, `registry`, `resolve`; `context::{Context, PaddedLease}`, `reflect::{RealmId, check_admission}`.
- External: `serde::{Deserialize, Serialize}`.
- Stdlib: `any::{Any, type_name}`, `fmt`, `ops::Deref`, `sync::{Arc, atomic::AtomicU64}`.

#### Macros, Traits, Types & Functions

| Item                                                                 | Lines   | Visibility                     | Where Used                                                    | Rationale & Invariants                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| -------------------------------------------------------------------- | ------- | ------------------------------ | ------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ValueCheckFn`, `NEXT_BINDING_ID`, `NEXT_REG_ID`                     | 24–26   | private / `pub(super)`         | `service/*`                                                   | Function pointer `fn(&(dyn Any + Send + Sync), &Context) -> bool` for `Service::check`; monotonic IDs for bindings and registries.                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `impl_service!`                                                      | 28–32   | `#[macro_export]`              | `README.md`, tests, sibling crates                            | Implements `Service` for `$ty` with `const NAME = $name` and `type Metadata = ()` (or custom `$meta`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `typed_check<S>`                                                     | 33–35   | private                        | `multi.rs`, `registry.rs`                                     | Downcasts `dyn Any` to `S` and invokes `S::check(ctx)`. Only attached when `S::HAS_CHECK == true` so services without custom checks pay zero check overhead.                                                                                                                                                                                                                                                                                                                                                                                                          |
| `resolve_intercept_internal`                                         | 36–46   | `pub(crate)`                   | `Service::{resolve_intercept, resolve_intercept_with_caller}` | Resolves leading `Inject` metadata from the admitting fiber (if non-root) and merges all `Context::intercept` metadata on `use_site` via `S::merge_intercept`.                                                                                                                                                                                                                                                                                                                                                                                                        |
| `Service` trait                                                      | 48–70   | `pub`                          | Workspace-wide                                                | Core service contract: `const NAME`, `const HAS_CHECK = false`, `type Metadata`, `merge_intercept` (default: last-wins), `resolve_intercept*`, `filter` (default: realm equality), `check` (default: `true`).                                                                                                                                                                                                                                                                                                                                                         |
| `CallableService` trait                                              | 72–76   | `pub`                          | `Scoped::call`, `cordis-logger`, `cordis-template`            | Extension of `Service` with `type Input`, `type Output`, and `invoke(&self, scope: &Scoped<Self>, input)`.                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `ScopedService<T>`, `CombinedLease<T>`, `ScopedRepr<T>`, `Scoped<T>` | 78–183  | private / `pub(crate)` / `pub` | Workspace-wide                                                | Replaces JS `Proxy` with an explicit handle bundling the service `Arc<T>` and use-site `Context`. Three representations: `Combined(Arc<PaddedLease<CombinedLease<T>>>)` (single atomic refcount bump, zero `Box` allocation on the wait-free TLS fast path!), `Split(Box<(Leased(Arc<PaddedLease<Arc<T>>>), Context)>)` (sharded refcount when `Context` differs), and `Split(Box<(Direct(Arc<T>), Context)>)` (direct/transient/named). Implements `Deref<Target = T>`, `Clone`, `resolve_intercept()`, `call()`, `inner()`, `into_inner()`, `caller()`, `extend()`. |
| `ServiceChangePayload`, `ServiceEvent`                               | 185–190 | `pub`                          | `alias.rs`, `registry.rs`, `cordis-cli`, tests                | Event key `"service"` emitted on service lifecycle changes.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |

---

### 2.2 `src/service/bucket.rs` (64 lines)

- Shared copy-on-write, wait-free-read registry primitive used by both `DecoratorRegistry` (`decorator.rs`) and `MultiRegistry` (`multi.rs`).
- `SortedRealmEntry` (`id()`, `priority()`) and `RealmBucket` (`type Entry`, `entries(&self) -> &[Self::Entry]`) define the bucket contract.
- `RealmBucketRegistry<B>` serializes writers with `write_lock: Mutex<()>` and publishes snapshots via `buckets: ArcSwap<RealmMap<Arc<B>>>`.
- `insert_with` uses `partition_point(|e| (e.priority(), e.id()) <= (entry.priority(), entry.id()))` for deterministic ascending priority + FIFO insertion order, dropping `old` outside `write_lock`.
- `remove_with` removes the entry (pruning the `(name, realm)` key when empty) and drops `old` outside `write_lock`.
- `get_bucket` is a single wait-free `ArcSwap::load()`.

---

### 2.3 `src/service/alias.rs` (300 lines)

#### Key Methods on `ServiceRegistryInner`

| Method                                                                                                             | Lines                 | Visibility             | Where Used                                                        | Rationale & Invariants                                                                                                                                                                                                                                                                                                                                                                    |
| ------------------------------------------------------------------------------------------------------------------ | --------------------- | ---------------------- | ----------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `has_binding_id`                                                                                                   | 25–27                 | `pub(crate)`           | `fiber/lifecycle.rs`, `ServiceBinding::try_add_dependent`         | Lock-free `ArcSwap` check verifying `binding.id` is still the active binding for `(name, realm)`.                                                                                                                                                                                                                                                                                         |
| `notify_service_change`, `notify_service_change_with_deps`, `notify_single_service_change`                         | 28–30, 57–61, 244–264 | `pub(crate)` / private | `registry.rs`, `decorator.rs`, `resolve.rs`, `fiber/lifecycle.rs` | BFS-collects transitive dependent aliases (up to `MAX_ALIAS_HOPS = 8`), triggers `Fiber::trigger_reevaluate()` on live watchers (lazily pruning dead `WeakFiber`s), emits `ServiceEvent`, and triggers re-evaluation on any extra direct dependents.                                                                                                                                      |
| `remove_contender`, `wake_contenders`                                                                              | 31–37, 65–75          | `pub(crate)`           | `fiber/*`, `registry.rs`                                          | Fast-paths on `contender_count == 0`. `wake_contenders` checks the slot is now empty before draining contenders and calling `Fiber::retry_contender()`.                                                                                                                                                                                                                                   |
| `set_type_slot`, `remove_type_slot`, `write_slot`, `remove_from_table`                                             | 38–49, 76–129         | `pub(super)` / private | `registry.rs`, `decorator.rs`, `resolve.rs`                       | Maintains both `by_name[si]` (`RealmMap<Arc<ArcSwapOption<SlotEntry>>>`) and `by_type[si]` (`TypedBucket { single, map, ver }`). Reuses existing `ArcSwapOption` cells in-place when a key was previously registered, pruning empty cells once `len >= 16`. Every mutation to `by_type[si]` bumps `slot.ver` (`Release`), invalidating cached TLS `shard_ver` entries across all threads! |
| `update_watchers`                                                                                                  | 130–137               | `pub(crate)`           | `component.rs`, `fiber/lifecycle.rs`                              | Diffs `old_inject` vs `new_inject` to add/remove `WeakFiber` entries in `watchers` and updates `watcher_count`.                                                                                                                                                                                                                                                                           |
| `collect_dependent_aliases`, `walk_alias_hops`, `check_alias_cycle`, `resolve_alias_chain`, `resolve_alias_or_err` | 138–235               | private / `pub(super)` | `alias.rs`, `registry.rs`, `resolve.rs`                           | Bounds alias resolution to `MAX_ALIAS_HOPS = 8`. `walk_alias_hops` traverses `SlotData::Alias` hops lock-free. `resolve_alias_chain` records visited binding IDs in stack-allocated `CopyInlineVec<u64, 9>`, accumulates all intermediate `ServiceBinding`s into `BindingChain` and all hop `ValueCheckFn`s into `HopChecks`, and rejects cycles with `CoreError::CircularDependency`.    |
| `verify_checks_and_return`                                                                                         | 237–243               | `pub(super)`           | `resolve.rs`                                                      | Runs every collected hop check `f(val, ctx)`, returning `Err(CoreError::NotProvided)` on the first `false`.                                                                                                                                                                                                                                                                               |
| `unregister_binding`, `unregister_binding_with_detach`                                                             | 62–64, 265–293        | `pub(crate)`           | `fiber/*`, `registry.rs`                                          | Removes binding from `by_name`/`by_type`, cleans `reverse_aliases` if it was an alias, calls `fiber.remove_provision(binding, detach)`, marks `dependents.0 = true` (blocking new dependents), notifies watchers/aliases/dependents, and returns `(removed, had_deps)`.                                                                                                                   |
| `shard_idx`                                                                                                        | 294–298               | `pub(super)`           | `service/*`                                                       | Maps `(name_hash, realm)` to `0..128` using `self.seed` and `FAST_HASH_K` mixing, folding upper 32 bits into lower 32 bits before `& 127`.                                                                                                                                                                                                                                                |

---

### 2.4 `src/service/decorator.rs` (304 lines)

- `DecoratorEntry` (`id`, `priority`, `fiber_id`, `ctx`, `transform: Arc<DecoratorFn>`) & `DecoratorBucket` (`version: u64`, `entries: Arc<[DecoratorEntry]>`) stored in `RealmBucketRegistry<DecoratorBucket>`.
- `compose_chain` (lines 95–100): applies each decorator in priority order inside `catch_sync`.
- `apply_alias_decorators` (lines 125–133): walks `chain.intermediates[..inter_len]` in **reverse** (innermost alias toward outermost alias) so decorators on each alias hop wrap the underlying service cleanly.
- **Optimistic version-checked eager recomposition (`recompose_eager_slot`, lines 191–228):** Computes decorated value _outside_ `shard_locks[si]`, then re-acquires the shard lock and verifies `binding.id`, `binding.base_ver`, and `decorator_version` are unchanged before publishing `SlotData::Eager(published)`; retries on concurrent mutation!
- **`SlotData::StaleEager` recovery (`invalidate_eager_slot` lines 134–155, `recompose_stale_eager` lines 157–190):** If removing a decorator causes the remaining decorator chain to fail during disposal, `invalidate_eager_slot` marks the slot `SlotData::StaleEager` and removes its `by_type` entry so readers never see a stale decorated value; subsequent reads run `recompose_stale_eager` to re-attempt composition and restore `SlotData::Eager`.
- `Context::{decorate, decorate_priority, decorate_named, decorate_named_priority}` (lines 238–303): inserts decorator, eagerly recomposes (rolling back on error), registers an `on_dispose` hook that removes the decorator and recomposes again, and emits `ServiceEvent` if the slot was present.

---

### 2.5 `src/service/init.rs` (412 lines)

- **`ASYNC_RESOLVE_CHAIN` task-local + `next_async_chain_from` (lines 26–39):** Tracks the active async factory call stack on the current Tokio task to detect direct and indirect async cycles immediately.
- **`AsyncInitCoordinator` (lines 41–180):** Single-flight async initialization keyed by `InitKey = (scope_ptr_or_0, binding_id)`. When a second task arrives while `key` is in-flight:
  1. Runs BFS `find_cycle` over `waiters` graph to detect cross-task async deadlocks (`A` awaits `B` while `B` awaits `A`) and returns `CoreError::CircularDependency`!
  2. Otherwise records waiter edges (guarded by `DropGuard` for cancellation safety) and awaits `signal.1.notified()` using pinned `enable()` before checking `signal.0`.
  3. The owner runs `ASYNC_RESOLVE_CHAIN.scope(next_chain, init()).await`, calls `on_ready(&val)`, and its `DropGuard` removes `in_flight`, sets `signal.0 = true`, and notifies all waiters.
- **`InitCoordinator` (lines 182–270):** Single-flight sync initialization using `Mutex<bool> + Condvar`. Detects cross-thread cycles by walking `waiting: FastMap<ThreadId, InitKey>` -> `in_flight[k].owner`. **Tokio safety (lines 229–259):** on `RuntimeFlavor::CurrentThread`, refuses to block (returns descriptive `CoreError::Custom` preventing runtime deadlock); on `RuntimeFlavor::MultiThread` (non-wasm), wraps `Condvar::wait` in `tokio::task::block_in_place`.
- **`FactorySlot`, `LazySlot`, `TRANSIENT_STACK` (lines 272–364):**
  - `LazySlot`: `OnceLock<AnyArc>` + `FactorySlot`.
  - `FactorySlot<LazyFactoryFn>::create`: uses thread-local `TRANSIENT_STACK` with `DropGuard` to detect sync transient recursion cycles.
  - `FactorySlot<AsyncFactoryFn>::create_async`: uses `ASYNC_RESOLVE_CHAIN` to detect async transient recursion cycles.
  - `scope_store`: requires `ctx.inner.scoped_instances` (errors if called outside `Context::with_child_scope()`).
- **`ScopeStore`:** Lazily allocates `OnceLock<Box<ScopeStoreInner>>` (`RwLock<FastMap<u64, AnyArc>>`) so child scopes that never resolve a scoped service pay zero map allocation. Uses `(self as *const _ as usize, slot.binding_id)` as `InitKey` so different child scopes initialize independently in parallel. **`drain_lifecycle` & `restore_lifecycle` rollback safety**: `drain_lifecycle` drains `lc.children` via `while let Some(w) = lc.children.pop_front()` (clearing `child.parent_child_key = u64::MAX`) rather than `std::mem::take(&mut lc.children)`, preserving `ChainStore`'s generational arena slot counters so that if synchronous disposal fails with `AsyncDisposalRequired` and calls `restore_lifecycle`, re-inserted children receive fresh valid generations without colliding with stale keys.

---

### 2.6 `src/service/multi.rs` (163 lines)

- `MultiEntry` (`id`, `priority`, `provider_is_root`, `provider`, `value`, `check`) & `MultiBucket` (`entries: Arc<[MultiEntry]>`, `all_fast: bool`, `typed_fast: OnceLock<Box<dyn Any + Send + Sync>>`).
- **`fast_typed_slice<S>` (lines 65–74):** When every entry in the bucket is root-provided with `check.is_none()` (`all_fast == true`), lazily downcasts and caches `Option<Box<[Arc<S>]>>` once in `typed_fast`, making `Context::with_multi_services` and `multi_service_count` completely allocation-free!
- `Context::{provide_multi, provide_multi_priority, provide_multi_named, provide_multi_named_priority, with_multi_services, multi_services, multi_services_named, multi_service_count, multi_service_count_named}` (lines 100–162): registers entries on `MultiRegistry` with automatic `on_dispose` removal (with `AtomicBool` double-remove guard and `inspect_err` rollback).

---

### 2.7 `src/service/registry.rs` (784 lines)

- **`CopyInlineVec<T, N>` & `BindingChain` (lines 28–99):** Fixed-capacity (`MAX_ALIAS_HOPS + 1 = 9`) stack vectors for binding IDs and hop checks, plus `BindingChain` holding `terminal` + up to 8 `intermediates` inline with zero heap allocation.
- **`SlotData` (lines 101–140):** 9 variants (`Eager`, `StaleEager`, `Lazy`, `Transient`, `Scoped`, `AsyncLazy`, `AsyncTransient`, `AsyncScoped`, `Alias`) mapping to `ServiceKind`.
- **`ServiceBinding` (lines 161–192):** Owns `id`, `name_hash`, `name`, `ctx`, `realm`, `val: RwLock<SlotValue>`, `base_ver: AtomicU64`, `dependents: Mutex<(bool, SingleOrMap<u64, Fiber>)>`, and `release_notify: Notify`. `try_add_dependent` atomically checks `!d.0 && provider.is_ready() && has_binding_id(...)` before inserting. `wait_dependents_empty` lets disposing providers wait cleanly for all dependent fibers to unload.
- **`SvcTlsCache` (lines 227–296):** 32 sets x 2 ways (`SVC_TLS_SETS = 32`, `SVC_TLS_WAYS = 2`), indexed by `svc_tls_set(reg_id, name_hash, ctx_ptr)`. Each `SvcTlsSlot` uses `Cell` for scalar tags (`reg_id`, `iso_id`, `tid`, `realm`, `adm_fiber_id`, `adm_ep_tag`, `ctx_ptr`, `shard_and_flags`, `shard_ver`) and `RefCell` for `weak` and `adm_ancestor`. Flag bits in `shard_and_flags`: bits `0..=6` = shard index (`0..127`), bit `27` = `SVC_TLS_ANCESTOR_ADM`, bit `28` = `SVC_TLS_SKIP_ADM`, bit `29` = `SVC_TLS_COMBINED`, bit `30` = `SVC_TLS_FAST_WEAK`, bit `31` = `require_active`. Each thread lazily claims a round-robin `lease_shard` (`0..15`) via `next_lease_shard()` so concurrent threads hit distinct 64-byte-aligned `PaddedLease` refcounts!
- **`TypedEntry` (lines 300–375):** Caches three lease tiers lazily via `OnceLock`: `leases` (16-shard `PaddedLease<Arc<S>>`), `combined_leases` (16-shard `PaddedLease<CombinedLease<S>>` for `provider_ctx`), and `child_combined` (per-child-fiber `ChildCombinedMap` attached via `Fiber::attach_child_combined`).
- **`ServiceRegistryInner` (lines 414–466):** 128 `CachePadded` shards (`shard_locks`, `by_name`, `by_type`), plus `watchers`, `contenders`, `reverse_aliases`, `lazy_coord`, `async_coord`, and lazy `OnceLock<Box<MultiRegistry>>` / `OnceLock<Box<DecoratorRegistry>>`.
- **`Context` service APIs (lines 479–719):**
  - Read: `service_provider`, `service`, `service_named`, `get_service`, `get_named`, `service_async`, `service_named_async`, `get_service_async`, `get_named_async`, `with_service`, `with_service_named`.
  - Write: `provide`, `provide_named`, `provide_{lazy,transient,scoped}` + `_named_` + `_async` variants (generated by `impl_provide_factory!`), `provide_alias`, `provide_named_alias`, `set_service`, `set_named` (auto-provides if absent!), `on_service`.
  - `provide_slot` (lines 631–718): checks alias cycles, generation, declared-provide & cycle detection, optimistically composes decorators outside the shard lock (retrying on version mismatch), registers contenders on `AlreadyRegistered` conflict, inserts `reverse_aliases` + post-checks alias cycle (preventing concurrent mutual alias cycles!), attaches provider disposer to fiber, and notifies watchers/events if fiber is ready.
- **`snapshot_services` & `resolve_provider_fiber_id` (lines 721–783):** Builds sorted `Vec<ServiceInfo>` for `RootHandle::services()` and resolves terminal provider fiber IDs across alias hops for `DependencyEdge`.

---

### 2.8 `src/service/resolve.rs` (614 lines)

- **Wait-Free Fast Path (`resolve_typed` -> `try_resolve_typed_fast` -> `check_combined_slot`, lines 265–313):**
  1. Computes `name_hash = const { hash_str_const(S::NAME) }` at compile time.
  2. Hashes `(self.id, name_hash, ctx_ptr)` to 1 of 32 TLS sets.
  3. If `!S::HAS_CHECK`, checks `ways[0]` (inlined) then `ways[1]` (`#[inline(never)]` to keep way-0 hot path compact): verifies `SVC_TLS_COMBINED`, `ctx_ptr`, `tid`, `adm_fiber_id != u64::MAX`, admission epoch (`adm_ep_tag` unless `SVC_TLS_SKIP_ADM`), `shard_ver`, upgrades `Weak` to `Arc<PaddedLease<CombinedLease<S>>>`, and returns `Scoped::from_combined(comb)`!
  4. Falls back to `try_resolve_typed_non_combined` (leased split or bucket lookup), and finally `#[cold] resolve_typed_slow`.
- **Admission & Slow Resolution (`prepare_slot_lookup`, `with_slot_and_cache`, `resolve_slot_hashed`, `resolve_slot_hashed_async`, lines 480–612):**
  1. `prepare_slot_lookup` handles root, derived root, and child fibers (returning `CoreError::NotInjected` or `CoreError::InactiveContext` as appropriate) and snapshots `adm_epochs` _before_ reading the slot.
  2. `lookup_typed_and_cache` queries `by_type[si]` (`single` first, then `map`) and populates `SVC_TLS_CACHE` via `populate_tls_cache` (with `fast_weak` when `always_vis && check.is_none() && ver` matches).
  3. `resolve_named_slot` / `load_async_slot_target` handles `Eager`, `StaleEager`, `Lazy`, `Transient`, `Scoped`, `Async*`, and `Alias` chains.
  4. `promote_lazy_slot` (lines 324–356): atomically upgrades `SlotData::Lazy` / `AsyncLazy` to `SlotData::Eager` in both `binding.val` and `by_name`/`by_type` (composing decorators outside the shard lock and retrying on version drift) so all future lookups hit the wait-free eager/TLS path!
  5. **Bound-dependency fallback (`resolve_bound_dep`, lines 506–520):** If a service was unregistered mid-unload while a dependent fiber is still unloading, the dependent can still resolve its pinned `BindingChain` from `FiberCold::dependencies` so cleanup hooks can access the service during disposal!

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Redundant `match` in `Scoped::extend` (`src/service/mod.rs`, lines 177–182):**
   - Both arms of `match &self.0` construct `Scoped(ScopedRepr::Split(Box::new((ScopedService::Direct(derived), <use_site>.clone()))))`.
   - **Recommendation:** Simplify to `Scoped::from_direct(derived, self.use_site().clone())`.
2. **Redundant array copy loop in `ServiceRegistryInner::resolve_alias_chain` (`src/service/alias.rs`, lines 215–219):**
   - Allocates a second `[Option<Arc<ServiceBinding>>; MAX_ALIAS_HOPS]` (`out_inters`) and loops `take()`ing every element out of `inters`, even though `inters` is local and never used after `Break`.
   - **Recommendation:** Use `std::mem::replace(&mut inters, [const { None }; MAX_ALIAS_HOPS])` directly.
3. **Duplicated 16-shard `OnceLock` lease-table boilerplate in `TypedEntry::{lease_for, combined_lease_for}` (`src/service/registry.rs`, lines 321–347):**
   - Both methods duplicate the identical `OnceLock` initialization, `downcast_ref`, shard lookup, and `Arc::clone(&self.value).downcast::<S>()` fallback.
   - **Recommendation:** Extract a generic helper `fn get_or_init_lease<S: Service, L: Send + Sync + 'static>(cell: &OnceLock<Box<dyn Any + Send + Sync>>, val: &AnyArc, shard: usize, make: impl FnOnce(Arc<S>) -> L) -> Option<&Arc<PaddedLease<L>>>`.
4. **Duplicated bound-dependency fallback materialization in `src/service/resolve.rs` (lines 548–559 vs 600–611):**
   - `resolve_slot_hashed` and `resolve_slot_hashed_async` repeat the exact same `resolve_bound_dep` -> `is_eager` -> `apply_decorators` -> `apply_alias_decorators` -> `verify_checks_and_return` pipeline.
   - **Recommendation:** Extract a small `finalize_bound_dep(&self, ctx, name, &chain, is_eager, raw, &checks)` helper shared by both paths.
5. **Unnecessary heap allocation in `ServiceRegistryInner::resolve_provider_fiber_id` (`src/service/registry.rs`, line 770):**
   - Allocates `Arc::<str>::from(name)` upfront even when the slot is not an alias (the common case).
   - **Recommendation:** Use `Cow::Borrowed(name)` and only switch to `Cow::Owned` / `Arc<str>` if a `SlotData::Alias` hop is encountered.
6. **Duplicate `PaddedLease<T>` wrapper across `service/{mod,registry,resolve}.rs`:**
   - Uses `crate::context::PaddedLease<T>` instead of `crate::utils::CachePadded<T>` (see also `core-runtime.md` Part 3).
