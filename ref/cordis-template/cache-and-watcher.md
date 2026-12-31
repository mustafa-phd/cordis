# `crates/cordis-template/`: Cache, Sharded Resolution & Filesystem HMR Watcher

Covers:

- `crates/cordis-template/src/cache/path.rs` (49 lines)
- `crates/cordis-template/src/cache/evict.rs` (267 lines)
- `crates/cordis-template/src/cache/resolved.rs` (452 lines)
- `crates/cordis-template/src/cache/mod.rs` (554 lines)
- `crates/cordis-template/src/cache/watcher.rs` (166 lines)

---

## Part 2: Detailed File-by-File Reference

### 1. `crates/cordis-template/src/cache/path.rs`

Pure-lexical path canonicalization (no filesystem I/O, wasm32-safe).

- **`normalize_path(path: &Path) -> PathBuf` (L5-23)**: Collapses `.` and `..` components lexically while preserving leading `/` (absolute) or leading `..` (relative).
- **`resolve_import_path(base_file: &Path, import_spec: &str) -> PathBuf` (L25-33)**: Resolves relative `./` / `../` component imports against `base_file.parent()` and normalizes the result.
- **`normalize_namespace_str(raw: &str) -> Option<String>` (L35-49)**: Rejects empty strings, backslashes, NUL bytes, leading `/` (absolute), or `..` traversal; normalizes `.` segments and joins with `/` so distinct namespaces (`foo-bar`, `foo_bar`, `foo/bar`, `foo.bar`) remain collision-free while `foo/./bar` canonicalizes to `foo/bar`.

---

### 2. `crates/cordis-template/src/cache/evict.rs`

Bounded memory management for artifacts, unbound import placeholders, and late-binding dependency tracking.

#### Constants & Structures

- `MAX_CLOCK_SECOND_CHANCES: usize = 8` — bounds CLOCK eviction scan work per insertion.
- **`WaitingDeps` (L18-135)**:
  - Tracks cached parent `TemplateId`s waiting on missing/unbound imported dependency paths once unbound placeholder entries exceed `2 * max_artifacts`.
  - Maintains `by_path: HashMap<PathBuf, HashSet<TemplateId>>`, `by_parent: HashMap<TemplateId, Vec<PathBuf>>`, and a bounded FIFO order queue (`cap = 2 * max_artifacts`).
  - When `WaitingDeps` overflows (or shrinks via `evict_to`), evicted waiting parents are recorded in **`overflowed_parents: HashSet<TemplateId>`** so late-binding a missing dependency or firing a directory HMR event (`CreateDir`/`RemoveDir`) still relinks/invalidates those parents without unbounded memory growth.
  - `WaitingDeps::by_path` entries survive `remove_path` / watcher `RemoveDir` / `Create` events while the waiting parent remains cached, and are cleaned up only when the parent itself is evicted or all its imports bind.
- **Sequence-Tagged Eviction Queues & CLOCK Algorithm (L137-267)**:
  - `artifact_order: VecDeque<(Blake3Hash, u64)>` and `unbound_order: VecDeque<(TemplateId, u64)>` tag each queue entry with a monotonically increasing sequence number (`seq`) matching the live entry's `order_seq`.
  - On reload or re-unbind, pushing a new `(key, new_seq)` logically moves the entry to the tail in O(1); stale queue entries with mismatched `seq` are skipped during pop, and queues are periodically compacted when stale entries accumulate.
  - **CLOCK Eviction**: Cache reads (`get_by_path`, etc.) set an `AtomicBool` reference bit on the artifact. When `artifacts.len() > max_artifacts`, eviction scans up to `MAX_CLOCK_SECOND_CHANCES` entries, clearing the reference bit and re-queuing hot templates once before evicting the oldest cold template.

---

### 3. `crates/cordis-template/src/cache/resolved.rs`

64-shard lock-free-read resolved component graph cache (`ResolvedCache`) eliminating global write contention during hot reloads.

- **`SHARD_COUNT = 64`**; **`path_shard_idx(path: &str) -> usize` (L249-252)**: FNV-1a 64-bit hash folded via `(h ^ (h >> 32)) & 63`.
- **`ResolvedGraph`**: `Arc<ComponentLibrary>` + dependency version snapshot.
- **`FifoMap` (L30-95)**: Small bounded FIFO map (`MAX_SCOPED_ENTRIES`) for scoped/secondary entries within a shard.
- **`ShardSlot` (L97-247)**:
  - `last: ArcSwapOption<ResolvedEntry>` — lock-free single-pointer read fast path for the hot root template in each shard.
  - `version: AtomicU64` — per-shard invalidation epoch. Unrelated invalidations in shard A never bump shard B's version, preserving cross-shard inserts under concurrent hot reloads.
  - `resolve_lock: Mutex<()>` — singleflight lock serializing cache-miss graph builds per shard so concurrent misses don't stampede.
  - `insert_if_version(expected_ver, entry)` — CAS-style version check ensures a stale graph build that raced with an invalidation is discarded rather than published.
- **`ResolvedCache` (L254-452)**:
  - `shards: [ShardSlot; 64]` for per-root `render_context_for(path)` lookups.
  - `all: ArcSwapOption<ResolvedGraph>` + `all_lock` for whole-cache `render_context()` lookups. Supports **delta-patching** on leaf template updates (mutating/replacing only the changed entry when `overflowed_parents` is empty) instead of rebuilding the entire graph.
  - `invalidate_paths(paths)` bumps only the affected shards' versions and updates/clears `all`.

---

### 4. `crates/cordis-template/src/cache/mod.rs`

Content-addressed BLAKE3 template cache with reverse-dependency graph, lazy directory index, and `IntegrityLedger` synchronization.

- **Key Types (L18-115)**:
  - `TemplateId(u64)` — stable interned identifier per normalized template path.
  - `TemplateArtifact` — `{ template: Arc<CompiledTemplate>, ref_count: usize, referenced: AtomicBool, order_seq: u64 }`.
  - `TemplateEntry` — `{ id: TemplateId, path: PathBuf, hash: Option<Blake3Hash>, deps: Vec<TemplateId>, rev_deps: HashSet<TemplateId>, order_seq: u64 }`.
  - `CacheStats` — `{ artifact_count, entry_count, max_artifacts, hits, misses, evictions }`.
- **`DirIndex` (native-only, L117-198)**:
  - Lazily initialized on the first directory invalidation (`invalidate_dir`), indexing every ancestor directory component of every cached template and waiting dependency path.
  - Ensures component-boundary matching (`/app/comp` never matches `/app/components/b.cordis`), handles `.cordis` directory names (`/app/foo.cordis/bar.cordis`), cleans up empty ancestor buckets, and supports `include_relative = true` for root directory removals.
- **`TemplateCache` Core Operations (L200-554)**:
  - `compile_and_insert(path, source)` / `compile_and_insert_with_props(path, source, schema)` / `insert_compiled(path, compiled)`:
    - Deduplicates identical compiled templates by `Blake3Hash` in `artifacts: HashMap<Blake3Hash, TemplateArtifact>`.
    - Binds `Frontmatter::imports` into `deps` / `rev_deps` (handling mid-loop unbound stub pruning and duplicate imports safely).
    - Relinks any waiting parents from `WaitingDeps` or `overflowed_parents` (pruning `overflowed_parents` only when all of a parent's missing imports are resolved).
    - Records digest in optional `IntegrityLedger` (`with_ledger` / `ledger_snapshot`).
    - Invalidates transitive reverse dependents in `ResolvedCache` and returns affected `Vec<TemplateId>`.
  - `reload_source(path, source)` — recompiles and returns `(Arc<CompiledTemplate>, Vec<TemplateId>)` of transitively affected templates.
  - `remove_path(path)` / `invalidate(id)` / `invalidate_dir(dir, include_relative)` — evicts entries, decrements artifact ref-counts, updates `DirIndex` & `ResolvedCache`, and returns all affected `TemplateId`s.
  - `set_max_artifacts(limit)` — dynamically resizes capacity, running CLOCK eviction and `WaitingDeps::evict_to`.

---

### 5. `crates/cordis-template/src/cache/watcher.rs`

Compiled only under `#[cfg(not(target_arch = "wasm32"))]`. Bridges `cordis_fs::Watcher` filesystem events into `TemplateCache` invalidations.

- **`is_template_path(path: &Path) -> bool` (L14-18)**: Returns `true` for `.cordis` and `.astro` extensions (case-insensitive). Used by `cordis-cli/src/runtime/mod.rs:408` and `crates/cordis-cli/src/hmr/{watch,reload}.rs`.
- **`TemplateWatchEviction` (L20-26)**:
  - `Immediate` (default): Evicts on `Create`, `Modify`, `Remove`, `Rename`, `Any`.
  - `OnRemoveOnly`: Evicts cache entries only on `Remove`/`RemoveDir` while still notifying the listener on `Create`/`Modify` (used by `cordis-cli/src/hmr/watch.rs:51` so HMR can recompile-and-swap atomically without transient 404s).
- **`TemplateWatchOptions` (L28-36)**: `{ root_dir: Option<PathBuf>, eviction: TemplateWatchEviction, debounce_ms: Option<u64> }`.
- **`TemplateWatchInvalidation` (L38-44)** & **`InvalidationListener` (L46)**: `{ path: PathBuf, kind: WatchEventKind, invalidated: Vec<TemplateId> }`.
- **`TemplateWatcher` (L48-166)**:
  - Constructors: `watch`, `watch_with_options`, `attach`, `attach_with_options`.
  - **Symlink & Root Confinement (`attach_inner`, L70-156)**: Tracks both current and previous canonical root (`cur`/`prev`) so symlink-swapped root directories stay confined; maps `file://` and `mem://` watcher URLs into normalized paths; handles file events (`remove_path`) and directory events (`CreateDir`/`RemoveDir` -> `invalidate_dir` including `overflowed_parents` and relative-path root eviction).
  - **`dispose(&self)` & `Drop`**: Idempotently unsubscribes from `cordis_fs::Watcher`.

---

## Part 3: Exaggerated / Redundant Code Notes (`cache/` & `watcher.rs`)

1. **Dead `#[cfg(target_arch = "wasm32")]` Branch (`src/watcher.rs:74-82`)**: `watcher.rs` is already gated by `#[cfg(not(target_arch = "wasm32"))]` in `src/lib.rs:13-14`. The inner `#[cfg(not(target_arch = "wasm32"))]` / `#[cfg(target_arch = "wasm32")]` inside `attach_inner` is dead code and can be removed.
