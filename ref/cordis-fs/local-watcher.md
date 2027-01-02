# `cordis-fs` — Local Watcher, Hub & OS Watch Table

Back to [`cordis-fs` Reference](../cordis-fs.md).

This document covers Part 2 (dependencies, constants, types, functions, interconnections, and line-by-line rationale) for `crates/cordis-fs/src/local/watcher/`:

- `crates/cordis-fs/src/local/watcher/mod.rs` (550 lines)
- `crates/cordis-fs/src/local/watcher/hub.rs` (487 lines)
- `crates/cordis-fs/src/local/watcher/os_watch/` (`mod.rs`, `backend.rs`, `confined_poll.rs`, `linux_inotify.rs`, `notify_backend.rs`, `parent.rs`, `registry.rs`)

---

## `crates/cordis-fs/src/local/watcher/mod.rs` (550 lines)

### Role

Public entry point and per-subscriber state machine for local filesystem watching: defines resource caps, event classification/coalescing (`map_event_kind`, `classify_event_kind`, `merge_event_kind`), overflow tracking (`OverflowState`), bounded LRU-like structures (`KnownDirs`, `CanonDirCache`, `DebounceQueue` backed by `GenQueue`), `Subscriber`, and `watch_path` / `watch_path_with_root`.

### Constants (L30–L39)

| Constant               | Value    | Purpose                                                                                                          |
| ---------------------- | -------- | ---------------------------------------------------------------------------------------------------------------- |
| `MAX_DEBOUNCE_PENDING` | `16_384` | Cap on pending debounced paths per subscriber; excess events emit immediately.                                   |
| `MAX_KNOWN_DIRS`       | `16_384` | Cap on tracked known subdirectories per subscriber (used to distinguish `RemoveDir` vs `Remove` after deletion). |
| `MAX_CANON_CACHE`      | `4_096`  | Cap on unconfined directory canonicalization cache (`CanonDirCache`).                                            |
| `MAX_SEED_DEPTH`       | `32`     | Maximum recursion depth for initial/dynamic `KnownDirs` seeding.                                                 |
| `SEED_SLICE_DIRS`      | `32`     | Directories scanned per cooperative seeding slice on the hub thread.                                             |
| `WATCH_SLICE_DIRS`     | `16`     | Linux inotify directories added per cooperative watch slice.                                                     |
| `PRUNE_SLICE_DIRS`     | `256`    | Linux inotify watch descriptors removed per cooperative prune slice.                                             |
| `HUB_CHANNEL_CAPACITY` | `4_096`  | Bounded `mpsc::sync_channel` capacity from OS reader(s) to `HubWorker`.                                          |
| `MAX_OVERFLOW_PATHS`   | `4_096`  | Individual dropped paths tracked before collapsing to parent directories.                                        |
| `MAX_OVERFLOW_DIRS`    | `1_024`  | Collapsed parent directories tracked before escalating to a global overflow (`Any` broadcast).                   |

### Types & Functions

- **`WatcherQuotaSlot` (L41–L54)**: Atomic one-shot (`released: AtomicBool`) decrementer for `LocalFs::active_watchers`. Shared between the `WatchDisposer` and `Subscriber::drop` so quota is released promptly whether a watcher is disposed synchronously or pruned asynchronously on error/close.
- **`OverflowState` (L56–L98)**: Three-tier bounded backpressure aggregator (`paths` -> `collapsed_dirs` -> `global`). Keeps memory bounded even under massive event storms while preserving path locality whenever possible.
- **Public Event Classification & Merging (L103–L137)**:
  - `map_event_kind`: Maps `notify::EventKind` to `WatchEventKind` (`Create`, `Modify`, `Remove`, `Any`; ignores `Access`/`Other`).
  - `classify_event_kind`: Resolves directory vs file semantics using `(exists, is_dir, was_dir)`. Maps `Remove(Folder | Any)` and `Modify(Name(From))` (or `Name(Any | Both)` when `!exists`) to `RemoveDir` if `Folder || was_dir`, else `Remove`. Maps `Name(To | Both | Any)` when `exists && is_dir` to `CreateDir`. Suppresses `Modify | Any` on directories (`None`).
  - `merge_event_kind`: Coalesces sequential events on the same path within a debounce window (`Remove`/`RemoveDir`/`CreateDir` dominate; `Create` + `Modify` stays `Create`; `Remove*`/`CreateDir` + `Modify` preserves the structural event).
- **`GenQueue<T>` (L163–L182)**: Sequence-numbered `VecDeque` with lazy tombstone compaction (`maybe_compact` runs when `queue.len() > live_len * 2 + 256`).
- **`KnownDirs` (L185–L220)**: `BTreeMap<PathBuf, u64>` + `GenQueue` tracking known subdirectories up to `cap`. Supports `BTreeMap::range` O(log N + K) `remove_subtree(prefix)`.
- **`CanonDirCache` (L223–L278)**: Bounded `BTreeMap<PathBuf, (PathBuf, u64)>` caching `std::fs::canonicalize` results for unconfined policy-checked watchers. Invalidates subtrees on remove/rename and symlinks.
- **`DebounceQueue` (L281–L318)**: Per-subscriber coalescing queue (`FastHashMap<PathBuf, (WatchEventKind, u64)>` + `GenQueue<(Instant, PathBuf, u64)>`). Emits immediately if `debounce.is_zero()` or `pending.len() >= MAX_DEBOUNCE_PENDING`.
- **`Subscriber` (L320–L498)**:
  - Holds `id`, `hub_epoch`, `hub_released`, `quota_slot`, `root`, `is_file`, `recursive`, `target_file`, `filter`, `conf: Option<ConfinedRoot>`, `debounce`, `deb`, `scheduled_due`, `known_dirs`, `pending_seed`, `weak: Weak<Watcher>`, `last_refresh_gen`, `last_refresh_ok`.
  - `seed_slice` (L383–L418): Cooperatively populates `known_dirs` in slices of `SEED_SLICE_DIRS` (32), respecting `shutdown`, `w.is_closed()`, `hub_released`, `MAX_KNOWN_DIRS`, `filter_ok`, and confined `cs.read_dir` vs ambient `std::fs::read_dir`.
  - `handle_path` (L419–L497):
    1. Rejects dead watchers (`Err(())`), non-matching file targets, `is_temporary_file` names, out-of-root/out-of-depth paths, and pre-filter misses.
    2. Refreshes `ConfinedRoot` at most once per `batch_gen` (L431–L439).
    3. Stats via `stat_path` (confined or ambient), skipping non-file/non-dir/non-symlink entries.
    4. Handles `RenameMode::Both` source (`idx == 0`) by checking destination directory status, computing `was_dir`, and running `classify_event_kind`.
    5. Verifies confinement (`cs.resolve_path_buf`) and `FsPolicy::permits(..., WATCH)` (L450–L457).
    6. Updates `known_dirs` (transplanting subtrees on directory rename, seeding newly created directories).
    7. Enqueues into `deb` and returns `(Option<Instant>, bool)` (earliest new due time and whether more seeding is needed).
- **`watch_path` / `watch_path_with_root` (L500–L545)**: Resolves confinement/policy root, stats target (must be regular file or directory), canonicalizes parent/root, compiles `CompiledWatchFilter`, builds `Subscriber` (default debounce 50 ms), and registers with `LocalWatchHub::register`.

---

## `crates/cordis-fs/src/local/watcher/hub.rs` (487 lines)

### Role

Process-wide multiplexed local watcher hub (`LocalWatchHub` + `HubWorker`). Runs a single background OS thread (`"cordis-fs-watcher"`) while any local watcher is active, multiplexing OS events to all matching subscribers via ancestor-path lookup and tearing down cleanly when `active` reaches 0.

### Types & Line-by-Line Rationale

- **`PathBucket` (L4)**: Reuses `crate::watcher::WatchBucket<Subscriber>` (`direct` + `recursive` vectors with O(1) `swap_remove`).
- **`SubLoc` (L6–L10)**: `{ root, recursive, idx }` — O(1) reverse index from subscriber `id` to its slot inside `by_root`.
- **`HubWorker` (L12–L400)**:
  - State: `os_watches: OsWatchTable`, `by_root: FastHashMap<PathBuf, PathBucket>`, `by_id: FastHashMap<u64, SubLoc>`, `due_heap: BinaryHeap<Reverse<(Instant, u64)>>`, `seeding_ids: VecDeque<u64>`, `canon_dirs: CanonDirCache`, `shutdown`, `pending_registers`, `pending_removals`, `batch_gen`.
  - `remove_subscriber` (L78–L98): O(1) swap-remove from `by_root` (updating the swapped subscriber's `SubLoc::idx`), calls `LocalWatchHub::release_active`, drops `Subscriber` (releasing `WatcherQuotaSlot`), and decrements `os_watches.remove(...)`.
  - `drain_control` (L115–L155): Processes `pending_registers` (adding OS watches, running initial `SEED_SLICE_DIRS` slice, checking early close/shutdown, inserting into `by_root`/`by_id`, and emitting `w.emit_ready()`) and `pending_removals`.
  - `visit_matching_path` (L157–L182): Walks `p` and its ancestors via `anc.parent()`, visiting `direct` buckets at `depth <= 1` and `recursive` buckets at every depth, deduplicating by `seen: FastHashSet<u64>`.
  - `emit_any_*` / `emit_overflow` (L184–L209): Clears `canon_dirs` on overflow/rescan and emits `WatchEventKind::Any` to affected subscribers (or globally).
  - `next_due` / `flush_due` (L211–L257): Lazy min-heap scheduler over per-subscriber `DebounceQueue` deadlines; reconciles stale heap entries against `sub.deb.next_due()`.
  - `handle` (L259–L330): Routes notify errors to matching subscribers, handles `ev.need_rescan()`, calls `os_watches.sync_linux_event(&ev)`, invalidates `canon_dirs` on remove/rename, dispatches each path in `ev.paths` to matching ancestor buckets, schedules new debounce deadlines and seeding IDs, and prunes dead subscribers.
  - **`run` event loop (L332–L399)**:
    1. Drains control queues and checks `overflow_flag`.
    2. If cooperative background work is pending (`pending_watch`, `pending_unwatch`, or `seeding_ids`), executes one bounded slice (`WATCH_SLICE_DIRS`, `PRUNE_SLICE_DIRS`, or `SEED_SLICE_DIRS`) and non-blockingly polls `rx.try_recv()`.
    3. Otherwise blocks on `rx.recv()` or `rx.recv_timeout(due - now)` until the next debounce deadline.
    4. Drains up to 256 events in a single batch (`batch_gen += 1`, `reset_watch_budget`), flushes `wd_map` once per batch, and runs `flush_due`.
- **`LocalWatchHub` & `HUB` singleton (L402–L486)**:
  - `HUB: Mutex<LocalWatchHub>` with monotonic `epoch` counter (prevents stale disposers from an old hub generation from decrementing a newly spawned hub).
  - `register` (L420–L453): Lazily starts `OsWatchTable::start` and spawns `"cordis-fs-watcher"` when `hub.slot.is_none()`; queues `sub` in `pending_registers`, wakes worker with `HubMsg::Wake`, and returns a disposer calling `Self::unregister`.
  - `detach_active` / `release_active` / `unregister` (L455–L485): Uses `hub_released.swap(true, AcqRel)` for idempotency. When `slot.active` hits 0, sets `shutdown = true`, clears `hub.slot = None`, and wakes the worker thread so it exits promptly.

---

## `crates/cordis-fs/src/local/watcher/os_watch/` (7 submodules)

### Role

Reference-counted OS watch table (`OsWatchTable`) backed by a custom arena `PathTrie` for O(depth) ancestor-coverage checks and O(depth + D) descendant reassertion. Uses direct `rustix::fs::inotify` on Linux (with a dedicated `"cordis-fs-inotify"` reader thread and lock-free `ArcSwap<WdMap>`) and `notify::RecommendedWatcher` on macOS/Windows/other platforms.

### Linux Direct Inotify Architecture (L18–L185, `#[cfg(target_os = "linux")]`)

- **`LINUX_WATCH_FLAGS` (L19–L27)**: `ATTRIB | CREATE | DELETE | DELETE_SELF | MODIFY | MOVE_SELF | MOVED_FROM | MOVED_TO | DONT_FOLLOW` (never follows symlinks).
- **`run_linux_inotify_reader` (L70–L185)**:
  - Reads raw events from `OwnedFd` into a 16 KiB stack buffer via `rustix::fs::inotify::Reader`.
  - Uses `arc_swap::Cache<Arc<ArcSwap<WdMap>>>` for wait-free `wd -> Arc<Path>` lookups.
  - Handles `QUEUE_OVERFLOW` (emits `Event::new(EventKind::Other).set_flag(Flag::Rescan)`) and ignores `IGNORED`.
  - Pairs `MOVED_FROM` + `MOVED_TO` events by `ev.cookie()` using a bounded `pending_renames` queue (`MAX_PENDING_RENAMES = 64`), emitting `RenameMode::Both` with `[from_path, to_path]` when paired (while still emitting `From` on `MOVED_FROM` and `To` if unpaired).
  - Translates all remaining `LINUX_EMIT_FLAGS` (`MOVE_SELF`, `CREATE`, `DELETE`, `DELETE_SELF`, `MODIFY`, `ATTRIB`) into `notify::Event` values sent via `send_hub_ev` (which records into `OverflowState` if `HUB_CHANNEL_CAPACITY` is full).

### `PathTrie` (L192–L301)

- Arena-allocated (`nodes: Vec<TrieNode>`, `free: Vec<usize>`) path-component trie storing `watch: Option<(PathBuf, bool)>` (bool = `recursive`).
- `insert`, `set_recursive`, `remove` (with upward pruning of empty nodes and full reset when root is empty), `has_recursive_ancestor` (O(depth) check whether an ancestor already covers a path recursively), and non-Linux `maximal_descendants` (collects highest-level watched descendants under an unwatched/downgraded root).

### `OsWatchTable` (L303–L848)

- **`Drop` on Linux (L328–L350)**: Sets `shutdown`, removes all active and pending watch descriptors; if no `remove_watch` succeeded (so the reader thread might still be blocked in `read()`), adds+removes a dummy watch on `"/"` to generate an `IN_IGNORED` event that wakes the reader thread cleanly, then clears and publishes `wd_map`.
- **Linux Incremental Watch / Unwatch & Rollback (L398–L718)**:
  - `publish_wd_map` / `flush_wd_map`: Batch-publishes `Arc<WdMap>` snapshots to the reader thread; `step_watch` publishes _before_ `read_dir` (L458) so newly created children immediately resolve their parent `wd`.
  - `step_watch` / `queue_watch_linux` (L431–L495): Adds up to `budget` inotify watches per slice for dynamically created/moved directories under recursive roots; clears `pending_watch` on `ENOSPC`.
  - `step_unwatch` / `queue_prune_linux` (L497–L526, L632–L651): Walks `os_dirs.range((Excluded(root), Unbounded))`, skipping subtrees still owned by nested recursive watchers, and queues pruned `(path, wd)` pairs for batched `remove_watch`. Checks `!self.os_dirs.contains_key(&p) && self.wd_map.get(&wd) == Some(p)` before removing to stay safe against kernel `wd` reuse!
  - `watch_tree_linux` & `rollback_linux_added` (L547–L629): Synchronously watches a new recursive root and its existing directory tree. On `ENOSPC`, rolls back every newly added `wd` (guarded against `wd` reuse via `!self.wd_map.contains_key(&wd)`). Also drains overlapping `pending_watch` subtrees when encountering an already-watched nested recursive root (L591–L619).
  - `forget_linux_subtree` & `sync_linux_event` (L654–L709): Keeps `os_dirs` and `wd_map` synchronized with live directory creations, deletions, and renames (`Create`, `Name(To|Any|Both|From)`, `Remove`).
- **Ref-counted `add` / `remove` (L720–L846)**:
  - `add`: Upgrades existing non-recursive watch to recursive if needed (`ensure_linux_tree_watch` / `nw.watch(..., Recursive)`), or inserts a new watch (skipping OS watch on non-Linux when `covered` by a recursive ancestor).
  - `remove`: Decrements `recursive` or `non_recursive` refcount and executes `Action::None`, `Action::Unwatch`, or `Action::Downgrade` (recursive -> non-recursive). On Linux, unwatching/downgrading triggers `queue_prune_linux`; on non-Linux, it calls `reassert_descendants` via `PathTrie::maximal_descendants` so nested watchers survive ancestor unwatch/downgrade.
