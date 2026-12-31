# `cordis-fs` — Manifest, Benchmarks & Integration Test Suite

Back to [`cordis-fs` Reference](../cordis-fs.md).

This document covers Part 2 (manifest configuration, dependencies, test harnesses, benchmarks, and coverage map) for:

- `crates/cordis-fs/Cargo.toml` (45 lines)
- `crates/cordis-fs/benches/fs_perf.rs` (794 lines)
- `crates/cordis-fs/tests/perf_bench.rs` (332 lines)
- `crates/cordis-fs/tests/suite/main.rs` (17 lines)
- `crates/cordis-fs/tests/suite/common.rs` (564 lines)
- `crates/cordis-fs/tests/suite/async_io.rs` (1,433 lines)
- `crates/cordis-fs/tests/suite/core_memory.rs` (3,223 lines)
- `crates/cordis-fs/tests/suite/local_and_security.rs` (4,566 lines)
- `crates/cordis-fs/tests/suite/watch_boundary_races.rs` (915 lines)
- `crates/cordis-fs/tests/suite/watch_cache_regression.rs` (321 lines)
- `crates/cordis-fs/tests/suite/watch_hub.rs` (1,149 lines)

---

## `crates/cordis-fs/Cargo.toml` (45 lines)

- **Features (L10–L13)**: `default = ["local", "memory"]`.
  - `local`: enables `cordis-integrity/fs-confinement` plus optional `arc-swap`, `cap-std`, `notify`, `rustix`, `tokio`.
  - `memory`: pure-Rust in-memory provider (zero extra dependencies; works on `wasm32`).
- **Core dependencies (L15–L22)**: `cordis-core`, `cordis-integrity` (`default-features = false`), `fast-glob`, `futures-util` (`features = ["io"]`), `percent-encoding`, `serde`, `url` (`features = ["serde"]`).
- **Target-gated dependencies (L24–L31)**:
  - `not(target_arch = "wasm32")`: `arc-swap`, `cap-std`, `notify`, `tokio` (`rt`, `time`).
  - `unix`: `rustix`.
- **Dev dependencies & targets (L33–L44)**: `serde_json`, native `tokio` (`macros`, `rt`, `time`), `[[bench]] name = "fs_perf" test = false`, `[lints] workspace = true`.

---

## `crates/cordis-fs/benches/fs_perf.rs` (794 lines)

### Role

Manual micro-benchmark harness (run via `cargo bench --bench fs_perf` or `--ignored` test functions; 8 `#[ignore]` benchmark functions, `test = false` in `Cargo.toml`). Measures latency/throughput across `MemoryFs`, `LocalFs` (confined vs unconfined), `RootCache` / `ConfinedDir`, and `LocalWatchHub` / Linux `inotify`.

### Benchmarks & Line Ranges

| Function                                            | Lines     | What It Measures                                                                                                                                                   |
| --------------------------------------------------- | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `bench_ms`                                          | L31–L45   | Warmup + timed iteration helper returning elapsed milliseconds.                                                                                                    |
| `bench_fs_perf`                                     | L47–L121  | Baseline `MemoryFs` and `LocalFs` read/write/stat/readdir/walk throughput.                                                                                         |
| `bench_confined_vs_unconfined`                      | L122–L248 | Head-to-head comparison of `LocalFs::confined` vs ambient `LocalFs::new` for `stat`, `read_bytes`, `resolve_and_stat_batch`, `resolve_and_open_batch`, and `walk`. |
| `bench_confined_root_depth_and_small_read`          | L249–L333 | Confinement overhead vs directory depth (verifying O(1) `RootCache` + `WATCH_ACTIVE` syscall-free hit path) and `SMALL_READ_STACK` (4 KiB) small-file reads.       |
| `bench_watch_hub_recursive_downgrade_and_unwatch`   | L334–L402 | `LocalWatchHub` / `OsWatchTable` recursive -> non-recursive downgrade and unwatch cost on nested trees.                                                            |
| `bench_watch_hub_prune_and_unconfined_policy`       | L403–L558 | Linux `PRUNE_SLICE_DIRS` pruning throughput and unconfined `CanonDirCache` policy evaluation latency.                                                              |
| `bench_linux_inotify_reader_burst_10k`              | L559–L682 | Direct `rustix::fs::inotify` reader burst handling under 10,000 rapid filesystem mutations (verifying `ArcSwap<WdMap>` + `OverflowState`).                         |
| `bench_linux_sibling_latency_under_500_dir_subtree` | L683–L794 | Event delivery latency on a sibling watcher while a 500-directory subtree is being recursively watched/pruned (`WATCH_SLICE_DIRS` / `PRUNE_SLICE_DIRS` fairness).  |

---

## `crates/cordis-fs/tests/perf_bench.rs` (332 lines)

### Role

Standalone integration-test micro-benchmarks (`#[ignore]`, 2 tests) exercising `MemoryFs` and `MemoryWatchHub` hot paths without requiring the `[[bench]]` target.

### Coverage

- **L1–L273**: `MemoryFs` bulk operations (`write_bytes`, `read_bytes`, `stat`, `walk`, `glob`, conditional `if_match`, and copy/rename).
- **L274–L332 (`bench_memory_watch_hub`)**: Benchmarks `MemoryWatchHub` event fanout and ancestor-bucket routing with many concurrent watchers.

---

## `crates/cordis-fs/tests/suite/main.rs` (17 lines)

### Role

Single consolidated integration test binary (`#![forbid(unsafe_code)]`) wiring all 7 test modules plus the shared workspace `common_temp_dir` helper:

- Always compiled: `async_io`, `common`, `core_memory`.
- `#[cfg(feature = "local")]`: `common_temp_dir` (`#[path = "../../../../tests/common_temp_dir.rs"]`), `local_and_security`.
- `#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]`: `watch_boundary_races`, `watch_cache_regression`, `watch_hub`.

---

## `crates/cordis-fs/tests/suite/common.rs` (564 lines)

### Role

Shared test utilities, mock/wrapper providers, and reusable fixtures imported across all `tests/suite/*` modules:

- **URL & stream helpers**: `mem_url`, `file_url`, `collect_stream`, `chunked_stream`, error-code assertion helpers.
- **Custom test providers**: Minimal/mock `FsProvider` implementations for testing `Fs` service fallback paths (e.g., providers without native `atomic`, `exclusive`, `append`, `conditional`, `walk`, `copy_with`, or `resolve_and_stat_batch`), interceptor hooks (`FsInterceptor`), and custom `FsPolicy` configurations.
- **Temp directory & watch helpers** (`#[cfg(feature = "local")]`): `TestDir` wrapper around `common_temp_dir`, event collector/waiter (`wait_for_event`, `wait_for_ready`, `assert_no_event`), and Unix symlink/FIFO/permission helpers.

---

## `crates/cordis-fs/tests/suite/async_io.rs` (1,433 lines — 16 tests)

### Role

Exercises `FileRef` (`src/service/file_ref.rs`) and `FileHandle` implementations (`MemoryFileHandle` and `LocalFileHandle`) across all async I/O traits and edge cases:

- `futures_util::io::{AsyncRead, AsyncWrite, AsyncSeek}` cursor tracking, partial reads/writes, `SeekFrom::{Start, Current, End}`, negative/out-of-bounds seeks, and flush/close behavior.
- Positional `read_at` / `write_at` and vectored `read_vectored_at` / `write_vectored_at` (including multi-buffer splits, empty buffers, `MAX_READ_AT_LEN` clamping, and `max_read_bytes` cumulative enforcement).
- `append_write` / `append_write_vectored` atomic end-of-file writes and returned position accuracy.
- Advisory locking (`lock`, `lock_shared`, `try_lock`, `try_lock_shared`, `unlock`), shared/exclusive contention, async waiter wakeup on unlock/drop, and handle close/drop semantics.
- `FileRef` metadata (`stat`, `truncate`, `set_permissions`, `set_times`, `sync_data`, `sync_all`) and interceptor/policy enforcement.

---

## `crates/cordis-fs/tests/suite/core_memory.rs` (3,223 lines — 74 tests)

### Role

Comprehensive unit and integration suite for the core abstractions (`error`, `entry`, `path`, `glob`, `filter`, `intercept`, `provider`, `watcher`), `Fs` service layer (`service/*`), and `MemoryFs` (`memory/*`):

- **Path & URL normalization**: `normalize_url`, `join_url`, `dirname_url`, `basename_url`, `relative_url`, `is_subpath`, percent-encoding, dot-segment collapsing, trailing slashes, and cross-scheme rejection.
- **Glob & filter**: `GlobMatcher` (`*`, `**`, `?`, character classes, brace expansion, `match_base`, case sensitivity, invalid pattern errors) and `WatchFilter` / `CompiledWatchFilter` (`include`/`exclude` precedence, `may_match` directory pruning, `is_temporary_file`).
- **Errors & options**: `FsError` / `FsErrorCode` serialization, `cause` chaining, `WriteOptions` / `OpenOptions` validation (`exclusive` + `append`, `if_match` + `exclusive`, etc.).
- **Service layer (`Fs`)**: Mount routing (longest-prefix matching, mount overlap, unmount), `FsInterceptor` (`before`/`after`, `Deny`, `Rewrite`), `FsPolicy` (`FsPermissionSet`, prefix allow/deny, `WATCH` confinement), fallback `atomic` writes (temp file + rename), fallback `copy_tree` (files, dirs, symlinks, `force`, `error_on_exist`, `preserve_timestamps`, filters), `TempFile` / `TempDir` (`Builder`, prefix/suffix, `keep()`, async drop cleanup), `walk` & `glob` (`min_depth`, `max_depth`, `follow_symlinks`, cycle detection, `same_fs`, `filter_entry`, `exclude`).
- **`MemoryFs`**: Full CRUD, range reads, `if_match` version tags, symlinks (`symlink`, `read_link`, `realpath`, symlink loops), hard links (shared `FileData`), `readdir`, `mkdir`, `rename` (including directory move and overwrite edge cases), `remove` (non-empty dir error vs recursive), `MemoryWatchHub` (direct/recursive watchers, `Create`/`Modify`/`Remove`/`CreateDir`/`RemoveDir` events, filter & policy gating).

---

## `crates/cordis-fs/tests/suite/local_and_security.rs` (4,566 lines — 85 tests)

### Role

Largest test module in the crate; validates `LocalFs`, `confine::*`, `safe_open::*`, and end-to-end symlink/confinement security invariants:

- **Full `LocalFs` CRUD & parity with `MemoryFs`**: `read`, `read_bytes`, `write` (atomic/non-atomic, exclusive, append, `if_match`, `sync`, `mode`), `truncate`, `set_permissions`, `set_times`, `copy`/`copy_with` (including self-copy safety), `rename`, `remove`, `remove_sync`, `mkdir` / `mkdir_with_mode` (L4516), `readdir`, `stat`, `statfs`, `realpath`, `resolve_and_stat`, `resolve_and_stat_batch`, `resolve_and_open_batch` (inline vs stream promotion), `symlink`, `read_link`, `hard_link`.
- **Confinement & symlink-escape hardening**:
  - `LocalFs::confined(root)` and `OpContext` root merging (attempting to loosen via `OpContext` fails; narrowing succeeds).
  - Escape attempts via `..`, absolute symlinks pointing outside root, relative symlinks traversing above root, dangling symlinks, chained symlinks (`MAX_LINKS = 40`), leaf symlinks during atomic writes, and FIFO/non-regular file opens (`O_NONBLOCK` / `ENXIO` -> `NotSupported`).
  - Single-file confinement roots (`ConfinedRoot::File`) and missing-root ancestor resolution.
  - `confine::*` & `safe_open::*` boundary tests (L4446): `normalize_confined_rel_path`, `canonicalize_confined`, `canonicalize_best_effort`, `read_bounded_*`, `open_*_nofollow`, `create_dir_all_leaf_nofollow`, `write_file_atomic_nofollow`.
- **Native walk & limits**:
  - Unreadable subdirectory continuation with exact error URL (L4182), root init error termination (L4223), `max_open` FD bounding on deep trees (L4252) and across symlink jumps (L4320).
  - `max_read_bytes` enforcement across `read_bytes`, `read`, `resolve_and_open_batch`, and `LocalFileHandle::read_at`/`read_vectored_at`.
  - `is_temporary_file` UTF-8 boundary checks (L4342), version-tag chaining on `write`/`write_bytes` (L4370), and `TempFile` builder suffix/permissions/keep (L4410).

---

## `crates/cordis-fs/tests/suite/watch_boundary_races.rs` (915 lines — 9 tests)

### Role

Targeted Linux `inotify` and `CanonDirCache` race-condition regression suite (all 9 tests verify subtle concurrency invariants in `os_watch.rs` and `watcher/mod.rs`):

| Test                                                                                           | Lines     | Invariant Verified                                                                                                                 |
| ---------------------------------------------------------------------------------------------- | --------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `linux_inotify_rewatch_during_pending_unwatch_pruning_keeps_emitting_events`                   | L30–L167  | Re-watching a directory while its old `wd` is queued in `pending_unwatch` does not remove the newly registered watch.              |
| `interleaved_multi_cookie_renames_preserve_watch_maps_and_event_delivery`                      | L168–L284 | Interleaved `MOVED_FROM`/`MOVED_TO` cookies in `pending_renames` pair accurately without corrupting `os_dirs`/`wd_map`.            |
| `canon_dir_cache_eviction_past_4096_dirs_stays_bounded_and_delivers_events`                    | L285–L354 | Evicting past `MAX_CANON_CACHE` (4,096) keeps memory bounded and continues delivering events.                                      |
| `linux_inotify_wd_reuse_during_deferred_step_unwatch_keeps_active_watches_alive`               | L355–L441 | Kernel `wd` integer reuse during deferred `step_unwatch` does not evict a live path sharing the reused `wd`.                       |
| `linux_interleaved_directory_renames_pair_all_cookies_without_duplicate_create_dir`            | L442–L523 | Multi-directory interleaved renames emit accurate events without duplicate `CreateDir`.                                            |
| `linux_nested_recursive_watch_during_pending_watch_traversal_delivers_events_to_both_watchers` | L524–L750 | Adding a nested recursive watcher while an ancestor's `pending_watch` slice is still in progress delivers events to both watchers. |
| `linux_enospc_rollback_preserves_reused_watch_descriptors`                                     | L751–L811 | `rollback_linux_added` on `ENOSPC` skips `wd`s already present in `wd_map`.                                                        |
| `linux_ancestor_recursive_watch_during_nested_burst_queueing_preserves_pending_subtrees`       | L812–L883 | Adding an ancestor recursive watcher during nested burst directory creation drains/preserves overlapping `pending_watch` subtrees. |
| `linux_deleted_and_recreated_nested_recursive_root_descends_on_ancestor_watch`                 | L884–L915 | Deleting and recreating a nested recursive root re-watches its new descendants via the ancestor watch.                             |

---

## `crates/cordis-fs/tests/suite/watch_cache_regression.rs` (321 lines — 6 tests)

### Role

Regression suite for `RootCache`, `RootWatchHub`, and `ConfinedDir::is_still_valid()` (`src/local/confinement/watch_cache.rs`):

| Test                                                                          | Lines     | Invariant Verified                                                                                                                                            |
| ----------------------------------------------------------------------------- | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pinned_root_cache_recovers_after_invalidation_and_drops_evicted_fds`         | L14–L74   | Pinned `ArcSwapOption` slot recovers after `invalidate_path` and drops evicted `CapDir` fds promptly.                                                         |
| `shared_parent_recreated_root_detects_subsequent_ancestor_symlink_swap`       | L75–L119  | Recreating a root under a shared parent still detects later ancestor symlink swaps.                                                                           |
| `untouched_sibling_root_evicts_stale_handle_after_ancestor_rename`            | L120–L156 | Renaming a shared ancestor detaches and evicts cached handles of untouched sibling roots.                                                                     |
| `healthy_sibling_mutations_keep_parent_watch_live_and_detect_later_swap`      | L157–L195 | Normal sibling file mutations (`Create`) only mark `WATCH_DIRTY` (not `WATCH_DETACHED`), keeping the parent watch live for subsequent symlink swap detection. |
| `pinned_root_cache_concurrent_reads_and_invalidations_recover_cleanly`        | L196–L260 | Concurrent reads and `invalidate_path` churn on a pinned root never deadlock or return stale handles.                                                         |
| `concurrent_confined_reads_and_eviction_churn_never_resurrect_detached_watch` | L261–L321 | `WATCH_GEN_STEP` + CAS in `is_still_valid()` prevents resurrecting a `WATCH_DETACHED` / `WATCH_EVICTED` watch under concurrent reads.                         |

---

## `crates/cordis-fs/tests/suite/watch_hub.rs` (1,149 lines — 15 tests)

### Role

End-to-end tests for `LocalWatchHub`, `OsWatchTable`, watcher quotas, multi-tenant isolation, and background thread lifecycle (`src/local/watcher/{mod,hub,os_watch}.rs`):

- **Multiplexing & shutdown (L72, L448)**: 200 concurrent watchers multiplexed onto a single `"cordis-fs-watcher"` thread; clean thread exit when all watchers are disposed or pruned as dead.
- **Tenant isolation, downgrade & quota (L196, L776, L825)**: Policy/confinement isolation between watchers sharing the same OS watch; `max_watchers` quota enforcement and immediate slot release on async error callback or pre-ready disposal.
- **Inotify quota fallback (L399)**: `ConfinedDir` falls back cleanly to `dir_is_live()` when inotify watches are exhausted.
- **Tree downgrade, unwatch & descriptor leak checks (L542, L597, L630, L687, L736, L905)**: Deep tree recursive -> non-recursive downgrades and ancestor unwatches release unneeded watches, preserve nested descendants with zero dropped events under concurrent writes, and avoid FD leaks across repeated cycles.
- **Unconfined policy caching & Linux sliced watching (L984, L1062, L1107)**: `CanonDirCache` invalidation on symlinks/renames; `WATCH_SLICE_DIRS` burst nested directory creation, create/delete races, and renamed subtree re-watching.
