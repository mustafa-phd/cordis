# `crates/cordis-fs` — `MemoryFs` In-Memory VFS Reference (`src/memory/*`)

> Covers the 5 files under `crates/cordis-fs/src/memory/` (gated by `#[cfg(feature = "memory")]`): `mod.rs`, `handle.rs`, `ops.rs`, `provider.rs`, and `watch.rs`. Compiles cleanly on both native and `wasm32-unknown-unknown` targets with zero OS dependencies.

---

## 1. `src/memory/mod.rs` (462 lines)

- **Imports**: `std::collections::BTreeMap`, `std::sync::{Arc, RwLock, atomic::{AtomicU64, Ordering}}`, `url::Url`, `cordis_core::{FastMap, FastSet, lock::{read, write}, now_epoch_ms}`, `crate::entry::*`, `crate::error::*`, `crate::path::{assert_location, encode_segment_into, percent_decode_segment}`.
- **Submodules**: `handle`, `ops`, `provider`, `watch`.
- **Quota Constants**:
  - `MemoryFs::DEFAULT_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024` (64 MiB)
  - `MemoryFs::DEFAULT_MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024` (512 MiB)
  - `MemoryFs::DEFAULT_MAX_ENTRIES: usize = 100_000`
  - `MAX_SYMLINK_DEPTH: usize = 40` (POSIX `SYMLOOP_MAX` parity)
- **Core Data Model**:
  - `FileNode`: `{ data: Arc<Vec<u8>>, mtime_ms: i64, atime_ms: i64, birthtime_ms: i64, mode: u32, version: u64, ino: u64 }`.
    - **Copy-on-Write (`Arc<Vec<u8>>`)**: `MemoryFs::copy` clones the `Arc<Vec<u8>>` in O(1); subsequent writes/appends/truncates call `Arc::make_mut(&mut node.data)` so copies are isolated without upfront memcpy.
    - **POSIX Inode Handles**: `MemNode::File(Arc<RwLock<FileNode>>)` lets `MemFileHandle` hold a direct `Arc<RwLock<FileNode>>` to the inode. Unlinking or atomically replacing a path detaches the directory entry while open handles keep reading/writing the unlinked inode (and its bytes remain accounted against `total_bytes` until the last `Arc` drops!).
  - `MemNode`: `File(Arc<RwLock<FileNode>>)` | `Dir { mtime_ms, atime_ms, birthtime_ms, mode, ino }` | `Symlink { target: String, mtime_ms, atime_ms, birthtime_ms, mode, ino }`.
  - `MemKey`: Normalized `(root_prefix: String, rel_path: String)` — supports arbitrary schemes and multi-authority roots (`memory:///`, `mem2://host/`, `memory://root-0/`).
  - `MemState`:
    - `nodes: FastMap<MemKey, MemNode>` — O(1) path lookup (using randomized `FastBuildHasher` for untrusted-path hash-DoS resistance).
    - `children: FastMap<MemKey, FastSet<String>>` — O(1) parent-to-direct-children index, ensuring `readdir` and `walk` are O(children) rather than O(total nodes).
    - `total_bytes: u64`, `entry_count: usize`, `next_ino: u64`, `next_version: u64`.
    - `unlinked_bytes: Arc<AtomicU64>` — tracks bytes held by unlinked-but-still-open `MemFileHandle`s so quota enforcement cannot be bypassed by unlinking open handles.
  - `MemoryTree` (lines 45–65): Ergonomic builder enum `File(Vec<u8>)` | `Dir(BTreeMap<String, MemoryTree>)` with `MemoryTree::text()`, `MemoryTree::bytes()`, `MemoryTree::dir()` for `MemoryFs::populate()`.
- **Public API on `MemoryFs`**:
  - `new()`, `with_max_file_bytes(u64)`, `with_limits(max_file_bytes, max_total_bytes, max_entries)`, `max_file_bytes()`, `max_total_bytes()`, `max_entries()`, `total_bytes()`, `entry_count()`, `populate(&self, base_url, tree) -> FsResult<()>`.
- **Internal Helpers**:
  - `parse_key(url: &Url) -> FsResult<MemKey>`: Rejects invalid percent-encoding, `.`/`..`, and `%2F`.
  - `key_to_url(key: &MemKey, is_dir: bool) -> Url`: Percent-encodes segments cleanly via `encode_segment_into`.
  - `resolve_symlinks(state, key, follow_last) -> FsResult<MemKey>`: Iteratively resolves intermediate (and optionally leaf) symlinks up to `MAX_SYMLINK_DEPTH = 40`, supporting both relative (`../target`) and root-relative (`/abs/path`) targets; returns `InvalidPath` on loops.
  - `check_byte_quota(state, old_bytes, new_bytes)` & `check_entry_quota(state, added_entries)` — atomic pre-checks before mutating `nodes` or `FileNode` buffers.

---

## 2. `src/memory/handle.rs` (189 lines)

- **Imports**: `std::sync::{Arc, RwLock, atomic::{AtomicBool, Ordering}}`, `url::Url`, `cordis_core::{lock::{read, write}, now_epoch_ms}`, `crate::entry::*`, `crate::error::*`, `crate::provider::{BoxFuture, FileHandle}`, `super::{FileNode, MemKey, MemoryFs}`.
- **Type**: `MemFileHandle`:
  - Fields: `fs: Arc<MemoryFs>` (or state/limits/hub `Arc`s), `node: Arc<RwLock<FileNode>>`, `key: MemKey`, `url: Url`, `can_read: bool`, `can_write: bool`, `append: bool`, `closed: AtomicBool`.
- **Methods & Rationale**:
  - `check_access(&self, allowed: bool, op: &str) -> FsResult<()>`: Checks `closed` (`InvalidPath`) then `allowed` (`PermissionDenied`).
  - `mutate_node(&self, f)`: Acquires `MemState` + `FileNode` locks in a consistent lock order (`MemState` -> `FileNode`) to prevent deadlocks, enforces `max_file_bytes` and `max_total_bytes` atomically before resizing, updates `total_bytes` (or `unlinked_bytes` if the node is no longer linked at `self.key`), bumps `version` and `mtime_ms`, and emits `WatchEventKind::Modify` _only if the inode is still linked at `self.key`_ (matching POSIX: unlinked handle writes do not emit path watch events).
  - `write_slices_impl(offset, bufs)` & `write_vectored_impl(offset, bufs)`: Supports arbitrary `offset` (zero-filling gaps past EOF) and atomic quota checks across all slices (note: `write_vectored_impl` has a redundant `check_access` call — see Part 3, Finding #5).
  - `Drop`: If the handle holds the last reference to an unlinked `FileNode`, decrements `unlinked_bytes` so total byte quota is reclaimed immediately upon drop.
  - Implements `FileHandle`: `read_at`, `read_vectored_at`, `write_at`, `write_vectored_at`, `truncate`, `stat`, `set_permissions`, `set_times`, `sync_data` (no-op), `sync_all` (no-op), `close`.

---

## 3. `src/memory/ops.rs` (303 lines)

- **Imports**: `std::collections::VecDeque`, `std::sync::Arc`, `url::Url`, `cordis_core::{FastSet, lock::{read, write}, now_epoch_ms}`, `crate::entry::*`, `crate::error::*`, `crate::provider::ProviderWalkSpec`, `super::{FileNode, MemKey, MemNode, MemoryFs, key_to_url, parse_key, resolve_symlinks}`.
- **Internal Operations**:
  - `write_inner(url, data, opts)` (lines 18–110):
    - Validates `atomic && append` and `exclusive && if_match.is_some()` upfront (`InvalidPath`).
    - Resolves parent symlinks, checks `exclusive` (`AlreadyExists`) and `if_match` (`VersionMismatch`), enforces byte + entry quotas.
    - When `opts.atomic == true`, replaces the `Arc<RwLock<FileNode>>` with a brand-new inode (so existing open `MemFileHandle`s continue reading the old snapshot, matching POSIX atomic rename).
    - When `opts.atomic == false`, mutates the existing `FileNode` in place (with `Arc::make_mut` for CoW isolation).
    - Emits `Create` or `Modify` to `MemWatchHub`.
  - `mkdir_inner(url, recursive, mode)` (lines 112–165):
    - Creates intermediate directories when `recursive == true`, masking `mode` with `0o7777` (default `0o755`), preserving existing parent modes, and emitting `CreateDir` in creation order with _resolved_ canonical URLs (even when traversing through symlinks).
  - `remove_inner(url, recursive)` (lines 167–210):
    - Rejects trailing `/` on symlinks (`NotADirectory`) and non-empty directories when `!recursive` (`DirectoryNotEmpty`).
    - Recursively removes subtree via `children` index, reclaims `total_bytes` (transferring still-open unlinked file sizes to `unlinked_bytes`), and collects `Remove`/`RemoveDir` events to dispatch after releasing the write lock.
  - `rename_inner(src, dst)` (lines 212–265):
    - Rejects renaming a directory into its own descendant, enforces empty-dir replacement rules, moves directory subtree keys and `children` index entries atomically, and emits `Remove`/`RemoveDir` + `Create`/`CreateDir` events for all moved entries.
  - `copy_inner(src, dst, opts)` (lines 267–290): O(1) CoW `Arc::clone(&node.data)` copy with quota check, `force`/`error_on_exist`, and `preserve_timestamps`.
  - `statfs_inner(url)` (lines 292–303): Returns virtual `StatFs` with `bsize = 4096`, `blocks = max_total_bytes / 4096`, `bfree/bavail` derived from remaining byte quota, and `files/ffree` derived from `max_entries - entry_count`.

---

## 4. `src/memory/provider.rs` (444 lines)

- **Imports**: `std::sync::Arc`, `futures_util::stream`, `url::Url`, `cordis_core::lock::{read, write}`, `crate::entry::*`, `crate::error::*`, `crate::provider::*`, `crate::watcher::{WatchDisposer, Watcher}`, `super::{MemoryFs, handle::MemFileHandle, key_to_url, parse_key, resolve_symlinks}`.
- **`impl FsProvider for MemoryFs`**:
  - `capabilities()`: `atomic: true`, `exclusive: true`, `append: true`, `local_confinement: false`, `conditional: { stat: true, read: true, write: true }`.
  - `supported_ops()`: All `true` except `hard_link: false`.
  - `read` / `read_bytes`: Supports `offset`, `length`, and `if_none_match` (returns `not_modified: true` with empty stream on ETag match).
  - `write` / `write_bytes`: Validates `WriteOptions` _before_ polling `ByteStream` (verified by `direct_memory_write_validates_options_before_stream_collection`), enforces streaming byte cap during collection, then delegates to `write_inner`.
  - `stat`, `readdir`, `mkdir`, `mkdir_with_mode`, `remove`, `remove_sync` (returns `Some(self.remove_inner(...))` for synchronous `TempDir`/`TempFile` `Drop`), `rename`, `copy`, `symlink`, `read_link`, `realpath`, `truncate`, `set_permissions`, `set_times`, `statfs`, `open`.
  - `walk(root, spec, ctx)` (lines 315–415): Fast in-memory tree walker operating directly on `MemState::children` without per-entry `Fs` dispatch, supporting `contents_first`, `sort`/`sort_by`, `filter_entry` (called once post-symlink-resolution), `follow_symlinks` (with cycle detection + non-fatal loop errors), `stat: true`, `min_depth`/`max_depth`/`max_entries`, and `exclude`/`leaf_matcher` globs.
  - `resolve_watch_url` & `watch`: Resolves existing symlink prefix for uncreated paths and registers the `Watcher` in `MemWatchHub` (calling `watcher.emit_ready()` immediately).

---

## 5. `src/memory/watch.rs` (160 lines)

- **Imports**: `std::sync::{Arc, RwLock, Weak, atomic::{AtomicU64, Ordering}}`, `url::Url`, `cordis_core::{FastMap, lock::{read, write}}`, `crate::entry::{WatchEvent, WatchEventKind}`, `crate::watcher::{WatchDisposer, Watcher}`.
- **Type**: `MemWatchHub`:
  - `by_prefix: FastMap<String, Vec<WatchSub>>` — indexes watchers by their normalized target URL prefix so unrelated subtree watchers are never scanned on mutations (O(path depth) ancestor lookup instead of O(total watchers)).
  - `WatchSub { id: u64, watcher: Weak<Watcher>, recursive: bool, exact_file: bool }`.
  - `register(prefix, watcher) -> WatchDisposer`: Inserts `Weak<Watcher>` into `by_prefix[prefix]`, returns an idempotent disposer closure that removes by `id` and prunes empty buckets.
  - `notify(events: &[WatchEvent])`:
    - Walks ancestor prefixes of each event URL (exact path -> parent dir -> ... -> root).
    - Dispatches to:
      - Exact-file watchers when `ev.url == prefix` (ignoring sibling/parent events, e.g. `foo/foo` parity).
      - Non-recursive directory watchers for self-events (`ev.url == prefix`) and direct children only (no nested grandchildren).
      - Recursive directory watchers for self-events and all descendants.
    - Evaluates each watcher's `CompiledWatchFilter` (bypassing filter for root self-events) and `FsPolicy`.
    - Collects any dead/closed `Weak<Watcher>` IDs during fanout and prunes them lazily under a write lock (deduplicated per batch so multi-event batches never underflow).
