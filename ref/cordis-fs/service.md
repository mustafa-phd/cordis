# `crates/cordis-fs` — `Fs` Service Layer Reference (`src/service/*`)

> Covers the 7 files under `crates/cordis-fs/src/service/`: `mod.rs`, `io.rs`, `copy.rs`, `file_ref.rs`, `temp.rs`, `walk.rs`, and `watch.rs`. This layer implements URL routing, mount tables, policy enforcement, error redaction, retry backoff, recursive copy, streaming walks, `FileRef`/`OpenedFile` async I/O, RAII `TempDir`/`TempFile`, and watcher lifecycle/remounting.

---

## 1. `src/service/mod.rs` (479 lines)

- **Imports**: `std::sync::{Arc, RwLock, atomic::{AtomicU64, AtomicUsize, Ordering}}`, `url::Url`, `cordis_core::{Scoped, Service, lock::{read, write}}`, `crate::entry::*`, `crate::error::*`, `crate::intercept::{FsIntercept, FsPolicy, FsPermissionSet}`, `crate::path::*`, `crate::provider::*`, `crate::watcher::*`.
- **Submodules**: `copy`, `file_ref`, `io`, `temp`, `walk`, `watch`; re-exports `FileRef`, `OpenedFile`, `PersistError`, `TempDir`, `TempFile`, `TempFileBuilder`, `TextWithVersion`, `WriteSource`.
- **Key Internal Types & Helpers**:
  - `MountEntry { id: u64, prefix: String, is_scheme: bool, provider: Arc<dyn FsProvider> }` — sorted longest-prefix first so nested mounts (e.g. `memory:///src/nested` over `memory:`) win deterministically.
  - `MountGuard` (lines 80–105): RAII guard returned by `Fs::mount()`; `Drop` removes the mount by `id` and calls `reroute_watchers()`.
  - `FsInner`: Shared `Arc` holding `mounts: RwLock<Vec<MountEntry>>`, `next_mount_id`, `watchers: RwLock<Vec<ActiveWatch>>`, `active_watchers: AtomicUsize`, `max_watchers: AtomicUsize` (`usize::MAX` = unlimited).
  - `Fs`: Cheaply cloneable handle holding `inner: Arc<FsInner>`, `base_url: Option<Url>`, `policy: Option<Arc<FsPolicy>>`. Implements `cordis_core::Service` and `Scoped`.
  - `retry_backoff(attempt: u32)` (lines 43–52): Under `feature = "local"`, sleeps `5ms * 2^attempt` (capped) via `tokio::time::sleep` for transient `FsErrorCode::Busy` retries; under non-`local`, resolves immediately (see Part 3, Finding #10).
  - `join_child_url(parent: &Url, name: &str, is_dir: bool) -> FsResult<Url>` (lines 54–78): Encodes child segment names (including Windows `c|` drive-pipe guard) and appends `/` when `is_dir` is true.
  - `is_trailing_dir(url: &Url) -> bool` (lines 138–146): Detects trailing `/` on non-root hierarchical URLs.
  - `Fs::with_base_url`, `Fs::with_intercept`, `Fs::with_policy`, `Fs::with_max_watchers`, `Fs::set_max_watchers`, `Fs::max_watchers`, `Fs::scope`, `Fs::resolve` (lines 180–285).
  - `Fs::prep_confined(&self, input, required_perm) -> FsResult<(Url, Arc<dyn FsProvider>, OpContext)>` (lines 290–355):
    1. Resolves `input` via `resolve_path` + `assert_location`.
    2. **Security-critical ordering**: Evaluates `self.policy.permits(&url, required_perm)` _before_ mount lookup so denied paths return `InterceptDenied` instead of leaking whether a mount exists (`NoProvider`).
    3. Builds `OpContext` from `policy.confinement_root(&url, required_perm)` (converting `file:` confinement root URLs to `PathBuf` when applicable).
    4. Looks up the winning `Arc<dyn FsProvider>` from `self.mounts`.
  - `Fs::check_symlink_target(&self, link_url, target, required)` & `Fs::redact_error(&self, err, requested_url)` (lines 360–430): Validates symlink targets against active `FsPolicy` and scrubs out-of-root resolved paths from error messages/URLs.
  - `Fs::has_nested_mount(&self, dir_url: &Url) -> bool` (lines 432–455): Detects whether any mount lives strictly beneath `dir_url` so `walk` and `copy` disable provider-native fast paths and route through `Fs` for nested sub-mounts.

---

## 2. `src/service/io.rs` (475 lines)

- **Imports**: `std::sync::Arc`, `url::Url`, `crate::entry::*`, `crate::error::*`, `crate::intercept::FsPermissionSet`, `crate::path::PathInput`, `crate::provider::*`, `super::{Fs, is_trailing_dir, retry_backoff}`.
- **Types**:
  - `WriteSource` (lines 12–34): `Bytes(Vec<u8>)` | `Stream(ByteStream)` with `From<&[u8]>`, `From<Vec<u8>>`, `From<&str>`, `From<String>`, `From<ByteStream>`.
- **Operations on `Fs`**:
  - **Reads**: `read`, `read_bytes`, `read_text`, `exists` (swallows `NotFound` -> `Ok(false)`, propagates `InterceptDenied` and other errors).
  - **Writes**: `write_file`, `write_file_with`:
    - Validates mutually exclusive option combinations (`atomic && append`, `exclusive && if_match.is_some()` -> `InvalidPath`) upfront before consuming streams.
    - When `if_match` is set on a provider with `capabilities().conditional.write == false` (including confined providers), performs an emulated pre-check via `stat()` and returns `VersionMismatch` if the target is missing or has a different version (tested by `confined_write_fast_path_enforces_non_native_conditional_if_match`).
    - Retries transient `Busy` errors on `Bytes` writes using `retry_backoff`.
  - **Metadata & Dirs**: `stat`, `lstat`, `stat_with`, `readdir`, `mkdir`, `mkdir_with`, `mkdir_all`, `truncate`, `set_permissions`, `set_times`, `statfs`, `realpath`, `read_link`, `symlink`, `hard_link`.
    - `hard_link` requires `READ | WRITE` on the source and `WRITE` on the destination (preventing privilege escalation from read-only source to writable destination) and returns `CrossesDevices` if source and destination resolve to different mounts.
    - `symlink` validates the target against `FsPolicy` when a policy is active.
  - **Removals & Renames**: `remove`, `remove_with`, `remove_all`, `rename`:
    - Enforces trailing-slash symlink parity (`remove("link/")` / `rename("link/", dst)` / `rename(src, "dst/")` where target is a symlink -> `NotADirectory`).
    - **Cross-mount `rename`** (lines 280–365): Detects when source and destination belong to different mounts or `provider.rename` returns `CrossesDevices`:
      - Rejects renaming a directory into its own descendant (`InvalidPath`).
      - Validates destination emptiness for directory-over-directory replacement (`DirectoryNotEmpty` if non-empty, `NotADirectory` if plain file).
      - Copies recursively with `preserve_timestamps: true`, rolls back newly created destination entries on failure (preserving pre-existing empty destination directories), and removes source only after copy succeeds.
  - **Batched Static-File APIs**: `resolve_and_stat`, `resolve_and_stat_batch`, `resolve_and_open_batch`:
    - Groups URLs by mount provider and delegates to `provider.resolve_and_stat_batch` / `provider.resolve_and_open_batch` (preserving exact input order and per-URL `InterceptDenied` without short-circuiting the whole batch).
    - Used by `cordis-server/src/middleware/static_files.rs` and `cordis-server/src/response/file.rs`.
  - **File Handles**: `open(path, opts: OpenOptions) -> FsResult<OpenedFile>` — maps `OpenOptions` flags (`read`, `write`, `append`, `create`, `create_new`, `truncate`) to required `FsPermissionSet`, enforces `if_match` without leaking empty files on missing targets, and wraps the returned `Box<dyn FileHandle>` in `OpenedFile`.

---

## 3. `src/service/copy.rs` (257 lines)

- **Imports**: `std::collections::VecDeque`, `std::sync::Arc`, `url::Url`, `cordis_core::FastSet`, `crate::entry::*`, `crate::error::*`, `crate::glob::GlobMatcher`, `crate::intercept::FsPermissionSet`, `crate::path::PathInput`, `super::{Fs, join_child_url}`.
- **Constants**: `MAX_COPY_DEPTH = 64` — prevents runaway recursion on deep directory trees or symlink cycles.
- **Functions**:
  - `Fs::copy(&self, src, dst) -> FsResult<u64>` & `Fs::copy_with(&self, src, dst, opts: CopyOptions) -> FsResult<u64>`:
    - Compiles `opts.exclude` into `GlobMatcher::try_new` _upfront_ before touching destination (so invalid globs fail with `InvalidPath` without creating destination directories).
    - **Single-file fast path**: When `src` and `dst` are on the same mount, no `exclude`, and `dereference == false`, delegates to `provider.copy` (handling `force: false`, `error_on_exist`, `preserve_timestamps`).
    - **Write-only destination support**: Uses `WriteOptions { exclusive: true, .. }` when `force == false` instead of `lstat(dst)`, allowing callers with `READ` on `src` and `WRITE`-only on `dst` to copy without triggering `InterceptDenied` on destination stats.
    - **Recursive tree copy**: Iterative BFS/stack traversal with `MAX_COPY_DEPTH` guard, `exclude` subtree pruning, symlink preservation vs `dereference: true` (tracks ancestor canonical URLs in `FastSet` to detect symlink cycles and destination-containment loops like copying a directory into a symlink pointing to `dst`), and post-order directory timestamp preservation (`preserve_timestamps: true`, applied bottom-up so creating child files does not clobber parent `mtime`).

---

## 4. `src/service/file_ref.rs` (402 lines)

- **Imports**: `std::io::{self, IoSlice, IoSliceMut, SeekFrom}`, `std::pin::Pin`, `std::sync::{Arc, atomic::{AtomicBool, Ordering}}`, `std::task::{Context, Poll}`, `futures_io::{AsyncRead, AsyncSeek, AsyncWrite}`, `url::Url`, `crate::entry::*`, `crate::error::*`, `crate::provider::*`, `super::{Fs, io::WriteSource}`.
- **Types**:
  - `TextWithVersion { pub text: String, pub version: Option<String> }`.
  - `FileRef` (lines 18–145): Lightweight URL-bound handle (`fs: Fs`, `url: Url`, `slice_start: Option<i64>`, `slice_end: Option<i64>`).
    - `slice(start, end) -> FileRef` — supports negative offsets (relative to EOF via `stat()`).
    - `bytes()`, `text()`, `text_with_version()`, `stream()`, `stream_with(ReadOptions)`, `stat()`, `exists()`, `open(OpenOptions)`.
    - `write(src)` / `write_with(src, opts)` — rejects writes on sliced `FileRef`s with `FsErrorCode::InvalidPath`.
  - `OpenedFile` (lines 147–402):
    - Wraps `Arc<OpenedFileShared>` (`handle: Box<dyn FileHandle>`, `closed: AtomicBool`, `can_read`, `can_write`, `append`) plus per-clone cursor `pos: u64` and async state machine `op: PendingOp` (`Idle`, `Reading`, `ReadingVectored`, `Writing { fut, payload_hash/len, ... }`, `Flushing`, `Closing`, `Seeking`).
    - Implements `Clone` (shares underlying handle & `closed` flag while giving each clone an independent `pos` cursor and `Idle` state).
    - Direct async methods: `read_at`, `read_vectored_at`, `write_at`, `write_vectored_at`, `truncate`, `stat`, `set_permissions`, `set_times`, `sync_data`, `sync_all`, `lock`, `lock_shared`, `try_lock`, `try_lock_shared`, `unlock`, `close`, `is_closed`.
    - **`FileHandle` forwarding** (`impl FileHandle for OpenedFile`).
    - **`futures_io::{AsyncRead, AsyncWrite, AsyncSeek}`**:
      - **Cancellation safety**: If `poll_write` or `poll_write_vectored` returns `Poll::Pending` and is later cancelled or re-polled with a different buffer (or followed by `poll_read`/`poll_flush`/`poll_close`/`poll_seek`), the state machine _drains_ the in-flight write to completion and advances `pos` before starting the next operation, preventing lost writes or corrupted cursors.
      - **Append mode optimization**: Tracks append writes without issuing extra `stat()` calls per write (verified by `opened_file_append_mode_makes_zero_stat_calls`).
      - **Close cancellation safety**: `is_closed` only flips to `true` once `poll_close` returns `Poll::Ready(Ok(()))`.
      - **Vectored scatter across `Poll::Pending`**: Re-polling `poll_read_vectored` with a different `IoSliceMut` layout scatters bytes sequentially and advances `pos` only by the exact bytes copied.

---

## 5. `src/service/temp.rs` (404 lines)

- **Imports**: `std::fmt`, `std::sync::Arc`, `url::Url`, `cordis_integrity::HEX_LOWER`, `crate::entry::*`, `crate::error::*`, `crate::intercept::{FsIntercept, FsPermissionSet}`, `crate::path::PathInput`, `super::Fs`.
- **Types**:
  - `TempFileBuilder` (lines 14–105): Configurable `prefix`, `suffix`, `rand_bytes` (default `6` -> 12 hex chars, max `64`), `permissions: Option<u32>` (default `0o600` for files, `0o700` for dirs), `cleanup: bool` (default `true`; `.keep(bool)` is the inverse).
    - `validate()` rejects `/`, `\`, `\0` in prefix/suffix, `rand_bytes > 64`, and empty/`.`/`..` deterministic names when `rand_bytes == 0`.
    - `create_in(&Fs, dir)` and `create_dir_in(&Fs, dir)`.
  - `PersistError` (lines 107–135): `{ pub error: FsError, pub file: TempFile }`. Retains the still-armed `TempFile` on failure so callers can inspect/retry or drop (auto-cleaning the temp file); implements `Display`, `Error::source`, and `From<PersistError> for FsError` (which drops and cleans up `file`).
  - `TempDir` (lines 137–250):
    - Holds `parent_fs: Fs` (for removal authority), `scoped_fs: Fs` (confined to the temp dir URL with intersection of parent `FsPolicy`, never widening parent permissions!), `url: Url`, `armed: bool`.
    - `resolve(rel)` rejects escapes outside the temp dir with `InterceptDenied`.
    - `file(rel)`, `fs()`, `temp_dir(prefix)`, `temp_dir_with(builder)`, `temp_file(prefix)`, `temp_file_with(builder)`, `keep() -> Url`, `close() -> FsResult<()>`.
    - `Drop`: Calls `remove_sync` first (instant on `MemoryFs` or non-Tokio threads); if `None` (active Tokio runtime on `LocalFs`), spawns a background Tokio task to call `remove_all` so `Drop` never blocks an async worker thread.
  - `TempFile` (lines 252–404):
    - Wraps temp file `url`, `fs: Fs`, `armed: bool`.
    - `write`, `read_bytes`, `read_text`, `open`, `keep()`, `close()`.
    - `persist(dest)` & `persist_noclobber(dest)`:
      - Self-URL target disarms without deleting.
      - Same-mount `persist` uses `rename`; same-mount `persist_noclobber` uses `hard_link` + `remove` (fails closed with `NotSupported` if provider lacks `hard_link`, never clobbering `dest`).
      - Cross-mount / `CrossesDevices` fallback stages a hidden `.cordis-persist-<rand>` sibling in `dest`'s parent directory, copies data, calls `sync_data()`, preserves source permissions, commits via `rename` (or `hard_link` for `persist_noclobber`), calls `sync_parent_dir()`, and unlinks the staged file on any error without touching a concurrently created `dest`.
- **Fs convenience methods**: `Fs::mkdtemp`, `Fs::temp_dir`, `Fs::temp_dir_with`, `Fs::temp_file`, `Fs::temp_file_with`.

---

## 6. `src/service/walk.rs` (321 lines)

- **Imports**: `std::collections::VecDeque`, `std::sync::Arc`, `futures_util::stream`, `url::Url`, `cordis_core::FastSet`, `crate::entry::*`, `crate::error::*`, `crate::glob::GlobMatcher`, `crate::intercept::FsPermissionSet`, `crate::path::PathInput`, `crate::provider::*`, `super::{Fs, join_child_url}`.
- **Public Methods on `Fs`**:
  - `walk(root)`, `walk_with(root, opts)`, `glob(root, patterns)`, `glob_with(root, patterns, opts)`.
- **Dispatch Strategy**:
  1. Validates root access (`prep_confined` with `READ`) and compiles `exclude` / `leaf_matcher` globs upfront.
  2. Computes effective `max_depth` as `min(opts.max_depth, leaf_matcher.max_depth())`.
  3. **Fast-path delegation**: If `!self.has_nested_mount(&root_url)`, calls `provider.walk(root_url, spec, &ctx)`. Both `LocalFs` and `MemoryFs` override this to avoid per-entry URL parsing and `Fs` overhead.
  4. **Generic `FsWalkBackend` fallback** (lines 75–321): Used for custom `FsProvider`s or trees containing nested sub-mounts:
     - Maintains an explicit frame stack supporting both pre-order and `contents_first` post-order emission.
     - Applies `sort` / `sort_by`, `exclude` pruning, `filter_entry` (evaluated _once_ post-symlink-resolution when `follow_symlinks: true`), `min_depth`, `max_depth`, `include_dirs`, `max_entries`, and inline `stat: true`.
     - Tracks visited canonical directory URLs in `FastSet` when `follow_symlinks: true` to break symlink cycles without infinite recursion.
     - Yields non-fatal per-directory `readdir` errors as `Err(FsError)` items while continuing traversal of sibling directories.

---

## 7. `src/service/watch.rs` (223 lines)

- **Imports**: `std::sync::{Arc, atomic::Ordering}`, `url::Url`, `cordis_core::lock::{read, write}`, `crate::entry::WatchOptions`, `crate::error::*`, `crate::intercept::FsPermissionSet`, `crate::path::PathInput`, `crate::provider::FsProvider`, `crate::watcher::{WatchDisposer, Watcher}`, `super::{Fs, ActiveWatch}`.
- **Key Functions**:
  - `Fs::watch(&self, path)`, `Fs::watch_with(&self, path, opts)`, `Fs::watch_async_with(&self, path, opts)`:
    - Enforces `max_watchers` quota atomically (`fetch_add` / CAS rollback on failure -> `FsErrorCode::Busy`).
    - Resolves `url`, checks `FsPolicy` for `FsPermissionSet::WATCH`, attaches `self.policy.clone()` onto `Watcher`, and calls `start_watcher()`.
  - `start_watcher(...)` (lines 70–155):
    - Resolves mount & calls `resolve_watch_url_with_policy` + `provider.watch(Arc::clone(&watcher))` **outside** the mounts lock to avoid deadlocks.
    - Re-checks mount epoch under lock to handle concurrent remounts during `provider.watch()`: if the mount changed mid-flight, disposes the stale disposer and retries against the new active mount (verified by `concurrent_remount_during_start_watcher_preserves_new_mount_and_quota` and `remount_error_during_start_watcher_reconciles_active_mount`).
  - `Fs::reroute_watchers(&self)` (lines 157–223):
    - Called on every `mount()` and `MountGuard::drop()`.
    - Snapshots active watchers, detaches those whose winning mount ID changed, and re-attaches them to the new mount while forwarding `watcher.policy()`.
    - If policy or provider confinement rejects the remount, keeps the watcher detached and emits a redacted `InterceptDenied` error via `watcher.emit_error()` (never leaking secret paths).
