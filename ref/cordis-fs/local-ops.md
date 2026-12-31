# `cordis-fs` — Local Operations, File Handles, Mutations & Native Walk

Back to [`cordis-fs` Reference](../cordis-fs.md).

This document covers Part 2 (dependencies, constants, types, functions, interconnections, and line-by-line rationale) for `crates/cordis-fs/src/local/ops/`:

- `crates/cordis-fs/src/local/ops/mod.rs` (424 lines)
- `crates/cordis-fs/src/local/ops/handle.rs` (463 lines)
- `crates/cordis-fs/src/local/ops/mut_ops.rs` (245 lines)
- `crates/cordis-fs/src/local/ops/walk.rs` (493 lines)

---

## `crates/cordis-fs/src/local/ops/mod.rs` (424 lines)

### Role

Shared constants, blocking-pool wrapper (`spawn_fs`), symlink-safe file open (`open_local`), `stat_sync`, `statfs_sync`, `read_dir_batch`, low-level `EINTR`-retrying read/write loops, read-limit enforcement helpers, and positional I/O macros. Re-exports `handle`, `mut_ops`, and `walk` to `crate::local`.

### Constants (L42–L47)

| Constant            | Value                  | Purpose                                                                                                                                     |
| ------------------- | ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `CHUNK`             | `256 * 1024` (256 KiB) | Streaming read/write chunk size and max growth step in `read_grow`.                                                                         |
| `READ_BATCH_CHUNKS` | `4`                    | Number of 256 KiB chunks read per `spawn_blocking` hop in `stream_from_file` (1 MiB/hop).                                                   |
| `READDIR_BATCH`     | `256`                  | Directory entries read per `spawn_blocking` hop in `LocalFs::readdir`.                                                                      |
| `WALK_BATCH`        | `2048`                 | Walk entries produced per `spawn_blocking` hop in `walk_next_batch`.                                                                        |
| `SMALL_READ_STACK`  | `4096` (4 KiB)         | Stack-allocated probe buffer threshold in `read_chunk_with` to avoid oversized heap allocations on small/zero-length files (e.g., `/proc`). |
| `MAX_IOV`           | `1024`                 | Max `IoSlice` / `IoSliceMut` elements per `preadv` / `pwritev` / `write_vectored` call (matches POSIX `IOV_MAX`).                           |

### Key Functions & Line-by-Line Rationale

- **`spawn_fs` (L49–L51)**: Wraps `tokio::task::spawn_blocking`, mapping `JoinError` into `FsErrorCode::Unknown`.
- **Pre-open / Post-open validation (L53–L72)**:
  - `ensure_dir_stats`: Enforces trailing-slash URLs resolve to `EntryType::Directory`.
  - `check_preopen_type`: Distinguishes `if_match` mismatch (`"a directory"` / `"other type"`) from unconditional `IsADirectory` / `NotSupported("non-regular file")` (FIFOs, sockets, devices).
  - `verify_opened_file`: Calls `file.metadata()` on the open fd, runs `check_preopen_type`, and verifies `to_version(&meta) == exp` if `if_match` is set.
- **Fast-path Unix `openat` & Linux `statx` (L73–L125)**:
  - `openat_nofollow_single` (L74–L90, Unix): Direct `rustix::fs::openat` with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` for single-component relative paths inside a `CapDir` (bypasses `cap-std` path-walking overhead and prevents blocking on FIFOs via `O_NONBLOCK`).
  - `is_single_comp` (L92–L94): True when `rel.parent() == Some("")`.
  - `try_stat_nofollow` (L96–L107): On Linux, calls `io_util::statx_nofollow` (gracefully ignoring `ENOSYS`); on other OSes, uses `dir.symlink_metadata` when `follow` is true.
  - `check_nxio` (L109–L116, Unix): When `O_WRONLY | O_NONBLOCK` fails with `ENXIO` on a FIFO with no reader, stats the path to surface `NotSupported("non-regular file")` (or `VersionMismatch`) instead of `Unknown`.
  - `open_in_cap_dir` (L118–L125): Routes single-component Unix opens to `openat_nofollow_single`, multi-component or non-Unix opens to `dir.open_with`.
- **`open_local` (L126–L186)**:
  - **Unconfined Unix fast path (L128–L140)**: Uses `std::fs::OpenOptions` with `O_NONBLOCK`, checks `ENXIO`, and runs `verify_opened_file`.
  - **Confined Unix fast path (L142–L150)**: Uses `fast_confined_root` + `open_in_cap_dir`. Falls through to `Target::open` on escape errors, `ENXIO`, or `create_new + AlreadyExists` (so symlink-escape vs already-exists is disambiguated).
  - **General path (L151–L185)**: Opens `Target` (with `allow_missing_root = create_any`), runs pre-open stat on non-Unix, opens via `target.retry_io`, handles Unix `ENXIO` and `create_new` escape checks (L172–L180), and finishes with `verify_opened_file`.
- **`stat_sync` (L191–L212)**:
  - Ambient fast path -> `std::fs::metadata` / `symlink_metadata`.
  - Confined fast path -> `fast_confined_root` + single-comp `try_stat_nofollow` (Linux `statx`) -> `cap_meta`.
  - Fallback -> `Target::open` + `run_io(stat_raw)`.
- **`statfs_sync` (L214–L241)**:
  - Unix confined: opens target fd (using `O_NONBLOCK` or `open_dir` on `IsADirectory` / trailing slash) and calls `rustix::fs::fstatvfs`.
  - Unix ambient: validates trailing slash is a directory and calls `rustix::fs::statvfs`.
  - Uses `f_frsize` when `> 0`, else `f_bsize`. Returns `NotSupported` on non-Unix.
- **`read_dir_batch` (L243–L258)**: Pulls up to `limit` entries from `cap_std::fs::ReadDir`, decoding UTF-8 names and entry types; stops the batch immediately on the first error and marks `done = true`.
- **I/O loops & read limits (L260–L390)**:
  - `retry_io`, `read_loop`, `write_all_loop`: Loop on `ErrorKind::Interrupted` (`EINTR`), returning `WriteZero` on 0-byte writes.
  - `read_chunk_with`: Uses a 4 KiB stack array when `to_read <= SMALL_READ_STACK`, heap `Vec` otherwise.
  - `check_read_limit`, `read_probe_cap`, `max_probe_for`, `check_read_limit_atomic`: Enforce `max_read_bytes` by capping probe reads to `remaining + 1` bytes (detecting overflow without reading unbounded data).
  - `to_std_file_times`, `set_std_permissions`: Platform-aware metadata setters.
  - `read_to_eof_std` (L357–L376): Checks `size_hint` against `max_bytes`, reads `size_hint + 1` (or `SMALL_READ_STACK` when `size_hint == 0`), and continues growing via `read_grow` if EOF wasn't reached (handles growing files and procfs/sysfs).
  - `initial_read_len` & `read_chunk_std` (L378–L390): Computes initial read size for `LocalFs::read`.
- **`impl_pos_io!` macro (L392–L415)**: Generates `read_at_file` (`FileExt::read_at` / `seek_read`) and `write_at_file` (`FileExt::write_at` / `seek_write`).

---

## `crates/cordis-fs/src/local/ops/handle.rs` (463 lines)

### Role

Implements `LocalFileHandle` (random-access + vectored I/O, advisory locking with cross-handle async waiter wakeup, metadata/sync), `read_grow`, `stream_from_file`, `batched_stream`, `stream_write_chunks`, and `open_for_write`.

### Key Components & Line-by-Line Rationale

- **`read_grow` (L3–L19)**: Incrementally grows a `Vec<u8>` up to `max_len` using `try_reserve` (avoiding OOM panics) and doubling `chunk` up to `CHUNK` (256 KiB).
- **Vectored I/O helpers (L21–L103)**:
  - `read_at_buf`: Positional read loop with overflow check on `offset + done`.
  - `advance_iov_cursor`: Advances `(buf_idx, in_buf)` across `Vec<Vec<u8>>` after partial vectored I/O.
  - `preadv_bufs`: On Unix, batches up to `MAX_IOV` `IoSliceMut`s into `rustix::io::preadv` (stopping if `cur_off > i64::MAX`); on non-Unix, loops `read_at_buf`.
  - `write_vectored_loop`: Batches up to `MAX_IOV` `IoSlice`s with `EINTR` retry and `WriteZero` detection.
- **Process-wide lock waiter table (L105–L120)**:
  - `LockKey`: `(dev, ino)` on Unix; `url.as_str().to_owned()` on non-Unix.
  - `LOCAL_LOCK_TABLE`: `LazyLock<Mutex<FastHashMap<LockKey, Weak<LockWaiters>>>>`. Each `LockWaiters` holds a `Mutex<WaiterQueue>` and self-prunes from `LOCAL_LOCK_TABLE` in `Drop` when `strong_count() == 0`.
- **`LocalFileHandle` (L122–L366)**:
  - Fields: `file: RwLock<Option<Arc<std::fs::File>>>`, `waiters: Arc<LockWaiters>`, `url`, `can_read`, `can_write`, `append`, `max_read_bytes`, `bytes_read: Arc<AtomicU64>`.
  - **Advisory locking (`lock_async`, L172–L198)**: Fast-paths `try_lock_sync` (`file.try_lock` / `try_lock_shared`). On `Busy`, races `WaiterFuture` (woken immediately when another `LocalFileHandle` on the same inode unlocks or closes) against an exponential backoff timer (`1 ms` -> `50 ms` cap) to also detect lock releases from external processes. Acquiring a shared lock wakes other waiters so concurrent shared readers can proceed.
  - **Writes (`run_write`, `write_impl`, `write_vectored_impl`, L211–L270)**:
    - In `append` mode, uses `Write::write` / `Write::write_vectored` (OS `O_APPEND` atomicity) and queries `stream_position()` only when `want_pos` is true (`append_write*`).
    - In positional mode, uses `write_at_file` / `rustix::io::pwritev` (Unix) with `offset <= i64::MAX` bounds check.
  - **Reads (`read_at`, `read_vectored_at`, L273–L342)**:
    - Enforces `MAX_READ_AT_LEN` and cumulative `max_read_bytes` via `read_probe_cap` + `check_read_limit_atomic`.
    - `read_at` uses `SMALL_READ_STACK` for small reads and `file.metadata().len()` hint + `read_grow` for larger reads.
    - `read_vectored_at` clamps each buffer length to the remaining budget, uses `try_reserve_exact`, calls `preadv_bufs`, and truncates trailing buffers to `read_n`.
  - **Remaining `FileHandle` methods (L343–L360)**: Wired via `fwd_file_handle!` (`truncate`, `stat`, `set_permissions`, `set_times`, `sync_data`, `sync_all`, `lock*`, `unlock`, `close`). `Drop` calls `close_inner()` to drop the fd and wake lock waiters.
- **Streaming & batching pipelines (L368–L432)**:
  - `stream_from_file` (L368–L393): Feeds `batched_stream` reading up to `READ_BATCH_CHUNKS` (4 × 256 KiB) per blocking task while tracking remaining range bytes and `max_read_bytes`.
  - `batched_stream` (L395–L408): Generic `futures_util::stream::unfold` driver that drains an in-memory `VecDeque` before spawning the next blocking batch via `spawn_fs`. Used by `stream_from_file`, `LocalFs::readdir`, and `LocalFs::walk`.
  - `stream_write_chunks` (L409–L432): Coalesces small incoming `ByteStream` chunks into a `CHUNK`-sized (256 KiB) buffer before dispatching to `spawn_fs`, reusing the `Vec<u8>` buffer across hops. Supports `flush_first` (used for exclusive non-atomic writes) and writes large chunks directly without copying.
- **`open_for_write` (L434–L462)**: Opens a file for non-atomic `write`/`write_bytes`. Suppresses `create`/`truncate`/`mode` when `if_match` is set; applies Unix `set_permissions` and post-`if_match` `set_len(0)` after opening; unlinks newly created inode via `unlink_if_inode` if prep fails.

---

## `crates/cordis-fs/src/local/ops/mut_ops.rs` (245 lines)

### Role

Synchronous mutating and link operations executed on `spawn_fs`: inode-checked unlink, `mkdir`, `sync_parent_dir`, `rename`, `copy`, `hard_link`, `symlink`, and `read_link`.

### Functions & Line-by-Line Rationale

- **`unlink_if_inode` (L5–L14)**: Best-effort cleanup of a newly created file on write/copy failure. On Unix, re-stats `(dev, ino)` before unlinking so it never deletes a file that another process concurrently replaced.
- **`walk_missing_ancestors` (L16–L24)**: Walks upward via `std::fs::symlink_metadata` collecting missing path segments until an existing ancestor is found. Shared by `mkdir_sync` and `confinement::target::resolve_realpath_sync`.
- **`create_dir_with_mode` (L26–L37)** & **`mkdir_sync` (L39–L86)**:
  - Ambient path (L40–L56): Uses `std::fs::DirBuilder` with `.recursive()` and Unix `.mode(m & 0o7777)`.
  - Confined path (L57–L86): If the confinement root itself does not exist yet (and `recursive || rel.is_empty()`), walks missing ancestors, opens the deepest existing ancestor via `open_dir_nofollow`, and creates missing segments with `walk_dirs_nofollow` / `create_dir_with_mode`. For non-recursive leaf creation, explicitly checks `symlink_metadata(leaf)` before and after `AlreadyExists` to reject symlink leaves with `PermissionDenied`.
- **`sync_parent_dir_sync` (L88–L107)**: On Unix, opens parent `CapDir` (using `Target::open(..., parent_for_root = true)` + `reopen_rel_dir`) and calls `cordis_integrity::fs_confinement::sync_dir` (best-effort, ignores sync errors). No-op on non-Unix.
- **`rename_sync` (L109–L121)**: Opens `(src, dst)` via `Target::open_pair`, validates `require_dir` if either URL had a trailing slash, runs `sh.rename(sr, dh, dr)` through `Target::run_pair`, and invalidates both `src` and `dst` in `RootCache`.
- **`copy_sync` (L123–L164)**:
  - Opens source (`read_only`) and destination (`create: force, create_new: !force`).
  - When `!force` and destination exists (`AlreadyExists`), stats destination to distinguish `IsADirectory` (always error) from existing file (`Err(AlreadyExists)` if `error_on_exist`, else `Ok(0)`).
  - Self-copy guard (L135–L147): Compares `(dev, ino)` on Unix (or `canonicalize` on non-Unix) and returns `Ok(sm.len())` without truncating!
  - Truncates destination on `force`, copies via `io::copy`, optionally preserves accessed/modified timestamps (`opts.preserve_timestamps`), copies permissions, and unlinks newly created destination via `unlink_if_inode` on error.
- **`hard_link_sync` (L166–L182)**: Opens pair, stats source without following symlinks, rejects directories (`IsADirectory`) and symlinks/non-regular files (`NotSupported`), executes `sh.hard_link(sr, dh, dr)`, and maps `AlreadyExists` against `dst` URL.
- **Symlink operations (L184–L244)**:
  - `validate_symlink_target_confined` (L184–L198): Lexically verifies that a symlink target (whether absolute under `canon_root`/`root` or relative from `link_rel.parent()`) never traverses above confinement depth 0.
  - `open_symlink_target` (L202–L219): Resolves parent directory inside confinement via `resolve_rel_in_dir`, rejecting operations on the confinement root itself.
  - `symlink_sync` (L221–L235): Validates target confinement before creating the symlink (`symlink_contents` on Unix; `symlink_dir`/`symlink_file` on Windows) and invalidates `RootCache` at `link`.
  - `read_link_sync` (L237–L244): Reads link target via `read_link_contents`, decodes UTF-8, and validates target confinement before returning it.

---

## `crates/cordis-fs/src/local/ops/walk.rs` (493 lines)

### Role

Implements fused resolve-stat-open (`resolve_with_root`, powering `resolve_and_stat`, `resolve_and_stat_batch`, and `resolve_and_open_batch`) and the native `WalkBackend` (`LocalWalkBackend` + `LocalWalkState` + `DirStack` + `walk_next_batch`).

### Fused Resolve / Stat / Open (L3–L137)

- **`ConfinedTarget` (L3–L7)**: `{ Direct, Cached, Rel(PathBuf) }` — tracks which `CapDir` handle was used to stat the target so `resolve_with_root` can open the exact same directory fd without re-walking.
- **`resolve_confined_dir` (L8–L46)**:
  - **Fast path (L9–L24)**: When `follow && !trailing`, attempts Linux `statx` / `try_stat_nofollow` directly on `vd.dir` (for single-component paths) or on the reusable `batch_parent: Option<(PathBuf, CapDir)>` slot (for multi-component paths sharing a parent directory in a batch).
  - **General path (L25–L45)**: Calls `vd.resolve_parent_leaf` (when `!follow`), `resolve_rel_in_dir` (updating `batch_parent` with the opened parent `CapDir`), or `vd.resolve_rel`; builds canonical URL via `vd.join_canon_url`, stats if `leaf_meta` wasn't already returned, and enforces `ensure_dir_stats`.
- **`read_opened_file` (L47–L71)**: Stats the opened `std::fs::File`, returns `OpenedBody::None` for non-regular files, enforces `max_read_bytes`, returns `OpenedBody::Stream` immediately if `meta.len() > inline_limit`, otherwise reads up to `inline_limit + 1` bytes and returns `OpenedBody::Inline(buf)` if `<= inline_limit` or promotes to `OpenedBody::Stream` with `buf` as the initial chunk.
- **`resolve_with_root` (L73–L137)**:
  - Ambient path (L80–L93): Resolves realpath, stats, and if `inline_limit > 0` on a regular file, opens and calls `read_opened_file`.
  - Confined file-root path (L97–L119): Opens directly from parent `CapDir` with `O_NOFOLLOW` when `!follow`.
  - Confined dir-root path (L120–L135): Calls `resolve_confined_dir` and reuses `vd.dir` or `batch_parent` to open via `open_in_cap_dir` before calling `read_opened_file`.

### Native Directory Walker (L139–L492)

- **`DirStack` (L153–L236)**: Bounded-FD stack of `DirSlot { handle: Option<CapDir>, path: SlotPath }` enforcing `WalkOptions::max_open`. When `open_count >= max_open`, evicts the oldest open handle (`oldest_open`); if traversal backtracks to an evicted slot, `reopen_top` reconstructs the relative path from the nearest `SlotPath::Anchor` and reopens it via `open_rel_walk_dir` (confined) or `open_walk_dir` (ambient).
- **`LocalWalkBackend` (L237–L454)**:
  - **`read_dir_entries` (L258–L336)**:
    - On Unix, uses `rustix::fs::RawDir` with a reusable 32 KiB `dir_buf` (`getdents64`) for zero-per-entry syscall overhead; falls back to `dir.symlink_metadata` only when `d_type == DT_UNKNOWN`.
    - On non-Unix, iterates `dir.entries()`.
    - Applies **early leaf glob filtering** (`leaf_matcher`) directly inside `read_dir_entries` when `!follow_symlinks && filter_entry.is_none()`, skipping non-matching files before allocating `DirEntry` strings!
  - **`read_dir_inner` (L337–L382)**: Maintains `dir_stack` and `path_stack` aligned with `depth - 1`, opens `LocalWalkDir::Child` via `open_dir_step` or `LocalWalkDir::Jump` (after symlink resolution), and silently skips `InterceptDenied` subtrees in confined walks.
  - **`impl WalkBackend` (L385–L454)**:
    - `init`: Resolves and opens walk root (confined via `get_or_open_root` + `vd.resolve_rel`, or ambient), captures `dev` for `same_fs` and canonical root URL for symlink cycle detection.
    - `stat_child`: Uses Linux `statx_lstat` fast path (falling back to `symlink_metadata`), swallowing `NotFound` and confined escape errors as `Ok(None)`.
    - `resolve_symlink`: Resolves symlink targets within confinement (or ambiently) and emits `LocalWalkDir::Jump(...)`.
- **`LocalWalkState` & `walk_next_batch` (L456–L492)**: Wraps `WalkDriver<LocalWalkDir>` + `LocalWalkBackend` and drives `next_entry_sync` in batches of `WALK_BATCH` (2,048) entries per `spawn_fs` hop.
