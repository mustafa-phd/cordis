# `cordis-fs` — Local Provider, Atomic Writes, I/O Utilities & Confinement Layer

Back to [`cordis-fs` Reference](../cordis-fs.md).

This document covers Part 2 (dependencies, constants, types, functions, interconnections, and line-by-line rationale) for the `local/` entry point, atomic write pipeline, I/O & metadata utilities, `LocalFs` provider implementation, and the symlink-safe `confinement/` subsystem:

- `crates/cordis-fs/src/local/mod.rs` (66 lines)
- `crates/cordis-fs/src/local/atomic.rs` (154 lines)
- `crates/cordis-fs/src/local/io_util.rs` (267 lines)
- `crates/cordis-fs/src/local/provider.rs` (468 lines)
- `crates/cordis-fs/src/local/confinement/mod.rs` (286 lines)
- `crates/cordis-fs/src/local/confinement/nofollow.rs` (266 lines)
- `crates/cordis-fs/src/local/confinement/target.rs` (379 lines)
- `crates/cordis-fs/src/local/confinement/watch_cache.rs` (380 lines)

---

## `crates/cordis-fs/src/local/mod.rs` (66 lines)

### Role

Module root for `crate::local`. Splits compilation between a no-op `wasm32` stub and the full native filesystem backend, and exposes two curated public re-export namespaces (`confine` and `safe_open`) consumed by downstream crates (`cordis-cli`, `cordis-logger`, `cordis-server`, `cordis-template`).

### Structure & Line-by-Line Rationale

- **L3–L28 (`#[cfg(target_arch = "wasm32")]` stub)**:
  - Defines unit struct `LocalFs` with `new`, `confined`, `with_max_watchers`, `max_watchers`, `with_max_read_bytes`, `max_read_bytes`, and an empty `impl FsProvider for LocalFs {}` (which inherits default `NotSupported` errors for every method). This keeps cross-target callers compiling on `wasm32` without `#[cfg]` sprawl.
- **L30–L65 (Native modules & re-exports)**:
  - Internal modules: `atomic`, `confinement`, `io_util`, `ops`, `provider`.
  - Public module `confine` (L35–L41): re-exports path-confinement helpers, bounded readers, and `write_file_atomic_nofollow` from `confinement::nofollow`.
  - Public module `safe_open` (L49–L60): re-exports `O_NOFOLLOW` open/mkdir helpers from `confinement::nofollow` alongside lower-level primitives (`CapDir`, `CapMetadataExt`, `BoundedReadError`, `PathTarget`, `SafeOpenOptions`, `create_dir_all_nofollow as create_dir_all_nofollow_temp`, `open_ambient_dir`, `open_dir_step`, `open_leaf_nofollow_in_dir`, `open_path_nofollow`, `open_regular_file_in_dir`, `read_bounded_file_into`, `split_anchor_comps`, `walk_dirs_nofollow`) from `cordis_integrity::fs_confinement`.
  - Public module `watcher` (L62) and `pub use provider::LocalFs` (L65).

### Interconnections

- Re-exported at crate root (`src/lib.rs`) as `pub use local::{LocalFs, confine, safe_open}` (native) and `pub use local::LocalFs` (wasm).

---

## `crates/cordis-fs/src/local/atomic.rs` (154 lines)

### Role

Implements atomic temp-file creation, flushing, and rename-commit (`open_atomic_temp` + `commit_atomic_temp`) for both confined and ambient `LocalFs` writes, plus the lower-level `flush_file` and `alloc_temp_file` helpers reused by `confinement::nofollow::write_file_atomic_nofollow`.

### Dependencies

- Internal: `confinement::{CapHandle, ConfinedDir, ConfinedRoot, FileRootIdentity, RootCache, clean_rel_cow, resolve_realpath_sync}`, `io_util::*`, `entry::{match_version, validate_atomic_target}`, `path::next_temp_name`, `service::{ATOMIC_RENAME_RETRIES, ATOMIC_TEMP_ATTEMPTS, busy_retry_backoff_ms}`.
- External: `cordis_integrity::fs_confinement::{CapDir, CapMetadataExt, TempFileGuard, create_temp_file, open_ambient_dir, sync_dir, walk_dirs_nofollow_ref}`.

### Types & Functions

| Symbol               | Lines     | Purpose                                                                                                                                                                                           |
| -------------------- | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `flush_file`         | L23–L32   | Writes non-empty slice, calls `flush()`, and conditionally `sync_all()`.                                                                                                                          |
| `GuardedFile`        | L34–L37   | Pairs an open `std::fs::File` with `Arc<TempFileGuard<CapHandle>>` so the temp file is unlinked on drop unless committed.                                                                         |
| `alloc_temp_file`    | L39–L45   | Allocates a unique sibling temp file via `create_temp_file` (up to `ATOMIC_TEMP_ATTEMPTS` using `next_temp_name`).                                                                                |
| `AtomicRoot`         | L47–L50   | Captures confinement validation state: either `Dir(Arc<ConfinedDir>, Option<(PathBuf, (u64, u64))>)` or `File(FileRootIdentity)`.                                                                 |
| `AtomicTempTarget`   | L52–L62   | Holds the `TempFileGuard`, destination `leaf` name, and `Option<AtomicRoot>`. `is_conf()` checks whether confined.                                                                                |
| `stat_leaf_opt`      | L64–L71   | `symlink_metadata(leaf)` in a `CapDir`; optionally rejects leaf symlinks, maps `NotFound` to `Ok(None)`.                                                                                          |
| `open_atomic_temp`   | L73–L116  | Resolves parent `CapHandle` + leaf name, checks `if_match` and `validate_atomic_target`, and allocates the temp file with inherited or explicit mode.                                             |
| `commit_atomic_temp` | L118–L153 | Flushes trailing bytes, closes the file, re-verifies confinement liveness & `if_match`, commits via rename (with busy-retry loop on non-exclusive writes), and optionally `sync_dir`s the parent. |

### Line-by-Line Rationale

- **L74 (`map_miss`)**: When `opts.if_match` is set, a missing parent or target translates `NotFound` into `VersionMismatch("no entry")` to uphold conditional-write semantics.
- **L75–L100 (Confined branch)**:
  - Strips root via `clean_rel_cow` and opens `ConfinedRoot` (`allow_missing = rel.is_empty()` so single-file roots that don't yet exist can be created atomically).
  - For `ConfinedRoot::Dir`, walks parent segments via `walk_dirs_nofollow_ref`. If the target is inside a subdirectory, records `(rel_parent, (dev, ino))` on Unix so `commit_atomic_temp` can detect directory swaps during streaming writes.
- **L101–L109 (Ambient branch)**:
  - For non-exclusive ambient writes targeting a symlink, resolves the symlink target first via `resolve_realpath_sync` so atomic replacement updates the target rather than replacing the symlink itself (matching standard non-confined semantics).
- **L111–L115**: Stats the leaf (rejecting leaf symlinks under confined directory roots), validates `if_match` and `exclusive`/non-directory constraints (`validate_atomic_target`), then allocates the temp file with `opts.mode.or_else(|| existing.mode)`.
- **L120–L122**: Flushes `tail` bytes, captures the new file's version string (`to_version`) _before_ dropping `gf` (necessary on Windows before renaming an open handle).
- **L124–L133 (Pre-commit TOCTOU re-verification)**:
  - Re-checks `vd.is_live_now()` and `vd.is_subdir_still_valid(...)` (or `FileRootIdentity::is_still_valid`).
  - On Unix, confirms non-cached owned parent dir still has `nlink() > 0` (not unlinked).
  - Re-checks that the leaf has not been swapped for a symlink between `open_atomic_temp` and `commit_atomic_temp`.
- **L134–L148**: Re-checks `if_match` immediately before commit. Exclusive commits use `guard.commit(&leaf, true)` (no overwrite). Non-exclusive commits retry up to `ATOMIC_RENAME_RETRIES + 1` times on `FsErrorCode::Busy` with `busy_retry_backoff_ms(attempt)` backoff (handling Windows `ERROR_SHARING_VIOLATION` / `ERROR_ACCESS_DENIED`).
- **L149–L151**: Calls `sync_dir(pdir)` when `opts.sync` is true for crash durability.

---

## `crates/cordis-fs/src/local/io_util.rs` (267 lines)

### Role

Central translation layer for the `local` backend: OS error classification, URL <-> `Path` conversion, version-tag formatting, `std::fs::Metadata` / `cap_std::fs::Metadata` / Linux `statx` to `Stats` conversion, and timestamp helpers.

### Constants, Types & Functions

- **`Op` enum (L23–L29)**: `{ Read, Mut, DirMut, Other }` — disambiguates OS error codes whose semantic `FsErrorCode` depends on operation class (e.g., `AlreadyExists` during `DirMut` maps to `DirectoryNotEmpty`; Windows `ERROR_ACCESS_DENIED` (5) during `Mut | DirMut` maps to `Busy`).
- **Error mapping (L31–L86)**:
  - `classify_io` (L31–L60): Maps Windows raw OS errors (`5`, `32|33`, `17`, `145`, `1921|206`), `is_eloop` (`InvalidPath`), and `io::ErrorKind` variants into `FsErrorCode`.
  - `io_err` (L61–L63): Wraps `io::Error` with `classify_io` and `.with_cause(err)`.
  - `is_escape_err` (L64–L66): Identifies `cap-std` confinement escape errors (`CrossesDevices`, `is_eloop`, synthetic `PermissionDenied` with `raw_os_error().is_none()`, and Windows `InvalidInput`).
  - `not_dir`, `is_dir_err`, `mismatch` (L67–L75): Typed error constructors.
  - `err_for` (L76–L78): Converts `is_escape_err` to `PermissionDenied("confinement blocked")` when `conf == true`, otherwise delegates to `io_err`.
  - `map_open_err` (L79–L86): Like `err_for`, but also translates `NotFound` and `IsADirectory` into `VersionMismatch` when `if_match` (`im`) is present.
- **Path & URL helpers (L87–L151)**:
  - `has_trailing_sep` (L87–L89): Thin wrapper over `cordis_integrity::fs_confinement::has_trailing_separator`.
  - `to_path` (L90–L94) / `to_path_cow` (L95–L103): Validates `file` scheme and converts `Url` to `(PathBuf/Cow<Path>, has_trailing_sep)`. On Unix, `to_path_cow` avoids allocation when `url.path()` starts with `/`, has empty/localhost host, and contains no `%` escapes.
  - `to_entry` (L104–L111) / `to_entry_owned` (L112–L114): Strips trailing path separators while preserving root `/` and Windows drive roots (`C:\`).
  - `assert_file` (L115–L117): Rejects trailing-separator URLs with `IsADirectory`.
  - `decode_os` (L118–L120): Strict UTF-8 conversion for `OsStr` -> `String` (`InvalidPath` on non-UTF-8).
  - `path_to_url` (L121–L125): Builds a `file://` URL with trailing slash normalized for directories.
  - `join_rel_to_url` (L126–L151): Fast-path Unix URL builder when `canon_root_url` is cached and `rel` is pure printable ASCII without `%`, `?`, `#`, `\`. Even short-circuits to `orig.clone()` when `orig` already equals `base + rel`. Falls back to `path_to_url(&canon_root.join(rel), ...)`.
- **Metadata, Versions & Timestamps (L152–L266)**:
  - `entry_type_of` (L152–L159): Maps `(is_file, is_dir, is_symlink)` booleans to `EntryType`.
  - `version_str_nanos` (L160–L165): Formats `"{dev:x}:{ino:x}:{len:x}:{mt:x}"` (Unix) or `"{len:x}:{mt:x}"` (non-Unix).
  - `unix_ts_to_ms` (L173–L182) / `unix_ts_to_nanos` (L185–L187): Converts `(sec, nsec)` pairs with saturating arithmetic and pre-1970 negative timestamp handling.
  - `to_version` (L188–L193): Extracts version tag from `std::fs::Metadata`.
  - `system_time_to_ms` (L194–L199) / `ms_to_system_time` (L256–L259): Bidirectional `SystemTime` <-> signed epoch milliseconds.
  - `build_stats` (L201–L211) + `meta_to_stats!` macro (L212–L226) + `std_to_stats` (L227–L229) + `cap_to_stats` (L230–L232): Normalizes directory/symlink size to `0`, sets `version` only for regular files, masks Unix mode to `0o7777` (or synthesizes `0o444`/`0o666` on non-Unix).
  - `cap_meta` (L233–L239): Dispatches empty rel to `dir.dir_metadata()`, otherwise `dir.metadata(rel)` or `dir.symlink_metadata(rel)`.
  - `statx_lstat` (L241–L250) / `statx_nofollow` (L252–L254) (`#[cfg(target_os = "linux")]`): Direct `rustix::fs::statx(..., AT_SYMLINK_NOFOLLOW, BASIC_STATS | BTIME)` avoiding `cap-std` overhead on hot Linux `stat`/`resolve_and_stat` paths. `statx_nofollow` returns `Ok(None)` when the entry is a symlink.
  - `dev_ino_of` (L261–L266): Extracts `(dev, ino)` on Unix or `(0, 0)` on non-Unix.

---

## `crates/cordis-fs/src/local/provider.rs` (468 lines)

### Role

Implements `LocalFs` and its full `FsProvider` trait implementation, orchestrating confinement merging, blocking thread-pool dispatch (`spawn_fs`), watcher quota enforcement, read-size limits, batched stat/open, streaming I/O, and native directory walking.

### Types & Internal Helpers

- **`WatcherSlotGuard` (L33–L47)**: RAII guard holding `Option<Arc<WatcherQuotaSlot>>`; releases the watcher quota slot on drop unless `disarm()`ed once the `WatchDisposer` takes ownership.
- **`LocalFs` struct (L49–L93)**:
  - Fields: `roots: Arc<RootCache>`, `confined_root: Option<Arc<Path>>`, `max_watchers: Option<usize>`, `active_watchers: Arc<AtomicUsize>`, `max_read_bytes: Option<u64>`.
  - Constructors & builders: `new()`, `default()`, `confined(root)` (pins `root` in `RootCache::new_pinned`), `with_max_watchers(max)`, `max_watchers()`, `with_max_read_bytes(max)`, `max_read_bytes()`.
- **Confinement merging (L94–L111)**:
  - `merge_root(ctx_root, fixed)`: If `ctx_root` is a non-traversing descendant of `fixed`, narrows to `ctx_root`; otherwise enforces `fixed`. Ensures per-call `OpContext` roots can only tighten, never loosen, `LocalFs::confined`.
  - `watch_confinement_root(url, policy)`: Evaluates `FsPolicy::check_and_confinement_path(..., WATCH)` and merges with `self.confined_root`.
  - `effective_ctx(ctx)`: Merges both primary and secondary roots in `OpContext` against `self.confined_root`.
- **Dispatch helpers (L112–L153)**:
  - `spawn_with`: Clones `roots` + `effective_ctx` and runs closure on `spawn_fs`.
  - `run` / `run_pair`: Validates `file://` URL(s), optionally rejects trailing slashes (`file_only`), strips trailing separators (`to_entry_owned`), and dispatches to `spawn_fs`.
  - `run_batch` + `eval_batch`: Opens `ConfinedRoot` once for the entire batch and threads a reusable `batch_parent: Option<(PathBuf, CapDir)>` across items to amortize directory-open syscalls.
- **`read_initial_chunk` (L155–L163)**: Seeks to `start`, reads the first chunk synchronously on the blocking worker (capped by `max_probe_for(max_read_bytes)`), checks `max_read_bytes`, and either returns a single-chunk `bytes_stream` (fast path for small files) or hands off the open `std::fs::File` to `stream_from_file`.
- **`remove_local_sync` (L165–L172)**: Opens `Target` with `parent_for_root = true`, stats without following symlinks, validates trailing-slash directory requirement, removes entry, and calls `roots.invalidate_path(e)`.

### `FsProvider` Implementation Highlights (L174–L467)

- **Capabilities (L175–L190)**: `range: Unsigned`, `atomic: true`, `exclusive: true`, `conditional: { stat, read, write }`, `append: true`, `local_confinement: true`; `statfs: cfg!(unix)`.
- **`watch` (L191–L213)**: Computes `watch_confinement_root`, atomically acquires a slot from `active_watchers` via `try_update` (returning `Busy` when `max_watchers` reached), delegates to `watch_path_with_root`, and wraps the disposer to release the quota slot.
- **URL resolution (L214–L227)**: `resolve_watch_url_with_policy`, `resolve_watch_url`, `resolve_policy_url` all route through `resolve_realpath_sync(..., deep_missing = true)`.
- **Reads (L228–L249)**:
  - `read_bytes`: Opens via `open_local` and reads to EOF with `max_read_bytes` enforcement (`read_to_eof_std`).
  - `read`: Supports unsigned `[start, end)` ranges, `if_match`, early empty-stream return when `rem == Some(0)`, upfront `check_read_limit`, and `read_initial_chunk`.
- **Writes (L250–L320)**:
  - `write_bytes` (L250–L281): Validates options up front. Atomic path calls `open_atomic_temp` + `commit_atomic_temp`. Non-atomic path opens via `open_for_write`, writes, truncates only when `!append && data.len() < orig_len`, optionally syncs, and cleans up newly created files via `unlink_if_inode` on write error.
  - `write` (L282–L320): Streaming counterpart. Atomic path streams chunks via `stream_write_chunks` into `GuardedFile` then commits on `spawn_fs`. Non-atomic path streams into `std::fs::File`, flushes tail, and unlinks newly created inode on failure.
- **Metadata & mutations (L321–L382)**:
  - `set_permissions`, `truncate`, `set_times` (uses `SafeOpenOptions::for_set_times()` on Windows, verifies regular file or directory), `copy`/`copy_with`, `symlink`, `read_link`, `hard_link`, `rename`, `remove`.
  - `remove_sync` (L367–L376): Returns `None` if inside a Tokio runtime (forcing async fallback), otherwise executes `remove_local_sync` synchronously (used by `TempFile`/`TempDir` `Drop` outside async contexts).
  - `stat`, `statfs`.
- **`readdir` (L383–L409)**: Attempts `fast_confined_root` first (falling back to `Target::open` on escape errors or misses), reads the first `READDIR_BATCH` entries immediately, and streams remaining entries via `batched_stream` if not exhausted.
- **`mkdir` / `mkdir_with_mode` / `sync_parent_dir` / `realpath` / `resolve_and_stat` (L410–L427)**: Direct delegations to `ops::*` and `confinement::*`.
- **`open` (L428–L452)**: Validates options, suppresses `create`/`create_new`/`truncate`/`mode` when `if_match` is set (so version mismatch is checked _before_ mutating), applies `file.set_len(0)` after `if_match` succeeds if `opts.truncate` was requested, and wraps in `LocalFileHandle`.
- **Batches & Walk (L453–L466)**: `resolve_and_stat_batch`, `resolve_and_open_batch`, and `walk` (backed by `LocalWalkState` + `batched_stream`).

---

## `crates/cordis-fs/src/local/confinement/mod.rs` (286 lines)

### Role

Core confinement engine: defines `ConfinedDir` (a verified `CapDir` handle with `(dev, ino)` identity and live OS-watch invalidation state), Linux `/proc/self/fd` liveness fast-path, `clean_rel_cow`, and `get_or_open_root` / `fast_confined_root`.

### Constants & Key Functions

- `MAX_LINKS: usize = 40` (L46): Maximum symlink hops before returning `InvalidPath("too many symlinks")` (matches Linux `SYMLOOP_MAX`).
- `clean_rel_cow` / `clean_rel` (L59–L68): Strips `root` from `path`; zero-copy `Cow::Borrowed` when all components are `Component::Normal`, otherwise normalizes via `normalize_confined_rel_path` and rejects escapes with `PermissionDenied`.
- `verify_dir_identity` (L73–L89): On Unix, checks `dir.dir_metadata().nlink() > 0` and verifies `(dev, ino)` matches `symlink_metadata(root)` (non-symlink dir) and `symlink_metadata(canon)`.
- `is_live_dir` (L91–L97) & `ancestors_are_real_dirs` (L99–L101): Verifies every ancestor above `path` is a live, non-symlink directory (prevents ancestor symlink swaps).
- **Linux `/proc/self/fd` fast path (L103–L137)**:
  - `READLINK_BUF`: Thread-local reusable `Vec<u8>` buffer.
  - `proc_fd_cstr`: Formats `/proc/self/fd/<fd>\0` on the stack using `cordis_integrity::ascii::fmt_u64` (zero heap allocation).
  - `proc_fd_path_matches`: Calls `rustix::fs::readlink` on `/proc/self/fd/<fd>` and compares bytes directly against `canon`. If the directory was moved or unlinked (`" (deleted)"`), the kernel's dentry path no longer equals `canon`.
- `dir_is_live` (L139–L157): Combines Linux `proc_fd_path_matches` (with extra `same(entry_path) && same(canon) && ancestors_are_real_dirs(entry_path)` when `has_distinct_canon`) with portable Unix `dir_metadata` + `symlink_metadata` + `ancestors_are_real_dirs` fallback, and Windows `symlink_metadata` + `canonicalize` verification.
- **`ConfinedDir` (L159–L250)**:
  - Fields: `root`, `entry_root`, `canon_root`, `canon_root_url: Option<Url>`, `has_distinct_canon: bool`, `dir: CapDir`, `referenced: AtomicBool` (CLOCK eviction bit), `dev_ino: (u64, u64)`, `watch_state: Arc<AtomicU64>`, `watch: Mutex<Option<RootWatchGuard>>`.
  - `open_watched` (L199–L211): Opens `root` via `open_dir_nofollow`, canonicalizes, verifies identity, registers ancestor watches with `RootWatchHub`, re-checks `dir_is_live` after watch registration (closing the open-to-watch race window), and sets `WATCH_ACTIVE` if not already detached/evicted.
  - `is_still_valid` (L220–L230): Hot-path lock-free check! If `watch_state` has `WATCH_ACTIVE` and none of `WATCH_DIRTY | WATCH_DETACHED | WATCH_EVICTED`, returns `true` in a single atomic load (zero syscalls). Otherwise runs `dir_is_live` and clears `WATCH_DIRTY` via CAS if still live and active.
  - `is_live_now` (L231–L233) & `is_subdir_still_valid` (L234–L238): Unconditional syscall liveness checks used before atomic commit and during root refresh.
  - `resolve_rel` / `resolve_parent_leaf` (L239–L249): Delegates to `target::resolve_rel_in_dir`.
- `fast_confined_root` (L252–L256) & `get_or_open_root` (L257–L279): Checks pinned slot first, then cache map; validates `is_still_valid()`; on stale entry, evicts and reopens via `ConfinedDir::open_watched`; inserts into cache (or evicts on open failure).
- `open_parent_nofollow` (L280–L285): Opens `root.parent()` via `open_dir_nofollow` and rejects if `root` itself is a symlink.

---

## `crates/cordis-fs/src/local/confinement/nofollow.rs` (266 lines)

### Role

Publicly re-exported (`cordis_fs::confine` and `cordis_fs::safe_open`) standalone confinement utilities, bounded file readers, `O_NOFOLLOW` open/mkdir primitives, and CLI-oriented atomic file writer (`write_file_atomic_nofollow`).

### Types & Functions

| Symbol                                                                                              | Lines     | Purpose                                                                                                                                                                                                                                                                                      |
| --------------------------------------------------------------------------------------------------- | --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ConfineError`                                                                                      | L15–L20   | `BaseIo(io::Error)`, `TargetIo(io::Error)`, `Escapes`.                                                                                                                                                                                                                                       |
| `normalize_confined_rel_path`                                                                       | L22–L29   | Lexically collapses `.` and `..`; returns `None` on leading `..`, root, or Windows prefix.                                                                                                                                                                                                   |
| `has_traversal_or_abs`                                                                              | L31–L33   | Returns `true` if path is absolute or contains `..`, `/`, or prefix components.                                                                                                                                                                                                              |
| `canonicalize_under_canon_root` / `canonicalize_confined`                                           | L35–L42   | Canonicalizes target (and base) and verifies `resolved.starts_with(canon_base)` with `allow_equal` control.                                                                                                                                                                                  |
| `canonicalize_best_effort`                                                                          | L44–L61   | Canonicalizes existing prefix of a possibly non-existent path; returns `None` if any missing-tail segment is a symlink.                                                                                                                                                                      |
| `non_empty_parent` / `dir_or_dot` / `parent_dir_or_dot` / `resolve_relative_path` / `ensure_parent` | L63–L82   | Ergonomic path utilities (note `ensure_parent` uses ambient `create_dir_all` and returns `Result<(), String>`).                                                                                                                                                                              |
| `read_bounded_*` family                                                                             | L84–L127  | Wraps `cordis_integrity::fs_confinement::read_bounded_file_into` with `O_NOFOLLOW` opens (`read_bounded_string_in_dir`, `read_bounded_bytes`, `read_bounded_string_display`, `read_bounded_string`, `read_bounded_string_nofollow`, plus `tokio::task::spawn_blocking` async variants).      |
| `reject_parent_dir` / `require_file_path` / `open_leaf_from`                                        | L133–L154 | Internal validation and step-by-step directory traversal helpers.                                                                                                                                                                                                                            |
| `open_dir_nofollow` / `create_dir_all_nofollow`                                                     | L156–L162 | Full-path `O_NOFOLLOW` directory open/creation via `open_ambient_nofollow`.                                                                                                                                                                                                                  |
| `open_file_nofollow` / `open_file_nofollow_in` / `open_file_nofollow_in_dir`                        | L164–L177 | Full-path or anchor-relative `O_NOFOLLOW` file opens.                                                                                                                                                                                                                                        |
| `open_file_leaf_nofollow` / `open_dir_leaf_nofollow`                                                | L179–L193 | Rejects `..`, opens parent ambiently (allowing symlinks in ancestor dirs such as `/var -> /private/var`), and enforces `O_NOFOLLOW` only on the leaf component.                                                                                                                              |
| `is_symlink_io_error`                                                                               | L195–L206 | Heuristic classifying whether an `io::Error` resulted from a symlink (checks `"symlink"` message or walks `rel` prefixes with `symlink_metadata`).                                                                                                                                           |
| `create_dir_all_leaf_nofollow`                                                                      | L208–L234 | Walks upward to the deepest existing ancestor (opened ambiently), then creates missing tail components with `walk_dirs_nofollow`, translating `ELOOP` into `InvalidInput`.                                                                                                                   |
| `write_file_atomic_nofollow`                                                                        | L236–L265 | High-level CLI helper: creates parent dirs with `create_dir_all_leaf_nofollow`, rejects symlinks/directories (and existing files unless `force`), writes+fsyncs via `alloc_temp_file`/`flush_file`, commits exclusively when `!force` (falling back if `Unsupported`), and calls `sync_dir`. |

---

## `crates/cordis-fs/src/local/confinement/target.rs` (379 lines)

### Role

Encapsulates resolved filesystem targets (`ConfinedRoot`, `CapHandle`, `Target`) and implements confined and ambient symlink-chain resolution (`resolve_rel_in_dir`, `resolve_realpath_sync`).

### Types & Key Methods

- **`FileRootIdentity` (L3–L16)**: Tracks a single-file confinement root (`root`, `canon_path`, `parent_dev_ino`). `is_still_valid` verifies the parent directory is live and the file leaf is not a symlink.
- **`ConfinedRoot` (L18–L90)**:
  - Variants: `Dir(Arc<ConfinedDir>)` or `File { identity, dir: CapDir, name: OsString }`.
  - `open` (L23–L35): Tries `get_or_open_root`; falls back to `Self::File` on `NotADirectory` (or `NotFound` when `allow_missing`) by opening the parent via `open_parent_nofollow` and verifying parent identity.
  - `refresh` (L36–L43): Reopens if `!is_live_now()` / `!is_still_valid(...)`.
  - `symlink_meta` (L44–L61), `follow_is_dir` (L62–L71), `resolve_path_buf` (L72–L77), `read_dir` (L78–L89): Root-confined inspection primitives used heavily by `local/watcher/os_watch.rs`.
- **`CapHandle` (L92–L109)**: Enum over `Cached(Arc<ConfinedDir>)` or `Owned(CapDir)` implementing `Deref<Target = CapDir>` and `Borrow<CapDir>`.
- **`Target` (L111–L217)**:
  - Represents an operation's `(handle, rel, is_root, confined, ambient_path)` tuple.
  - `open` (L119–L137) & `open_ambient` (L138–L148): Unified entry point for both confined and ambient operations. `parent_for_root` opens the parent directory when mutating/removing the confinement root itself.
  - `open_pair` (L149–L151) & `run_pair` (L152–L160): Dual-target wrapper for `rename`/`copy`/`hard_link` that resolves in-root symlinks on `is_escape_err` and retries once.
  - `resolve_on_escape` (L161–L180): When `cap-std` rejects an in-root symlink (e.g., an absolute symlink pointing back inside `canon_root`), resolves it via `vd.resolve_rel` (or `resolve_parent_leaf` when `!follow`) and rewrites `self.rel` so the retry succeeds safely within the root.
  - `retry_io` / `run_io` (L181–L189): Executes a closure with automatic one-shot `resolve_on_escape` retry and `err_for` translation.
  - `stat_raw`, `set_permissions`, `remove`, `read_dir`, `require_dir_if` (L190–L216): Primitive `CapDir` operations on `Target`.
- **Symlink Resolution Engine (L219–L378)**:
  - `push_target_front` (L219–L231): Parses a relative symlink target's components onto the front of the traversal `VecDeque`, rejecting absolute/prefix components.
  - `reopen_rel_dir` (L232–L242): Re-walks a relative path from `root_dir` via `open_dir_step` (used after `..` pops a directory).
  - `resolve_rel_in_dir` (L243–L316): Iterative symlink-safe component walker inside `root_dir`.
    - Tracks `cur_rel`, `cur_dir: Option<CapDir>`, `dir_flag` (trailing slash), and `links` (capped at `MAX_LINKS = 40`).
    - On intermediate components, tries `open_dir_step(base, seg, true)` first (fast path); on error, falls back to `symlink_metadata` to distinguish symlinks, non-directories (`NotADirectory`), and missing segments (`drain_missing` if `deep_missing`).
    - On symlinks, reads target via `base.read_link_contents`. Absolute targets must strip `canon_root` or `root` (otherwise `PermissionDenied("escapes confinement")`), resetting `cur_rel`/`cur_dir`. Relative targets are pushed to the front of `queue`.
    - Returns `(resolved_rel, trailing_dir_flag, Option<CapMetadata>, Option<CapDir>)`.
  - `resolve_realpath_sync` (L317–L378):
    - Confined branch (L318–L344): Handles `Dir`, `File`, and missing-root ancestors (via `walk_missing_ancestors`, verifying the deepest existing ancestor via `open_dir_nofollow` before appending missing segments).
    - Ambient branch (L345–L378): Fast-paths `std::fs::canonicalize(path)`; if missing or dangling symlink, iteratively peels missing suffix components and follows symlinks up to `MAX_LINKS`.

---

## `crates/cordis-fs/src/local/confinement/watch_cache.rs` (380 lines)

### Role

Implements `RootCache` (bounded CLOCK-eviction cache of `ConfinedDir` handles with a lock-free `ArcSwapOption` pinned slot for `LocalFs::confined`) and `RootWatchHub` (shared `notify::RecommendedWatcher` monitoring all ancestor directories of cached roots so `ConfinedDir::is_still_valid()` can run syscall-free on the hot path).

### Constants & State Machine (L3–L27)

- `ROOT_CACHE_MAX: usize = 256`: Maximum cached `ConfinedDir` entries.
- `watch_state: AtomicU64` bit layout:
  - Bit 0 (`WATCH_ACTIVE`): OS watches are armed and post-registration liveness check passed.
  - Bit 1 (`WATCH_DIRTY`): A create/modify event occurred on a watched ancestor; next `is_still_valid()` must run `dir_is_live()` and may clear `WATCH_DIRTY` via CAS.
  - Bit 2 (`WATCH_EVICTED`): Entry was evicted/invalidated from `RootCache`.
  - Bit 3 (`WATCH_DETACHED`): Watch was detached (remove/rename/rescan/error/drop); clears `WATCH_ACTIVE` permanently so every subsequent check runs `dir_is_live()`.
  - Bits 4..63 (`WATCH_GEN_STEP = 1 << 4`): Monotonic generation counter incremented on every dirty/detach/evict transition to prevent ABA races in `ConfinedDir::is_still_valid()`'s `compare_exchange`.

### Components & Line-by-Line Rationale

- **Event classification & ancestor collection (L22–L50)**:
  - `is_detaching_event`: `Remove(_)`, `Modify(Name(_) | Any)`, `Any`, `Other`.
  - `is_invalidating_event`: `Create(_)` or `is_detaching_event`.
  - `collect_watch_paths`: Collects deduplicated ancestors of `entry_root` (and `canon_root` when distinct).
- **`WatchRegistry` (L52–L114)**:
  - Maps each watched ancestor `PathBuf` to `Vec<Weak<AtomicU64>>` (`by_path`), reference count (`os_refs`), currently watched OS paths (`live_watches`), and a flat `all` list for broadcast events.
  - `mark_weak_list` prunes dead `Weak` references while invoking `mark_watch_dirty` / `mark_watch_detached`.
- **`RootWatchHub` (L116–L198)**:
  - Lazily creates a single `RecommendedWatcher` (`follow_symlinks(false)`) on first `register`, and tears it down when `os_refs` reaches empty in `unregister` (dropping the watcher _outside_ `self.watcher` mutex to avoid deadlock with the notify callback thread).
  - `handle_event` (L124–L140): On errors, `need_rescan()`, or pathless detaching events, detaches all; on targeted detaching events, detaches both the event paths and any descendant watched paths; on create events, marks paths dirty.
  - `register` (L141–L185): Watches missing paths non-recursively, rolls back all newly added watches if any fails, and returns a `RootWatchGuard` (L200–L209) whose `Drop` calls `unregister`.
- **`RootCache` (L211–L380)**:
  - `inner: RwLock<(FastHashMap<Arc<Path>, Arc<ConfinedDir>>, VecDeque<Arc<Path>>)>`, `count: AtomicUsize`, `pinned: Option<(Arc<Path>, ArcSwapOption<ConfinedDir>)>`, `watcher: Arc<RootWatchHub>`.
  - `get_pinned` (L238–L245): Lock-free `ArcSwapOption::load_full()` fast path for `LocalFs::confined`.
  - `get` (L246–L253): Read-lock lookup, skips evicted entries, sets `referenced` bit (`dir.touch()`).
  - `insert` (L254–L320): Preserves active pinned entries, runs bounded 2-pass CLOCK eviction when `map.len() >= ROOT_CACHE_MAX` (never evicting active pinned entries), and detaches watches of displaced entries _after_ releasing the write lock.
  - `invalidate_path` (L321–L350): Called on `remove` and `rename`. Fast-exits when `count == 0 && !has_pinned`; otherwise evicts pinned/cached entries whose `root`, `entry_root`, or `canon_root` starts with `mutated`, marks them `WATCH_EVICTED`, and detaches watches outside the lock.
  - `evict_if` (L351–L378): Conditional pointer-matched eviction used when a cached entry fails `is_still_valid()`.
