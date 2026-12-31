# `crates/cordis-fs` — Core Layer Reference (`src/*.rs`)

> Covers the 9 top-level source modules in `crates/cordis-fs/src/`: `lib.rs`, `error.rs`, `entry.rs`, `path.rs`, `glob.rs`, `filter.rs`, `intercept.rs`, `provider.rs`, and `watcher.rs`. All 9 compile unconditionally on both native and `wasm32-unknown-unknown` targets under `#![forbid(unsafe_code)]`.

---

## 1. `src/lib.rs` (47 lines)

- **Attributes**: `#![forbid(unsafe_code)]` (line 1) — guarantees zero unsafe Rust across the entire crate; all raw syscalls are delegated to audited safe wrappers (`cap-std`, `rustix`, `notify`, `cordis-integrity`).
- **Modules declared**:
  - Public: `entry`, `error`, `filter`, `glob`, `intercept`, `path`, `provider`, `service`, `watcher`.
  - Feature-gated public: `#[cfg(feature = "local")] pub mod local;`, `#[cfg(feature = "memory")] pub mod memory;`.
- **Re-exports**:
  - `cordis_core::{FastBuildHasher, FastHasher, FastMap, FastSet}` (line 15) — exposes randomized AHash/Fx-style collections used across `cordis-fs` and tests.
  - Flat re-exports of all core types from `entry`, `error`, `filter`, `glob`, `intercept`, `path`, `provider`, `service`, and `watcher` (lines 16–24).
  - Under `feature = "local"` (lines 26–43): re-exports `LocalFs`, `local::safe_open`, `local::write_file_atomic_nofollow`, and all confinement/nofollow helpers (`BoundedReadError`, `CapDir`, `ConfineError`, `PathTarget`, `SafeOpenOptions`, `canonicalize_*`, `create_dir_all_*`, `has_trailing_separator`, `has_traversal_or_abs`, `is_symlink_io_error`, `non_empty_parent`, `normalize_confined_rel_path`, `open_*`, `parent_dir_or_dot`, `read_bounded_*`, `resolve_relative_path`).
  - Under `feature = "memory"` (lines 45–46): re-exports `MemoryFs`, `MemoryTree`.
- **Workspace usage**: Entry point for `cordis-cli`, `cordis-logger`, `cordis-package-wasm`, `cordis-server`, and `cordis-template`.

---

## 2. `src/error.rs` (112 lines)

- **Imports**: `std::fmt`, `thiserror::Error`, `url::Url`.
- **Types**:
  - `FsErrorCode` (lines 5–21): `#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]` enum with 14 variants: `NotFound`, `AlreadyExists`, `NotADirectory`, `IsADirectory`, `DirectoryNotEmpty`, `PermissionDenied`, `CrossesDevices`, `NotSupported`, `NoProvider`, `InvalidPath`, `InterceptDenied`, `VersionMismatch`, `Busy`, `Unknown`.
    - `impl fmt::Display` (lines 23–42): Maps each variant to a stable uppercase string code (e.g., `"NOT_FOUND"`, `"INTERCEPT_DENIED"`, `"VERSION_MISMATCH"`).
  - `FsError` (lines 44–51): `#[derive(Debug, Clone, PartialEq, Eq, Error)]` struct with `pub code: FsErrorCode`, `pub url: Option<Url>`, `pub message: String`.
    - Constructor helpers (lines 54–86): `new`, `url(&self)`, `not_found`, `already_exists`, `not_a_directory`, `is_a_directory`, `directory_not_empty`, `permission_denied`, `invalid_path`, `intercept_denied`, `not_supported`, `no_provider`, `version_mismatch`, `busy`, `crosses_devices`, `unknown`.
    - `From<FsError> for std::io::Error` (lines 88–111): Preserves the full `FsError` as the inner payload of `std::io::Error::new(kind, err)` so `OpenedFile`'s `AsyncRead`/`AsyncWrite`/`AsyncSeek` methods preserve both standard `io::ErrorKind` (e.g., `InterceptDenied` -> `PermissionDenied`, `NoProvider` -> `Unsupported`, `InvalidPath` -> `InvalidInput`, `Busy` -> `ResourceBusy`) and downcastable `FsError` fidelity.
  - `pub type FsResult<T> = Result<T, FsError>;` (line 112).
- **Workspace usage**: Ubiquitous across `cordis-fs`, `cordis-cli`, `cordis-package-wasm`, `cordis-server`, `cordis-template`.

---

## 3. `src/entry.rs` (305 lines)

- **Imports**: `std::cmp::Ordering`, `std::fmt`, `std::sync::Arc`, `serde::{Deserialize, Serialize}`, `url::Url`; re-exports `pub use cordis_integrity::{DirEntry, EntryType, Stats};` (line 5).
- **Types & Constants**:
  - `FileTimes` (lines 7–13): `accessed_ms: Option<i64>`, `modified_ms: Option<i64>` (signed epoch ms to support pre-1970 timestamps).
  - `StatFs` (lines 15–28): POSIX `statvfs` mirror (`fs_type` serialized as `"type"`, `bsize`, `blocks`, `bfree`, `bavail`, `files`, `ffree`).
  - `ReadOptions` (lines 30–37): `offset: Option<u64>`, `length: Option<u64>`, `if_none_match: Option<String>`.
  - `WriteOptions` (lines 39–55): `atomic`, `exclusive`, `append`, `if_match`, `mode: Option<u32>`, `sync` (fsync file + parent dir).
  - `MkdirOptions` (lines 57–64): `recursive: bool`, `mode: Option<u32>`.
  - `RemoveOptions` (lines 66–72): `recursive: bool`, `force: bool`.
  - `CopyOptions` (lines 74–94): `recursive`, `force` (defaults to `true` via `default_true()`), `error_on_exist`, `dereference`, `preserve_timestamps`, `exclude: Vec<String>`.
  - `WalkFilter` & `WalkComparator` (lines 96–98): `Arc<dyn Fn(&WalkEntry) -> bool + Send + Sync>` and `Arc<dyn Fn(&WalkEntry, &WalkEntry) -> Ordering + Send + Sync>`.
  - `WalkOptions` (lines 100–178): `min_depth`, `max_depth`, `follow_symlinks`, `include_dirs` (default `true`), `contents_first`, `sort` (default `true`), `same_file_system`, `stat`, `max_entries`, `max_open` (default `10` via `default_max_open()`, clamped to `>= 1` by builder `.max_open(n)`), `exclude`, and `#[serde(skip)]` `filter_entry` / `sort_by`. Custom `PartialEq`/`Eq` compares function pointers via `Arc::ptr_eq`, and custom `Debug` prints `Some(<fn>)`.
  - `WalkEntry` (lines 180–191): `url`, `relative_path`, `name`, `entry_type`, `depth`, `#[serde(skip_serializing_if = "Option::is_none")] stat: Option<Stats>`.
  - `StatOptions` (lines 193–200): `follow: bool` (defaults to `true`).
  - `OpenOptions` (lines 202–245): Builder for `read`, `write`, `append`, `create`, `create_new`, `truncate`, `mode: Option<u32>`, `if_match: Option<String>`.
  - `WatchEventKind` (lines 247–266): `Create`, `Modify`, `Remove`, `CreateDir`, `RemoveDir`, `Any`; `is_dir()` helper.
  - `WatchEvent` (lines 268–278): `url`, `kind`, `is_dir()`, `is_file()`.
  - `WatchFilter` (lines 280–287): `Patterns(Vec<String>)` or `Predicate(Arc<dyn Fn(&str, bool) -> bool + Send + Sync>)`.
  - `WatchOptions` (lines 289–297): `debounce_ms: Option<u64>`, `filter: Option<WatchFilter>`, `recursive: bool` (default `true`).
  - `ConditionalCapabilities`, `Capabilities`, `SupportedOps` (lines 299–305 / bottom of file): Provider capability advertisement (`atomic`, `exclusive`, `append`, `local_confinement`, `conditional.{stat,read,write}`, and per-operation booleans `read`, `write`, `stat`, `readdir`, `mkdir`, `remove`, `rename`, `copy`, `symlink`, `hard_link`, `realpath`, `truncate`, `set_permissions`, `set_times`, `watch`, `open`, `statfs`).
- **Rationale**: Using `serde(default = ...)` on option structs ensures backwards-compatible JSON deserialization across WASM host bridges (`cordis-package-wasm`) and CLI configs.

---

## 4. `src/path.rs` (370 lines)

- **Imports**: `std::path::{Path, PathBuf}`, `url::Url`, `cordis_integrity::ascii::has_byte_swar_mask`, `crate::error::{FsError, FsResult}`.
- **Re-export**: `pub use cordis_integrity::http::decode_percent_strict;` (line 7).
- **Types & Functions**:
  - `PathInput` (lines 11–70): Enum `Url(Url)` | `Str(String)` | `Segments(Vec<String>)` | `InvalidOsPath` with `From` impls for `Url`, `&Url`, `&str`, `String`, `&String`, `Vec<String>`, `&[String]`, `&[&str]`, `[&str; N]`, `&Path`, `PathBuf`, `&PathBuf`.
    - **Security rationale**: Non-UTF-8 `Path`/`PathBuf` values map to `PathInput::InvalidOsPath` instead of lossy UTF-8 replacement (`U+FFFD`), preventing path aliasing attacks where two distinct OS byte sequences collapse to the same URL.
  - `is_url(s: &str) -> bool` (lines 72–85): RFC 3986 scheme check requiring `len >= 2` before `:` so Windows drive letters (`C:/...`, `C:\...`) are never misclassified as URL schemes.
  - `is_scheme_only(s: &str) -> bool` (lines 87–96): Matches bare scheme prefixes like `"file:"` or `"memory:"` (used by `Fs::mount`, `FsIntercept`, and `cordis-cli/src/wasm_host/manifest.rs:263`).
  - `percent_decode_segment(seg: &str, url: &Url) -> FsResult<String>` (lines 98–103): Wraps `decode_percent_strict` with `FsError::invalid_path(Some(url.clone()), ...)`.
  - `has_invalid_hierarchical_segments(path: &str) -> bool` (lines 105–155): Scans raw URL path segments using a 256-byte stack buffer (heap fallback for >256 bytes) and `decode_percent_strict_into`. Rejects `.` / `..` (including percent-encoded `%2e` / `%2E%2E`), encoded `/` (`%2f`/`%2F`), and invalid UTF-8/hex escapes. Uses `has_byte_swar_mask` to skip plain ASCII segments in 8-byte words without decoding.
  - `assert_location(url: &Url) -> FsResult<()>` (lines 157–162): Enforces the URL location contract: no `?query`, no `#fragment`, and valid segments (for hierarchical URLs, also forbids `%2F` and `.`/`..`; for opaque URLs, validates percent-escapes).
  - `needs_name_encode(s: &str) -> bool`, `is_windows_drive_pipe(s: &str) -> bool`, `encode_segment_into(out: &mut String, seg: &str)` (lines 164–200): Percent-encodes control bytes, space, `%`, `?`, `#`, `/`, `\`, non-ASCII, and leading Windows drive-pipe (`c|`) on `file:` roots so literal `%` or `c|` filenames round-trip without double-decoding or drive-letter confusion.
  - `resolve_path(input: impl Into<PathInput>, base: Option<&Url>) -> FsResult<Url>` (lines 202–370): Resolves `Url`, `Str` (absolute URL or relative path against hierarchical `base`), `Segments` (rejecting empty/`.`/`..`/slash-containing segments and encoding each segment), or `InvalidOsPath`. Strips `?query`/`#fragment` from `base`, preserves empty-authority roots (`mem:///`, `file:///`), and finishes with `assert_location`.
- **Workspace usage**: `cordis-cli` (`runtime/boot.rs`, `wasm_host/manifest.rs`), `cordis-package-wasm` (`bridges/fs/mod.rs`), `cordis-server` (`response/file.rs`), `cordis-template` (`watcher.rs`), and every `Fs` method.

---

## 5. `src/glob.rs` (413 lines)

- **Imports**: `globset::{GlobBuilder, GlobSet, GlobSetBuilder}`, `crate::error::{FsError, FsResult}`.
- **DoS Budget Constants** (lines 7–13):
  - `MAX_PATTERNS = 512`
  - `MAX_PATTERN_LEN = 2048`
  - `MAX_TOTAL_PATTERN_BYTES = 16 * 1024`
  - `MAX_BRACE_DEPTH = 16`
  - `MAX_BRACE_EXPANSIONS = 1024`
  - **Rationale**: Prevents exponential brace-expansion / ReDoS memory blowups when untrusted glob patterns are passed via CLI, HTTP static-file config, or WASM plugins.
- **Types & Functions**:
  - `GlobMatcher` (lines 15–40): Multi-tier compiled matcher avoiding `GlobSet` DFA overhead on common patterns:
    - `exact: FastSet<String>` — literal paths (e.g. `README.md`)
    - `ext_suffixes: Vec<String>` — `**/*.ext` sorted deduplicated extensions (linear scan for `<= 6`, binary search for `> 6`)
    - `any_depth_dirs: Vec<String>` — `**/dir/**` segment matches (checked on exact `/` boundaries, UTF-8 safe)
    - `globstar_suffixes: Vec<String>` — `**/Cargo.toml` or `**/a/b` literal tail matches
    - `fallback: Option<GlobSet>` — arbitrary globs compiled with `literal_separator(true)`
    - `max_depth: Option<usize>` — maximum directory depth that can ever match (`None` if any pattern has unescaped `**`), enabling walkers to prune subtrees early.
  - `validate_pattern(raw: &str, total_bytes: &mut usize) -> FsResult<()>` (lines 42–120): Enforces all 5 DoS caps, validates balanced braces/brackets while respecting `\` escapes and unmatched closing `}` literals.
  - `classify_fast_path(pat: &str)` & `compute_pattern_depth(pat: &str)` (lines 122–280): Strips leading `/`, recognizes fast-path shapes, handles unescaped vs escaped `**` (including non-separated `src/**.rs` / `a**b` which set `max_depth = None`), and preserves trailing `/` directory patterns.
  - `GlobMatcher::try_new(patterns)` / `GlobMatcher::new(patterns)` (lines 282–360): Compiles patterns into the fast-path buckets + optional `GlobSet`.
  - `GlobMatcher::is_match(&self, path: &str) -> bool` & `max_depth(&self) -> Option<usize>` (lines 362–413): Checks fast paths in O(1)/O(log n) before falling back to `GlobSet::is_match`.
- **Workspace usage**: `cordis-fs` (`filter.rs`, `service/{copy,walk}.rs`, `local/ops/walk.rs`) and `cordis-server/src/middleware/static_files.rs:88`.

---

## 6. `src/filter.rs` (143 lines)

- **Imports**: `std::sync::Arc`, `crate::entry::WatchFilter`, `crate::error::{FsError, FsResult}`, `crate::glob::{GlobMatcher, MAX_TOTAL_PATTERN_BYTES}`.
- **Functions & Types**:
  - `is_temporary_file(name: &str) -> bool` (lines 12–23): Matches `.cordis-<12 hex chars>.tmp` case-insensitively on ASCII bytes (`name.len() == 24`, byte-indexed without UTF-8 slicing panics on 24-byte multibyte strings). Used by `Watcher::emit_event` and `LocalFs` atomic staging to suppress transient temp-file churn.
  - `CompiledWatchFilter` (lines 25–143):
    - `Patterns(Vec<RuleGroup>)` or `Predicate(Arc<dyn Fn(&str, bool) -> bool + Send + Sync>)`.
    - `RuleGroup` groups consecutive positive or negated (`!pattern`) rules into batched `GlobMatcher`s so gitignore-style last-match-wins precedence (`["**/*.ts", "!src/gen/**", "src/gen/keep.ts"]`) runs in minimal matcher passes while enforcing a cumulative `MAX_TOTAL_PATTERN_BYTES` budget across all groups.
    - `matches(&self, rel: &str, is_dir: bool) -> bool`: Evaluates rules in order (handling trailing-slash directory patterns cleanly when `is_dir == true`).
- **Workspace usage**: `src/watcher.rs`, `src/memory/watch.rs`, `src/local/watcher/{mod,hub}.rs`.

---

## 7. `src/intercept.rs` (468 lines)

- **Imports**: `std::ops::{BitAnd, BitOr, BitOrAssign}`, `url::Url`, `crate::error::{FsError, FsResult}`, `crate::path::{assert_location, is_scheme_only}`.
- **Types**:
  - `FsPermissionSet` (lines 9–46): Bitflag newtype `u8` with `NONE = 0`, `READ = 1`, `WRITE = 2`, `WATCH = 4`, `ALL = 7`, `contains()`, `is_empty()`, `BitOr`, `BitOrAssign`, `BitAnd`.
  - `FsIntercept` (lines 48–107): Declarative policy builder:
    - `unrestricted()`, `deny_all()`, `allow(prefix, perms)`, `with_rule(prefix, perms)`, `with_scheme(scheme, perms)`.
    - Normalizes prefixes (trims trailing `/` except root `/`, strips `?`/`#`).
  - `FsPolicy` (lines 109–468): Compiled immutable policy evaluated on every `Fs` operation:
    - `scheme_perms: Vec<(String, FsPermissionSet)>` — scheme-wide rules (e.g. `file:`, `memory:`).
    - `catch_all: FsPermissionSet` — `""` rule if present.
    - `matcher: PrefixMatcher` — two specialized representations:
      - `Linear(Vec<PrefixRule>)` for `<= 8` rules.
      - `DisjointSorted { lcp_len, rules }` when `> 8` rules are mutually non-overlapping (checked via UTF-8-safe byte LCP and `binary_search_by` in O(log n) with zero allocations).
      - `Trie(Vec<TrieNode>)` fallback when `> 8` rules contain nested prefixes (longest-prefix walk accumulating union of permissions).
    - `permits(&self, url: &Url, required: FsPermissionSet) -> bool` (lines 380–420): Unions `catch_all` + matching `scheme_perms` + matching `PrefixRule`s and checks `.contains(required)`.
    - `confinement_root(&self, url: &Url, required: FsPermissionSet) -> Option<Url>` (lines 422–468): Returns the shallowest (broadest) prefix rule that alone satisfies `required` (or `None` if satisfied by `catch_all` or `scheme_perms`, meaning unconfined). Used by `Fs::prep_confined()` and `LocalFs::watch()` to anchor OS capability confinement.
- **Workspace usage**: `cordis-cli` (`runtime/boot.rs`, `wasm_host/manifest.rs`, `include/spawn.rs`), `cordis-package-wasm` (`bridges/fs/mod.rs`), `cordis-server` (`response/file.rs`).

---

## 8. `src/provider.rs` (438 lines)

- **Imports**: `std::future::Future`, `std::path::{Path, PathBuf}`, `std::pin::Pin`, `std::sync::Arc`, `futures_core::Stream`, `futures_util::{StreamExt, stream}`, `url::Url`, `crate::entry::*`, `crate::error::*`, `crate::glob::GlobMatcher`, `crate::intercept::FsPolicy`, `crate::watcher::{WatchDisposer, Watcher}`.
- **Type Aliases & Structs**:
  - `BoxFuture<'a, T>`, `ByteStream`, `DirEntryStream`, `WalkStream`.
  - `ReadResult { stream: ByteStream, size: Option<u64>, version: Option<String>, not_modified: bool }`.
  - `WriteResult { bytes_written: u64, version: Option<String> }`.
  - `RealpathResult { url: Url, escaped_root: bool }`.
  - `ResolveAndStatResult { url: Url, stats: Stats }`.
  - `OpenedBody` (`Inline(Vec<u8>)` | `Stream(ByteStream)` | `None`) and `ResolveAndOpenResult { url: Url, stats: Stats, body: OpenedBody }` — enables zero-extra-syscall HTTP static-file serving in `cordis-server`.
  - `OpContext` (lines 72–97): Carries `confined_root: Option<PathBuf>` and `confined_root_url: Option<Url>` from `Fs` into providers. Constructors: `unconfined()`, `confined(root)`, `confined_with_url(root, url)`.
  - `ProviderWalkSpec` (lines 99–112): Bundles `WalkOptions`, `exclude: Option<Arc<GlobMatcher>>`, `leaf_matcher: Option<Arc<GlobMatcher>>`, and `policy: Option<Arc<FsPolicy>>` for provider-native fast walks.
- **Traits**:
  - `FileHandle: Send + Sync` (lines 114–225):
    - Required: `read_at`, `write_at`, `truncate`, `stat`, `sync_data`, `sync_all`, `close`.
    - Defaulted: `read_vectored_at` (loops `read_at`), `write_vectored_at` (flattens and calls `write_at`), `set_permissions`, `set_times`, `lock`, `lock_shared`, `try_lock`, `try_lock_shared`, `unlock` (all default to `NotSupported`).
  - `FsProvider: Send + Sync` (lines 227–405):
    - Metadata: `capabilities()`, `supported_ops()`, `is_confined()`.
    - Defaulted async ops (all return `NotSupported` unless overridden): `read`, `read_bytes`, `write`, `write_bytes`, `stat`, `readdir`, `mkdir`, `mkdir_with_mode`, `remove`, `remove_sync`, `rename`, `copy`, `symlink`, `read_link`, `hard_link`, `realpath`, `truncate`, `set_permissions`, `set_times`, `statfs`, `sync_parent_dir`, `resolve_and_stat`, `resolve_and_stat_batch`, `resolve_and_open_batch`, `open`, `walk`, `resolve_watch_url`, `resolve_watch_url_with_policy`, `watch`.
- **Stream Helpers**:
  - `collect_stream(stream: ByteStream) -> FsResult<Vec<u8>>` (lines 407–420).
  - `bytes_stream(bytes: Vec<u8>) -> ByteStream` (lines 422–438).

---

## 9. `src/watcher.rs` (308 lines)

- **Imports**: `std::sync::{Arc, Mutex, atomic::{AtomicBool, AtomicU64, Ordering}}`, `tokio::sync::Notify` (under `feature = "local"` or custom waker list on non-local), `url::Url`, `crate::entry::{WatchEvent, WatchEventKind, WatchOptions}`, `crate::error::{FsError, FsResult}`, `crate::filter::{CompiledWatchFilter, is_temporary_file}`, `crate::intercept::FsPolicy`.
- **Types**:
  - `pub type WatchDisposer = Box<dyn FnOnce() + Send>;`
  - `pub type Unsubscribe = Box<dyn FnOnce() + Send>;`
  - `Watcher` (lines 25–308):
    - Holds `url`, `options`, pre-compiled `filter: Option<Arc<CompiledWatchFilter>>`, `policy: Option<Arc<FsPolicy>>`, atomic lifecycle flags (`ready`, `closed`), and a `Mutex<WatcherInner>` storing listener maps (`on_event`, `on_change`, `on_ready`, `on_error`), pending `wait_ready` waiters, optional `first_error`, and the active `WatchDisposer`.
    - **Temp-file filtering**: `emit_event()` extracts the final URL path segment and drops events where `is_temporary_file(name)` is true before invoking listeners.
    - **Directory vs file callback separation**: `on_change` only fires for file events (`!ev.is_dir()`), whereas `on_event` fires for all events (including `CreateDir`, `RemoveDir`, `Any`).
    - **Idempotent readiness & error delivery**: Registering `on_ready` after `emit_ready()` invokes the callback immediately. `wait_ready()` resolves `Ok(())` on `emit_ready()`, or `Err(FsError)` on `emit_error()` or `dispose()` (never hangs).
    - **Deadlock avoidance**: All callbacks are cloned/collected under the `Mutex` and invoked _after_ releasing the lock so callbacks can safely call `dispose()`, `on_event()`, or re-acquire watcher quotas synchronously.
- **Workspace usage**: `cordis-cli` (`hmr/mod.rs`, `dev/watch.rs`, `include/mod.rs`), `cordis-template` (`watcher.rs`), `src/service/watch.rs`, `src/memory/watch.rs`, `src/local/watcher/*`.
