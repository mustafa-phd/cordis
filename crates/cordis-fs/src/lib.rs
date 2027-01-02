//! Pure-Rust virtual filesystem core and built-in providers (`local`, `memory`) for Cordis.
#![forbid(unsafe_code)]

pub mod entry;
pub mod error;
pub mod filter;
pub mod glob;
pub mod intercept;
#[cfg(feature = "local")]
pub mod local;
#[cfg(feature = "memory")]
pub mod memory;
mod path;
pub mod provider;
mod service;
pub mod watcher;

#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
#[doc(hidden)]
pub use arc_swap::ArcSwapOption;
pub use entry::{
  AccessMode, CopyFilter, CopyFilterEntry, CopyOptions, DirEntry, EntryType, FileTimes, MkdirOptions, OpenOptions, ReadOptions, ReaddirEntry, RealpathResult, RemoveOptions, ResolveAndStatResult,
  StatFs, StatOptions, Stats, VersionedText, WalkComparator, WalkEntry, WalkFilter, WalkFilterEntry, WalkOptions, WriteOptions, WriteResult, now_millis,
};
pub use error::{FsError, FsErrorCode, FsResult};
pub use filter::{CompiledWatchFilter, FilterPredicate, WatchFilter};
pub use glob::GlobMatcher;
pub use intercept::{FsIntercept, FsInterceptRule, FsPermissionSet, FsPolicy};
#[cfg(feature = "local")]
pub use local::LocalFs;
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub use local::confine::{
  ConfineError, canonicalize_best_effort, canonicalize_confined, canonicalize_under_canon_root, ensure_parent, has_traversal_or_abs, non_empty_parent, normalize_confined_rel_path, parent_dir_or_dot,
  read_bounded_bytes, read_bounded_string, read_bounded_string_async, read_bounded_string_display, read_bounded_string_in_dir, read_bounded_string_nofollow, resolve_relative_path,
  write_file_atomic_nofollow,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub use local::safe_open::{
  self, CapDir, SafeOpenOptions, create_dir_all_leaf_nofollow, create_dir_all_nofollow, is_symlink_io_error, open_dir_leaf_nofollow, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow,
  open_file_nofollow_in, open_file_nofollow_in_dir,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub use local::{SpooledData, SpooledTempFile};
#[cfg(feature = "memory")]
pub use memory::{MemoryFs, MemoryTree};
pub use path::{
  FastBuildHasher, PathInput, assert_location, decode_percent_strict, is_hierarchical, is_scheme_only, is_temporary_file, is_url, normalize_lexical_path, percent_decode_segment, resolve_path,
  strip_trailing_slash,
};
pub use provider::{
  BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntryStream, FileHandle, FsProvider, MAX_READ_AT_LEN, OpContext, OpenedBody, RangeCapability, ReadResult, ResolveAndOpenResult,
  SupportedOps, WatchedRoot, bytes_stream, collect_stream, empty_stream,
};
pub use service::{DirEntryRef, DirEntryRefStream, DirRef, EntryRef, FileRef, Fs, MountGuard, OpenedFile, PersistError, TempDir, TempFile, TempFileBuilder, WriteSource};
pub use watcher::{ChangeListener, ErrorListener, EventListener, ReadyListener, WatchDisposer, WatchEvent, WatchEventKind, WatchMode, WatchOptions, Watcher};
