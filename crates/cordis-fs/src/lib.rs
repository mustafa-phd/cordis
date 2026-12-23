//! Pure-Rust virtual filesystem core and built-in providers (`local`, `memory`) for Cordis.

pub mod fs;
#[cfg(any(not(target_arch = "wasm32"), feature = "local"))]
pub mod local;
#[cfg(feature = "memory")]
pub mod memory;

pub use entry::{
  DirEntry, EntryType, FileTimes, MkdirOptions, ReadOptions, ReaddirEntry, RealpathResult, RemoveOptions, ResolveAndStatResult, StatOptions, Stats, TransferOptions, VersionedText, WalkEntry,
  WalkOptions, WriteOptions, WriteResult, now_millis,
};
pub use error::{FsError, FsErrorCode, FsResult};
pub use filter::{CompiledWatchFilter, FilterPredicate, WatchFilter, create_filter};
pub use fs::{Fs, MountGuard, entry, error, filter, glob, intercept, path, provider, ref_, version, watcher, write};
pub use glob::{GlobError, GlobMatcher, GlobPattern};
pub use intercept::{FsIntercept, FsInterceptRule, FsPermissionSet, FsPolicy};
#[cfg(feature = "local")]
pub use local::LocalFs;
#[cfg(not(target_arch = "wasm32"))]
pub use local::safe_open::{self, SafeOpenOptions, create_dir_all_nofollow, open_dir_nofollow, open_file_nofollow, open_file_nofollow_in};
#[cfg(feature = "memory")]
pub use memory::{MemoryFs, MemoryTree};
pub use path::{PathInput, assert_location, decode_percent_strict, decode_percent_strict_result, encode_name, is_hierarchical, is_scheme_only, is_url, percent_decode_segment, resolve_path};
pub use provider::{
  BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntryStream, FsProvider, OpContext, RangeCapability, ReadResult, SupportedOps, bytes_stream, collect_stream, empty_stream,
};
pub use ref_::{FileRef, WriteSource};
pub use version::match_version;
pub use watcher::{ChangeListener, ErrorListener, EventListener, ReadyListener, WatchDisposer, WatchEvent, WatchEventKind, WatchOptions, Watcher};
pub use write::{is_temporary_file, temporary_url};
