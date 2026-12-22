//! Pure-Rust virtual filesystem core and built-in providers (`local`, `memory`, `conformance`) for Cordis.

mod control;
mod core;
mod search;

#[cfg(feature = "conformance")]
pub mod conformance;
pub mod fs;
#[cfg(feature = "local")]
pub mod local;
#[cfg(feature = "memory")]
pub mod memory;

pub use control::{intercept, watcher};
pub use core::{entry, error, path, provider, ref_, slice, version, write};
pub use search::{filter, glob, walk};

pub use entry::{
    AccessMode, CopyOptions, DirEntry, EntryRefData, EntryType, MkdirOptions, ReadOptions,
    ReadlinkResult, RealpathResult, RemoveOptions, ResolveAndStatResult, StatOptions, Stats,
    TransferOptions, VersionedText, WriteOptions, WriteResult, now_millis,
};
pub use error::{FsError, FsErrorCode, FsResult};
pub use filter::{CompiledWatchFilter, FilterPredicate, WatchFilter, create_filter};
pub use fs::{Fs, MountGuard};
pub use glob::{GlobError, GlobMatcher, GlobPattern};
pub use intercept::{FsIntercept, FsInterceptRule, FsPermissionSet, FsPolicy};
#[cfg(feature = "local")]
pub use local::LocalFs;
#[cfg(feature = "memory")]
pub use memory::{ClockFn, MemoryFs, MemoryTree};
pub use path::{
    PathInput, assert_location, decode_percent_strict, encode_name, is_hierarchical,
    is_scheme_only, is_url, percent_decode_segment, resolve_path,
};
pub use provider::{
    BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntryStream, FsProvider,
    RangeCapability, ReadResult, SupportedOps, bytes_stream, collect_stream, empty_stream,
};
pub use ref_::{DirEntryRef, DirRef, EntryRef, FileRef, WriteSource};
pub use slice::{SliceRange, append_slice, resolve_slices, slice_stream};
pub use version::match_version;
pub use walk::{GlobOptions, WalkEntry, WalkOptions, WalkStream};
pub use watcher::{
    ChangeListener, ErrorListener, EventListener, ReadyListener, WatchDisposer, WatchEvent,
    WatchEventKind, WatchOptions, Watcher,
};
pub use write::{is_temporary_file, temporary_url};
