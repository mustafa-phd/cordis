//! Pure-Rust virtual filesystem core and built-in providers (`local`, `memory`, `conformance`) for Cordis.
//!
//! Defines the 13-method [`FsProvider`] trait, [`Capabilities`] flags, all 15 [`FsErrorCode`]
//! variants, URL/POSIX/Windows/UNC path normalization, Blob-style range slicing, POSIX glob
//! watch filters, the [`Fs`] routing service, and built-in local/in-memory providers.

#[cfg(feature = "conformance")]
pub mod conformance;
pub mod entry;
pub mod error;
pub mod filter;
pub mod fs;
pub mod glob;
pub mod intercept;
#[cfg(feature = "local")]
pub mod local;
#[cfg(feature = "memory")]
pub mod memory;
pub mod path;
pub mod provider;
pub mod ref_;
pub mod slice;
pub mod version;
pub mod walk;
pub mod watcher;
pub mod write;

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
