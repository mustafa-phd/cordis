//! Pure-Rust virtual filesystem core and built-in providers (`local`, `memory`) for Cordis.

macro_rules! items {
    ($($i:item)*) => { $($i)* };
}

#[cfg(any(feature = "local", feature = "memory"))]
macro_rules! box_ops {
    ($(fn $name:ident(&$this:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty { $($body:tt)* })*) => {
        $(fn $name(&$this $(, $arg: $ty)*) -> BoxFuture<'_, FsResult<$ret>> { Box::pin(async move { $($body)* }) })*
    };
}

mod core;
pub mod fs;
#[cfg(feature = "local")]
pub mod local;
#[cfg(feature = "memory")]
pub mod memory;

pub use core::{
    entry, error, filter, glob, intercept, path, provider, ref_, version, watcher, write,
};
pub use entry::{
    DirEntry, EntryType, MkdirOptions, ReadOptions, ReaddirEntry, RealpathResult, RemoveOptions,
    ResolveAndStatResult, StatOptions, Stats, TransferOptions, VersionedText, WriteOptions,
    WriteResult, now_millis,
};
pub use error::{FsError, FsErrorCode, FsResult};
pub use filter::{CompiledWatchFilter, FilterPredicate, WatchFilter, create_filter};
pub use fs::{Fs, MountGuard};
pub use glob::{GlobError, GlobMatcher, GlobPattern};
pub use intercept::{FsIntercept, FsInterceptRule, FsPermissionSet, FsPolicy};
#[cfg(feature = "local")]
pub use local::LocalFs;
#[cfg(feature = "memory")]
pub use memory::{MemoryFs, MemoryTree};
pub use path::{
    PathInput, assert_location, decode_percent_strict, encode_name, is_hierarchical,
    is_scheme_only, is_url, percent_decode_segment, resolve_path,
};
pub use provider::{
    BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntryStream, FsProvider,
    RangeCapability, ReadResult, SupportedOps, bytes_stream, collect_stream, empty_stream,
};
pub use ref_::{FileRef, WriteSource};
pub use version::match_version;
pub use watcher::{
    ChangeListener, ErrorListener, EventListener, ReadyListener, WatchDisposer, WatchEvent,
    WatchEventKind, WatchOptions, Watcher,
};
pub use write::{is_temporary_file, temporary_url};
