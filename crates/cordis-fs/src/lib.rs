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

#[cfg(test)]
mod tests {
    use super::*;
    use url::Url;

    #[test]
    fn path_normalization_posix_windows_unc_and_segments() {
        let file_base = Url::parse("file:///workspace/app/").unwrap();
        assert_eq!(
            resolve_path("foo/bar.txt", Some(&file_base))
                .unwrap()
                .as_str(),
            "file:///workspace/app/foo/bar.txt"
        );
        assert_eq!(
            resolve_path("../baz/", Some(&file_base)).unwrap().as_str(),
            "file:///workspace/baz/"
        );
        assert_eq!(
            resolve_path("/etc/hosts", Some(&file_base))
                .unwrap()
                .as_str(),
            "file:///etc/hosts"
        );
        assert_eq!(
            resolve_path(r"C:\Users\app\a.txt", Some(&file_base))
                .unwrap()
                .as_str(),
            "file:///C:/Users/app/a.txt"
        );
        assert_eq!(
            resolve_path(r"\\server\share\dir\file.txt", Some(&file_base))
                .unwrap()
                .as_str(),
            "file://server/share/dir/file.txt"
        );
        // Special characters in path names are percent-encoded
        assert_eq!(
            resolve_path(["a#b?c%d.txt", r"x\y"], Some(&file_base))
                .unwrap()
                .as_str(),
            "file:///workspace/app/a%23b%3Fc%25d.txt/x%5Cy"
        );
        // `is_url` requires >= 2-char scheme so `C:\foo` is not a URL
        assert!(!is_url(r"C:\foo"));
        assert!(is_url("memory:///a.txt"));
        assert!(is_url("s3://bucket/key"));
        // Segments reject empty, `.`, `..`, and `/`
        assert_eq!(
            resolve_path(["a/b"], Some(&file_base)).unwrap_err().code,
            FsErrorCode::InvalidPath
        );
        assert_eq!(
            resolve_path([".."], Some(&file_base)).unwrap_err().code,
            FsErrorCode::InvalidPath
        );
        // `assert_location` rejects query, fragment, and `%2F`
        let bad_q = Url::parse("memory:///a.txt?x=1").unwrap();
        assert_eq!(
            assert_location(&bad_q).unwrap_err().code,
            FsErrorCode::InvalidPath
        );
        let bad_f = Url::parse("memory:///a.txt#frag").unwrap();
        assert_eq!(
            assert_location(&bad_f).unwrap_err().code,
            FsErrorCode::InvalidPath
        );
        let bad_sep = Url::parse("memory:///a%2Fb.txt").unwrap();
        assert_eq!(
            assert_location(&bad_sep).unwrap_err().code,
            FsErrorCode::InvalidPath
        );
    }

    #[test]
    fn glob_filter_matches_and_negates() {
        let filter = WatchFilter::Patterns(vec![
            "src/**/*.ts".to_owned(),
            "!src/**/*.spec.ts".to_owned(),
        ]);
        let pred = create_filter(&filter).unwrap();
        assert!(pred("src", true));
        assert!(pred("src/a.ts", false));
        assert!(pred("src/nested/b.ts", false));
        assert!(!pred("src/a.spec.ts", false));
        assert!(!pred("lib/b.ts", false));

        // Escaping root fails with InvalidPath
        let bad = WatchFilter::Patterns(vec!["../outside".to_owned()]);
        assert_eq!(
            create_filter(&bad)
                .err()
                .expect("expected InvalidPath")
                .code,
            FsErrorCode::InvalidPath
        );
    }

    #[test]
    fn postcard_serialization_roundtrip() {
        let stats = Stats {
            entry_type: EntryType::File,
            size: 42,
            mtime_ms: 1_700_000_000_000,
            mode: Some(0o644),
            ino: Some(12345),
            dev: Some(99),
            version: Some("rev-7".to_owned()),
        };
        let encoded = postcard::to_allocvec(&stats).unwrap();
        let decoded: Stats = postcard::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, stats);

        let err = FsError::new(
            FsErrorCode::VersionMismatch,
            Some(Url::parse("memory:///a.txt").unwrap()),
            "mismatch",
        );
        let encoded_err = postcard::to_allocvec(&err).unwrap();
        let decoded_err: FsError = postcard::from_bytes(&encoded_err).unwrap();
        assert_eq!(decoded_err, err);

        let write_opts = WriteOptions {
            append: true,
            ..WriteOptions::default()
        };
        let decoded_wo: WriteOptions =
            postcard::from_bytes(&postcard::to_allocvec(&write_opts).unwrap()).unwrap();
        assert_eq!(decoded_wo, write_opts);

        let caps = Capabilities {
            append: true,
            ..Capabilities::default()
        };
        let decoded_caps: Capabilities =
            postcard::from_bytes(&postcard::to_allocvec(&caps).unwrap()).unwrap();
        assert_eq!(decoded_caps, caps);

        let walk_opts = WalkOptions::default();
        let decoded_walk: WalkOptions =
            postcard::from_bytes(&postcard::to_allocvec(&walk_opts).unwrap()).unwrap();
        assert_eq!(decoded_walk, walk_opts);

        let glob_opts = GlobOptions::pattern("src/**/*.rs").with_exclude(["**/target/**"]);
        let decoded_glob: GlobOptions =
            postcard::from_bytes(&postcard::to_allocvec(&glob_opts).unwrap()).unwrap();
        assert_eq!(decoded_glob, glob_opts);

        let walk_entry = WalkEntry {
            url: Url::parse("memory:///src/lib.rs").unwrap(),
            relative_path: "src/lib.rs".to_owned(),
            name: "lib.rs".to_owned(),
            entry_type: EntryType::File,
            depth: 2,
        };
        let decoded_entry: WalkEntry =
            postcard::from_bytes(&postcard::to_allocvec(&walk_entry).unwrap()).unwrap();
        assert_eq!(decoded_entry, walk_entry);
    }
}
