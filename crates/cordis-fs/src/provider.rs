use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use futures_util::{Stream, StreamExt, stream};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::entry::{
    AccessMode, DirEntry, ReadOptions, ReadlinkResult, RealpathResult, ResolveAndStatResult, Stats,
    TransferOptions, WriteResult,
};
use crate::error::{FsError, FsErrorCode, FsResult};
use crate::fs::{append_encoded_segments, is_root_path, split_parent_leaf};
use crate::path::is_hierarchical;
use crate::watcher::{WatchDisposer, Watcher};

/// Boxed future used by the object-safe [`FsProvider`] trait.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Boxed byte stream yielded by [`FsProvider::read`] and consumed by [`FsProvider::write`].
pub type ByteStream = Pin<Box<dyn Stream<Item = FsResult<Vec<u8>>> + Send>>;

/// Boxed directory entry stream yielded by [`FsProvider::readdir`].
pub type DirEntryStream = Pin<Box<dyn Stream<Item = FsResult<DirEntry>> + Send>>;

/// Create an empty [`ByteStream`].
pub fn empty_stream() -> ByteStream {
    Box::pin(stream::empty())
}

/// Create a [`ByteStream`] yielding a single chunk (or empty if `bytes` is empty).
pub fn bytes_stream(bytes: Vec<u8>) -> ByteStream {
    if bytes.is_empty() {
        empty_stream()
    } else {
        Box::pin(stream::once(async move { Ok(bytes) }))
    }
}

/// Collect all chunks from a [`ByteStream`] into a single `Vec<u8>`.
pub async fn collect_stream(mut stream: ByteStream) -> FsResult<Vec<u8>> {
    let mut chunks = Vec::new();
    let mut total = 0usize;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        total += bytes.len();
        chunks.push(bytes);
    }
    if chunks.len() == 1 {
        return Ok(chunks.pop().unwrap_or_default());
    }
    let mut out = Vec::with_capacity(total);
    for chunk in chunks {
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Collect all chunks from a [`ByteStream`] into a single `Vec<u8>`, rejecting payloads
/// larger than `max_bytes` and using fallible allocation.
pub async fn collect_stream_bounded(
    mut stream: ByteStream,
    max_bytes: usize,
    url: Option<&Url>,
) -> FsResult<Vec<u8>> {
    let mut chunks = Vec::new();
    let mut total = 0usize;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        if bytes.is_empty() {
            continue;
        }
        let next_total = total.checked_add(bytes.len()).ok_or_else(|| {
            FsError::new(
                FsErrorCode::Unknown,
                url.cloned(),
                format!("payload size exceeds max_file_bytes limit of {max_bytes}"),
            )
        })?;
        if next_total > max_bytes {
            return Err(FsError::new(
                FsErrorCode::Unknown,
                url.cloned(),
                format!("payload size {next_total} exceeds max_file_bytes limit of {max_bytes}"),
            ));
        }
        total = next_total;
        chunks.push(bytes);
    }
    if chunks.len() == 1 {
        return Ok(chunks.pop().unwrap_or_default());
    }
    let mut out = Vec::new();
    out.try_reserve_exact(total).map_err(|err| {
        FsError::new(
            FsErrorCode::Unknown,
            url.cloned(),
            format!("failed to allocate {total} bytes for stream buffer: {err}"),
        )
    })?;
    for chunk in chunks {
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// The result of [`FsProvider::read`].
pub struct ReadResult {
    /// Content stream (or range of content selected by options).
    pub stream: ByteStream,
    /// Version of the file whose bytes `stream` delivers, if reported.
    pub version: Option<String>,
}

/// Range capability supported by a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RangeCapability {
    /// Accepts omitted or non-negative bounds.
    Unsigned,
    /// Accepts any signed or omitted bounds.
    Signed,
}

/// Conditional version capabilities of a provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConditionalCapabilities {
    /// `stat()` is implemented and reports `version` for every file.
    pub stat: bool,
    /// `read()` receives and checks `if_match`.
    pub read: bool,
    /// `write()` receives and checks `if_match`.
    pub write: bool,
}

/// Behavioral capabilities declared by an [`FsProvider`].
///
/// Matches `FsProvider.Capabilities` in `packages/fs/core/src/index.ts`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Capabilities {
    /// `Unsigned` accepts omitted or non-negative bounds; `Signed` accepts every bound.
    pub range: Option<RangeCapability>,
    /// `write()` and `copy()` replace a file atomically and receive `atomic: true`.
    pub atomic: bool,
    /// `write()` and `copy()` create a file exclusively and receive `exclusive: true`.
    pub exclusive: bool,
    /// Conditional version checking capabilities.
    pub conditional: ConditionalCapabilities,
    /// `write()` appends to an existing file when `append: true` without truncating.
    #[serde(default)]
    pub append: bool,
}

/// Optional operations supported by an [`FsProvider`].
///
/// Mirrors checking optional method presence (`provider.copy`, `provider.realpath`, etc.)
/// in `packages/fs/core/src/index.ts`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SupportedOps {
    pub read: bool,
    pub write: bool,
    pub access: bool,
    pub rename: bool,
    pub remove: bool,
    pub stat: bool,
    pub readdir: bool,
    pub mkdir: bool,
    pub copy: bool,
    pub symlink: bool,
    pub readlink: bool,
    pub realpath: bool,
    pub watch: bool,
    #[serde(default)]
    pub set_permissions: bool,
    #[serde(default)]
    pub set_times: bool,
    #[serde(default)]
    pub set_len: bool,
}

impl SupportedOps {
    /// All operations enabled.
    pub const ALL: Self = Self {
        read: true,
        write: true,
        access: true,
        rename: true,
        remove: true,
        stat: true,
        readdir: true,
        mkdir: true,
        copy: true,
        symlink: true,
        readlink: true,
        realpath: true,
        watch: true,
        set_permissions: true,
        set_times: true,
        set_len: true,
    };

    /// Standard non-symlink operations (as supported by `MemoryFs`).
    pub const WITHOUT_SYMLINKS: Self = Self {
        read: true,
        write: true,
        access: true,
        rename: true,
        remove: true,
        stat: true,
        readdir: true,
        mkdir: true,
        copy: true,
        symlink: false,
        readlink: false,
        realpath: false,
        watch: true,
        set_permissions: true,
        set_times: true,
        set_len: true,
    };
}

/// Trait implemented by virtual filesystem providers for all 13 optional operations.
///
/// Any unimplemented operation defaults to returning [`FsErrorCode::NotSupported`].
pub trait FsProvider: Send + Sync {
    /// Behavioral capabilities declared by this provider.
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    /// Which of the 13 optional methods this provider implements.
    fn supported_ops(&self) -> SupportedOps {
        SupportedOps::default()
    }

    /// 1. Open the content of a file.
    fn read(&self, url: Url, _options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url),
                "provider does not support read()",
            ))
        })
    }

    /// 2. Replace or create the content of a file.
    fn write(
        &self,
        url: Url,
        _body: ByteStream,
        _options: TransferOptions,
    ) -> BoxFuture<'_, FsResult<WriteResult>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url),
                "provider does not support write()",
            ))
        })
    }

    /// 3. Check whether an access mode is permitted for `url`.
    fn access(&self, url: Url, _mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url),
                "provider does not support access()",
            ))
        })
    }

    /// 4. Rename an entry within the same mount.
    fn rename(&self, src: Url, _dest: Url) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(src),
                "provider does not support rename()",
            ))
        })
    }

    /// 5. Remove a file, empty directory, or recursively a directory tree.
    fn remove(&self, url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url),
                "provider does not support remove()",
            ))
        })
    }

    /// 6. Report metadata of an entry.
    fn stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url),
                "provider does not support stat()",
            ))
        })
    }

    /// 7. List the entries of a directory.
    fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<DirEntryStream>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url),
                "provider does not support readdir()",
            ))
        })
    }

    /// 8. Create a directory.
    fn mkdir(&self, url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url),
                "provider does not support mkdir()",
            ))
        })
    }

    /// 9. Copy a file within the same mount.
    fn copy(
        &self,
        src: Url,
        _dest: Url,
        _exclusive: bool,
        _atomic: bool,
    ) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(src),
                "provider does not support copy()",
            ))
        })
    }

    /// 10. Create a symbolic link at `url` storing `target` as given.
    fn symlink(&self, _target: String, url: Url) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url),
                "provider does not support symlink()",
            ))
        })
    }

    /// 11. Read the stored target of a symbolic link.
    fn readlink(&self, url: Url) -> BoxFuture<'_, FsResult<ReadlinkResult>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url),
                "provider does not support readlink()",
            ))
        })
    }

    /// 12. Resolve all symbolic links in `url` (including dangling links in the last component).
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url),
                "provider does not support realpath()",
            ))
        })
    }

    /// Resolve symbolic links in `url` (when `SupportedOps::realpath` is true) and report
    /// metadata for the resolved entry.
    ///
    /// Leaf symbolic links are resolved only when `follow` is `true` or `url` ends with `/`;
    /// otherwise only ancestor directories are canonicalized via [`Self::realpath`].
    ///
    /// Defaults to calling [`Self::realpath`] (when supported) followed by [`Self::stat`].
    /// Local providers can override this to perform canonicalization and metadata lookup in a
    /// single blocking filesystem hop.
    fn resolve_and_stat(
        &self,
        url: Url,
        follow: bool,
    ) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
        Box::pin(async move {
            let follow_leaf = follow
                || (is_hierarchical(&url) && !is_root_path(&url) && url.path().ends_with('/'));
            let canonical = if self.supported_ops().realpath {
                if follow_leaf {
                    self.realpath(url).await?.url
                } else if let Some((parent, leaf, trailing_slash)) = split_parent_leaf(&url) {
                    let canon_parent = self.realpath(parent).await?.url;
                    append_encoded_segments(&canon_parent, &[leaf], trailing_slash)
                } else {
                    self.realpath(url).await?.url
                }
            } else {
                url
            };
            let stats = self.stat(canonical.clone(), follow).await?;
            Ok(ResolveAndStatResult {
                url: canonical,
                stats,
            })
        })
    }

    /// 13. Start serving `watcher` and return a disposer closure.
    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
        Err(FsError::new(
            FsErrorCode::NotSupported,
            Some(watcher.url().clone()),
            "provider does not support watch()",
        ))
    }

    /// 14. Update permission bits (lower 12 bits of POSIX mode) for an entry.
    fn set_permissions(&self, url: Url, _mode: u32) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url),
                "provider does not support set_permissions()",
            ))
        })
    }

    /// 15. Update access and/or modification timestamps (in milliseconds since Unix epoch).
    fn set_times(
        &self,
        url: Url,
        _atime_ms: Option<i64>,
        _mtime_ms: Option<i64>,
    ) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url),
                "provider does not support set_times()",
            ))
        })
    }

    /// 16. Truncate or zero-extend a regular file to `size` bytes.
    fn set_len(&self, url: Url, _size: u64) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url),
                "provider does not support set_len()",
            ))
        })
    }

    /// Synchronously resolve all symbolic links in `url` for policy-checked `watch()` calls.
    ///
    /// Providers that declare `SupportedOps::realpath` or `SupportedOps::symlink` on non-`file`
    /// mounts (or on `wasm32`) must override this method to support policy-restricted `Fs::watch()`.
    /// Returning `None` causes restricted `Fs::watch()` calls to fail closed with
    /// [`FsErrorCode::InterceptDenied`].
    fn resolve_watch_url(&self, _url: &Url) -> Option<FsResult<Url>> {
        None
    }
}
