use std::fmt::Write as _;
use std::future::Future;

use futures_util::{StreamExt, stream};
use url::Url;

use crate::entry::{
    AccessMode, EntryType, MkdirOptions, ReadOptions, RemoveOptions, ResolveAndStatResult,
    StatOptions, Stats, VersionedText, WriteOptions, WriteResult,
};
use crate::error::{FsError, FsErrorCode, FsResult};
use crate::intercept::FsPermissionSet;
use crate::path::{PathInput, is_hierarchical, resolve_path};
use crate::provider::{ByteStream, FsProvider, RangeCapability, ReadResult, collect_stream};
use crate::ref_::{DirEntryRef, DirRef, EntryRef, FileRef, WriteSource};
use crate::slice::{SliceRange, resolve_slices, slice_stream};
use crate::version::match_version;

use super::mount::FsOp;
use super::policy::{
    LocalConfinement, canonicalize_for_policy, is_root_path, policy_confinement_root,
    with_local_confinement,
};
use super::service::Fs;

const MKDTEMP_MAX_ATTEMPTS: usize = 16;

pub(super) fn has_versioned_stat(provider: &dyn FsProvider) -> bool {
    provider.capabilities().conditional.stat && provider.supported_ops().stat
}

pub(crate) fn decode_utf8_strip_bom(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(mut text) => {
            if text.starts_with('\u{FEFF}') {
                text.drain(..'\u{FEFF}'.len_utf8());
            }
            text
        }
        Err(err) => {
            let text = String::from_utf8_lossy(err.as_bytes());
            text.strip_prefix('\u{FEFF}').unwrap_or(&text).to_owned()
        }
    }
}

fn file_size(stats: &Stats) -> Option<u64> {
    if stats.entry_type == EntryType::File {
        Some(stats.size)
    } else {
        None
    }
}

impl Fs {
    /// Read a file as raw bytes.
    pub async fn read_bytes(
        &self,
        path: impl Into<PathInput>,
        if_match: Option<String>,
    ) -> FsResult<Vec<u8>> {
        self.file(path)?.bytes(if_match).await
    }

    /// Read a file as UTF-8 text (stripping a leading UTF-8 BOM if present).
    pub async fn read_text(
        &self,
        path: impl Into<PathInput>,
        if_match: Option<String>,
    ) -> FsResult<String> {
        self.file(path)?.text(if_match).await
    }

    /// Replace or create the content of a file.
    pub async fn write_file(
        &self,
        path: impl Into<PathInput>,
        data: impl Into<WriteSource>,
        options: WriteOptions,
    ) -> FsResult<WriteResult> {
        self.file(path)?.write(data, options).await
    }

    /// Replace or create a file with UTF-8 text content.
    pub async fn write_text(
        &self,
        path: impl Into<PathInput>,
        text: impl Into<String>,
        options: WriteOptions,
    ) -> FsResult<WriteResult> {
        self.file(path)?.write(text.into(), options).await
    }

    /// Append data to the end of a file, creating it if it does not exist.
    pub async fn append_file(
        &self,
        path: impl Into<PathInput>,
        data: impl Into<WriteSource>,
        options: WriteOptions,
    ) -> FsResult<WriteResult> {
        self.file(path)?.append(data, options).await
    }

    /// Read a file as UTF-8 text (stripping a leading UTF-8 BOM if present) along with
    /// the version reported by the provider, if any.
    pub async fn read_text_with_version(
        &self,
        path: impl Into<PathInput>,
        if_match: Option<String>,
    ) -> FsResult<VersionedText> {
        let url = self.resolve(path)?;
        self.read_text_with_version_url(&url, &[], if_match).await
    }

    /// Returns `true` if the provider mounted for `path` declares conditional `stat` support.
    pub fn supports_versioned_stat(&self, path: impl Into<PathInput>) -> FsResult<bool> {
        let url = self.resolve(path)?;
        let mount = self.route(&url)?;
        Ok(has_versioned_stat(mount.provider.as_ref()))
    }

    /// Internal versioned text read pipeline used by [`Fs::read_text_with_version`] and [`FileRef::text_with_version`].
    pub(crate) async fn read_text_with_version_url(
        &self,
        url: &Url,
        slices: &[SliceRange],
        if_match: Option<String>,
    ) -> FsResult<VersionedText> {
        let result = self.open_read(url, slices, if_match)?.await?;
        let bytes = collect_stream(result.stream).await?;
        Ok(VersionedText {
            text: decode_utf8_strip_bom(bytes),
            version: result.version,
        })
    }

    /// Internal read pipeline implementing range resolution, stream slicing, and conditional read fallbacks.
    fn open_read(
        &self,
        url: &Url,
        slices: &[SliceRange],
        if_match: Option<String>,
    ) -> FsResult<impl Future<Output = FsResult<ReadResult>> + Send + 'static> {
        self.check_policy(url, FsPermissionSet::READ, "read")?;
        let mount = self.route(url)?;
        mount.require_op(FsOp::Read, url)?;
        let ops = mount.provider.supported_ops();
        let caps = mount.provider.capabilities();
        let versioned = has_versioned_stat(mount.provider.as_ref());
        let native = if_match.is_some() && caps.conditional.read;
        if if_match.is_some() && !native && !versioned {
            return Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url.clone()),
                format!(
                    "the provider mounted at {} cannot read {} conditionally",
                    mount.prefix, url
                ),
            ));
        }

        let url = url.clone();
        let slices = slices.to_vec();
        let policy = self.policy.clone();
        Ok(async move {
            let provider = mount.provider.as_ref();
            let prefix = mount.prefix.as_str();

            let url = if let Some(ref policy) = policy {
                if ops.realpath {
                    let canonical = canonicalize_for_policy(provider, &url).await?;
                    if !policy.permits(&canonical, FsPermissionSet::READ) {
                        return Err(FsError::intercept_denied(
                            Some(canonical.clone()),
                            format!("intercept policy denied read() for {canonical}"),
                        ));
                    }
                    canonical
                } else {
                    url
                }
            } else {
                url
            };

            let read_root = policy_confinement_root(policy.as_deref(), &url, FsPermissionSet::READ);

            let check_stat = || async {
                let stats = provider.stat(url.clone(), true).await?;
                if let Some(ref expected) = if_match {
                    match_version(&url, Some(&stats), expected, prefix)?;
                }
                Ok::<Stats, FsError>(stats)
            };

            let do_read = |mut options: ReadOptions, rest: Vec<SliceRange>| {
                let url = url.clone();
                let if_match = if_match.clone();
                let read_root = read_root.clone();
                async move {
                    if native {
                        options.if_match = if_match;
                    }
                    let confinement = LocalConfinement {
                        primary: read_root,
                        copy_src: None,
                    };
                    let result =
                        with_local_confinement(confinement, provider.read(url, options)).await?;
                    let mut stream = result.stream;
                    for slice in rest {
                        stream = slice_stream(stream, slice);
                    }
                    Ok::<ReadResult, FsError>(ReadResult {
                        stream,
                        version: result.version,
                    })
                }
            };

            let precheck = if_match.is_some() && !native;
            if caps.range.is_none() || slices.is_empty() {
                if precheck {
                    check_stat().await?;
                }
                return do_read(ReadOptions::default(), slices).await;
            }

            let first = slices[0];
            let rest = slices[1..].to_vec();
            let can_read_first = caps.range == Some(RangeCapability::Signed)
                || (first.start.unwrap_or(0) >= 0 && first.end.unwrap_or(0) >= 0);

            if can_read_first && rest.is_empty() {
                if precheck {
                    check_stat().await?;
                }
                return do_read(first.into_read_options(), Vec::new()).await;
            }

            let size = if if_match.is_some() {
                if versioned {
                    file_size(&check_stat().await?)
                } else {
                    None
                }
            } else if ops.stat {
                check_stat().await.ok().and_then(|s| file_size(&s))
            } else {
                None
            };

            if let Some(size) = size {
                let resolved = resolve_slices(&slices, size);
                return do_read(resolved.into_read_options(), Vec::new()).await;
            }

            if can_read_first {
                do_read(first.into_read_options(), rest).await
            } else {
                do_read(ReadOptions::default(), slices).await
            }
        })
    }

    /// Internal read pipeline implementing range resolution, stream slicing, and conditional read fallbacks.
    pub(crate) fn read_stream(
        &self,
        url: &Url,
        slices: &[SliceRange],
        if_match: Option<String>,
    ) -> FsResult<ByteStream> {
        let open_fut = self.open_read(url, slices, if_match)?;
        // Defer opening into a stream so routing/capability errors are synchronous while I/O errors surface on stream poll.
        let deferred = stream::once(open_fut).flat_map(|res| match res {
            Ok(read) => read.stream,
            Err(err) => Box::pin(stream::once(async move { Err(err) })),
        });
        Ok(Box::pin(deferred))
    }

    /// Check whether `mode` access is permitted on `path`.
    pub async fn access(&self, path: impl Into<PathInput>, mode: AccessMode) -> FsResult<()> {
        let url = self.resolve(path)?;
        let required = match mode {
            AccessMode::Exists | AccessMode::Read | AccessMode::Execute => FsPermissionSet::READ,
            AccessMode::Write => FsPermissionSet::WRITE,
        };
        self.check_policy(&url, required, "access")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Access, &url)?;
        let canonical = self
            .resolve_policy_url(&mount, &url, required, "access", true)
            .await?;
        mount.provider.access(canonical, mode).await
    }

    /// Update permission bits (lower 12 bits of POSIX mode) for `path`.
    pub async fn set_permissions(&self, path: impl Into<PathInput>, mode: u32) -> FsResult<()> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::WRITE, "set_permissions")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::SetPermissions, &url)?;
        let canonical = self
            .resolve_policy_url(
                &mount,
                &url,
                FsPermissionSet::WRITE,
                "set_permissions",
                true,
            )
            .await?;
        mount.provider.set_permissions(canonical, mode).await
    }

    /// Update access and/or modification timestamps (in milliseconds since Unix epoch) for `path`.
    pub async fn set_times(
        &self,
        path: impl Into<PathInput>,
        atime_ms: Option<i64>,
        mtime_ms: Option<i64>,
    ) -> FsResult<()> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::WRITE, "set_times")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::SetTimes, &url)?;
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::WRITE, "set_times", true)
            .await?;
        let confinement = LocalConfinement {
            primary: policy_confinement_root(
                self.policy.as_deref(),
                &canonical,
                FsPermissionSet::WRITE,
            ),
            copy_src: None,
        };
        with_local_confinement(
            confinement,
            mount.provider.set_times(canonical, atime_ms, mtime_ms),
        )
        .await
    }

    /// Truncate or zero-extend a regular file to `size` bytes.
    pub async fn set_len(&self, path: impl Into<PathInput>, size: u64) -> FsResult<()> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::WRITE, "set_len")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::SetLen, &url)?;
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::WRITE, "set_len", true)
            .await?;
        let confinement = LocalConfinement {
            primary: policy_confinement_root(
                self.policy.as_deref(),
                &canonical,
                FsPermissionSet::WRITE,
            ),
            copy_src: None,
        };
        with_local_confinement(confinement, mount.provider.set_len(canonical, size)).await
    }

    /// Rename an entry within the same mount.
    pub async fn rename(
        &self,
        src: impl Into<PathInput>,
        dest: impl Into<PathInput>,
    ) -> FsResult<()> {
        let from = self.resolve(src)?;
        let to = self.resolve(dest)?;
        self.check_policy(&from, FsPermissionSet::WRITE, "rename")?;
        self.check_policy(&to, FsPermissionSet::WRITE, "rename")?;
        let mount = self.route(&from)?;
        if self.route(&to)?.id != mount.id {
            return Err(FsError::new(
                FsErrorCode::CrossesDevices,
                Some(from.clone()),
                format!("cannot rename {from} to {to} of another mount"),
            ));
        }
        mount.require_op(FsOp::Rename, &from)?;
        let canonical_from = self
            .resolve_policy_url(&mount, &from, FsPermissionSet::WRITE, "rename", false)
            .await?;
        let canonical_to = self
            .resolve_policy_url(&mount, &to, FsPermissionSet::WRITE, "rename", false)
            .await?;
        mount.provider.rename(canonical_from, canonical_to).await
    }

    /// Remove a file, empty directory, or recursively a directory tree.
    pub async fn remove(&self, path: impl Into<PathInput>, options: RemoveOptions) -> FsResult<()> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::WRITE, "remove")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Remove, &url)?;
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::WRITE, "remove", false)
            .await?;
        match mount.provider.remove(canonical, options.recursive).await {
            Ok(()) => Ok(()),
            Err(err) if options.force && err.code == FsErrorCode::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Report metadata for an entry.
    pub async fn stat(&self, path: impl Into<PathInput>, options: StatOptions) -> FsResult<Stats> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::READ, "stat")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Stat, &url)?;
        let follow_leaf = options.follow
            || (is_hierarchical(&url) && !is_root_path(&url) && url.path().ends_with('/'));
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::READ, "stat", follow_leaf)
            .await?;
        mount.provider.stat(canonical, options.follow).await
    }

    /// Returns `true` if `stat()` succeeds, `false` on `NotFound` or `NotADirectory`, and propagates other errors.
    pub async fn exists(&self, path: impl Into<PathInput>) -> FsResult<bool> {
        match self.stat(path, StatOptions::default()).await {
            Ok(_) => Ok(true),
            Err(err) if matches!(err.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    /// List entries of a directory.
    pub async fn readdir(&self, path: impl Into<PathInput>) -> FsResult<Vec<DirEntryRef>> {
        self.dir(path)?.list().await
    }

    pub(crate) async fn list_dir(&self, url: &Url) -> FsResult<Vec<DirEntryRef>> {
        self.check_policy(url, FsPermissionSet::READ, "readdir")?;
        let mount = self.route(url)?;
        mount.require_op(FsOp::Readdir, url)?;
        let canonical = self
            .resolve_policy_url(&mount, url, FsPermissionSet::READ, "readdir", true)
            .await?;
        let mut stream = mount.provider.readdir(canonical).await?;
        let mut out = Vec::new();
        while let Some(item) = stream.next().await {
            let entry = item?;
            let location = resolve_path(vec![entry.name], Some(url))?;
            let entry_ref = match entry.entry_type {
                EntryType::File => DirEntryRef::File(FileRef::new(self.clone(), location, None)),
                EntryType::Directory => {
                    DirEntryRef::Directory(DirRef::new(self.clone(), location)?)
                }
                other => DirEntryRef::Other {
                    entry: EntryRef {
                        fs: self.clone(),
                        url: location,
                    },
                    entry_type: other,
                },
            };
            out.push(entry_ref);
        }
        Ok(out)
    }

    /// Create a directory (and optionally missing parents with `recursive: true`).
    pub async fn mkdir(&self, path: impl Into<PathInput>, options: MkdirOptions) -> FsResult<()> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::WRITE, "mkdir")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Mkdir, &url)?;
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::WRITE, "mkdir", true)
            .await?;
        mount.provider.mkdir(canonical, options.recursive).await
    }

    /// Create a unique temporary directory with a random 12-hex-digit suffix appended to `prefix`.
    ///
    /// Both trailing-slash directory prefixes (e.g. `tmp/`) and name prefixes (e.g. `tmp/app-`)
    /// are supported. Retries up to 16 times on [`FsErrorCode::AlreadyExists`] collisions and
    /// stops immediately on other errors.
    pub async fn mkdtemp(&self, prefix: impl Into<PathInput>) -> FsResult<Url> {
        let base = self.resolve(prefix)?;
        if !is_hierarchical(&base) {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(base.clone()),
                format!("expected a location with a hierarchical path, got {base}"),
            ));
        }

        let base_path = base.path();
        let mut path_buf = String::with_capacity(base_path.len() + 13);
        for attempt in 0..MKDTEMP_MAX_ATTEMPTS {
            path_buf.clear();
            path_buf.push_str(base_path);
            if path_buf.is_empty() {
                path_buf.push('/');
            }
            let _ = write!(&mut path_buf, "{:012x}", crate::write::random_u48());

            let mut candidate = base.clone();
            candidate.set_path(&path_buf);

            match self
                .mkdir(candidate.clone(), MkdirOptions { recursive: false })
                .await
            {
                Ok(()) => return Ok(candidate),
                Err(err)
                    if err.code == FsErrorCode::AlreadyExists
                        && attempt + 1 < MKDTEMP_MAX_ATTEMPTS => {}
                Err(err) => return Err(err),
            }
        }
        unreachable!("mkdtemp loop always returns on success or final error")
    }

    /// Create a symbolic link at `path` storing `target` as given.
    pub async fn symlink(
        &self,
        target: impl Into<String>,
        path: impl Into<PathInput>,
    ) -> FsResult<()> {
        let target = target.into();
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::WRITE, "symlink")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Symlink, &url)?;
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::WRITE, "symlink", false)
            .await?;
        self.validate_symlink_target(&mount, &canonical, &target, "symlink")
            .await?;
        mount.provider.symlink(target, canonical).await
    }

    /// Read the stored target of a symbolic link.
    pub async fn readlink(&self, path: impl Into<PathInput>) -> FsResult<String> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::READ, "readlink")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Readlink, &url)?;
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::READ, "readlink", false)
            .await?;
        Ok(mount.provider.readlink(canonical).await?.target)
    }

    /// Resolve all symbolic links in `path`, or return the resolved URL as-is if the provider has no `realpath`.
    pub async fn realpath(&self, path: impl Into<PathInput>) -> FsResult<Url> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::READ, "realpath")?;
        let mount = self.route(&url)?;
        if !mount.provider.supported_ops().realpath {
            return Ok(url);
        }
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::READ, "realpath", true)
            .await?;
        let resolved = mount.provider.realpath(canonical).await?.url;
        self.check_policy(&resolved, FsPermissionSet::READ, "realpath")?;
        Ok(resolved)
    }

    /// Resolve symbolic links in `path` (when the mounted provider supports `realpath`) and
    /// report metadata for the resolved entry in a single provider call.
    ///
    /// Leaf symbolic links are resolved only when `options.follow` is `true` or `path` ends
    /// with `/`.
    pub async fn resolve_and_stat(
        &self,
        path: impl Into<PathInput>,
        options: StatOptions,
    ) -> FsResult<ResolveAndStatResult> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::READ, "resolve_and_stat")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Stat, &url)?;
        let follow_leaf = options.follow
            || (is_hierarchical(&url) && !is_root_path(&url) && url.path().ends_with('/'));
        let canonical = self
            .resolve_policy_url(
                &mount,
                &url,
                FsPermissionSet::READ,
                "resolve_and_stat",
                follow_leaf,
            )
            .await?;
        let result = match mount
            .provider
            .resolve_and_stat(canonical, follow_leaf)
            .await
        {
            Ok(result) => result,
            Err(err) => {
                if let (Some(policy), Some(err_url)) = (&self.policy, &err.url)
                    && !policy.permits(err_url, FsPermissionSet::READ)
                {
                    let msg = format!("intercept policy denied resolve_and_stat() for {url}");
                    return Err(FsError::intercept_denied(Some(url), msg));
                }
                return Err(err);
            }
        };
        self.check_policy(&result.url, FsPermissionSet::READ, "resolve_and_stat")?;
        Ok(result)
    }

    pub(super) async fn stat_if_exists(&self, url: &Url, follow: bool) -> FsResult<Option<Stats>> {
        match self.stat(url.clone(), StatOptions { follow }).await {
            Ok(stats) => Ok(Some(stats)),
            Err(err) if err.code == FsErrorCode::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }
}
