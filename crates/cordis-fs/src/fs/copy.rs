use std::sync::Arc;

use futures_util::{StreamExt, stream};
use url::Url;

use crate::entry::{
    CopyOptions, EntryType, MkdirOptions, ReadOptions, RemoveOptions, StatOptions, Stats,
    WriteOptions, WriteResult,
};
use crate::error::{FsError, FsErrorCode, FsResult};
use crate::intercept::FsPermissionSet;
use crate::path::{PathInput, is_hierarchical, resolve_path};
use crate::provider::{BoxFuture, ByteStream, empty_stream};

use super::copy_limiter::CopyLimiter;
use super::mount::FsOp;
use super::service::Fs;

/// Maximum number of concurrent child operations during a recursive directory copy.
pub(super) const COPY_DIRECTORY_CONCURRENCY: usize = 16;

fn to_key(url: &Url) -> &str {
    let mut s = url.as_str();
    if let Some(pos) = s.find('#') {
        s = &s[..pos];
    }
    if let Some(pos) = s.find('?') {
        s = &s[..pos];
    }
    s.trim_end_matches('/')
}

fn contains(base: &Url, url: &Url) -> bool {
    if !is_hierarchical(base) || !is_hierarchical(url) {
        return base.as_str() == url.as_str();
    }
    let prefix = to_key(base);
    let key = to_key(url);
    key == prefix
        || (key.len() > prefix.len()
            && key.starts_with(prefix)
            && key.as_bytes()[prefix.len()] == b'/')
}

/// Pulls the first chunk from `source` so an open/initial read error surfaces before destination I/O.
async fn primed(mut source: ByteStream) -> FsResult<ByteStream> {
    match source.next().await {
        None => Ok(empty_stream()),
        Some(Err(err)) => Err(err),
        Some(Ok(first)) => {
            let head = stream::once(async move { Ok(first) });
            Ok(Box::pin(head.chain(source)))
        }
    }
}

impl Fs {
    /// Copy a file, symlink, or (with `recursive`) directory, including across mounts.
    pub async fn copy(
        &self,
        src: impl Into<PathInput>,
        dest: impl Into<PathInput>,
        options: CopyOptions,
    ) -> FsResult<()> {
        let from = self.resolve(src)?;
        let to = self.resolve(dest)?;
        self.check_policy(&from, FsPermissionSet::READ, "copy")?;
        self.check_policy(&to, FsPermissionSet::WRITE, "copy")?;
        if contains(&from, &to) {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(to.clone()),
                format!("cannot copy {from} to {to} at or below itself"),
            ));
        }
        let stats = self
            .stat(
                from.clone(),
                StatOptions {
                    follow: options.dereference,
                },
            )
            .await?;
        self.copy_entry(from, to, stats.entry_type, options, Some(stats), None)
            .await
    }

    fn copy_entry<'a>(
        &'a self,
        from: Url,
        to: Url,
        entry_type: EntryType,
        options: CopyOptions,
        stats: Option<Stats>,
        limiter: Option<Arc<CopyLimiter>>,
    ) -> BoxFuture<'a, FsResult<()>> {
        Box::pin(async move {
            if options.atomic && entry_type != EntryType::File {
                return Err(FsError::new(
                    FsErrorCode::NotSupported,
                    Some(from.clone()),
                    format!("cannot atomically copy a {entry_type:?} at {from}"),
                ));
            }
            match entry_type {
                EntryType::Symlink => self.copy_link(from, to, options).await,
                EntryType::Directory => {
                    let limiter =
                        limiter.unwrap_or_else(|| CopyLimiter::new(COPY_DIRECTORY_CONCURRENCY));
                    self.copy_directory(from, to, options, limiter).await
                }
                EntryType::Other => Err(FsError::new(
                    FsErrorCode::NotSupported,
                    Some(from.clone()),
                    format!("cannot copy {from}, which is neither a file, a directory nor a link"),
                )),
                EntryType::File => self.copy_file(from, to, options, stats).await,
            }
        })
    }

    async fn copy_file(
        &self,
        from: Url,
        to: Url,
        options: CopyOptions,
        stats: Option<Stats>,
    ) -> FsResult<()> {
        let source = self.route(&from)?;
        let from = self
            .resolve_policy_url(
                &source,
                &from,
                FsPermissionSet::READ,
                "copy",
                options.dereference,
            )
            .await?;
        let dest_mount = self.route(&to)?;
        let retryable = dest_mount.id == source.id && source.provider.supported_ops().copy;
        if !retryable {
            source.require_op(FsOp::Read, &from)?;
            dest_mount.require_op(FsOp::Write, &to)?;
        }

        let write_opts = WriteOptions {
            exclusive: options.exclusive,
            atomic: options.atomic,
            mode: stats.as_ref().and_then(|s| s.mode),
            if_match: None,
            append: false,
        };

        let fs = self.clone();
        let src_mode = stats.as_ref().and_then(|s| s.mode);
        self.write_file(
            dest_mount,
            &to,
            &write_opts,
            retryable,
            move |mount, dest, transfer| {
                let source = source.clone();
                let from = from.clone();
                let fs = fs.clone();
                Box::pin(async move {
                    if mount.id == source.id && mount.provider.supported_ops().copy {
                        mount
                            .provider
                            .copy(from, dest, transfer.exclusive, transfer.atomic)
                            .await?;
                        return Ok(WriteResult::default());
                    }
                    mount.require_op(FsOp::Write, &dest)?;
                    let effective_mode = match src_mode {
                        Some(m) => Some(m),
                        None => fs
                            .stat(from.clone(), StatOptions::default())
                            .await
                            .ok()
                            .and_then(|s| s.mode)
                            .or(transfer.mode),
                    };
                    let read_res = source.provider.read(from, ReadOptions::default()).await?;
                    let body = primed(read_res.stream).await?;
                    let mut opts = transfer;
                    opts.mode = effective_mode;
                    mount.provider.write(dest, body, opts).await
                })
            },
        )
        .await?;
        Ok(())
    }

    async fn copy_directory(
        &self,
        from: Url,
        to: Url,
        options: CopyOptions,
        limiter: Arc<CopyLimiter>,
    ) -> FsResult<()> {
        if !options.recursive {
            return Err(FsError::new(
                FsErrorCode::IsADirectory,
                Some(from.clone()),
                format!("cannot copy the directory {from} without `recursive`"),
            ));
        }
        let entries = {
            let _permit = limiter.acquire().await;
            let entries = self.list_dir(&from).await?;
            let existing = self.stat_if_exists(&to, true).await?;
            match existing {
                None => self.mkdir(to.clone(), MkdirOptions::default()).await?,
                Some(s) if s.entry_type != EntryType::Directory => {
                    return Err(FsError::new(
                        FsErrorCode::NotADirectory,
                        Some(to.clone()),
                        format!("cannot copy the directory {from} onto the non-directory {to}"),
                    ));
                }
                Some(_) => {}
            }
            entries
        };

        let mut copies = stream::iter(entries)
            .map(|entry| {
                let to = to.clone();
                let limiter = Arc::clone(&limiter);
                async move {
                    let child_name = entry.name();
                    let child_url = entry.url().clone();
                    let child_type = entry.entry_type();
                    let dest_child = resolve_path(vec![child_name], Some(&to))?;
                    let (target_type, target_stats) = if child_type == EntryType::Symlink
                        && options.dereference
                    {
                        let _permit = limiter.acquire().await;
                        let stats = self.stat(child_url.clone(), StatOptions::default()).await?;
                        (stats.entry_type, Some(stats))
                    } else {
                        (child_type, None)
                    };
                    if target_type == EntryType::Directory {
                        self.copy_entry(
                            child_url,
                            dest_child,
                            target_type,
                            options,
                            target_stats,
                            Some(limiter),
                        )
                        .await
                    } else {
                        let _permit = limiter.acquire().await;
                        self.copy_entry(
                            child_url,
                            dest_child,
                            target_type,
                            options,
                            target_stats,
                            None,
                        )
                        .await
                    }
                }
            })
            .buffer_unordered(COPY_DIRECTORY_CONCURRENCY);

        while let Some(res) = copies.next().await {
            res?;
        }
        Ok(())
    }

    async fn copy_link(&self, from: Url, to: Url, options: CopyOptions) -> FsResult<()> {
        let dest_mount = self.route(&to)?;
        dest_mount.require_op(FsOp::Symlink, &to)?;
        let target = self.readlink(from.clone()).await?;
        let canonical_to = self
            .resolve_policy_url(&dest_mount, &to, FsPermissionSet::WRITE, "copy", false)
            .await?;
        self.validate_symlink_target(&dest_mount, &canonical_to, &target, "copy")
            .await?;
        let existing = self.stat_if_exists(&to, false).await?;
        if let Some(ref s) = existing {
            if s.entry_type == EntryType::Directory {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(to.clone()),
                    format!("cannot copy the link {from} onto the directory {to}"),
                ));
            }
            if options.exclusive {
                return Err(FsError::new(
                    FsErrorCode::AlreadyExists,
                    Some(to.clone()),
                    format!("cannot copy {from} onto the existing {to}"),
                ));
            }
            self.remove(to.clone(), RemoveOptions::default()).await?;
        }
        dest_mount.provider.symlink(target, canonical_to).await
    }
}
