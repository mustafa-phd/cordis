use std::collections::HashSet;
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
use super::policy::{LocalConfinement, policy_confinement_root, with_local_confinement};
use super::service::Fs;

/// Maximum number of concurrent child operations during a recursive directory copy.
pub const COPY_DIRECTORY_CONCURRENCY: usize = 16;

/// Maximum directory nesting depth allowed during a recursive copy.
pub const MAX_COPY_DEPTH: usize = 64;

#[derive(Clone, Default)]
struct CopyAncestors {
    inodes: HashSet<(u64, u64)>,
    urls: HashSet<Url>,
}

impl CopyAncestors {
    fn insert_inode(&mut self, dev: u64, ino: u64) -> bool {
        self.inodes.insert((dev, ino))
    }

    fn insert_url(&mut self, url: Url) -> bool {
        self.urls.insert(normalize_dir_url(url))
    }
}

fn normalize_dir_url(mut url: Url) -> Url {
    url.set_query(None);
    url.set_fragment(None);
    if is_hierarchical(&url) && !url.path().ends_with('/') {
        let mut path = url.path().to_owned();
        path.push('/');
        url.set_path(&path);
    }
    url
}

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
        self.copy_entry(
            from,
            to,
            stats.entry_type,
            options,
            Some(stats),
            None,
            0,
            CopyAncestors::default(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_entry<'a>(
        &'a self,
        from: Url,
        to: Url,
        entry_type: EntryType,
        options: CopyOptions,
        stats: Option<Stats>,
        limiter: Option<Arc<CopyLimiter>>,
        depth: usize,
        ancestors: CopyAncestors,
    ) -> BoxFuture<'a, FsResult<()>> {
        if options.atomic && entry_type != EntryType::File {
            let err = FsError::new(
                FsErrorCode::NotSupported,
                Some(from.clone()),
                format!("cannot atomically copy a {entry_type:?} at {from}"),
            );
            return Box::pin(async move { Err(err) });
        }
        match entry_type {
            EntryType::Symlink => Box::pin(self.copy_link(from, to, options)),
            EntryType::Directory => {
                let limiter =
                    limiter.unwrap_or_else(|| CopyLimiter::new(COPY_DIRECTORY_CONCURRENCY));
                Box::pin(self.copy_directory(from, to, options, stats, limiter, depth, ancestors))
            }
            EntryType::Other => {
                let err = FsError::new(
                    FsErrorCode::NotSupported,
                    Some(from.clone()),
                    format!("cannot copy {from}, which is neither a file, a directory nor a link"),
                );
                Box::pin(async move { Err(err) })
            }
            EntryType::File => Box::pin(self.copy_file(from, to, options, stats)),
        }
    }

    async fn record_copy_ancestor(
        &self,
        from: &Url,
        stats: Option<&Stats>,
        ancestors: &mut CopyAncestors,
    ) -> FsResult<()> {
        if let Some(s) = stats
            && let (Some(dev), Some(ino)) = (s.dev, s.ino)
        {
            if !ancestors.insert_inode(dev, ino) {
                return Err(FsError::invalid_path(
                    Some(from.clone()),
                    format!("symbolic link loop detected at {from}"),
                ));
            }
            return Ok(());
        }

        let mount = self.route(from)?;
        let ops = mount.provider.supported_ops();
        if stats.is_none() && ops.stat {
            let resolved_stats = self.stat(from.clone(), StatOptions::default()).await?;
            if let (Some(dev), Some(ino)) = (resolved_stats.dev, resolved_stats.ino) {
                if !ancestors.insert_inode(dev, ino) {
                    return Err(FsError::invalid_path(
                        Some(from.clone()),
                        format!("symbolic link loop detected at {from}"),
                    ));
                }
                return Ok(());
            }
        }

        let canonical = self.realpath(from.clone()).await?;
        if !ancestors.insert_url(canonical.clone()) {
            return Err(FsError::invalid_path(
                Some(from.clone()),
                format!("symbolic link loop detected at {canonical}"),
            ));
        }
        Ok(())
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
        let src_root =
            policy_confinement_root(self.policy.as_deref(), &from, FsPermissionSet::READ);
        let policy = self.policy.clone();
        self.write_file_pipeline(
            dest_mount,
            &to,
            &write_opts,
            retryable,
            move |mount, dest, transfer| {
                let source = source.clone();
                let from = from.clone();
                let fs = fs.clone();
                let src_root = src_root.clone();
                let policy = policy.clone();
                Box::pin(async move {
                    let dest_root =
                        policy_confinement_root(policy.as_deref(), &dest, FsPermissionSet::WRITE);
                    if mount.id == source.id && mount.provider.supported_ops().copy {
                        let confinement = LocalConfinement {
                            primary: dest_root,
                            copy_src: src_root,
                        };
                        with_local_confinement(
                            confinement,
                            mount
                                .provider
                                .copy(from, dest, transfer.exclusive, transfer.atomic),
                        )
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
                    let read_confinement = LocalConfinement {
                        primary: src_root,
                        copy_src: None,
                    };
                    let read_res = with_local_confinement(
                        read_confinement,
                        source.provider.read(from, ReadOptions::default()),
                    )
                    .await?;
                    let body = primed(read_res.stream).await?;
                    let mut opts = transfer;
                    opts.mode = effective_mode;
                    let write_confinement = LocalConfinement {
                        primary: dest_root,
                        copy_src: None,
                    };
                    with_local_confinement(
                        write_confinement,
                        mount.provider.write(dest, body, opts),
                    )
                    .await
                })
            },
        )
        .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn copy_directory(
        &self,
        from: Url,
        to: Url,
        options: CopyOptions,
        stats: Option<Stats>,
        limiter: Arc<CopyLimiter>,
        depth: usize,
        mut ancestors: CopyAncestors,
    ) -> FsResult<()> {
        if !options.recursive {
            return Err(FsError::new(
                FsErrorCode::IsADirectory,
                Some(from.clone()),
                format!("cannot copy the directory {from} without `recursive`"),
            ));
        }
        if depth > MAX_COPY_DEPTH {
            return Err(FsError::invalid_path(
                Some(from.clone()),
                format!("maximum copy depth ({MAX_COPY_DEPTH}) exceeded at {from}"),
            ));
        }
        let entries = {
            let _permit = limiter.acquire().await;
            if options.dereference {
                self.record_copy_ancestor(&from, stats.as_ref(), &mut ancestors)
                    .await?;
            }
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

        let next_depth = depth + 1;
        let mut copies = stream::iter(entries)
            .map(|entry| {
                let to = to.clone();
                let limiter = Arc::clone(&limiter);
                let child_ancestors = ancestors.clone();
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
                            next_depth,
                            child_ancestors,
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
                            next_depth,
                            CopyAncestors::default(),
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
