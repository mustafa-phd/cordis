use std::sync::{Arc, Mutex};

use cordis_core::sleep_ms;
use url::Url;

use crate::entry::{AccessMode, EntryType, TransferOptions, WriteOptions, WriteResult};
use crate::error::{FsError, FsErrorCode, FsResult};
use crate::intercept::FsPermissionSet;
use crate::path::is_hierarchical;
use crate::provider::{BoxFuture, bytes_stream, empty_stream};
use crate::ref_::WriteSource;
use crate::version::match_version;
use crate::write::{Attempts, create_temporary, file_target, reserve_file};

use super::mount::{FsOp, Mount};
use super::ops::has_versioned_stat;
use super::policy::{
    LocalConfinement, policy_confinement_root, split_parent_leaf, with_local_confinement,
};
use super::service::Fs;

/// Number of retries of an atomic rename that fails with `Busy`.
const RENAME_RETRIES: usize = 10;
/// Base linear backoff delay (ms) between rename retries.
const RENAME_BACKOFF_MS: u64 = 20;

impl Fs {
    pub(crate) async fn write_source(
        &self,
        url: &Url,
        source: WriteSource,
        options: WriteOptions,
    ) -> FsResult<WriteResult> {
        self.check_policy(url, FsPermissionSet::WRITE, "write")?;
        if options.exclusive && options.if_match.is_some() {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(url.clone()),
                "cannot combine `exclusive` with `ifMatch`",
            ));
        }
        if options.atomic && options.append {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(url.clone()),
                "cannot combine `atomic` with `append`",
            ));
        }
        let mount = self.route(url)?;
        mount.require_op(FsOp::Write, url)?;

        match source {
            WriteSource::Bytes(bytes) => {
                let staged = options.atomic && !mount.provider.capabilities().atomic;
                if staged {
                    let bytes = Arc::new(bytes);
                    self.write_file_pipeline(
                        mount,
                        url,
                        &options,
                        true,
                        move |dest_mount, dest, transfer_opts| {
                            let bytes = Arc::clone(&bytes);
                            Box::pin(async move {
                                dest_mount.require_op(FsOp::Write, &dest)?;
                                let body = bytes_stream((*bytes).clone());
                                dest_mount.provider.write(dest, body, transfer_opts).await
                            })
                        },
                    )
                    .await
                } else {
                    let bytes_cell = Arc::new(Mutex::new(Some(bytes)));
                    self.write_file_pipeline(
                        mount,
                        url,
                        &options,
                        false,
                        move |dest_mount, dest, transfer_opts| {
                            let bytes_cell = Arc::clone(&bytes_cell);
                            Box::pin(async move {
                                dest_mount.require_op(FsOp::Write, &dest)?;
                                let body = bytes_cell
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .take()
                                    .map(bytes_stream)
                                    .unwrap_or_else(empty_stream);
                                dest_mount.provider.write(dest, body, transfer_opts).await
                            })
                        },
                    )
                    .await
                }
            }
            WriteSource::Stream(body) => {
                let body_cell = Arc::new(Mutex::new(Some(body)));
                self.write_file_pipeline(
                    mount,
                    url,
                    &options,
                    false,
                    move |dest_mount, dest, transfer_opts| {
                        let body_cell = Arc::clone(&body_cell);
                        Box::pin(async move {
                            dest_mount.require_op(FsOp::Write, &dest)?;
                            let stream = body_cell
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .take()
                                .unwrap_or_else(empty_stream);
                            dest_mount.provider.write(dest, stream, transfer_opts).await
                        })
                    },
                )
                .await
            }
        }
    }

    pub(super) async fn write_file_pipeline<F>(
        &self,
        mount: Mount,
        url: &Url,
        options: &WriteOptions,
        retryable: bool,
        transfer: F,
    ) -> FsResult<WriteResult>
    where
        F: Fn(Mount, Url, TransferOptions) -> BoxFuture<'static, FsResult<WriteResult>>
            + Send
            + Sync,
    {
        let provider = mount.provider.as_ref();
        let caps = provider.capabilities();
        let ops = provider.supported_ops();

        if options.append && !caps.append {
            return Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url.clone()),
                format!(
                    "the provider mounted at {} does not support appending to a file",
                    mount.prefix
                ),
            ));
        }

        if options.exclusive && !caps.exclusive {
            return Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url.clone()),
                format!(
                    "the provider mounted at {} does not create a file exclusively",
                    mount.prefix
                ),
            ));
        }

        let staged = options.atomic && !caps.atomic;
        if staged && (options.exclusive || !caps.exclusive || !ops.rename || !ops.remove) {
            return Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url.clone()),
                format!(
                    "cannot atomically {} a file at {url}",
                    if options.exclusive {
                        "create"
                    } else {
                        "replace"
                    }
                ),
            ));
        }

        let native = options.if_match.is_some() && !staged && caps.conditional.write;
        if options.if_match.is_some() && !native && !has_versioned_stat(provider) {
            return Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url.clone()),
                format!(
                    "the provider mounted at {} cannot write {} conditionally",
                    mount.prefix, url
                ),
            ));
        }

        let check_version_at = |dest: Url, follow: bool| {
            let provider = Arc::clone(&mount.provider);
            let prefix = mount.prefix.clone();
            let expected = options.if_match.clone();
            async move {
                let Some(expected) = expected else {
                    return Ok(());
                };
                let stats = match provider.stat(dest.clone(), follow).await {
                    Ok(s) => Some(s),
                    Err(err) if err.code == FsErrorCode::NotFound => None,
                    Err(err) => return Err(err),
                };
                match_version(&dest, stats.as_ref(), &expected, &prefix)
            }
        };

        let mut forwarded = TransferOptions {
            exclusive: options.exclusive,
            atomic: options.atomic && !staged,
            mode: options.mode,
            if_match: if native {
                options.if_match.clone()
            } else {
                None
            },
            append: options.append,
        };

        let canonical_url = self
            .resolve_policy_url(&mount, url, FsPermissionSet::WRITE, "write", true)
            .await?;

        if !staged && !(options.exclusive && ops.realpath) {
            if options.if_match.is_some() && !native {
                if is_hierarchical(&canonical_url) && canonical_url.path().ends_with('/') {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(url.clone()),
                        format!("expected a file at {url}"),
                    ));
                }
                check_version_at(canonical_url.clone(), true).await?;
            }
            let confinement = LocalConfinement {
                primary: policy_confinement_root(
                    self.policy.as_deref(),
                    &canonical_url,
                    FsPermissionSet::WRITE,
                ),
                copy_src: None,
            };
            return with_local_confinement(
                confinement,
                transfer(mount.clone(), canonical_url, forwarded),
            )
            .await;
        }

        let owns = |location: &Url| self.match_mount(location).is_some_and(|m| m.id == mount.id);
        let target = match file_target(&canonical_url, &mount.prefix, provider, &owns, staged).await
        {
            Ok(t) => t,
            Err(err) => {
                if let Some(ref expected) = options.if_match
                    && err.code == FsErrorCode::NotFound
                {
                    match_version(url, None, expected, &mount.prefix)?;
                }
                return Err(err);
            }
        };

        let dest = target.url;
        let stats = target.stats;
        self.check_policy(&dest, FsPermissionSet::WRITE, "write")?;

        if is_hierarchical(&dest) && dest.path().ends_with('/') {
            return Err(FsError::new(
                FsErrorCode::IsADirectory,
                Some(url.clone()),
                format!("expected a file at {dest}"),
            ));
        }

        if let Some(ref expected) = options.if_match {
            match_version(&dest, stats.as_ref(), expected, &mount.prefix)?;
        }

        if stats.as_ref().map(|s| s.entry_type) == Some(EntryType::Directory) {
            return Err(FsError::new(
                FsErrorCode::IsADirectory,
                Some(url.clone()),
                format!("expected a file at {dest}"),
            ));
        }

        if options.exclusive && stats.is_some() {
            return Err(FsError::new(
                FsErrorCode::AlreadyExists,
                Some(dest.clone()),
                format!("file already exists: {dest}"),
            ));
        }

        let dest_root =
            policy_confinement_root(self.policy.as_deref(), &dest, FsPermissionSet::WRITE);

        if !staged {
            let confinement = LocalConfinement {
                primary: dest_root,
                copy_src: None,
            };
            return with_local_confinement(confinement, transfer(mount.clone(), dest, forwarded))
                .await;
        }

        if let Some(ref s) = stats {
            if s.entry_type != EntryType::File {
                return Err(FsError::new(
                    FsErrorCode::NotSupported,
                    Some(url.clone()),
                    format!("cannot replace a {:?} at {dest}", s.entry_type),
                ));
            }
            if ops.access {
                provider.access(dest.clone(), AccessMode::Write).await?;
            }
        }

        let temporary = if retryable {
            let final_mode = options.mode.or_else(|| stats.as_ref().and_then(|s| s.mode));
            let mut attempts = Attempts::default();
            create_temporary(
                &dest,
                &owns,
                |candidate| {
                    let opts = TransferOptions {
                        exclusive: true,
                        atomic: false,
                        mode: final_mode,
                        if_match: None,
                        append: false,
                    };
                    let confinement = LocalConfinement {
                        primary: policy_confinement_root(
                            self.policy.as_deref(),
                            &candidate,
                            FsPermissionSet::WRITE,
                        )
                        .or_else(|| dest_root.clone()),
                        copy_src: None,
                    };
                    let fut = transfer(mount.clone(), candidate, opts);
                    async move {
                        with_local_confinement(confinement, fut).await?;
                        Ok(())
                    }
                },
                &mut attempts,
            )
            .await?
        } else {
            mount.require_op(FsOp::Write, &dest)?;
            let staging_root = split_parent_leaf(&dest)
                .and_then(|(parent, _, _)| {
                    policy_confinement_root(self.policy.as_deref(), &parent, FsPermissionSet::WRITE)
                })
                .or_else(|| dest_root.clone());
            let confinement = LocalConfinement {
                primary: staging_root,
                copy_src: None,
            };
            let reservation = with_local_confinement(
                confinement,
                reserve_file(
                    &dest,
                    provider,
                    &owns,
                    options.mode.or_else(|| stats.as_ref().and_then(|s| s.mode)),
                ),
            )
            .await?;
            if let Some(mode) = reservation.mode {
                forwarded.mode = Some(mode);
            }
            reservation.url
        };

        let commit_result: FsResult<WriteResult> = async {
            if !retryable {
                let confinement = LocalConfinement {
                    primary: policy_confinement_root(
                        self.policy.as_deref(),
                        &temporary,
                        FsPermissionSet::WRITE,
                    )
                    .or_else(|| dest_root.clone()),
                    copy_src: None,
                };
                with_local_confinement(
                    confinement,
                    transfer(mount.clone(), temporary.clone(), forwarded),
                )
                .await?;
            }
            for retries in 0.. {
                if options.if_match.is_some() {
                    check_version_at(dest.clone(), false).await?;
                }
                match provider.rename(temporary.clone(), dest.clone()).await {
                    Ok(()) => return Ok(WriteResult::default()),
                    Err(err) => {
                        if retries >= RENAME_RETRIES || err.code != FsErrorCode::Busy {
                            return Err(err);
                        }
                    }
                }
                sleep_ms(RENAME_BACKOFF_MS * (retries as u64 + 1)).await;
            }
            unreachable!()
        }
        .await;

        if commit_result.is_err() {
            let _ = provider.remove(temporary, false).await;
        }
        commit_result
    }
}
