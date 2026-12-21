use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

use url::Url;

use crate::entry::{EntryType, Stats, TransferOptions};
use crate::error::{FsError, FsErrorCode, FsResult};
use crate::path::{is_hierarchical, percent_decode_segment};
use crate::provider::{FsProvider, empty_stream};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Returns whether `name` matches `.cordis-<12 hex digits>.tmp` (case-insensitive).
pub fn is_temporary_file(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() != 24 {
        return false;
    }
    if !name[..8].eq_ignore_ascii_case(".cordis-") {
        return false;
    }
    if !name[20..].eq_ignore_ascii_case(".tmp") {
        return false;
    }
    bytes[8..20].iter().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn random_u48() -> u64 {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(TEMP_COUNTER.fetch_add(1, Ordering::Relaxed));
    hasher.finish() & ((1u64 << 48) - 1)
}

/// Generate a random temporary file URL beside `url`, distinct from `url` and `occupied`.
pub fn temporary_url(url: &Url, occupied: Option<&Url>) -> FsResult<Url> {
    let path = url.path();
    let raw_leaf = match path.rfind('/') {
        Some(pos) => &path[pos + 1..],
        None => path,
    };
    let leaf = percent_decode_segment(raw_leaf, url)
        .unwrap_or_else(|_| raw_leaf.to_owned())
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase();

    let mut id = random_u48();
    loop {
        let name = format!(".cordis-{id:012x}.tmp");
        let candidate = url.join(&name).map_err(|err| {
            FsError::new(
                FsErrorCode::NotSupported,
                Some(url.clone()),
                format!("cannot stage a file beside {url}"),
            )
            .with_cause(err)
        })?;
        let collides_occupied = occupied.is_some_and(|o| o.as_str() == candidate.as_str());
        if name != leaf && !collides_occupied {
            return Ok(candidate);
        }
        id = (id + 1) & ((1u64 << 48) - 1);
    }
}

/// Attempts state for creating a temporary file (retries an `AlreadyExists` collision once).
#[derive(Default)]
pub struct Attempts {
    pub retried: bool,
}

/// Creates a temporary file beside `dest` by `create`, retrying an occupied name once.
pub async fn create_temporary<F, Fut>(
    dest: &Url,
    owns: &(impl Fn(&Url) -> bool + ?Sized),
    mut create: F,
    attempts: &mut Attempts,
) -> FsResult<Url>
where
    F: FnMut(Url) -> Fut,
    Fut: Future<Output = FsResult<()>>,
{
    let mut url = temporary_url(dest, None)?;
    loop {
        if !owns(&url) {
            return Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(dest.clone()),
                format!("cannot stage a file in the mount of {dest}"),
            ));
        }
        match create(url.clone()).await {
            Ok(()) => return Ok(url),
            Err(err) => {
                let same_url = err.url.as_ref().is_some_and(|u| u.as_str() == url.as_str());
                if attempts.retried || err.code != FsErrorCode::AlreadyExists || !same_url {
                    return Err(err);
                }
                attempts.retried = true;
                url = temporary_url(dest, Some(&url))?;
            }
        }
    }
}

/// Result of [`reserve_file`].
pub struct Reservation {
    pub url: Url,
    pub mode: Option<u32>,
}

/// Creates an empty temporary file beside `dest` before transferring a non-retryable stream.
pub async fn reserve_file(
    dest: &Url,
    provider: &dyn FsProvider,
    owns: &(impl Fn(&Url) -> bool + ?Sized),
    mode: Option<u32>,
) -> FsResult<Reservation> {
    let mut attempts = Attempts::default();
    let private_first = mode.is_some();
    let mut url = create_temporary(
        dest,
        owns,
        |candidate| {
            let opts = TransferOptions {
                exclusive: true,
                atomic: false,
                mode: if private_first { Some(0o600) } else { None },
                if_match: None,
                append: false,
            };
            async move {
                provider.write(candidate, empty_stream(), opts).await?;
                Ok(())
            }
        },
        &mut attempts,
    )
    .await?;

    if mode.is_some() || !provider.supported_ops().stat {
        return Ok(Reservation { url, mode });
    }

    let stats = provider.stat(url.clone(), false).await.ok();
    let Some(stats) = stats else {
        return Ok(Reservation { url, mode });
    };
    let Some(default_mode) = stats.mode else {
        return Ok(Reservation { url, mode });
    };
    if (default_mode & 0o200) != 0 {
        return Ok(Reservation { url, mode });
    }

    // Default umask made the file non-writable (e.g. 0444); remove and recreate as private 0600.
    if let Err(err) = provider.remove(url.clone(), false).await {
        if err.code == FsErrorCode::NotFound {
            return Err(err);
        }
        let mut retained = matches!(
            err.code,
            FsErrorCode::Busy | FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied
        );
        if stats.ino.is_some()
            && let Ok(entry) = provider.stat(url.clone(), false).await
        {
            retained = entry.ino == stats.ino && entry.dev == stats.dev;
        }
        if retained {
            let _ = provider.remove(url.clone(), false).await;
        }
        return Err(err);
    }

    url = create_temporary(
        dest,
        owns,
        |candidate| {
            let opts = TransferOptions {
                exclusive: true,
                atomic: false,
                mode: Some(0o600),
                if_match: None,
                append: false,
            };
            async move {
                provider.write(candidate, empty_stream(), opts).await?;
                Ok(())
            }
        },
        &mut attempts,
    )
    .await?;

    Ok(Reservation {
        url,
        mode: Some(default_mode),
    })
}

async fn lstat(url: &Url, provider: &dyn FsProvider) -> FsResult<Option<Stats>> {
    if !provider.supported_ops().stat {
        return Ok(None);
    }
    match provider.stat(url.clone(), false).await {
        Ok(stats) => Ok(Some(stats)),
        Err(err) if err.code == FsErrorCode::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Resolved target of an exclusive or staged atomic write.
pub struct FileTarget {
    pub url: Url,
    pub stats: Option<Stats>,
}

/// Resolve the destination file of an exclusive or staged atomic write.
///
/// Matches `fileTarget()` in `packages/fs/core/src/write.ts:L147-L197`.
pub async fn file_target(
    url: &Url,
    prefix: &str,
    provider: &dyn FsProvider,
    owns: &(impl Fn(&Url) -> bool + ?Sized),
    staged: bool,
) -> FsResult<FileTarget> {
    let assert_stageable = |dest: &Url| -> FsResult<()> {
        if staged && !is_hierarchical(dest) {
            return Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url.clone()),
                format!("cannot stage a file beside {dest}"),
            ));
        }
        Ok(())
    };

    if is_hierarchical(url) && url.path().ends_with('/') {
        return Ok(FileTarget {
            url: url.clone(),
            stats: None,
        });
    }

    let ops = provider.supported_ops();
    if !ops.realpath {
        assert_stageable(url)?;
        return Ok(FileTarget {
            url: url.clone(),
            stats: lstat(url, provider).await?,
        });
    }

    let at_path = !prefix.is_empty() && !prefix.ends_with(':');
    let boundary = if is_hierarchical(url) {
        if at_path {
            Some(prefix.to_owned())
        } else {
            url.join("/").ok().map(|u| u.to_string())
        }
    } else {
        None
    };
    let parents = boundary
        .as_deref()
        .is_some_and(|b| url.as_str().len() > b.len() && url.as_str()[b.len()..].contains('/'));

    if !(parents && !prefix.is_empty()) && ops.stat {
        let stats = lstat(url, provider).await?;
        if stats.as_ref().map(|s| s.entry_type) != Some(EntryType::Symlink) {
            assert_stageable(url)?;
            return Ok(FileTarget {
                url: url.clone(),
                stats,
            });
        }
    }

    let mut dest = provider.realpath(url.clone()).await?.url;
    if !owns(&dest)
        && at_path
        && let Ok(prefix_url) = Url::parse(prefix)
        && prefix_url.path() != "/"
    {
        let base_resolved = provider.realpath(prefix_url).await?.url;
        let base = base_resolved.as_str().trim_end_matches('/');
        if dest.as_str() == base {
            if let Ok(u) = Url::parse(prefix) {
                dest = u;
            }
        } else if let Some(rest) = dest
            .as_str()
            .strip_prefix(base)
            .and_then(|s| s.strip_prefix('/'))
            && let Ok(u) = Url::parse(&format!("{prefix}{rest}"))
        {
            dest = u;
        }
    }

    if !owns(&dest) {
        return Err(FsError::new(
            FsErrorCode::CrossesDevices,
            Some(url.clone()),
            format!("cannot write through {url} into another mount at {dest}"),
        ));
    }

    if is_hierarchical(&dest) && dest.path().ends_with('/') {
        return Ok(FileTarget {
            url: dest,
            stats: None,
        });
    }

    assert_stageable(&dest)?;
    let stats = lstat(&dest, provider).await?;
    Ok(FileTarget { url: dest, stats })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::entry::WriteResult;
    use crate::provider::{BoxFuture, ByteStream, SupportedOps};

    struct InterceptDeniedRemoveProvider {
        remove_calls: AtomicUsize,
    }

    impl FsProvider for InterceptDeniedRemoveProvider {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                write: true,
                stat: true,
                remove: true,
                ..SupportedOps::default()
            }
        }

        fn write(
            &self,
            _url: Url,
            _body: ByteStream,
            _options: TransferOptions,
        ) -> BoxFuture<'_, FsResult<WriteResult>> {
            Box::pin(async { Ok(WriteResult::default()) })
        }

        fn stat(&self, _url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            Box::pin(async {
                Ok(Stats {
                    entry_type: EntryType::File,
                    size: 0,
                    mtime_ms: 0,
                    mode: Some(0o444),
                    ino: None,
                    dev: None,
                    version: None,
                })
            })
        }

        fn remove(&self, url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            self.remove_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Err(FsError::intercept_denied(
                    Some(url),
                    "remove denied by intercept policy",
                ))
            })
        }
    }

    #[tokio::test]
    async fn reserve_file_retries_cleanup_and_propagates_intercept_denied() {
        let provider = InterceptDeniedRemoveProvider {
            remove_calls: AtomicUsize::new(0),
        };
        let dest = Url::parse("mock:///dir/file.txt").unwrap();
        let err = reserve_file(&dest, &provider, &|_| true, None)
            .await
            .err()
            .expect("expected InterceptDenied");
        assert_eq!(err.code, FsErrorCode::InterceptDenied);
        assert_eq!(
            provider.remove_calls.load(Ordering::SeqCst),
            2,
            "expected initial remove + retained cleanup retry on InterceptDenied"
        );
    }
}
