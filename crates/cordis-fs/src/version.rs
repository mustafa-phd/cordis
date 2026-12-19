use url::Url;

use crate::entry::{EntryType, Stats};
use crate::error::{FsError, FsErrorCode, FsResult};

/// Checks the entry at `url`, as found by the metadata of a provider with the
/// capability `conditional.stat`, against the expected version `if_match`.
///
/// - A missing entry, an entry other than a file, or another version fails with `VersionMismatch`.
/// - A file without a version breaks the contract of `conditional.stat`, and fails with `Unknown`.
pub fn match_version(
    url: &Url,
    stats: Option<&Stats>,
    if_match: &str,
    prefix: &str,
) -> FsResult<()> {
    let Some(stats) = stats else {
        return Err(FsError::new(
            FsErrorCode::VersionMismatch,
            Some(url.clone()),
            format!("expected a file of version {if_match:?} at {url}, found no entry"),
        ));
    };
    if stats.entry_type != EntryType::File {
        return Err(FsError::new(
            FsErrorCode::VersionMismatch,
            Some(url.clone()),
            format!(
                "expected a file of version {if_match:?} at {url}, found a {:?}",
                stats.entry_type
            ),
        ));
    }
    let Some(version) = stats.version.as_deref() else {
        return Err(FsError::new(
            FsErrorCode::Unknown,
            Some(url.clone()),
            format!("the provider mounted at {prefix} reports no version of the file at {url}"),
        ));
    };
    if version != if_match {
        return Err(FsError::new(
            FsErrorCode::VersionMismatch,
            Some(url.clone()),
            format!("expected a file of version {if_match:?} at {url}, found version {version:?}"),
        ));
    }
    Ok(())
}
