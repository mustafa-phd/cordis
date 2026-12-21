use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use url::Url;

/// Error code classifying a virtual filesystem failure.
///
/// Matches all 14 core codes defined in `packages/fs/core/src/error.ts` plus
/// [`FsErrorCode::InterceptDenied`] for intercept policy rejections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FsErrorCode {
    /// No provider is mounted for the location.
    NoProvider,
    /// The provider of the location does not implement the operation, or the storage does not support it.
    NotSupported,
    /// The location or one of its parent directories does not exist.
    NotFound,
    /// The operation requires the location not to exist, and it exists.
    AlreadyExists,
    /// A component of the path is not a directory, or a directory operation is applied to a non-directory.
    NotADirectory,
    /// A file operation is applied to a directory.
    IsADirectory,
    /// An operation on a symbolic link is applied to an entry that is not one.
    NotALink,
    /// The operation requires an empty directory, and the directory is not empty.
    DirectoryNotEmpty,
    /// The storage denies the operation.
    PermissionDenied,
    /// An intercept policy rejected the operation.
    InterceptDenied,
    /// The entry is in use; the operation may succeed later.
    Busy,
    /// The two locations are not in the same provider or device, so the operation cannot be performed as one.
    CrossesDevices,
    /// The entry is not a file of the version that a conditional operation requires, or is missing.
    VersionMismatch,
    /// The input is not a valid location.
    InvalidPath,
    /// The storage reports a failure of no other category.
    Unknown,
}

impl fmt::Display for FsErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoProvider => "NoProvider",
            Self::NotSupported => "NotSupported",
            Self::NotFound => "NotFound",
            Self::AlreadyExists => "AlreadyExists",
            Self::NotADirectory => "NotADirectory",
            Self::IsADirectory => "IsADirectory",
            Self::NotALink => "NotALink",
            Self::DirectoryNotEmpty => "DirectoryNotEmpty",
            Self::PermissionDenied => "PermissionDenied",
            Self::InterceptDenied => "InterceptDenied",
            Self::Busy => "Busy",
            Self::CrossesDevices => "CrossesDevices",
            Self::VersionMismatch => "VersionMismatch",
            Self::InvalidPath => "InvalidPath",
            Self::Unknown => "Unknown",
        })
    }
}

/// A failure of a file system operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsError {
    /// Error code classifying the failure.
    pub code: FsErrorCode,
    /// Location involved in the failed operation, if any.
    pub url: Option<Box<Url>>,
    /// Human-readable error message.
    pub message: String,
    /// Optional underlying cause (skipped during wire serialization).
    #[serde(skip)]
    cause: Option<Arc<dyn std::error::Error + Send + Sync>>,
}

impl FsError {
    /// Create a new [`FsError`] with the given code, optional URL, and message.
    pub fn new(code: FsErrorCode, url: Option<Url>, message: impl Into<String>) -> Self {
        Self {
            code,
            url: url.map(Box::new),
            message: message.into(),
            cause: None,
        }
    }

    /// Return the location involved in the failed operation, if any.
    pub fn url(&self) -> Option<&Url> {
        self.url.as_deref()
    }

    /// Attach an underlying error cause.
    pub fn with_cause(mut self, cause: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.cause = Some(Arc::new(cause));
        self
    }

    /// Attach an already boxed/shared underlying error cause.
    pub fn with_shared_cause(mut self, cause: Arc<dyn std::error::Error + Send + Sync>) -> Self {
        self.cause = Some(cause);
        self
    }

    /// Return the underlying cause, if any.
    pub fn cause(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        self.cause.as_deref()
    }

    /// Convenience constructor for [`FsErrorCode::NotSupported`].
    pub fn not_supported(url: Option<Url>, message: impl Into<String>) -> Self {
        Self::new(FsErrorCode::NotSupported, url, message)
    }

    /// Convenience constructor for [`FsErrorCode::InvalidPath`].
    pub fn invalid_path(url: Option<Url>, message: impl Into<String>) -> Self {
        Self::new(FsErrorCode::InvalidPath, url, message)
    }

    /// Convenience constructor for [`FsErrorCode::InterceptDenied`].
    pub fn intercept_denied(url: Option<Url>, message: impl Into<String>) -> Self {
        Self::new(FsErrorCode::InterceptDenied, url, message)
    }
}

impl PartialEq for FsError {
    fn eq(&self, other: &Self) -> bool {
        self.code == other.code && self.url == other.url && self.message == other.message
    }
}

impl Eq for FsError {}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.url {
            Some(url) => write!(f, "FsError({}, {}): {}", self.code, url, self.message),
            None => write!(f, "FsError({}): {}", self.code, self.message),
        }
    }
}

impl std::error::Error for FsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// Result alias for virtual filesystem operations.
pub type FsResult<T> = Result<T, FsError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_includes_url_when_present() {
        let url = Url::parse("file:///workspace/missing.txt").unwrap();
        let err = FsError::new(
            FsErrorCode::NotFound,
            Some(url),
            "No such file or directory",
        );
        assert_eq!(
            err.to_string(),
            "FsError(NotFound, file:///workspace/missing.txt): No such file or directory"
        );
    }

    #[test]
    fn display_omits_url_when_none() {
        let err = FsError::new(FsErrorCode::InvalidPath, None, "path is invalid");
        assert_eq!(err.to_string(), "FsError(InvalidPath): path is invalid");
    }

    #[test]
    fn display_keeps_consistent_header_when_message_mentions_url() {
        let url = Url::parse("memory:///a.txt").unwrap();
        let err = FsError::new(
            FsErrorCode::VersionMismatch,
            Some(url.clone()),
            format!("expected version \"v1\" at {url}, found no entry"),
        );
        assert_eq!(
            err.to_string(),
            "FsError(VersionMismatch, memory:///a.txt): expected version \"v1\" at memory:///a.txt, found no entry"
        );
    }

    #[test]
    fn intercept_denied_display_serialization_and_distinction_from_permission_denied() {
        assert_ne!(FsErrorCode::InterceptDenied, FsErrorCode::PermissionDenied);
        assert_eq!(FsErrorCode::InterceptDenied.to_string(), "InterceptDenied");

        let url = Url::parse("file:///workspace/secret.env").unwrap();
        let err = FsError::intercept_denied(Some(url.clone()), "blocked by intercept policy");
        assert_eq!(err.code, FsErrorCode::InterceptDenied);
        assert_eq!(err.url(), Some(&url));
        assert_eq!(
            err.to_string(),
            "FsError(InterceptDenied, file:///workspace/secret.env): blocked by intercept policy"
        );

        let encoded = postcard::to_allocvec(&err).unwrap();
        let decoded: FsError = postcard::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, err);
        assert_eq!(decoded.code, FsErrorCode::InterceptDenied);
    }
}
