use serde::{Deserialize, Serialize};
use url::Url;

pub use cordis_package_sdk::fs::{DirEntry, EntryType, Stats};

/// Options for [`crate::Fs::stat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatOptions {
    /// `false` reports a symbolic link itself (`lstat`); `true` by default.
    pub follow: bool,
}

impl Default for StatOptions {
    fn default() -> Self {
        Self { follow: true }
    }
}

/// Options for [`crate::Fs::mkdir`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MkdirOptions {
    /// Missing parent directories are created, and an existing directory is not an error.
    pub recursive: bool,
}

/// Options for [`crate::Fs::remove`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveOptions {
    /// A directory is removed with every entry below it.
    pub recursive: bool,
    /// A missing location is not an error.
    pub force: bool,
}

/// Options for [`crate::FileRef::write`] and [`crate::FileRef::append`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteOptions {
    /// An existing file fails with `AlreadyExists`, checked when the file is created.
    pub exclusive: bool,
    /// Permission bits given to the file before its content (lower 12 bits of POSIX mode).
    pub mode: Option<u32>,
    /// A reader observes either the previous or the new content, and a failed write leaves the previous content.
    pub atomic: bool,
    /// Expected version of the file to be replaced; fails with `VersionMismatch` otherwise.
    pub if_match: Option<String>,
    /// Appends to an existing file instead of truncating, creating the file if missing.
    #[serde(default)]
    pub append: bool,
}

/// Provider-facing options for `FsProvider::write`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOptions {
    pub exclusive: bool,
    pub atomic: bool,
    pub mode: Option<u32>,
    pub if_match: Option<String>,
    #[serde(default)]
    pub append: bool,
}

/// The result of a write operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteResult {
    /// Version of the written content, if the provider reports it.
    pub version: Option<String>,
}

/// The result of reading UTF-8 text alongside its optional provider version token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedText {
    /// Decoded UTF-8 text with any leading UTF-8 BOM stripped.
    pub text: String,
    /// Version of the file returned by the provider, if reported.
    pub version: Option<String>,
}

/// Options for a read operation, as a provider receives them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadOptions {
    /// First byte of the range (`0` by default). Negative values count from the end.
    pub start: Option<i64>,
    /// Exclusive end of the range (file length by default). Negative values count from the end.
    pub end: Option<i64>,
    /// Expected version of the whole file.
    pub if_match: Option<String>,
}

/// The result of `FsProvider::readlink`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadlinkResult {
    /// Target of the symbolic link as stored.
    pub target: String,
}

/// The result of `FsProvider::realpath`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealpathResult {
    /// Canonical location with every symbolic link resolved.
    pub url: Url,
}

/// The result of `FsProvider::resolve_and_stat` / `Fs::resolve_and_stat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveAndStatResult {
    /// Canonical location with every symbolic link resolved (or the resolved URL if `realpath` is unsupported).
    pub url: Url,
    /// Metadata of the resolved entry.
    pub stats: Stats,
}

/// Options for [`crate::Fs::copy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyOptions {
    /// A directory is copied with every entry below it.
    pub recursive: bool,
    /// Entries that symbolic links point to are copied instead of the links.
    pub dereference: bool,
    /// An existing file fails with `AlreadyExists`.
    pub exclusive: bool,
    /// Atomic file copy semantics.
    pub atomic: bool,
}

/// Access mode checked by [`crate::Fs::access`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    /// Entry exists.
    Exists,
    /// Entry is readable.
    Read,
    /// Entry is writable.
    Write,
    /// Entry is executable (or searchable for directories).
    Execute,
}

/// Serializable representation of an entry reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryRefData {
    pub url: Url,
    pub name: String,
    pub entry_type: Option<EntryType>,
}

/// Return current Unix timestamp in milliseconds (returns `0` on `wasm32` where `SystemTime::now()` is unavailable).
pub fn now_millis() -> i64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::time::{SystemTime, UNIX_EPOCH};
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_millis() as i64,
            Err(e) => -(e.duration().as_millis() as i64),
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
}
