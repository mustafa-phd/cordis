use serde::{Deserialize, Serialize};
use url::Url;

/// The type of an entry. A symbolic link is `Symlink`; any type other than these is `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryType {
    File,
    Directory,
    Symlink,
    Other,
}

/// The metadata of an entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// Entry type.
    pub entry_type: EntryType,
    /// Length of the content in bytes for a file; implementation-defined for other types.
    pub size: u64,
    /// Last modification time in milliseconds since the Unix epoch.
    pub mtime_ms: i64,
    /// Permission bits, as in the lower 12 bits of a POSIX mode.
    pub mode: Option<u32>,
    /// Number of the entry in its device.
    pub ino: Option<u64>,
    /// Number of the device of the entry.
    pub dev: Option<u64>,
    /// Opaque version string of a file, reported when `conditional.stat` is supported.
    pub version: Option<String>,
}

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

/// An entry of a directory, as a provider lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    /// Decoded entry name.
    pub name: String,
    /// Type of the entry itself, not of the target of a link.
    pub entry_type: EntryType,
}

/// Options for [`crate::FileRef::write`].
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
}

/// Provider-facing options for `FsProvider::write`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOptions {
    pub exclusive: bool,
    pub atomic: bool,
    pub mode: Option<u32>,
    pub if_match: Option<String>,
}

/// The result of a write operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteResult {
    /// Version of the written content, if the provider reports it.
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
    Write,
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
