use alloc::string::String;
#[cfg(feature = "runtime")]
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[cfg(feature = "runtime")]
use crate::codec::{GuestError, decode};
#[cfg(feature = "runtime")]
use crate::host;

/// Entry type mirroring `cordis_fs::EntryType` with identical `postcard` wire layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryType {
    /// Regular file.
    File,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
    /// Any other entry type.
    Other,
}

/// Entry metadata mirroring `cordis_fs::Stats` with identical `postcard` wire layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// Entry type.
    pub entry_type: EntryType,
    /// Content length in bytes for a file.
    pub size: u64,
    /// Last modification time in milliseconds since the Unix epoch.
    pub mtime_ms: i64,
    /// Lower 12 permission bits of a POSIX mode, if available.
    pub mode: Option<u32>,
    /// Inode number, if available.
    pub ino: Option<u64>,
    /// Device ID, if available.
    pub dev: Option<u64>,
    /// Opaque conditional version tag, if reported.
    pub version: Option<String>,
}

/// Directory entry mirroring `cordis_fs::DirEntry` with identical `postcard` wire layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    /// Decoded entry name.
    pub name: String,
    /// Type of the entry itself.
    pub entry_type: EntryType,
}

/// Filesystem watch event kind mirroring `cordis_fs::WatchEventKind` with identical `postcard` wire layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WatchEventKind {
    /// File entry was created.
    Create,
    /// File entry content or metadata was modified.
    Modify,
    /// File entry was removed.
    Remove,
    /// Generic or platform-unspecified file change.
    Any,
    /// Directory was created.
    CreateDir,
    /// Directory was removed.
    RemoveDir,
}

impl WatchEventKind {
    /// Returns `true` if this event represents a directory lifecycle event.
    pub const fn is_dir(self) -> bool {
        matches!(self, Self::CreateDir | Self::RemoveDir)
    }

    /// Returns `true` if this event represents a file event.
    pub const fn is_file(self) -> bool {
        !self.is_dir()
    }
}

/// Filesystem watch event delivered over `postcard` to the guest event topic registered with [`watch`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WatchEvent {
    /// Sandbox-relative virtual path of the affected entry.
    pub path: String,
    /// Kind of filesystem change.
    pub kind: WatchEventKind,
}

/// Reads raw bytes from a virtual path mediated through `cordis-fs`.
#[cfg(feature = "runtime")]
pub fn read_file(virtual_path: &str) -> Result<Vec<u8>, GuestError> {
    host::fs_read_file(virtual_path).map_err(GuestError::Host)
}

/// Writes raw bytes to a virtual path mediated through `cordis-fs`.
#[cfg(feature = "runtime")]
pub fn write_file(virtual_path: &str, data: &[u8]) -> Result<(), GuestError> {
    host::fs_write_file(virtual_path, data).map_err(GuestError::Host)
}

/// Returns decoded [`Stats`] for a virtual path mediated through `cordis-fs`.
#[cfg(feature = "runtime")]
pub fn stat(virtual_path: &str) -> Result<Stats, GuestError> {
    let bytes = host::fs_stat(virtual_path).map_err(GuestError::Host)?;
    decode(&bytes)
}

/// Returns decoded directory entries for a virtual directory mediated through `cordis-fs`.
#[cfg(feature = "runtime")]
pub fn read_dir(virtual_path: &str) -> Result<Vec<DirEntry>, GuestError> {
    let bytes = host::fs_read_dir(virtual_path).map_err(GuestError::Host)?;
    decode(&bytes)
}

/// Request payload for creating a virtual directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MkdirRequest {
    /// Virtual directory path to create.
    pub path: String,
    /// When `true`, creates missing parent directories and succeeds if the directory exists.
    pub recursive: bool,
}

/// Request payload for removing a virtual file or directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveRequest {
    /// Virtual path to remove.
    pub path: String,
    /// When `true`, recursively removes directory contents.
    pub recursive: bool,
    /// When `true`, ignores missing paths without returning an error.
    pub force: bool,
}

/// Request payload for renaming or moving a virtual entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameRequest {
    /// Source virtual path.
    pub from: String,
    /// Destination virtual path.
    pub to: String,
}

/// Creates a virtual directory mediated through `cordis-fs` (`cordis:plugin/fs.mkdir`).
#[cfg(feature = "runtime")]
pub fn mkdir(virtual_path: &str, recursive: bool) -> Result<(), GuestError> {
    host::fs_mkdir(virtual_path, recursive).map_err(GuestError::Host)
}

/// Removes a virtual file or directory mediated through `cordis-fs` (`cordis:plugin/fs.remove`).
#[cfg(feature = "runtime")]
pub fn remove(virtual_path: &str, recursive: bool, force: bool) -> Result<(), GuestError> {
    host::fs_remove(virtual_path, recursive, force).map_err(GuestError::Host)
}

/// Renames or moves a virtual file or directory mediated through `cordis-fs` (`cordis:plugin/fs.rename`).
#[cfg(feature = "runtime")]
pub fn rename(from_virtual_path: &str, to_virtual_path: &str) -> Result<(), GuestError> {
    host::fs_rename(from_virtual_path, to_virtual_path).map_err(GuestError::Host)
}

/// Watches a virtual path through `cordis-fs` (`cordis:plugin/fs.watch`), bridging change
/// notifications onto `event_name` as `postcard`-encoded [`WatchEvent`] payloads.
///
/// Returns the host-assigned watch ID which can later be passed to [`unwatch`].
#[cfg(feature = "runtime")]
pub fn watch(virtual_path: &str, event_name: &str) -> Result<u64, GuestError> {
    host::fs_watch(virtual_path, event_name).map_err(GuestError::Host)
}

/// Stops an active filesystem watch previously created by [`watch`] (`cordis:plugin/fs.unwatch`).
#[cfg(feature = "runtime")]
pub fn unwatch(watch_id: u64) -> Result<(), GuestError> {
    host::fs_unwatch(watch_id).map_err(GuestError::Host)
}
