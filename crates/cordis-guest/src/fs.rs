use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::codec::{GuestError, decode};
use crate::host;
use crate::runtime::call_service;
use crate::services::SERVICE_FS_EXT;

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

/// Reads raw bytes from a virtual path mediated through `cordis-fs`.
pub fn read_file(virtual_path: &str) -> Result<Vec<u8>, GuestError> {
    host::fs_read_file(virtual_path).map_err(GuestError::Host)
}

/// Writes raw bytes to a virtual path mediated through `cordis-fs`.
pub fn write_file(virtual_path: &str, data: &[u8]) -> Result<(), GuestError> {
    host::fs_write_file(virtual_path, data).map_err(GuestError::Host)
}

/// Returns decoded [`Stats`] for a virtual path mediated through `cordis-fs`.
pub fn stat(virtual_path: &str) -> Result<Stats, GuestError> {
    let bytes = host::fs_stat(virtual_path).map_err(GuestError::Host)?;
    decode(&bytes)
}

/// Returns decoded directory entries for a virtual directory mediated through `cordis-fs`.
pub fn read_dir(virtual_path: &str) -> Result<Vec<DirEntry>, GuestError> {
    let bytes = host::fs_read_dir(virtual_path).map_err(GuestError::Host)?;
    decode(&bytes)
}

/// Request payload for creating a virtual directory over the `fs_ext` host RPC service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MkdirRequest {
    /// Virtual directory path to create.
    pub path: String,
    /// When `true`, creates missing parent directories and succeeds if the directory exists.
    pub recursive: bool,
}

/// Request payload for removing a virtual file or directory over the `fs_ext` host RPC service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveRequest {
    /// Virtual path to remove.
    pub path: String,
    /// When `true`, recursively removes directory contents.
    pub recursive: bool,
    /// When `true`, ignores missing paths without returning an error.
    pub force: bool,
}

/// Request payload for renaming or moving a virtual entry over the `fs_ext` host RPC service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameRequest {
    /// Source virtual path.
    pub from: String,
    /// Destination virtual path.
    pub to: String,
}

/// Creates a virtual directory through the `fs_ext` host RPC service (`fs_ext::mkdir`).
pub fn mkdir(virtual_path: &str, recursive: bool) -> Result<(), GuestError> {
    call_service(
        SERVICE_FS_EXT,
        "mkdir",
        &MkdirRequest {
            path: virtual_path.to_string(),
            recursive,
        },
    )
}

/// Removes a virtual file or directory through the `fs_ext` host RPC service (`fs_ext::remove`).
pub fn remove(virtual_path: &str, recursive: bool, force: bool) -> Result<(), GuestError> {
    call_service(
        SERVICE_FS_EXT,
        "remove",
        &RemoveRequest {
            path: virtual_path.to_string(),
            recursive,
            force,
        },
    )
}

/// Renames or moves a virtual file or directory through the `fs_ext` host RPC service (`fs_ext::rename`).
pub fn rename(from_virtual_path: &str, to_virtual_path: &str) -> Result<(), GuestError> {
    call_service(
        SERVICE_FS_EXT,
        "rename",
        &RenameRequest {
            from: from_virtual_path.to_string(),
            to: to_virtual_path.to_string(),
        },
    )
}
