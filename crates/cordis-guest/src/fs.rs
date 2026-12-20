use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::codec::{decode, GuestError};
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
