use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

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

/// Filesystem watch event delivered over `postcard` via `cordis:plugin@1.0.0` `guest.on-event`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WatchEvent {
  /// Sandbox-relative virtual path of the affected entry.
  pub path: String,
  /// Kind of filesystem change.
  pub kind: WatchEventKind,
}

/// Request payload for creating a virtual directory (`fs::mkdir`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MkdirRequest {
  /// Virtual directory path to create.
  pub path: String,
  /// When `true`, creates missing parent directories and succeeds if the directory exists.
  pub recursive: bool,
}

/// Request payload for removing a virtual file or directory (`fs::remove`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveRequest {
  /// Virtual path to remove.
  pub path: String,
  /// When `true`, recursively removes directory contents.
  pub recursive: bool,
  /// When `true`, ignores missing paths without returning an error.
  pub force: bool,
}

/// Request payload for renaming or moving a virtual entry (`fs::rename`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameRequest {
  /// Source virtual path.
  pub from: String,
  /// Destination virtual path.
  pub to: String,
}

/// Request payload for reading a virtual file (`fs::read_file`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFileRequest {
  /// Sandbox-relative virtual path.
  pub path: String,
}

/// Response payload for reading a virtual file (`fs::read_file`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFileResponse {
  /// Raw file bytes.
  pub data: Vec<u8>,
}

/// Request payload for writing a virtual file (`fs::write_file`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteFileRequest {
  /// Sandbox-relative virtual path.
  pub path: String,
  /// Raw file bytes to write.
  pub data: Vec<u8>,
}

/// Request payload for querying file metadata (`fs::stat`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatRequest {
  /// Sandbox-relative virtual path.
  pub path: String,
}

/// Request payload for listing a virtual directory (`fs::read_dir`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadDirRequest {
  /// Sandbox-relative virtual directory path.
  pub path: String,
}

/// Response payload for listing a virtual directory (`fs::read_dir`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadDirResponse {
  /// Directory entries.
  pub entries: Vec<DirEntry>,
}
