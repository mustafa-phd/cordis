use std::pin::Pin;

use futures_util::Stream;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::entry::{EntryRefData, EntryType};
use crate::error::FsResult;

/// Default maximum directory traversal depth for [`WalkOptions`] and [`GlobOptions`].
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// Default maximum number of yielded entries for [`WalkOptions`] and [`GlobOptions`].
pub const DEFAULT_MAX_ENTRIES: usize = 100_000;

fn default_max_depth() -> Option<usize> {
    Some(DEFAULT_MAX_DEPTH)
}

fn default_max_entries() -> Option<usize> {
    Some(DEFAULT_MAX_ENTRIES)
}

fn default_true() -> bool {
    true
}

/// Boxed async stream of [`WalkEntry`] items yielded by [`Fs::walk`], [`Fs::glob`],
/// [`crate::DirRef::walk`], and [`crate::DirRef::glob`].
pub type WalkStream = Pin<Box<dyn Stream<Item = FsResult<WalkEntry>> + Send>>;

/// An entry yielded during directory walking or globbing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkEntry {
    /// Resolved URL of the entry (directories always end with `/`).
    pub url: Url,
    /// Slash-separated decoded path relative to the walk/glob root.
    pub relative_path: String,
    /// Decoded leaf name of the entry.
    pub name: String,
    /// Type of the entry (resolved target type when `follow_symlinks` is enabled).
    pub entry_type: EntryType,
    /// 1-based depth below the walk/glob root (`1` for direct children).
    pub depth: usize,
}

impl WalkEntry {
    /// Returns `true` if this entry is a regular file.
    pub fn is_file(&self) -> bool {
        self.entry_type == EntryType::File
    }

    /// Returns `true` if this entry is a directory.
    pub fn is_dir(&self) -> bool {
        self.entry_type == EntryType::Directory
    }

    /// Returns `true` if this entry is a symbolic link.
    pub fn is_symlink(&self) -> bool {
        self.entry_type == EntryType::Symlink
    }

    /// Convert into a serializable [`EntryRefData`] snapshot.
    pub fn to_data(&self) -> EntryRefData {
        EntryRefData {
            url: self.url.clone(),
            name: self.name.clone(),
            entry_type: Some(self.entry_type),
        }
    }
}

/// Options for [`Fs::walk`] and [`crate::DirRef::walk`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkOptions {
    /// Maximum directory depth to traverse (`None` for unlimited; defaults to [`DEFAULT_MAX_DEPTH`]).
    #[serde(default = "default_max_depth")]
    pub max_depth: Option<usize>,
    /// Maximum number of entries to yield (`None` for unlimited; defaults to [`DEFAULT_MAX_ENTRIES`]).
    #[serde(default = "default_max_entries")]
    pub max_entries: Option<usize>,
    /// Whether to follow symbolic links (default: `false`).
    #[serde(default)]
    pub follow_symlinks: bool,
    /// Whether to include directory entries in yielded items (default: `true`).
    #[serde(default = "default_true")]
    pub include_dirs: bool,
    /// Whether to include dotfiles and dot-directories whose names start with `.` (default: `true`).
    #[serde(default = "default_true")]
    pub dot: bool,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            max_depth: Some(DEFAULT_MAX_DEPTH),
            max_entries: Some(DEFAULT_MAX_ENTRIES),
            follow_symlinks: false,
            include_dirs: true,
            dot: true,
        }
    }
}

/// Options for [`Fs::glob`] and [`crate::DirRef::glob`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobOptions {
    /// Positive glob patterns matched against paths relative to the root.
    /// Patterns starting with `!` are treated as exclusions.
    #[serde(default)]
    pub include: Vec<String>,
    /// Negative glob patterns excluded from matches; matching directories are pruned before listing.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Maximum directory depth to traverse (`None` for unlimited; defaults to [`DEFAULT_MAX_DEPTH`]).
    #[serde(default = "default_max_depth")]
    pub max_depth: Option<usize>,
    /// Maximum number of matching entries to yield (`None` for unlimited; defaults to [`DEFAULT_MAX_ENTRIES`]).
    #[serde(default = "default_max_entries")]
    pub max_entries: Option<usize>,
    /// Whether to follow symbolic links (default: `false`).
    #[serde(default)]
    pub follow_symlinks: bool,
    /// Whether to include matching directory entries (default: `false`).
    #[serde(default)]
    pub include_dirs: bool,
    /// Whether wildcards match dotfiles and dot-directories (default: `false`).
    #[serde(default)]
    pub dot: bool,
}

impl Default for GlobOptions {
    fn default() -> Self {
        Self {
            include: Vec::new(),
            exclude: Vec::new(),
            max_depth: Some(DEFAULT_MAX_DEPTH),
            max_entries: Some(DEFAULT_MAX_ENTRIES),
            follow_symlinks: false,
            include_dirs: false,
            dot: false,
        }
    }
}

impl GlobOptions {
    /// Create [`GlobOptions`] from a single include pattern.
    pub fn pattern(pattern: impl Into<String>) -> Self {
        Self {
            include: vec![pattern.into()],
            ..Self::default()
        }
    }

    /// Create [`GlobOptions`] from an iterator of include patterns.
    pub fn new(include: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            include: include.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Set exclusion patterns.
    pub fn with_exclude(mut self, exclude: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.exclude = exclude.into_iter().map(Into::into).collect();
        self
    }

    /// Set whether dotfiles and dot-directories are matched.
    pub fn with_dot(mut self, dot: bool) -> Self {
        self.dot = dot;
        self
    }

    /// Set whether matching directories are yielded.
    pub fn with_include_dirs(mut self, include_dirs: bool) -> Self {
        self.include_dirs = include_dirs;
        self
    }

    /// Set maximum traversal depth.
    pub fn with_max_depth(mut self, max_depth: Option<usize>) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Set maximum yielded entries.
    pub fn with_max_entries(mut self, max_entries: Option<usize>) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Set whether symbolic links are followed.
    pub fn with_follow_symlinks(mut self, follow_symlinks: bool) -> Self {
        self.follow_symlinks = follow_symlinks;
        self
    }
}
