use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Weak};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    CompiledWatchFilter, EntryType, FsError, FsErrorCode, FsResult, Watcher, percent_decode_segment,
};

/// Clock callback returning milliseconds since the Unix epoch.
pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Declarative initial file tree for populating [`MemoryFs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryTree {
    File(Vec<u8>),
    Dir(BTreeMap<String, MemoryTree>),
}

impl MemoryTree {
    /// Create a file leaf from UTF-8 text.
    pub fn text(content: impl Into<String>) -> Self {
        Self::File(content.into().into_bytes())
    }

    /// Create a file leaf from raw bytes.
    pub fn bytes(content: impl Into<Vec<u8>>) -> Self {
        Self::File(content.into())
    }

    /// Create an empty directory node.
    pub fn empty_dir() -> Self {
        Self::Dir(BTreeMap::new())
    }

    /// Create a directory node from key-value pairs.
    pub fn dir<I, K>(entries: I) -> Self
    where
        I: IntoIterator<Item = (K, MemoryTree)>,
        K: Into<String>,
    {
        Self::Dir(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }
}

pub(super) const DEFAULT_FILE_MODE: u32 = 0o644;
pub(super) const DEFAULT_DIR_MODE: u32 = 0o755;

pub(super) struct FileNode {
    pub(super) content: Arc<Vec<u8>>,
    pub(super) mtime_ms: i64,
    pub(super) atime_ms: Option<i64>,
    pub(super) mode: u32,
    pub(super) version: String,
}

pub(super) struct DirNode {
    pub(super) children: BTreeMap<String, Entry>,
    pub(super) subtree_bytes: usize,
    pub(super) subtree_entries: usize,
    pub(super) mtime_ms: i64,
    pub(super) atime_ms: Option<i64>,
    pub(super) mode: u32,
}

impl DirNode {
    pub(super) fn new(now: i64) -> Self {
        Self {
            children: BTreeMap::new(),
            subtree_bytes: 0,
            subtree_entries: 0,
            mtime_ms: now,
            atime_ms: None,
            mode: DEFAULT_DIR_MODE,
        }
    }
}

pub(super) enum Entry {
    File(FileNode),
    Directory(DirNode),
}

#[derive(Clone, Copy)]
pub(super) enum EntryRef<'a> {
    File(&'a FileNode),
    Directory(&'a DirNode),
    EmptyDir(i64),
}

pub(super) enum EntryMut<'a> {
    File(&'a mut FileNode),
    Directory(&'a mut DirNode),
}

impl Entry {
    pub(super) fn as_ref(&self) -> EntryRef<'_> {
        match self {
            Self::File(file) => EntryRef::File(file),
            Self::Directory(dir) => EntryRef::Directory(dir),
        }
    }

    pub(super) fn as_mut(&mut self) -> EntryMut<'_> {
        match self {
            Self::File(file) => EntryMut::File(file),
            Self::Directory(dir) => EntryMut::Directory(dir),
        }
    }

    pub(super) fn entry_type(&self) -> EntryType {
        self.as_ref().entry_type()
    }

    #[inline]
    pub(super) fn subtree_bytes(&self) -> usize {
        match self {
            Self::File(file) => file.content.len(),
            Self::Directory(dir) => dir.subtree_bytes,
        }
    }

    #[inline]
    pub(super) fn subtree_entries(&self) -> usize {
        match self {
            Self::File(_) => 1,
            Self::Directory(dir) => 1 + dir.subtree_entries,
        }
    }
}

impl EntryRef<'_> {
    pub(super) fn entry_type(self) -> EntryType {
        match self {
            Self::File(_) => EntryType::File,
            Self::Directory(_) | Self::EmptyDir(_) => EntryType::Directory,
        }
    }

    pub(super) fn mode(self) -> u32 {
        match self {
            Self::File(file) => file.mode,
            Self::Directory(dir) => dir.mode,
            Self::EmptyDir(_) => DEFAULT_DIR_MODE,
        }
    }
}

#[derive(Clone)]
pub(super) struct Location {
    pub(super) url: Url,
    pub(super) root: String,
    pub(super) names: Vec<String>,
    pub(super) directory: bool,
}

pub(super) struct Subscription {
    pub(super) id: u64,
    pub(super) watcher: Weak<Watcher>,
    pub(super) location: Location,
    pub(super) keep: Option<CompiledWatchFilter>,
}

#[derive(Default)]
pub(super) struct WatchTrieNode {
    pub(super) subscriptions: Vec<Subscription>,
    pub(super) children: HashMap<String, WatchTrieNode>,
    pub(super) subtree_count: usize,
}

impl WatchTrieNode {
    pub(super) fn remove_by_id(&mut self, names: &[String], id: u64) -> bool {
        let removed = if let Some((first, rest)) = names.split_first() {
            if let Some(child) = self.children.get_mut(first) {
                let removed = child.remove_by_id(rest, id);
                if child.subtree_count == 0 {
                    self.children.remove(first);
                }
                removed
            } else {
                false
            }
        } else {
            let before = self.subscriptions.len();
            self.subscriptions.retain(|s| s.id != id);
            self.subscriptions.len() != before
        };
        if removed {
            self.subtree_count -= 1;
        }
        removed
    }
}

pub(super) fn locate_with_limits(
    url: &Url,
    max_segment_bytes: usize,
    max_path_depth: usize,
) -> FsResult<Location> {
    let href = url.as_str();
    let path = url.path();
    let protocol_slashes = format!("{}://", url.scheme());
    if !path.starts_with('/') && !href.starts_with(&protocol_slashes) {
        return Err(FsError::new(
            FsErrorCode::InvalidPath,
            Some(url.clone()),
            format!("expected a URL with a hierarchical path, got {href:?}"),
        ));
    }
    let root = href[..href.len() - path.len()].to_owned();
    let mut names = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() {
            continue;
        }
        if names.len() >= max_path_depth {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(url.clone()),
                format!("path depth exceeds max_path_depth limit of {max_path_depth}"),
            ));
        }
        let decoded = percent_decode_segment(seg, url)?;
        if decoded.len() > max_segment_bytes {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(url.clone()),
                format!(
                    "path segment length {} exceeds max_segment_bytes limit of {max_segment_bytes}",
                    decoded.len()
                ),
            ));
        }
        names.push(decoded);
    }
    Ok(Location {
        url: url.clone(),
        root,
        names,
        directory: path.ends_with('/'),
    })
}

pub(super) fn starts_with(names: &[String], base: &[String]) -> bool {
    base.len() <= names.len() && base.iter().zip(names.iter()).all(|(a, b)| a == b)
}

pub(super) fn slice_bytes(content: &[u8], start: Option<i64>, end: Option<i64>) -> Vec<u8> {
    let len = content.len() as i128;
    let clamp = |v: i64| -> usize {
        let v = v as i128;
        let resolved = if v < 0 { (len + v).max(0) } else { v.min(len) };
        resolved as usize
    };
    let from = start.map(clamp).unwrap_or(0);
    let to = end.map(clamp).unwrap_or(content.len());
    if from >= to {
        Vec::new()
    } else {
        content[from..to].to_vec()
    }
}

pub(super) fn match_entry(
    location: &Location,
    entry: Option<EntryRef<'_>>,
    if_match: &str,
) -> FsResult<()> {
    match entry {
        Some(EntryRef::File(f)) if f.version == if_match => Ok(()),
        other => {
            let found = match other {
                None => "no entry".to_owned(),
                Some(EntryRef::File(f)) => format!("version {:?}", f.version),
                Some(EntryRef::Directory(_) | EntryRef::EmptyDir(_)) => "a directory".to_owned(),
            };
            Err(FsError::new(
                FsErrorCode::VersionMismatch,
                Some(location.url.clone()),
                format!(
                    "expected a file of version {if_match:?} at {}, found {found}",
                    location.url
                ),
            ))
        }
    }
}

pub(super) struct Scope {
    pub(super) base: Option<Url>,
    prefix: String,
    kind: ScopeKind,
}

enum ScopeKind {
    Any,
    Scheme(String),
    UrlPrefix,
}

impl Scope {
    pub(super) fn parse(mount: &str) -> FsResult<Self> {
        if mount.is_empty() {
            return Ok(Self {
                base: None,
                prefix: String::new(),
                kind: ScopeKind::Any,
            });
        }
        if let Some(stem) = mount.strip_suffix(':')
            && !stem.is_empty()
            && stem.as_bytes()[0].is_ascii_alphabetic()
            && stem[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
        {
            let scheme = stem.to_ascii_lowercase();
            let base = Url::parse(&format!("{scheme}:///")).ok();
            return Ok(Self {
                base,
                prefix: format!("{scheme}:"),
                kind: ScopeKind::Scheme(scheme),
            });
        }
        let url = Url::parse(mount).map_err(|err| {
            FsError::new(
                FsErrorCode::InvalidPath,
                None,
                format!("expected a scheme or a URL as the mount, got {mount:?}"),
            )
            .with_cause(err)
        })?;
        let href = url.as_str();
        let prefix = if href.ends_with('/') {
            href.to_owned()
        } else {
            format!("{href}/")
        };
        let base = Url::parse(&prefix).ok();
        Ok(Self {
            base,
            prefix,
            kind: ScopeKind::UrlPrefix,
        })
    }

    pub(super) fn contains(&self, url: &Url) -> bool {
        match &self.kind {
            ScopeKind::Any => true,
            ScopeKind::Scheme(scheme) => url.scheme() == scheme,
            ScopeKind::UrlPrefix => {
                let href = url.as_str();
                href.starts_with(&self.prefix)
                    || (href.len() + 1 == self.prefix.len()
                        && self.prefix.starts_with(href)
                        && self.prefix.ends_with('/'))
            }
        }
    }
}

pub(super) fn place(parent: &mut DirNode, name: String, entry: Entry, now: i64) -> Option<Entry> {
    let prev_is_file = matches!(parent.children.get(&name), Some(Entry::File(_)));
    let next_is_file = matches!(entry, Entry::File(_));
    let prev = parent.children.insert(name, entry);
    if !(prev_is_file && next_is_file) {
        parent.mtime_ms = now;
    }
    prev
}

pub(super) fn unlink(parent: &mut DirNode, name: &str, now: i64) -> Option<Entry> {
    let removed = parent.children.remove(name);
    parent.mtime_ms = now;
    removed
}
