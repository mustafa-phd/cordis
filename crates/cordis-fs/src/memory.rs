//! Pure-Rust in-memory virtual filesystem provider for Cordis.
//!
//! Zero external runtime dependencies beyond `cordis-fs`, monotonic revision versioning,
//! atomic-on-commit writes, and synchronous watcher notifications. Compiles on native and `wasm32`.

use std::any::Any;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, Weak};

use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    AccessMode, BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities,
    DirEntry, DirEntryStream, EntryType, FsError, FsErrorCode, FsProvider, FsResult,
    RangeCapability, ReadOptions, ReadResult, Stats, SupportedOps, TransferOptions, WatchDisposer,
    Watcher, WriteResult, bytes_stream, now_millis, percent_decode_segment, resolve_path,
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

const DEFAULT_FILE_MODE: u32 = 0o644;
const DEFAULT_DIR_MODE: u32 = 0o755;

fn err_code(code: FsErrorCode, url: &Url, msg: impl Into<String>) -> FsError {
    FsError::new(code, Some(url.clone()), msg)
}
fn err_not_found(url: &Url) -> FsError {
    err_code(
        FsErrorCode::NotFound,
        url,
        format!("no such file or directory: {url}"),
    )
}
fn err_not_dir(url: &Url) -> FsError {
    err_code(
        FsErrorCode::NotADirectory,
        url,
        format!("not a directory: {url}"),
    )
}
fn err_is_dir(url: &Url) -> FsError {
    err_code(
        FsErrorCode::IsADirectory,
        url,
        format!("is a directory: {url}"),
    )
}
fn err_exists(url: &Url) -> FsError {
    err_code(
        FsErrorCode::AlreadyExists,
        url,
        format!("file already exists: {url}"),
    )
}
fn err_quota(url: &Url, msg: impl Into<String>) -> FsError {
    err_code(FsErrorCode::Unknown, url, msg)
}

fn emit_notifications(notes: Vec<(Arc<Watcher>, Url)>) {
    for (watcher, url) in notes {
        watcher.emit_change(url);
    }
}

fn ensure_trailing_slash(url: &Url) -> Url {
    let mut dir_url = url.clone();
    if !dir_url.path().ends_with('/') {
        let mut path = dir_url.path().to_owned();
        path.push('/');
        dir_url.set_path(&path);
    }
    dir_url
}

// --- Tree nodes & watch trie ---

struct FileNode {
    content: Arc<Vec<u8>>,
    mtime_ms: i64,
    atime_ms: Option<i64>,
    mode: u32,
    version: String,
}

struct DirNode {
    children: BTreeMap<String, Entry>,
    subtree_bytes: usize,
    subtree_entries: usize,
    mtime_ms: i64,
    atime_ms: Option<i64>,
    mode: u32,
}

impl DirNode {
    fn new(now: i64) -> Self {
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

enum Entry {
    File(FileNode),
    Directory(DirNode),
}

#[derive(Clone, Copy)]
enum EntryRef<'a> {
    File(&'a FileNode),
    Directory(&'a DirNode),
    EmptyDir(i64),
}

enum EntryMut<'a> {
    File(&'a mut FileNode),
    Directory(&'a mut DirNode),
}

impl Entry {
    fn as_ref(&self) -> EntryRef<'_> {
        match self {
            Self::File(f) => EntryRef::File(f),
            Self::Directory(d) => EntryRef::Directory(d),
        }
    }

    fn as_mut(&mut self) -> EntryMut<'_> {
        match self {
            Self::File(f) => EntryMut::File(f),
            Self::Directory(d) => EntryMut::Directory(d),
        }
    }

    fn entry_type(&self) -> EntryType {
        self.as_ref().entry_type()
    }

    #[inline]
    fn subtree_bytes(&self) -> usize {
        match self {
            Self::File(f) => f.content.len(),
            Self::Directory(d) => d.subtree_bytes,
        }
    }

    #[inline]
    fn subtree_entries(&self) -> usize {
        match self {
            Self::File(_) => 1,
            Self::Directory(d) => 1 + d.subtree_entries,
        }
    }
}

impl EntryRef<'_> {
    fn entry_type(self) -> EntryType {
        match self {
            Self::File(_) => EntryType::File,
            Self::Directory(_) | Self::EmptyDir(_) => EntryType::Directory,
        }
    }

    fn mode(self) -> u32 {
        match self {
            Self::File(f) => f.mode,
            Self::Directory(d) => d.mode,
            Self::EmptyDir(_) => DEFAULT_DIR_MODE,
        }
    }
}

#[derive(Clone)]
struct Location {
    url: Url,
    root: String,
    names: Vec<String>,
    directory: bool,
}

struct Subscription {
    id: u64,
    watcher: Weak<Watcher>,
    location: Location,
    keep: Option<CompiledWatchFilter>,
}

#[derive(Default)]
struct WatchTrieNode {
    subscriptions: Vec<Subscription>,
    children: HashMap<String, WatchTrieNode>,
    subtree_count: usize,
}

impl WatchTrieNode {
    fn remove_by_id(&mut self, names: &[String], id: u64) -> bool {
        let removed = if let Some((first, rest)) = names.split_first() {
            if let Some(child) = self.children.get_mut(first) {
                let r = child.remove_by_id(rest, id);
                if child.subtree_count == 0 {
                    self.children.remove(first);
                }
                r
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

fn locate_with_limits(
    url: &Url,
    max_segment_bytes: usize,
    max_path_depth: usize,
) -> FsResult<Location> {
    let href = url.as_str();
    let path = url.path();
    let protocol_slashes = format!("{}://", url.scheme());
    if !path.starts_with('/') && !href.starts_with(&protocol_slashes) {
        return Err(FsError::invalid_path(
            Some(url.clone()),
            format!("expected a URL with a hierarchical path, got {href:?}"),
        ));
    }
    let root = href[..href.len() - path.len()].to_owned();
    let mut names = Vec::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        if names.len() >= max_path_depth {
            return Err(FsError::invalid_path(
                Some(url.clone()),
                format!("path depth exceeds max_path_depth limit of {max_path_depth}"),
            ));
        }
        let decoded = percent_decode_segment(seg, url)?;
        if decoded.len() > max_segment_bytes {
            return Err(FsError::invalid_path(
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

fn starts_with(names: &[String], base: &[String]) -> bool {
    base.len() <= names.len() && base.iter().zip(names.iter()).all(|(a, b)| a == b)
}

fn slice_bytes(content: &[u8], start: Option<i64>, end: Option<i64>) -> Vec<u8> {
    let len = content.len() as i128;
    let clamp = |v: i64| -> usize {
        let v = v as i128;
        (if v < 0 { (len + v).max(0) } else { v.min(len) }) as usize
    };
    let from = start.map(clamp).unwrap_or(0);
    let to = end.map(clamp).unwrap_or(content.len());
    if from >= to {
        Vec::new()
    } else {
        content[from..to].to_vec()
    }
}

fn match_entry(location: &Location, entry: Option<EntryRef<'_>>, if_match: &str) -> FsResult<()> {
    match entry {
        Some(EntryRef::File(f)) if f.version == if_match => Ok(()),
        other => {
            let found = match other {
                None => "no entry".to_owned(),
                Some(EntryRef::File(f)) => format!("version {:?}", f.version),
                Some(EntryRef::Directory(_) | EntryRef::EmptyDir(_)) => "a directory".to_owned(),
            };
            Err(err_code(
                FsErrorCode::VersionMismatch,
                &location.url,
                format!(
                    "expected a file of version {if_match:?} at {}, found {found}",
                    location.url
                ),
            ))
        }
    }
}

struct Scope {
    base: Option<Url>,
    prefix: String,
    kind: ScopeKind,
}

enum ScopeKind {
    Any,
    Scheme(String),
    UrlPrefix,
}

impl Scope {
    fn parse(mount: &str) -> FsResult<Self> {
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
            return Ok(Self {
                base: Url::parse(&format!("{scheme}:///")).ok(),
                prefix: format!("{scheme}:"),
                kind: ScopeKind::Scheme(scheme),
            });
        }
        let url = Url::parse(mount).map_err(|err| {
            FsError::invalid_path(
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
        Ok(Self {
            base: Url::parse(&prefix).ok(),
            prefix,
            kind: ScopeKind::UrlPrefix,
        })
    }

    fn contains(&self, url: &Url) -> bool {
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

fn place(parent: &mut DirNode, name: String, entry: Entry, now: i64) -> Option<Entry> {
    let both_files = matches!(parent.children.get(&name), Some(Entry::File(_)))
        && matches!(entry, Entry::File(_));
    let prev = parent.children.insert(name, entry);
    if !both_files {
        parent.mtime_ms = now;
    }
    prev
}

fn unlink(parent: &mut DirNode, name: &str, now: i64) -> Option<Entry> {
    parent.mtime_ms = now;
    parent.children.remove(name)
}

// --- In-memory state & watch notifications ---

#[inline]
fn apply_delta(value: usize, delta: isize) -> usize {
    if delta >= 0 {
        value.saturating_add(delta as usize)
    } else {
        value.saturating_sub(delta.unsigned_abs())
    }
}

struct MemoryState {
    roots: BTreeMap<String, DirNode>,
    total_bytes: usize,
    total_entries: usize,
    revision: u64,
    next_sub_id: u64,
    subscription_count: usize,
    watch_roots: HashMap<String, WatchTrieNode>,
    subscription_paths: HashMap<u64, (String, Vec<String>)>,
}

impl MemoryState {
    fn create_file(&mut self, content: Arc<Vec<u8>>, mtime_ms: i64, mode: Option<u32>) -> FileNode {
        self.revision += 1;
        FileNode {
            content,
            mtime_ms,
            atime_ms: None,
            mode: mode.map_or(DEFAULT_FILE_MODE, |m| m & 0o7777),
            version: self.revision.to_string(),
        }
    }

    fn ensure_root(&mut self, root: &str, now: i64) -> &mut DirNode {
        self.roots
            .entry(root.to_owned())
            .or_insert_with(|| DirNode::new(now))
    }

    fn adjust_ancestors(
        &mut self,
        root: &str,
        ancestor_names: &[String],
        bytes_delta: isize,
        entries_delta: isize,
    ) {
        if bytes_delta == 0 && entries_delta == 0 {
            return;
        }
        self.total_bytes = apply_delta(self.total_bytes, bytes_delta);
        self.total_entries = apply_delta(self.total_entries, entries_delta);
        let Some(mut dir) = self.roots.get_mut(root) else {
            return;
        };
        dir.subtree_bytes = apply_delta(dir.subtree_bytes, bytes_delta);
        dir.subtree_entries = apply_delta(dir.subtree_entries, entries_delta);
        for name in ancestor_names {
            let Some(Entry::Directory(sub)) = dir.children.get_mut(name) else {
                break;
            };
            sub.subtree_bytes = apply_delta(sub.subtree_bytes, bytes_delta);
            sub.subtree_entries = apply_delta(sub.subtree_entries, entries_delta);
            dir = sub;
        }
    }

    fn count_missing_dirs(
        &self,
        root: &str,
        dir_names: &[String],
        url: &Url,
        fail_if_leaf_file: bool,
    ) -> FsResult<usize> {
        if dir_names.is_empty() {
            return Ok(0);
        }
        let Some(mut dir) = self.roots.get(root) else {
            return Ok(dir_names.len());
        };
        for (idx, name) in dir_names.iter().enumerate() {
            match dir.children.get(name) {
                Some(Entry::Directory(sub)) => dir = sub,
                Some(Entry::File(_)) => {
                    return Err(if fail_if_leaf_file && idx + 1 == dir_names.len() {
                        err_exists(url)
                    } else {
                        err_not_dir(url)
                    });
                }
                None => return Ok(dir_names.len() - idx),
            }
        }
        Ok(0)
    }

    fn ensure_dirs(
        &mut self,
        root: &str,
        dir_names: &[String],
        url: &Url,
        now: i64,
    ) -> FsResult<usize> {
        if dir_names.is_empty() {
            self.ensure_root(root, now);
            return Ok(0);
        }
        let missing = self.count_missing_dirs(root, dir_names, url, false)?;
        let root_dir = self.ensure_root(root, now);
        if missing == 0 {
            return Ok(0);
        }
        let first_missing = dir_names.len() - missing;
        root_dir.subtree_entries = root_dir.subtree_entries.saturating_add(missing);
        let mut dir = root_dir;
        for name in &dir_names[..first_missing] {
            let Some(Entry::Directory(sub)) = dir.children.get_mut(name) else {
                unreachable!("verified existing directory chain");
            };
            sub.subtree_entries = sub.subtree_entries.saturating_add(missing);
            dir = sub;
        }
        for (offset, name) in dir_names[first_missing..].iter().enumerate() {
            let mut node = DirNode::new(now);
            node.subtree_entries = missing - 1 - offset;
            dir.children.insert(name.clone(), Entry::Directory(node));
            dir.mtime_ms = now;
            let Some(Entry::Directory(sub)) = dir.children.get_mut(name) else {
                unreachable!("just inserted directory");
            };
            dir = sub;
        }
        self.total_entries = self.total_entries.saturating_add(missing);
        Ok(missing)
    }

    fn walk_dir_mut<'a>(
        mut dir: &'a mut DirNode,
        names: &[String],
        url: &Url,
    ) -> FsResult<&'a mut DirNode> {
        for name in names {
            match dir.children.get_mut(name) {
                Some(Entry::Directory(sub)) => dir = sub,
                Some(Entry::File(_)) => return Err(err_not_dir(url)),
                None => return Err(err_not_found(url)),
            }
        }
        Ok(dir)
    }

    fn lookup_parent_mut<'a>(
        &'a mut self,
        location: &Location,
        create: bool,
        now: i64,
    ) -> FsResult<Option<(&'a mut DirNode, String)>> {
        if location.names.is_empty() {
            self.ensure_root(&location.root, now);
            return Ok(None);
        }
        let parent_names = &location.names[..location.names.len() - 1];
        if create {
            self.ensure_dirs(&location.root, parent_names, &location.url, now)?;
        }
        let root = self.ensure_root(&location.root, now);
        let dir = Self::walk_dir_mut(root, parent_names, &location.url)?;
        Ok(Some((
            dir,
            location.names[location.names.len() - 1].clone(),
        )))
    }

    fn lookup_entry<'a>(&'a self, location: &Location, now: i64) -> FsResult<Option<EntryRef<'a>>> {
        let Some(root) = self.roots.get(&location.root) else {
            return match location.names.len() {
                0 => Ok(Some(EntryRef::EmptyDir(now))),
                1 => Ok(None),
                _ => Err(err_not_found(&location.url)),
            };
        };
        if location.names.is_empty() {
            return Ok(Some(EntryRef::Directory(root)));
        }
        let mut dir = root;
        for name in &location.names[..location.names.len() - 1] {
            match dir.children.get(name) {
                Some(Entry::Directory(sub)) => dir = sub,
                Some(Entry::File(_)) => return Err(err_not_dir(&location.url)),
                None => return Err(err_not_found(&location.url)),
            }
        }
        Ok(dir
            .children
            .get(&location.names[location.names.len() - 1])
            .map(Entry::as_ref))
    }

    fn find_entry(&self, location: &Location, now: i64) -> FsResult<EntryRef<'_>> {
        let entry = self
            .lookup_entry(location, now)?
            .ok_or_else(|| err_not_found(&location.url))?;
        if location.directory && entry.entry_type() != EntryType::Directory {
            return Err(err_not_dir(&location.url));
        }
        Ok(entry)
    }

    fn find_entry_mut(&mut self, location: &Location, now: i64) -> FsResult<EntryMut<'_>> {
        if location.names.is_empty() {
            return Ok(EntryMut::Directory(self.ensure_root(&location.root, now)));
        }
        let root = self
            .roots
            .get_mut(&location.root)
            .ok_or_else(|| err_not_found(&location.url))?;
        let dir = Self::walk_dir_mut(
            root,
            &location.names[..location.names.len() - 1],
            &location.url,
        )?;
        let entry = dir
            .children
            .get_mut(&location.names[location.names.len() - 1])
            .ok_or_else(|| err_not_found(&location.url))?;
        if location.directory && entry.entry_type() != EntryType::Directory {
            return Err(err_not_dir(&location.url));
        }
        Ok(entry.as_mut())
    }

    fn check_write_target(
        &self,
        location: &Location,
        exclusive: bool,
        if_match: Option<&str>,
        now: i64,
    ) -> FsResult<()> {
        if let Some(expected) = if_match {
            let entry = match self.lookup_entry(location, now) {
                Ok(opt) => opt,
                Err(err) if err.code == FsErrorCode::NotFound => None,
                Err(err) => return Err(err),
            };
            match_entry(location, entry, expected)?;
        }
        if location.names.is_empty() {
            return Err(err_is_dir(&location.url));
        }
        let entry = self.lookup_entry(location, now)?;
        if matches!(entry, Some(EntryRef::Directory(_) | EntryRef::EmptyDir(_))) {
            return Err(err_is_dir(&location.url));
        }
        if exclusive && entry.is_some() {
            return Err(err_exists(&location.url));
        }
        Ok(())
    }

    fn add_subscription(&mut self, sub: Subscription) {
        let (id, root, names) = (
            sub.id,
            sub.location.root.clone(),
            sub.location.names.clone(),
        );
        self.subscription_count += 1;
        self.subscription_paths
            .insert(id, (root.clone(), names.clone()));
        let mut node = self.watch_roots.entry(root).or_default();
        node.subtree_count += 1;
        for seg in &names {
            node = node.children.entry(seg.clone()).or_default();
            node.subtree_count += 1;
        }
        node.subscriptions.push(sub);
    }

    fn remove_subscription(&mut self, id: u64) {
        let Some((root, names)) = self.subscription_paths.remove(&id) else {
            return;
        };
        if let Some(root_node) = self.watch_roots.get_mut(&root) {
            if root_node.remove_by_id(&names, id) {
                self.subscription_count -= 1;
            }
            if root_node.subtree_count == 0 {
                self.watch_roots.remove(&root);
            }
        }
    }

    fn collect_notifications(
        &mut self,
        root: &str,
        names: &[String],
        is_directory: bool,
    ) -> Vec<(Arc<Watcher>, Url)> {
        if self.subscription_count == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut dead = Vec::new();
        if let Some(mut node) = self.watch_roots.get(root) {
            let mut cached_url = None;
            collect_node_matches(
                &node.subscriptions,
                root,
                names,
                is_directory,
                &mut cached_url,
                &mut out,
                &mut dead,
            );
            for seg in names {
                let Some(child) = node.children.get(seg) else {
                    break;
                };
                node = child;
                collect_node_matches(
                    &node.subscriptions,
                    root,
                    names,
                    is_directory,
                    &mut cached_url,
                    &mut out,
                    &mut dead,
                );
            }
        }
        for id in dead {
            self.remove_subscription(id);
        }
        out
    }

    fn collect_tree_notifications(
        &mut self,
        root: &str,
        names: &[String],
        entry: &Entry,
        out: &mut Vec<(Arc<Watcher>, Url)>,
    ) {
        if self.subscription_count == 0 {
            return;
        }
        let mut dead = Vec::new();
        if let Some(root_node) = self.watch_roots.get(root) {
            let mut ancestors: Vec<(&Subscription, Arc<Watcher>)> = Vec::new();
            let mut node = Some(root_node);
            for seg in names {
                let Some(curr) = node else {
                    break;
                };
                push_live_subscriptions(&curr.subscriptions, &mut ancestors, &mut dead);
                node = curr.children.get(seg);
            }
            if let Some(curr) = node {
                push_live_subscriptions(&curr.subscriptions, &mut ancestors, &mut dead);
            }
            if !ancestors.is_empty() || node.is_some_and(|n| !n.children.is_empty()) {
                let base_url = Url::parse(&format!("{root}/")).expect("valid root URL");
                let mut path_buf = names.to_vec();
                collect_tree_walk(
                    &base_url,
                    &mut path_buf,
                    entry,
                    &mut ancestors,
                    node,
                    out,
                    &mut dead,
                );
            }
        }
        for id in dead {
            self.remove_subscription(id);
        }
    }
}

fn push_live_subscriptions<'a>(
    subs: &'a [Subscription],
    out: &mut Vec<(&'a Subscription, Arc<Watcher>)>,
    dead: &mut Vec<u64>,
) {
    for sub in subs {
        if let Some(watcher) = sub.watcher.upgrade() {
            out.push((sub, watcher));
        } else {
            dead.push(sub.id);
        }
    }
}

fn subscription_matches(sub: &Subscription, names: &[String], is_directory: bool) -> bool {
    let Some(ref filter) = sub.keep else {
        return true;
    };
    let base = sub.location.names.len();
    base >= names.len() || filter.matches(&names[base..].join("/"), is_directory)
}

fn collect_node_matches(
    subs: &[Subscription],
    root: &str,
    names: &[String],
    is_directory: bool,
    cached_url: &mut Option<Url>,
    out: &mut Vec<(Arc<Watcher>, Url)>,
    dead: &mut Vec<u64>,
) {
    for sub in subs {
        let Some(watcher) = sub.watcher.upgrade() else {
            dead.push(sub.id);
            continue;
        };
        if !subscription_matches(sub, names, is_directory) {
            continue;
        }
        let url = cached_url.get_or_insert_with(|| {
            let base = Url::parse(&format!("{root}/")).expect("valid root URL");
            resolve_path(names.to_vec(), Some(&base)).expect("valid entry URL")
        });
        out.push((watcher, url.clone()));
    }
}

fn collect_tree_walk<'a>(
    base_url: &Url,
    path_buf: &mut Vec<String>,
    entry: &Entry,
    ancestors: &mut Vec<(&'a Subscription, Arc<Watcher>)>,
    node: Option<&'a WatchTrieNode>,
    out: &mut Vec<(Arc<Watcher>, Url)>,
    dead: &mut Vec<u64>,
) {
    match entry {
        Entry::File(_) => {
            let mut cached_url: Option<Url> = None;
            for (sub, watcher) in ancestors.iter() {
                if !subscription_matches(sub, path_buf, false) {
                    continue;
                }
                let url = cached_url.get_or_insert_with(|| {
                    resolve_path(path_buf.clone(), Some(base_url)).expect("valid entry URL")
                });
                out.push((Arc::clone(watcher), url.clone()));
            }
        }
        Entry::Directory(dir) => {
            if ancestors.is_empty() && node.is_none_or(|n| n.children.is_empty()) {
                return;
            }
            for (name, child) in &dir.children {
                let child_node = node.and_then(|n| n.children.get(name));
                if ancestors.is_empty() && child_node.is_none() {
                    continue;
                }
                path_buf.push(name.clone());
                let prev_len = ancestors.len();
                if let Some(cn) = child_node {
                    push_live_subscriptions(&cn.subscriptions, ancestors, dead);
                }
                collect_tree_walk(base_url, path_buf, child, ancestors, child_node, out, dead);
                ancestors.truncate(prev_len);
                path_buf.pop();
            }
        }
    }
}

// --- Quotas & streaming budget reservation ---

#[derive(Clone, Copy)]
struct MemoryQuotas {
    max_file_bytes: usize,
    max_total_bytes: usize,
    max_entries: usize,
    max_segment_bytes: usize,
    max_path_depth: usize,
}

struct ReservationGuard {
    budget_used: Arc<AtomicUsize>,
    in_flight_bytes: Arc<AtomicUsize>,
    max_total_bytes: usize,
    reserved: usize,
}

impl ReservationGuard {
    fn new(
        budget_used: Arc<AtomicUsize>,
        in_flight_bytes: Arc<AtomicUsize>,
        max_total_bytes: usize,
    ) -> Self {
        Self {
            budget_used,
            in_flight_bytes,
            max_total_bytes,
            reserved: 0,
        }
    }

    fn reserve(&mut self, bytes: usize, url: &Url) -> FsResult<()> {
        if bytes > 0 {
            reserve_budget(&self.budget_used, bytes, self.max_total_bytes, url)?;
            self.in_flight_bytes.fetch_add(bytes, Ordering::AcqRel);
            self.reserved += bytes;
        }
        Ok(())
    }

    fn disarm(&mut self) -> usize {
        let taken = self.reserved;
        self.reserved = 0;
        if taken > 0 {
            self.in_flight_bytes.fetch_sub(taken, Ordering::AcqRel);
        }
        taken
    }
}

impl Drop for ReservationGuard {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.budget_used.fetch_sub(self.reserved, Ordering::AcqRel);
            self.in_flight_bytes
                .fetch_sub(self.reserved, Ordering::AcqRel);
            self.reserved = 0;
        }
    }
}

fn reserve_budget(
    budget_used: &AtomicUsize,
    bytes: usize,
    max_total_bytes: usize,
    url: &Url,
) -> FsResult<()> {
    if bytes == 0 {
        return Ok(());
    }
    budget_used
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            cur.checked_add(bytes).filter(|&n| n <= max_total_bytes)
        })
        .map(|_| ())
        .map_err(|cur| {
            err_quota(
                url,
                format!(
                    "total memory usage {} exceeds max_total_bytes limit of {max_total_bytes}",
                    cur.saturating_add(bytes)
                ),
            )
        })
}

fn adjust_budget(
    budget_used: &AtomicUsize,
    delta: isize,
    max_total_bytes: usize,
    url: &Url,
) -> FsResult<()> {
    if delta > 0 {
        reserve_budget(budget_used, delta as usize, max_total_bytes, url)?;
    } else if delta < 0 {
        budget_used.fetch_sub(delta.unsigned_abs(), Ordering::AcqRel);
    }
    Ok(())
}

fn check_entry_quota(
    current: usize,
    old: usize,
    new: usize,
    max: usize,
    url: &Url,
) -> FsResult<usize> {
    let next = current
        .saturating_sub(old)
        .checked_add(new)
        .ok_or_else(|| {
            err_quota(
                url,
                format!("entry count exceeds max_entries limit of {max}"),
            )
        })?;
    if next > max {
        return Err(err_quota(
            url,
            format!("entry count {next} exceeds max_entries limit of {max}"),
        ));
    }
    Ok(next)
}

fn check_quota(
    current: usize,
    old: usize,
    new: usize,
    max_file: usize,
    max_total: usize,
    url: &Url,
) -> FsResult<usize> {
    if new > max_file {
        return Err(err_quota(
            url,
            format!("file size {new} exceeds max_file_bytes limit of {max_file}"),
        ));
    }
    let next = current
        .saturating_sub(old)
        .checked_add(new)
        .ok_or_else(|| {
            err_quota(
                url,
                format!("total memory usage exceeds max_total_bytes limit of {max_total}"),
            )
        })?;
    if next > max_total {
        return Err(err_quota(
            url,
            format!("total memory usage {next} exceeds max_total_bytes limit of {max_total}"),
        ));
    }
    Ok(next)
}

async fn collect_stream_reserved(
    mut stream: ByteStream,
    guard: &mut ReservationGuard,
    max_file_bytes: usize,
    existing_append_len: usize,
    reclaimable: usize,
    url: &Url,
) -> FsResult<Vec<u8>> {
    let mut chunks = Vec::new();
    let mut total = 0usize;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        if bytes.is_empty() {
            continue;
        }
        let next_total = total.checked_add(bytes.len()).ok_or_else(|| {
            err_quota(
                url,
                format!("payload size exceeds max_file_bytes limit of {max_file_bytes}"),
            )
        })?;
        let projected = existing_append_len.checked_add(next_total).ok_or_else(|| {
            err_quota(
                url,
                format!("payload size exceeds max_file_bytes limit of {max_file_bytes}"),
            )
        })?;
        if projected > max_file_bytes {
            return Err(err_quota(
                url,
                format!(
                    "payload size {projected} exceeds max_file_bytes limit of {max_file_bytes}"
                ),
            ));
        }
        let need = next_total
            .saturating_sub(reclaimable)
            .saturating_sub(total.saturating_sub(reclaimable));
        guard.reserve(need, url)?;
        total = next_total;
        chunks.push(bytes);
    }
    if chunks.len() == 1 {
        return Ok(chunks.pop().unwrap_or_default());
    }
    let mut out = Vec::new();
    out.try_reserve_exact(total).map_err(|err| {
        err_quota(
            url,
            format!("failed to allocate {total} bytes for stream buffer: {err}"),
        )
    })?;
    for chunk in chunks {
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn try_clone_bytes(bytes: &[u8], url: &Url) -> FsResult<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len()).map_err(|err| {
        err_quota(
            url,
            format!("failed to allocate {} bytes: {err}", bytes.len()),
        )
    })?;
    out.extend_from_slice(bytes);
    Ok(out)
}

fn resize_content(
    content: &mut Arc<Vec<u8>>,
    new_len: usize,
    url: &Url,
) -> FsResult<Option<Arc<Vec<u8>>>> {
    if let Some(vec) = Arc::get_mut(content) {
        if new_len > vec.len() {
            vec.try_reserve(new_len - vec.len()).map_err(|err| {
                err_quota(url, format!("failed to allocate {new_len} bytes: {err}"))
            })?;
            vec.resize(new_len, 0);
        } else {
            vec.truncate(new_len);
        }
        Ok(None)
    } else {
        let mut fresh = Vec::new();
        fresh
            .try_reserve_exact(new_len)
            .map_err(|err| err_quota(url, format!("failed to allocate {new_len} bytes: {err}")))?;
        let copy_len = content.len().min(new_len);
        fresh.extend_from_slice(&content[..copy_len]);
        if new_len > copy_len {
            fresh.resize(new_len, 0);
        }
        Ok(Some(std::mem::replace(content, Arc::new(fresh))))
    }
}

fn append_content(
    content: &mut Arc<Vec<u8>>,
    suffix: &[u8],
    url: &Url,
) -> FsResult<Option<Arc<Vec<u8>>>> {
    if suffix.is_empty() {
        return Ok(None);
    }
    if let Some(vec) = Arc::get_mut(content) {
        let new_len = vec.len() + suffix.len();
        vec.try_reserve(suffix.len())
            .map_err(|err| err_quota(url, format!("failed to allocate {new_len} bytes: {err}")))?;
        vec.extend_from_slice(suffix);
        Ok(None)
    } else {
        let new_len = content.len() + suffix.len();
        let mut fresh = Vec::new();
        fresh
            .try_reserve_exact(new_len)
            .map_err(|err| err_quota(url, format!("failed to allocate {new_len} bytes: {err}")))?;
        fresh.extend_from_slice(content);
        fresh.extend_from_slice(suffix);
        Ok(Some(std::mem::replace(content, Arc::new(fresh))))
    }
}

// --- Populate helpers ---

#[allow(clippy::too_many_arguments)]
fn plan_missing_ancestors(
    state: &MemoryState,
    root: &str,
    dir_names: &[String],
    url: &Url,
    max_entries: usize,
    projected_entries: &mut usize,
    planned_files: &HashMap<(String, Vec<String>), usize>,
    planned_dirs: &mut HashSet<(String, Vec<String>)>,
) -> FsResult<()> {
    let mut current_dir = state.roots.get(root);
    let mut prefix = Vec::with_capacity(dir_names.len());
    for seg in dir_names {
        prefix.push(seg.clone());
        let key = (root.to_owned(), prefix.clone());
        if planned_files.contains_key(&key) {
            return Err(err_not_dir(url));
        }
        let exists = match current_dir.and_then(|d| d.children.get(seg)) {
            Some(Entry::Directory(sub)) => {
                current_dir = Some(sub);
                true
            }
            Some(Entry::File(_)) => return Err(err_not_dir(url)),
            None => {
                current_dir = None;
                false
            }
        };
        if !exists && !planned_dirs.contains(&key) {
            *projected_entries = check_entry_quota(*projected_entries, 0, 1, max_entries, url)?;
            planned_dirs.insert(key);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_populate_tree(
    state: &MemoryState,
    tree: &BTreeMap<String, MemoryTree>,
    scope: &Scope,
    base: Option<&Url>,
    now: i64,
    quotas: MemoryQuotas,
    projected_total: &mut usize,
    projected_entries: &mut usize,
    planned_files: &mut HashMap<(String, Vec<String>), usize>,
    planned_dirs: &mut HashSet<(String, Vec<String>)>,
) -> FsResult<()> {
    for (key, value) in tree {
        let url = resolve_path(key.as_str(), base)?;
        crate::assert_location(&url)?;
        if !scope.contains(&url) {
            return Err(FsError::invalid_path(
                Some(url.clone()),
                format!("expected a location of the mount, got {key:?} at {url}"),
            ));
        }
        match value {
            MemoryTree::File(bytes) => {
                let loc =
                    locate_with_limits(&url, quotas.max_segment_bytes, quotas.max_path_depth)?;
                if loc.directory || loc.names.is_empty() {
                    return Err(err_code(
                        FsErrorCode::IsADirectory,
                        &url,
                        format!("expected a file at {url}"),
                    ));
                }
                plan_missing_ancestors(
                    state,
                    &loc.root,
                    &loc.names[..loc.names.len() - 1],
                    &url,
                    quotas.max_entries,
                    projected_entries,
                    planned_files,
                    planned_dirs,
                )?;
                let path_key = (loc.root.clone(), loc.names.clone());
                if planned_dirs.contains(&path_key) {
                    return Err(err_code(
                        FsErrorCode::IsADirectory,
                        &url,
                        format!("expected a file at {url}"),
                    ));
                }
                let (old_len, old_entries) = if let Some(&planned) = planned_files.get(&path_key) {
                    (planned, 1)
                } else {
                    match state.lookup_entry(&loc, now) {
                        Ok(Some(EntryRef::File(e))) => (e.content.len(), 1),
                        Ok(Some(EntryRef::Directory(_) | EntryRef::EmptyDir(_))) => {
                            return Err(err_code(
                                FsErrorCode::IsADirectory,
                                &url,
                                format!("expected a file at {url}"),
                            ));
                        }
                        Ok(None) => (0, 0),
                        Err(err) if err.code == FsErrorCode::NotFound => (0, 0),
                        Err(err) => return Err(err),
                    }
                };
                *projected_entries = check_entry_quota(
                    *projected_entries,
                    old_entries,
                    1,
                    quotas.max_entries,
                    &url,
                )?;
                *projected_total = check_quota(
                    *projected_total,
                    old_len,
                    bytes.len(),
                    quotas.max_file_bytes,
                    quotas.max_total_bytes,
                    &url,
                )?;
                planned_files.insert(path_key, bytes.len());
            }
            MemoryTree::Dir(children) => {
                let dir_url = ensure_trailing_slash(&url);
                let loc =
                    locate_with_limits(&dir_url, quotas.max_segment_bytes, quotas.max_path_depth)?;
                plan_missing_ancestors(
                    state,
                    &loc.root,
                    &loc.names,
                    &dir_url,
                    quotas.max_entries,
                    projected_entries,
                    planned_files,
                    planned_dirs,
                )?;
                validate_populate_tree(
                    state,
                    children,
                    scope,
                    Some(&dir_url),
                    now,
                    quotas,
                    projected_total,
                    projected_entries,
                    planned_files,
                    planned_dirs,
                )?;
            }
        }
    }
    Ok(())
}

fn populate_tree(
    state: &mut MemoryState,
    tree: &BTreeMap<String, MemoryTree>,
    scope: &Scope,
    base: Option<&Url>,
    now: i64,
    quotas: MemoryQuotas,
    detached: &mut Vec<Entry>,
) -> FsResult<()> {
    for (key, value) in tree {
        let url = resolve_path(key.as_str(), base)?;
        crate::assert_location(&url)?;
        if !scope.contains(&url) {
            return Err(FsError::invalid_path(
                Some(url.clone()),
                format!("expected a location of the mount, got {key:?} at {url}"),
            ));
        }
        match value {
            MemoryTree::File(bytes) => {
                let loc =
                    locate_with_limits(&url, quotas.max_segment_bytes, quotas.max_path_depth)?;
                if loc.directory || loc.names.is_empty() {
                    return Err(err_code(
                        FsErrorCode::IsADirectory,
                        &url,
                        format!("expected a file at {url}"),
                    ));
                }
                let next_rev = state.revision + 1;
                let cloned = try_clone_bytes(bytes, &url)?;
                let new_len = cloned.len();
                let current_total = state.total_bytes;
                let (old_len, old_entries, prev_entry) = {
                    let (parent, name) =
                        state.lookup_parent_mut(&loc, true, now)?.ok_or_else(|| {
                            err_code(
                                FsErrorCode::IsADirectory,
                                &url,
                                format!("expected a file at {url}"),
                            )
                        })?;
                    let (old_len, old_entries) = match parent.children.get(&name) {
                        Some(Entry::File(e)) => (e.content.len(), 1usize),
                        Some(Entry::Directory(_)) => {
                            return Err(err_code(
                                FsErrorCode::IsADirectory,
                                &url,
                                format!("expected a file at {url}"),
                            ));
                        }
                        None => (0, 0),
                    };
                    let _ = check_quota(
                        current_total,
                        old_len,
                        new_len,
                        quotas.max_file_bytes,
                        quotas.max_total_bytes,
                        &url,
                    )?;
                    let file = FileNode {
                        content: Arc::new(cloned),
                        mtime_ms: now,
                        atime_ms: None,
                        mode: DEFAULT_FILE_MODE,
                        version: next_rev.to_string(),
                    };
                    (
                        old_len,
                        old_entries,
                        parent.children.insert(name, Entry::File(file)),
                    )
                };
                if let Some(prev) = prev_entry {
                    detached.push(prev);
                }
                state.adjust_ancestors(
                    &loc.root,
                    &loc.names[..loc.names.len() - 1],
                    new_len as isize - old_len as isize,
                    1isize - old_entries as isize,
                );
                state.revision = next_rev;
            }
            MemoryTree::Dir(children) => {
                let dir_url = ensure_trailing_slash(&url);
                let loc =
                    locate_with_limits(&dir_url, quotas.max_segment_bytes, quotas.max_path_depth)?;
                state.ensure_dirs(&loc.root, &loc.names, &dir_url, now)?;
                populate_tree(
                    state,
                    children,
                    scope,
                    Some(&dir_url),
                    now,
                    quotas,
                    detached,
                )?;
            }
        }
    }
    Ok(())
}

// --- MemoryFs provider ---

/// Pure-Rust in-memory virtual filesystem provider.
pub struct MemoryFs {
    capabilities: Capabilities,
    clock: ClockFn,
    quotas: MemoryQuotas,
    budget_used: Arc<AtomicUsize>,
    in_flight_bytes: Arc<AtomicUsize>,
    state: Arc<RwLock<MemoryState>>,
}

impl Default for MemoryFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryFs {
    /// Default maximum size of a single file (64 MiB).
    pub const DEFAULT_MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
    /// Default maximum aggregate byte size across all stored files (256 MiB).
    pub const DEFAULT_MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;
    /// Default maximum number of stored entries (files and directories).
    pub const DEFAULT_MAX_ENTRIES: usize = 65_536;
    /// Default maximum UTF-8 byte length of any single path segment (POSIX `NAME_MAX`).
    pub const DEFAULT_MAX_SEGMENT_BYTES: usize = 255;
    /// Default maximum path nesting depth (segments below root).
    pub const DEFAULT_MAX_PATH_DEPTH: usize = 64;

    /// Full capabilities declared by default [`MemoryFs`].
    pub const FULL_CAPABILITIES: Capabilities = Capabilities {
        range: Some(RangeCapability::Signed),
        atomic: true,
        exclusive: true,
        conditional: ConditionalCapabilities {
            stat: true,
            read: true,
            write: true,
        },
        append: true,
    };

    /// Create an empty [`MemoryFs`] with full capabilities and the system clock.
    pub fn new() -> Self {
        Self::with_capabilities(Self::FULL_CAPABILITIES)
    }

    /// Create an empty [`MemoryFs`] with custom [`Capabilities`].
    pub fn with_capabilities(capabilities: Capabilities) -> Self {
        Self {
            capabilities,
            clock: Arc::new(now_millis),
            quotas: MemoryQuotas {
                max_file_bytes: Self::DEFAULT_MAX_FILE_BYTES,
                max_total_bytes: Self::DEFAULT_MAX_TOTAL_BYTES,
                max_entries: Self::DEFAULT_MAX_ENTRIES,
                max_segment_bytes: Self::DEFAULT_MAX_SEGMENT_BYTES,
                max_path_depth: Self::DEFAULT_MAX_PATH_DEPTH,
            },
            budget_used: Arc::new(AtomicUsize::new(0)),
            in_flight_bytes: Arc::new(AtomicUsize::new(0)),
            state: Arc::new(RwLock::new(MemoryState {
                roots: BTreeMap::new(),
                total_bytes: 0,
                total_entries: 0,
                revision: 0,
                next_sub_id: 1,
                subscription_count: 0,
                watch_roots: HashMap::new(),
                subscription_paths: HashMap::new(),
            })),
        }
    }

    pub fn with_clock(mut self, clock: ClockFn) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_max_file_bytes(mut self, max_file_bytes: usize) -> Self {
        self.quotas.max_file_bytes = max_file_bytes;
        self
    }

    pub fn with_max_total_bytes(mut self, max_total_bytes: usize) -> Self {
        self.quotas.max_total_bytes = max_total_bytes;
        self
    }

    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.quotas.max_entries = max_entries;
        self
    }

    pub fn with_max_segment_bytes(mut self, max_segment_bytes: usize) -> Self {
        self.quotas.max_segment_bytes = max_segment_bytes;
        self
    }

    pub fn with_max_path_depth(mut self, max_path_depth: usize) -> Self {
        self.quotas.max_path_depth = max_path_depth;
        self
    }

    fn locate(&self, url: &Url) -> FsResult<Location> {
        locate_with_limits(
            url,
            self.quotas.max_segment_bytes,
            self.quotas.max_path_depth,
        )
    }

    fn check_quota(
        &self,
        current_total: usize,
        old_bytes: usize,
        new_bytes: usize,
        url: &Url,
    ) -> FsResult<usize> {
        check_quota(
            current_total,
            old_bytes,
            new_bytes,
            self.quotas.max_file_bytes,
            self.quotas.max_total_bytes,
            url,
        )
    }

    /// Populate initial entries under `mount_prefix`.
    pub fn populate(
        &self,
        mount_prefix: &str,
        tree: &BTreeMap<String, MemoryTree>,
    ) -> FsResult<()> {
        let scope = Scope::parse(mount_prefix)?;
        let now = (self.clock)();
        let detached = {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            let old_total = state.total_bytes;
            let (mut projected_total, mut projected_entries) =
                (state.total_bytes, state.total_entries);
            let (mut planned_files, mut planned_dirs) = (HashMap::new(), HashSet::new());
            validate_populate_tree(
                &state,
                tree,
                &scope,
                scope.base.as_ref(),
                now,
                self.quotas,
                &mut projected_total,
                &mut projected_entries,
                &mut planned_files,
                &mut planned_dirs,
            )?;
            let byte_delta = projected_total as isize - old_total as isize;
            if byte_delta > 0 {
                let err_url = scope
                    .base
                    .clone()
                    .unwrap_or_else(|| Url::parse("memory:///").expect("valid fallback URL"));
                reserve_budget(
                    &self.budget_used,
                    byte_delta as usize,
                    self.quotas.max_total_bytes,
                    &err_url,
                )?;
            }
            let mut detached = Vec::new();
            let res = populate_tree(
                &mut state,
                tree,
                &scope,
                scope.base.as_ref(),
                now,
                self.quotas,
                &mut detached,
            );
            let diff = (state.total_bytes as isize - old_total as isize) - byte_delta.max(0);
            if diff != 0 {
                self.budget_used
                    .update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        apply_delta(cur, diff)
                    });
            }
            res?;
            detached
        };
        drop(detached);
        Ok(())
    }

    #[doc(hidden)]
    pub fn debug_state_counts(&self) -> (usize, usize, usize, usize) {
        let s = self.state.read().unwrap_or_else(|e| e.into_inner());
        (
            s.roots.len(),
            s.subscription_count,
            s.watch_roots.len(),
            s.subscription_paths.len(),
        )
    }

    #[doc(hidden)]
    pub fn debug_accounting(&self) -> (usize, usize, usize) {
        let s = self.state.read().unwrap_or_else(|e| e.into_inner());
        (
            s.total_bytes,
            s.total_entries,
            self.in_flight_bytes.load(Ordering::Acquire),
        )
    }

    #[doc(hidden)]
    pub fn debug_state_weak(&self) -> Weak<dyn Any + Send + Sync> {
        let cloned = Arc::clone(&self.state);
        let erased: Arc<dyn Any + Send + Sync> = cloned;
        Arc::downgrade(&erased)
    }
}

impl FsProvider for MemoryFs {
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    fn supported_ops(&self) -> SupportedOps {
        SupportedOps::WITHOUT_SYMLINKS
    }

    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        Box::pin(async move {
            let location = self.locate(&url)?;
            if location.directory {
                return Err(err_is_dir(&url));
            }
            let now = (self.clock)();
            let (content, version) = {
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                let entry = state.find_entry(&location, now)?;
                if let Some(ref if_match) = options.if_match {
                    match_entry(&location, Some(entry), if_match)?;
                }
                let EntryRef::File(file) = entry else {
                    return Err(err_is_dir(&url));
                };
                (
                    Arc::clone(&file.content),
                    self.capabilities
                        .conditional
                        .read
                        .then(|| file.version.clone()),
                )
            };
            Ok(ReadResult {
                stream: bytes_stream(slice_bytes(&content, options.start, options.end)),
                version,
            })
        })
    }

    fn write(
        &self,
        url: Url,
        body: ByteStream,
        options: TransferOptions,
    ) -> BoxFuture<'_, FsResult<WriteResult>> {
        Box::pin(async move {
            let location = self.locate(&url)?;
            if location.directory {
                return Err(err_is_dir(&url));
            }
            let (pre_existing_len, pre_reclaimable) = {
                let now = (self.clock)();
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                state.check_write_target(
                    &location,
                    options.exclusive,
                    options.if_match.as_deref(),
                    now,
                )?;
                let existing_len = match state.lookup_entry(&location, now)? {
                    Some(EntryRef::File(e)) => Some(e.content.len()),
                    _ => None,
                };
                if existing_len.is_none() {
                    check_entry_quota(state.total_entries, 0, 1, self.quotas.max_entries, &url)?;
                }
                let len = existing_len.unwrap_or(0);
                if options.append { (len, 0) } else { (0, len) }
            };

            let mut guard = ReservationGuard::new(
                Arc::clone(&self.budget_used),
                Arc::clone(&self.in_flight_bytes),
                self.quotas.max_total_bytes,
            );
            let content = collect_stream_reserved(
                body,
                &mut guard,
                self.quotas.max_file_bytes,
                pre_existing_len,
                pre_reclaimable,
                &url,
            )
            .await?;

            let (version, notifications, detached_entry, detached_buf) = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                state.check_write_target(
                    &location,
                    options.exclusive,
                    options.if_match.as_deref(),
                    now,
                )?;
                let existing_len = match state.lookup_entry(&location, now)? {
                    Some(EntryRef::File(e)) => Some(e.content.len()),
                    _ => None,
                };
                let old_entries = usize::from(existing_len.is_some());
                check_entry_quota(
                    state.total_entries,
                    old_entries,
                    1,
                    self.quotas.max_entries,
                    &url,
                )?;
                let (old_bytes, new_bytes) = if options.append
                    && let Some(old_len) = existing_len
                {
                    let new_len = old_len.checked_add(content.len()).ok_or_else(|| {
                        err_quota(
                            &url,
                            format!(
                                "file size exceeds max_file_bytes limit of {}",
                                self.quotas.max_file_bytes
                            ),
                        )
                    })?;
                    let _ = self.check_quota(state.total_bytes, old_len, new_len, &url)?;
                    (old_len, new_len)
                } else {
                    let old_len = existing_len.unwrap_or(0);
                    let _ = self.check_quota(state.total_bytes, old_len, content.len(), &url)?;
                    (old_len, content.len())
                };
                let committed_delta = new_bytes as isize - old_bytes as isize;
                let budget_delta = committed_delta - guard.reserved as isize;
                adjust_budget(
                    &self.budget_used,
                    budget_delta,
                    self.quotas.max_total_bytes,
                    &url,
                )?;

                let next_rev = state.revision + 1;
                let version = next_rev.to_string();
                let (mut detached_entry, mut detached_buf) = (None, None);
                let write_res: FsResult<()> = (|| {
                    let (parent, name) = state
                        .lookup_parent_mut(&location, false, now)?
                        .ok_or_else(|| err_is_dir(&url))?;
                    if options.append
                        && let Some(Entry::File(existing)) = parent.children.get_mut(&name)
                    {
                        detached_buf = append_content(&mut existing.content, &content, &url)?;
                        existing.mtime_ms = now;
                        if let Some(mode) = options.mode {
                            existing.mode = mode & 0o7777;
                        }
                        existing.version = version.clone();
                    } else {
                        let preserved_mode = match parent.children.get(&name) {
                            Some(Entry::File(e)) => e.mode,
                            _ => DEFAULT_FILE_MODE,
                        };
                        let file = FileNode {
                            content: Arc::new(content),
                            mtime_ms: now,
                            atime_ms: None,
                            mode: options.mode.map_or(preserved_mode, |m| m & 0o7777),
                            version: version.clone(),
                        };
                        detached_entry = place(parent, name, Entry::File(file), now);
                    }
                    Ok(())
                })();
                if let Err(err) = write_res {
                    let _ = adjust_budget(&self.budget_used, -budget_delta, usize::MAX, &url);
                    return Err(err);
                }
                let _ = guard.disarm();
                state.adjust_ancestors(
                    &location.root,
                    &location.names[..location.names.len() - 1],
                    committed_delta,
                    1isize - old_entries as isize,
                );
                state.revision = next_rev;
                let notes = state.collect_notifications(&location.root, &location.names, false);
                (version, notes, detached_entry, detached_buf)
            };
            drop(detached_entry);
            drop(detached_buf);
            emit_notifications(notifications);
            Ok(WriteResult {
                version: Some(version),
            })
        })
    }

    fn access(&self, url: Url, mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = self.locate(&url)?;
            let now = (self.clock)();
            let bits = self
                .state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .find_entry(&location, now)?
                .mode();
            let permitted = match mode {
                AccessMode::Exists => true,
                AccessMode::Read => (bits & 0o400) != 0,
                AccessMode::Write => (bits & 0o200) != 0,
                AccessMode::Execute => (bits & 0o100) != 0,
            };
            if !permitted {
                return Err(err_code(
                    FsErrorCode::PermissionDenied,
                    &url,
                    format!("permission denied: {url}"),
                ));
            }
            Ok(())
        })
    }

    fn set_permissions(&self, url: Url, mode: u32) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = self.locate(&url)?;
            let notifications = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let next_rev = state.revision + 1;
                let is_dir = match state.find_entry_mut(&location, now)? {
                    EntryMut::File(f) => {
                        f.mode = mode & 0o7777;
                        f.version = next_rev.to_string();
                        false
                    }
                    EntryMut::Directory(d) => {
                        d.mode = mode & 0o7777;
                        true
                    }
                };
                state.revision = next_rev;
                state.collect_notifications(&location.root, &location.names, is_dir)
            };
            emit_notifications(notifications);
            Ok(())
        })
    }

    fn set_times(
        &self,
        url: Url,
        atime_ms: Option<i64>,
        mtime_ms: Option<i64>,
    ) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = self.locate(&url)?;
            let notifications = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let next_rev = state.revision + 1;
                let is_dir = match state.find_entry_mut(&location, now)? {
                    EntryMut::File(f) => {
                        if let Some(a) = atime_ms {
                            f.atime_ms = Some(a);
                        }
                        if let Some(m) = mtime_ms {
                            f.mtime_ms = m;
                        }
                        f.version = next_rev.to_string();
                        false
                    }
                    EntryMut::Directory(d) => {
                        if let Some(a) = atime_ms {
                            d.atime_ms = Some(a);
                        }
                        if let Some(m) = mtime_ms {
                            d.mtime_ms = m;
                        }
                        true
                    }
                };
                state.revision = next_rev;
                state.collect_notifications(&location.root, &location.names, is_dir)
            };
            emit_notifications(notifications);
            Ok(())
        })
    }

    fn set_len(&self, url: Url, size: u64) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = self.locate(&url)?;
            if location.directory || location.names.is_empty() {
                return Err(err_is_dir(&url));
            }
            if size > self.quotas.max_file_bytes as u64 {
                return Err(err_quota(
                    &url,
                    format!(
                        "file length {size} exceeds max_file_bytes limit of {}",
                        self.quotas.max_file_bytes
                    ),
                ));
            }
            let new_len = usize::try_from(size).map_err(|_| {
                err_quota(&url, format!("file length {size} exceeds platform usize"))
            })?;
            let (notifications, detached_buf) = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let current_total = state.total_bytes;
                let next_rev = state.revision + 1;
                let (bytes_delta, detached_buf) = match state.find_entry_mut(&location, now)? {
                    EntryMut::File(file) => {
                        let old_len = file.content.len();
                        let _ = self.check_quota(current_total, old_len, new_len, &url)?;
                        let delta = new_len as isize - old_len as isize;
                        adjust_budget(&self.budget_used, delta, self.quotas.max_total_bytes, &url)?;
                        let detached = match resize_content(&mut file.content, new_len, &url) {
                            Ok(old_buf) => old_buf,
                            Err(err) => {
                                let _ = adjust_budget(&self.budget_used, -delta, usize::MAX, &url);
                                return Err(err);
                            }
                        };
                        file.mtime_ms = now;
                        file.version = next_rev.to_string();
                        (delta, detached)
                    }
                    EntryMut::Directory(_) => return Err(err_is_dir(&url)),
                };
                state.adjust_ancestors(
                    &location.root,
                    &location.names[..location.names.len() - 1],
                    bytes_delta,
                    0,
                );
                state.revision = next_rev;
                (
                    state.collect_notifications(&location.root, &location.names, false),
                    detached_buf,
                )
            };
            drop(detached_buf);
            emit_notifications(notifications);
            Ok(())
        })
    }

    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let (from, to) = (self.locate(&src)?, self.locate(&dest)?);
            let (notifications, detached) = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let source_type = state.find_entry(&from, now)?.entry_type();
                if from.names.is_empty() {
                    return Err(err_code(
                        FsErrorCode::PermissionDenied,
                        &src,
                        format!("cannot rename the root {src}"),
                    ));
                }
                if to.names.is_empty() {
                    return Err(err_code(
                        FsErrorCode::PermissionDenied,
                        &dest,
                        format!("cannot replace the root {dest}"),
                    ));
                }
                let target_info = state.lookup_entry(&to, now)?.map(|e| {
                    (
                        e.entry_type(),
                        matches!(e, EntryRef::Directory(d) if !d.children.is_empty()),
                    )
                });
                if to.directory && source_type != EntryType::Directory {
                    return Err(err_not_dir(&dest));
                }
                if from.root == to.root && from.names == to.names {
                    return Ok(());
                }
                if from.root == to.root && starts_with(&to.names, &from.names) {
                    return Err(FsError::invalid_path(
                        Some(dest.clone()),
                        format!("cannot move {src} into itself"),
                    ));
                }
                if let Some((target_type, non_empty_dir)) = target_info {
                    match (source_type, target_type) {
                        (EntryType::File, EntryType::Directory) => return Err(err_is_dir(&dest)),
                        (EntryType::Directory, EntryType::File) => return Err(err_not_dir(&dest)),
                        (_, EntryType::Directory) if non_empty_dir => {
                            return Err(err_code(
                                FsErrorCode::DirectoryNotEmpty,
                                &dest,
                                format!("directory not empty: {dest}"),
                            ));
                        }
                        _ => {}
                    }
                }
                let moved = {
                    let (src_parent, src_name) = state
                        .lookup_parent_mut(&from, false, now)?
                        .expect("non-root source");
                    let entry = src_parent
                        .children
                        .remove(&src_name)
                        .expect("verified source entry");
                    src_parent.mtime_ms = now;
                    entry
                };
                let (moved_bytes, moved_entries) = (moved.subtree_bytes(), moved.subtree_entries());
                state.adjust_ancestors(
                    &from.root,
                    &from.names[..from.names.len() - 1],
                    -(moved_bytes as isize),
                    -(moved_entries as isize),
                );
                let mut notes = Vec::new();
                state.collect_tree_notifications(&to.root, &to.names, &moved, &mut notes);
                let replaced = {
                    let (dst_parent, dst_name) = state
                        .lookup_parent_mut(&to, false, now)?
                        .expect("non-root target");
                    dst_parent.mtime_ms = now;
                    dst_parent.children.insert(dst_name, moved)
                };
                let replaced_bytes = replaced.as_ref().map_or(0, Entry::subtree_bytes);
                let replaced_entries = replaced.as_ref().map_or(0, Entry::subtree_entries);
                state.adjust_ancestors(
                    &to.root,
                    &to.names[..to.names.len() - 1],
                    moved_bytes as isize - replaced_bytes as isize,
                    moved_entries as isize - replaced_entries as isize,
                );
                if replaced_bytes > 0 {
                    self.budget_used.fetch_sub(replaced_bytes, Ordering::AcqRel);
                }
                (notes, replaced)
            };
            drop(detached);
            emit_notifications(notifications);
            Ok(())
        })
    }

    fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = self.locate(&url)?;
            let now = (self.clock)();
            let detached = {
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let entry = state.find_entry(&location, now)?;
                if location.names.is_empty() {
                    return Err(err_code(
                        FsErrorCode::PermissionDenied,
                        &url,
                        format!("cannot remove the root {url}"),
                    ));
                }
                if let EntryRef::Directory(d) = entry
                    && !d.children.is_empty()
                    && !recursive
                {
                    return Err(err_code(
                        FsErrorCode::DirectoryNotEmpty,
                        &url,
                        format!("directory not empty: {url}"),
                    ));
                }
                let removed = {
                    let (parent, name) = state
                        .lookup_parent_mut(&location, false, now)?
                        .expect("non-root entry");
                    unlink(parent, &name, now)
                };
                if let Some(ref removed_entry) = removed {
                    let (bytes, entries) = (
                        removed_entry.subtree_bytes(),
                        removed_entry.subtree_entries(),
                    );
                    state.adjust_ancestors(
                        &location.root,
                        &location.names[..location.names.len() - 1],
                        -(bytes as isize),
                        -(entries as isize),
                    );
                    if bytes > 0 {
                        self.budget_used.fetch_sub(bytes, Ordering::AcqRel);
                    }
                }
                removed
            };
            drop(detached);
            Ok(())
        })
    }

    fn stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        Box::pin(async move {
            let location = self.locate(&url)?;
            let now = (self.clock)();
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            Ok(match state.find_entry(&location, now)? {
                EntryRef::File(f) => Stats {
                    entry_type: EntryType::File,
                    size: f.content.len() as u64,
                    mtime_ms: f.mtime_ms,
                    mode: Some(f.mode),
                    ino: None,
                    dev: None,
                    version: self
                        .capabilities
                        .conditional
                        .stat
                        .then(|| f.version.clone()),
                },
                EntryRef::Directory(d) => Stats {
                    entry_type: EntryType::Directory,
                    size: 0,
                    mtime_ms: d.mtime_ms,
                    mode: Some(d.mode),
                    ino: None,
                    dev: None,
                    version: None,
                },
                EntryRef::EmptyDir(mtime_ms) => Stats {
                    entry_type: EntryType::Directory,
                    size: 0,
                    mtime_ms,
                    mode: Some(DEFAULT_DIR_MODE),
                    ino: None,
                    dev: None,
                    version: None,
                },
            })
        })
    }

    fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<DirEntryStream>> {
        Box::pin(async move {
            let location = self.locate(&url)?;
            let now = (self.clock)();
            let items: Vec<FsResult<DirEntry>> = {
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                match state.find_entry(&location, now)? {
                    EntryRef::Directory(dir) => dir
                        .children
                        .iter()
                        .map(|(name, child)| {
                            Ok(DirEntry {
                                name: name.clone(),
                                entry_type: child.entry_type(),
                            })
                        })
                        .collect(),
                    EntryRef::EmptyDir(_) => Vec::new(),
                    EntryRef::File(_) => return Err(err_not_dir(&url)),
                }
            };
            Ok(Box::pin(stream::iter(items)) as DirEntryStream)
        })
    }

    fn mkdir(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = self.locate(&url)?;
            let now = (self.clock)();
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            if !recursive {
                if location.names.is_empty() || state.lookup_entry(&location, now)?.is_some() {
                    return Err(err_exists(&url));
                }
                check_entry_quota(state.total_entries, 0, 1, self.quotas.max_entries, &url)?;
                let (parent, name) = state
                    .lookup_parent_mut(&location, false, now)?
                    .expect("verified non-root entry");
                let _ = place(parent, name, Entry::Directory(DirNode::new(now)), now);
                state.adjust_ancestors(
                    &location.root,
                    &location.names[..location.names.len() - 1],
                    0,
                    1,
                );
                return Ok(());
            }
            if location.names.is_empty() {
                state.ensure_root(&location.root, now);
                return Ok(());
            }
            let missing = state.count_missing_dirs(&location.root, &location.names, &url, true)?;
            if missing > 0 {
                check_entry_quota(
                    state.total_entries,
                    0,
                    missing,
                    self.quotas.max_entries,
                    &url,
                )?;
                state.ensure_dirs(&location.root, &location.names, &url, now)?;
            }
            Ok(())
        })
    }

    fn copy(
        &self,
        src: Url,
        dest: Url,
        exclusive: bool,
        _atomic: bool,
    ) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let (from, to) = (self.locate(&src)?, self.locate(&dest)?);
            if from.directory {
                return Err(err_is_dir(&src));
            }
            if to.directory {
                return Err(err_is_dir(&dest));
            }
            let (notifications, detached) = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let (src_content, src_mode) = match state.find_entry(&from, now)? {
                    EntryRef::File(f) => (Arc::clone(&f.content), f.mode),
                    EntryRef::Directory(_) | EntryRef::EmptyDir(_) => return Err(err_is_dir(&src)),
                };
                state.check_write_target(&to, exclusive, None, now)?;
                let (old_len, old_entries) = match state.lookup_entry(&to, now)? {
                    Some(EntryRef::File(e)) => (e.content.len(), 1usize),
                    _ => (0, 0),
                };
                check_entry_quota(
                    state.total_entries,
                    old_entries,
                    1,
                    self.quotas.max_entries,
                    &dest,
                )?;
                let src_len = src_content.len();
                let _ = self.check_quota(state.total_bytes, old_len, src_len, &dest)?;
                let bytes_delta = src_len as isize - old_len as isize;
                adjust_budget(
                    &self.budget_used,
                    bytes_delta,
                    self.quotas.max_total_bytes,
                    &dest,
                )?;
                let new_file = state.create_file(src_content, now, Some(src_mode));
                let replaced = {
                    let (parent, name) = state
                        .lookup_parent_mut(&to, false, now)?
                        .expect("verified non-root target");
                    place(parent, name, Entry::File(new_file), now)
                };
                state.adjust_ancestors(
                    &to.root,
                    &to.names[..to.names.len() - 1],
                    bytes_delta,
                    1isize - old_entries as isize,
                );
                (
                    state.collect_notifications(&to.root, &to.names, false),
                    replaced,
                )
            };
            drop(detached);
            emit_notifications(notifications);
            Ok(())
        })
    }

    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
        let location = self.locate(watcher.url())?;
        let keep = watcher
            .options()
            .filter
            .as_ref()
            .map(CompiledWatchFilter::compile)
            .transpose()?;
        let sub_id = {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            let id = state.next_sub_id;
            state.next_sub_id += 1;
            state.add_subscription(Subscription {
                id,
                watcher: Arc::downgrade(&watcher),
                location,
                keep,
            });
            id
        };
        watcher.emit_ready();
        let state = Arc::downgrade(&self.state);
        Ok(Box::new(move || {
            if let Some(state) = state.upgrade() {
                state
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove_subscription(sub_id);
            }
        }))
    }
}
