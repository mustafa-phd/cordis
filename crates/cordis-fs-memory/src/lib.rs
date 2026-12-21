#![forbid(unsafe_code)]

//! Pure-Rust in-memory virtual filesystem provider for Cordis.
//!
//! Mirrors `packages/fs/memory/src/index.ts` with zero external runtime dependencies
//! beyond `cordis-fs`, monotonic revision versioning, atomic-on-commit writes, and
//! synchronous watcher notifications. Compiles cleanly on both native and `wasm32`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use cordis_fs::{
    bytes_stream, collect_stream, create_filter, now_millis, percent_decode_segment, resolve_path,
    AccessMode, BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntry,
    DirEntryStream, EntryType, FilterPredicate, FsError, FsErrorCode, FsProvider, FsResult,
    RangeCapability, ReadOptions, ReadResult, Stats, SupportedOps, TransferOptions, WatchDisposer,
    WatchFilter, Watcher, WriteResult,
};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use url::Url;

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

struct FileNode {
    content: Arc<Vec<u8>>,
    mtime_ms: i64,
    version: String,
}

struct DirNode {
    children: BTreeMap<String, Entry>,
    mtime_ms: i64,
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

impl Entry {
    fn as_ref(&self) -> EntryRef<'_> {
        match self {
            Self::File(file) => EntryRef::File(file),
            Self::Directory(dir) => EntryRef::Directory(dir),
        }
    }

    fn entry_type(&self) -> EntryType {
        self.as_ref().entry_type()
    }
}

impl EntryRef<'_> {
    fn entry_type(self) -> EntryType {
        match self {
            Self::File(_) => EntryType::File,
            Self::Directory(_) | Self::EmptyDir(_) => EntryType::Directory,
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

enum CompiledFilter {
    Patterns(FilterPredicate),
    Predicate(FilterPredicate),
}

struct Subscription {
    id: u64,
    watcher: Arc<Watcher>,
    location: Location,
    keep: Option<CompiledFilter>,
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

struct MemoryState {
    roots: BTreeMap<String, DirNode>,
    revision: u64,
    next_sub_id: u64,
    subscription_count: usize,
    watch_roots: HashMap<String, WatchTrieNode>,
    subscription_paths: HashMap<u64, (String, Vec<String>)>,
}

fn locate(url: &Url) -> FsResult<Location> {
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
        names.push(percent_decode_segment(seg, url)?);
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

fn match_entry(location: &Location, entry: Option<EntryRef<'_>>, if_match: &str) -> FsResult<()> {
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
        if let Some(stem) = mount.strip_suffix(':') {
            if !stem.is_empty()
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

impl MemoryState {
    fn create_file(&mut self, content: Arc<Vec<u8>>, mtime_ms: i64) -> FileNode {
        self.revision += 1;
        FileNode {
            content,
            mtime_ms,
            version: self.revision.to_string(),
        }
    }

    fn ensure_root(&mut self, root: &str, now: i64) -> &mut DirNode {
        self.roots
            .entry(root.to_owned())
            .or_insert_with(|| DirNode {
                children: BTreeMap::new(),
                mtime_ms: now,
            })
    }

    fn lookup_parent_mut<'a>(
        &'a mut self,
        location: &Location,
        create: bool,
        now: i64,
    ) -> FsResult<Option<(&'a mut DirNode, String)>> {
        let root = self.ensure_root(&location.root, now);
        if location.names.is_empty() {
            return Ok(None);
        }
        let mut dir = root;
        for name in &location.names[..location.names.len() - 1] {
            if !dir.children.contains_key(name) {
                if create {
                    dir.children.insert(
                        name.clone(),
                        Entry::Directory(DirNode {
                            children: BTreeMap::new(),
                            mtime_ms: now,
                        }),
                    );
                    dir.mtime_ms = now;
                } else {
                    return Err(FsError::new(
                        FsErrorCode::NotFound,
                        Some(location.url.clone()),
                        format!("no such file or directory: {}", location.url),
                    ));
                }
            }
            match dir.children.get_mut(name) {
                Some(Entry::Directory(sub)) => dir = sub,
                Some(Entry::File(_)) => {
                    return Err(FsError::new(
                        FsErrorCode::NotADirectory,
                        Some(location.url.clone()),
                        format!("not a directory: {}", location.url),
                    ));
                }
                None => unreachable!(),
            }
        }
        let leaf = location.names[location.names.len() - 1].clone();
        Ok(Some((dir, leaf)))
    }

    fn lookup_entry<'a>(&'a self, location: &Location, now: i64) -> FsResult<Option<EntryRef<'a>>> {
        let Some(root) = self.roots.get(&location.root) else {
            if location.names.is_empty() {
                return Ok(Some(EntryRef::EmptyDir(now)));
            }
            if location.names.len() == 1 {
                return Ok(None);
            }
            return Err(FsError::new(
                FsErrorCode::NotFound,
                Some(location.url.clone()),
                format!("no such file or directory: {}", location.url),
            ));
        };
        if location.names.is_empty() {
            return Ok(Some(EntryRef::Directory(root)));
        }
        let mut dir = root;
        for name in &location.names[..location.names.len() - 1] {
            match dir.children.get(name) {
                Some(Entry::Directory(sub)) => dir = sub,
                Some(Entry::File(_)) => {
                    return Err(FsError::new(
                        FsErrorCode::NotADirectory,
                        Some(location.url.clone()),
                        format!("not a directory: {}", location.url),
                    ));
                }
                None => {
                    return Err(FsError::new(
                        FsErrorCode::NotFound,
                        Some(location.url.clone()),
                        format!("no such file or directory: {}", location.url),
                    ));
                }
            }
        }
        let leaf = &location.names[location.names.len() - 1];
        Ok(dir.children.get(leaf).map(Entry::as_ref))
    }

    fn find_entry(&self, location: &Location, now: i64) -> FsResult<EntryRef<'_>> {
        let entry = self.lookup_entry(location, now)?.ok_or_else(|| {
            FsError::new(
                FsErrorCode::NotFound,
                Some(location.url.clone()),
                format!("no such file or directory: {}", location.url),
            )
        })?;
        if location.directory && entry.entry_type() != EntryType::Directory {
            return Err(FsError::new(
                FsErrorCode::NotADirectory,
                Some(location.url.clone()),
                format!("not a directory: {}", location.url),
            ));
        }
        Ok(entry)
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
            return Err(FsError::new(
                FsErrorCode::IsADirectory,
                Some(location.url.clone()),
                format!("is a directory: {}", location.url),
            ));
        }
        let entry = self.lookup_entry(location, now)?;
        if matches!(entry, Some(EntryRef::Directory(_) | EntryRef::EmptyDir(_))) {
            return Err(FsError::new(
                FsErrorCode::IsADirectory,
                Some(location.url.clone()),
                format!("is a directory: {}", location.url),
            ));
        }
        if exclusive && entry.is_some() {
            return Err(FsError::new(
                FsErrorCode::AlreadyExists,
                Some(location.url.clone()),
                format!("file already exists: {}", location.url),
            ));
        }
        Ok(())
    }

    fn add_subscription(&mut self, sub: Subscription) {
        let id = sub.id;
        let root = sub.location.root.clone();
        let names = sub.location.names.clone();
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
        &self,
        root: &str,
        names: &[String],
        is_directory: bool,
    ) -> Vec<(Arc<Watcher>, Url)> {
        if self.subscription_count == 0 {
            return Vec::new();
        }
        let Some(mut node) = self.watch_roots.get(root) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut cached_url: Option<Url> = None;
        collect_node_matches(
            &node.subscriptions,
            root,
            names,
            is_directory,
            &mut cached_url,
            &mut out,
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
            );
        }
        out
    }

    fn collect_tree_notifications(
        &self,
        root: &str,
        names: &[String],
        entry: &Entry,
        out: &mut Vec<(Arc<Watcher>, Url)>,
    ) {
        if self.subscription_count == 0 {
            return;
        }
        let Some(root_node) = self.watch_roots.get(root) else {
            return;
        };
        let mut ancestors: Vec<&Subscription> = Vec::new();
        let mut node = Some(root_node);
        for seg in names {
            let Some(curr) = node else {
                break;
            };
            ancestors.extend(curr.subscriptions.iter());
            node = curr.children.get(seg);
        }
        if let Some(curr) = node {
            ancestors.extend(curr.subscriptions.iter());
        }
        if ancestors.is_empty() && node.is_none_or(|n| n.children.is_empty()) {
            return;
        }
        let base_url = Url::parse(&format!("{root}/")).expect("valid root URL");
        let mut path_buf = names.to_vec();
        collect_tree_walk(&base_url, &mut path_buf, entry, &mut ancestors, node, out);
    }
}

fn subscription_matches(sub: &Subscription, names: &[String], is_directory: bool) -> bool {
    let Some(ref filter) = sub.keep else {
        return true;
    };
    let base = sub.location.names.len();
    if base >= names.len() {
        return true;
    }
    let rel = names[base..].join("/");
    match filter {
        CompiledFilter::Patterns(pred) => pred(&rel, is_directory),
        CompiledFilter::Predicate(pred) => {
            for (pos, _) in rel.match_indices('/') {
                if !pred(&rel[..pos], true) {
                    return false;
                }
            }
            pred(&rel, is_directory)
        }
    }
}

fn collect_node_matches(
    subs: &[Subscription],
    root: &str,
    names: &[String],
    is_directory: bool,
    cached_url: &mut Option<Url>,
    out: &mut Vec<(Arc<Watcher>, Url)>,
) {
    for sub in subs {
        if !subscription_matches(sub, names, is_directory) {
            continue;
        }
        let url = cached_url.get_or_insert_with(|| {
            let base = Url::parse(&format!("{root}/")).expect("valid root URL");
            resolve_path(names.to_vec(), Some(&base)).expect("valid entry URL")
        });
        out.push((Arc::clone(&sub.watcher), url.clone()));
    }
}

fn collect_tree_walk<'a>(
    base_url: &Url,
    path_buf: &mut Vec<String>,
    entry: &Entry,
    ancestors: &mut Vec<&'a Subscription>,
    node: Option<&'a WatchTrieNode>,
    out: &mut Vec<(Arc<Watcher>, Url)>,
) {
    match entry {
        Entry::File(_) => {
            let mut cached_url: Option<Url> = None;
            for sub in ancestors.iter() {
                if !subscription_matches(sub, path_buf, false) {
                    continue;
                }
                let url = cached_url.get_or_insert_with(|| {
                    resolve_path(path_buf.clone(), Some(base_url)).expect("valid entry URL")
                });
                out.push((Arc::clone(&sub.watcher), url.clone()));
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
                    ancestors.extend(cn.subscriptions.iter());
                }
                collect_tree_walk(base_url, path_buf, child, ancestors, child_node, out);
                ancestors.truncate(prev_len);
                path_buf.pop();
            }
        }
    }
}

fn place(parent: &mut DirNode, name: String, entry: Entry, now: i64) {
    let prev_is_file = matches!(parent.children.get(&name), Some(Entry::File(_)));
    let next_is_file = matches!(entry, Entry::File(_));
    parent.children.insert(name, entry);
    if !(prev_is_file && next_is_file) {
        parent.mtime_ms = now;
    }
}

fn unlink(parent: &mut DirNode, name: &str, now: i64) {
    parent.children.remove(name);
    parent.mtime_ms = now;
}

/// Pure-Rust in-memory virtual filesystem provider.
pub struct MemoryFs {
    capabilities: Capabilities,
    clock: ClockFn,
    state: Arc<RwLock<MemoryState>>,
}

impl Default for MemoryFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryFs {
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
    };

    /// Create an empty [`MemoryFs`] with full capabilities and the system clock.
    pub fn new() -> Self {
        Self::with_capabilities(Self::FULL_CAPABILITIES)
    }

    /// Create an empty [`MemoryFs`] with custom [`Capabilities`] (useful for conformance profiles).
    pub fn with_capabilities(capabilities: Capabilities) -> Self {
        Self {
            capabilities,
            clock: Arc::new(now_millis),
            state: Arc::new(RwLock::new(MemoryState {
                roots: BTreeMap::new(),
                revision: 0,
                next_sub_id: 1,
                subscription_count: 0,
                watch_roots: HashMap::new(),
                subscription_paths: HashMap::new(),
            })),
        }
    }

    /// Override the clock used for file and directory modification timestamps.
    pub fn with_clock(mut self, clock: ClockFn) -> Self {
        self.clock = clock;
        self
    }

    /// Populate initial entries under `mount_prefix` (e.g. `"memory:"`, `"memory://app/"`, or `""`).
    pub fn populate(
        &self,
        mount_prefix: &str,
        tree: &BTreeMap<String, MemoryTree>,
    ) -> FsResult<()> {
        let scope = Scope::parse(mount_prefix)?;
        let now = (self.clock)();
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        populate_tree(&mut state, tree, &scope, scope.base.as_ref(), now)
    }
}

fn populate_tree(
    state: &mut MemoryState,
    tree: &BTreeMap<String, MemoryTree>,
    scope: &Scope,
    base: Option<&Url>,
    now: i64,
) -> FsResult<()> {
    for (key, value) in tree {
        let url = resolve_path(key.as_str(), base)?;
        cordis_fs::assert_location(&url)?;
        if !scope.contains(&url) {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(url.clone()),
                format!("expected a location of the mount, got {key:?} at {url}"),
            ));
        }
        match value {
            MemoryTree::File(bytes) => {
                let location = locate(&url)?;
                if location.directory || location.names.is_empty() {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(url.clone()),
                        format!("expected a file at {url}"),
                    ));
                }
                let file = state.create_file(Arc::new(bytes.clone()), now);
                let (parent, name) =
                    state
                        .lookup_parent_mut(&location, true, now)?
                        .ok_or_else(|| {
                            FsError::new(
                                FsErrorCode::IsADirectory,
                                Some(url.clone()),
                                format!("expected a file at {url}"),
                            )
                        })?;
                if matches!(parent.children.get(&name), Some(Entry::Directory(_))) {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(url.clone()),
                        format!("expected a file at {url}"),
                    ));
                }
                parent.children.insert(name, Entry::File(file));
            }
            MemoryTree::Dir(children) => {
                let mut dir_url = url.clone();
                if !dir_url.path().ends_with('/') {
                    let mut path = dir_url.path().to_owned();
                    path.push('/');
                    dir_url.set_path(&path);
                }
                let location = locate(&dir_url)?;
                if let Some((parent, name)) = state.lookup_parent_mut(&location, true, now)? {
                    if matches!(parent.children.get(&name), Some(Entry::File(_))) {
                        return Err(FsError::new(
                            FsErrorCode::NotADirectory,
                            Some(dir_url.clone()),
                            format!("expected a directory at {dir_url}"),
                        ));
                    }
                    parent.children.entry(name).or_insert_with(|| {
                        Entry::Directory(DirNode {
                            children: BTreeMap::new(),
                            mtime_ms: now,
                        })
                    });
                }
                populate_tree(state, children, scope, Some(&dir_url), now)?;
            }
        }
    }
    Ok(())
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
            let location = locate(&url)?;
            if location.directory {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(url.clone()),
                    format!("is a directory: {url}"),
                ));
            }
            let now = (self.clock)();
            let (content, version) = {
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                let entry = state.find_entry(&location, now)?;
                if let Some(ref if_match) = options.if_match {
                    match_entry(&location, Some(entry), if_match)?;
                }
                let EntryRef::File(file) = entry else {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(url.clone()),
                        format!("is a directory: {url}"),
                    ));
                };
                let version = if self.capabilities.conditional.read {
                    Some(file.version.clone())
                } else {
                    None
                };
                (Arc::clone(&file.content), version)
            };
            let bytes = slice_bytes(&content, options.start, options.end);
            Ok(ReadResult {
                stream: bytes_stream(bytes),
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
            let location = locate(&url)?;
            if location.directory {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(url.clone()),
                    format!("is a directory: {url}"),
                ));
            }
            // Validate target before consuming stream.
            {
                let now = (self.clock)();
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                state.check_write_target(
                    &location,
                    options.exclusive,
                    options.if_match.as_deref(),
                    now,
                )?;
            }
            // Consume body without holding the lock.
            let content = collect_stream(body).await?;
            // Re-validate and commit atomically.
            let (version, notifications) = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                state.check_write_target(
                    &location,
                    options.exclusive,
                    options.if_match.as_deref(),
                    now,
                )?;
                let file = state.create_file(Arc::new(content), now);
                let version = file.version.clone();
                let (parent, name) =
                    state
                        .lookup_parent_mut(&location, false, now)?
                        .ok_or_else(|| {
                            FsError::new(
                                FsErrorCode::IsADirectory,
                                Some(url.clone()),
                                format!("is a directory: {url}"),
                            )
                        })?;
                place(parent, name, Entry::File(file), now);
                let notes = state.collect_notifications(&location.root, &location.names, false);
                (version, notes)
            };
            for (watcher, changed_url) in notifications {
                watcher.emit_change(changed_url);
            }
            Ok(WriteResult {
                version: Some(version),
            })
        })
    }

    fn access(&self, url: Url, _mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = locate(&url)?;
            let now = (self.clock)();
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            state.find_entry(&location, now)?;
            Ok(())
        })
    }

    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let from = locate(&src)?;
            let to = locate(&dest)?;
            let notifications = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let source_type = state.find_entry(&from, now)?.entry_type();
                if from.names.is_empty() {
                    return Err(FsError::new(
                        FsErrorCode::PermissionDenied,
                        Some(src.clone()),
                        format!("cannot rename the root {src}"),
                    ));
                }
                if to.names.is_empty() {
                    return Err(FsError::new(
                        FsErrorCode::PermissionDenied,
                        Some(dest.clone()),
                        format!("cannot replace the root {dest}"),
                    ));
                }
                let target_info = state.lookup_entry(&to, now)?.map(|entry| {
                    let non_empty_dir =
                        matches!(entry, EntryRef::Directory(d) if !d.children.is_empty());
                    (entry.entry_type(), non_empty_dir)
                });
                if to.directory && source_type != EntryType::Directory {
                    return Err(FsError::new(
                        FsErrorCode::NotADirectory,
                        Some(dest.clone()),
                        format!("not a directory: {dest}"),
                    ));
                }
                if from.root == to.root && from.names == to.names {
                    return Ok(());
                }
                if from.root == to.root && starts_with(&to.names, &from.names) {
                    return Err(FsError::new(
                        FsErrorCode::InvalidPath,
                        Some(dest.clone()),
                        format!("cannot move {src} into itself"),
                    ));
                }
                if let Some((target_type, non_empty_dir)) = target_info {
                    match (source_type, target_type) {
                        (EntryType::File, EntryType::Directory) => {
                            return Err(FsError::new(
                                FsErrorCode::IsADirectory,
                                Some(dest.clone()),
                                format!("is a directory: {dest}"),
                            ));
                        }
                        (EntryType::Directory, EntryType::File) => {
                            return Err(FsError::new(
                                FsErrorCode::NotADirectory,
                                Some(dest.clone()),
                                format!("not a directory: {dest}"),
                            ));
                        }
                        (_, EntryType::Directory) if non_empty_dir => {
                            return Err(FsError::new(
                                FsErrorCode::DirectoryNotEmpty,
                                Some(dest.clone()),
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
                let mut notes = Vec::new();
                state.collect_tree_notifications(&to.root, &to.names, &moved, &mut notes);
                {
                    let (dst_parent, dst_name) = state
                        .lookup_parent_mut(&to, false, now)?
                        .expect("non-root target");
                    dst_parent.children.insert(dst_name, moved);
                    dst_parent.mtime_ms = now;
                }
                notes
            };
            for (watcher, changed_url) in notifications {
                watcher.emit_change(changed_url);
            }
            Ok(())
        })
    }

    fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = locate(&url)?;
            let now = (self.clock)();
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            let entry = state.find_entry(&location, now)?;
            if location.names.is_empty() {
                return Err(FsError::new(
                    FsErrorCode::PermissionDenied,
                    Some(url.clone()),
                    format!("cannot remove the root {url}"),
                ));
            }
            if let EntryRef::Directory(d) = entry {
                if !d.children.is_empty() && !recursive {
                    return Err(FsError::new(
                        FsErrorCode::DirectoryNotEmpty,
                        Some(url.clone()),
                        format!("directory not empty: {url}"),
                    ));
                }
            }
            let (parent, name) = state
                .lookup_parent_mut(&location, false, now)?
                .expect("non-root entry");
            unlink(parent, &name, now);
            Ok(())
        })
    }

    fn stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        Box::pin(async move {
            let location = locate(&url)?;
            let now = (self.clock)();
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            match state.find_entry(&location, now)? {
                EntryRef::File(f) => Ok(Stats {
                    entry_type: EntryType::File,
                    size: f.content.len() as u64,
                    mtime_ms: f.mtime_ms,
                    mode: None,
                    ino: None,
                    dev: None,
                    version: if self.capabilities.conditional.stat {
                        Some(f.version.clone())
                    } else {
                        None
                    },
                }),
                EntryRef::Directory(d) => Ok(Stats {
                    entry_type: EntryType::Directory,
                    size: 0,
                    mtime_ms: d.mtime_ms,
                    mode: None,
                    ino: None,
                    dev: None,
                    version: None,
                }),
                EntryRef::EmptyDir(mtime_ms) => Ok(Stats {
                    entry_type: EntryType::Directory,
                    size: 0,
                    mtime_ms,
                    mode: None,
                    ino: None,
                    dev: None,
                    version: None,
                }),
            }
        })
    }

    fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<DirEntryStream>> {
        Box::pin(async move {
            let location = locate(&url)?;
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
                    EntryRef::File(_) => {
                        return Err(FsError::new(
                            FsErrorCode::NotADirectory,
                            Some(url.clone()),
                            format!("not a directory: {url}"),
                        ));
                    }
                }
            };
            Ok(Box::pin(stream::iter(items)) as DirEntryStream)
        })
    }

    fn mkdir(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = locate(&url)?;
            let now = (self.clock)();
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            if !recursive {
                let Some((parent, name)) = state.lookup_parent_mut(&location, false, now)? else {
                    return Err(FsError::new(
                        FsErrorCode::AlreadyExists,
                        Some(url.clone()),
                        format!("file already exists: {url}"),
                    ));
                };
                if parent.children.contains_key(&name) {
                    return Err(FsError::new(
                        FsErrorCode::AlreadyExists,
                        Some(url.clone()),
                        format!("file already exists: {url}"),
                    ));
                }
                place(
                    parent,
                    name,
                    Entry::Directory(DirNode {
                        children: BTreeMap::new(),
                        mtime_ms: now,
                    }),
                    now,
                );
                return Ok(());
            }
            let Some((parent, name)) = state.lookup_parent_mut(&location, true, now)? else {
                return Ok(());
            };
            match parent.children.get(&name) {
                Some(Entry::File(_)) => Err(FsError::new(
                    FsErrorCode::AlreadyExists,
                    Some(url.clone()),
                    format!("file already exists: {url}"),
                )),
                Some(Entry::Directory(_)) => Ok(()),
                None => {
                    place(
                        parent,
                        name,
                        Entry::Directory(DirNode {
                            children: BTreeMap::new(),
                            mtime_ms: now,
                        }),
                        now,
                    );
                    Ok(())
                }
            }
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
            let from = locate(&src)?;
            let to = locate(&dest)?;
            if from.directory {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(src.clone()),
                    format!("is a directory: {src}"),
                ));
            }
            if to.directory {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(dest.clone()),
                    format!("is a directory: {dest}"),
                ));
            }
            let notifications = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let src_content = match state.find_entry(&from, now)? {
                    EntryRef::File(src_file) => Arc::clone(&src_file.content),
                    EntryRef::Directory(_) | EntryRef::EmptyDir(_) => {
                        return Err(FsError::new(
                            FsErrorCode::IsADirectory,
                            Some(src.clone()),
                            format!("is a directory: {src}"),
                        ));
                    }
                };
                state.check_write_target(&to, exclusive, None, now)?;
                let new_file = state.create_file(src_content, now);
                let (parent, name) = state
                    .lookup_parent_mut(&to, false, now)?
                    .expect("verified non-root target");
                place(parent, name, Entry::File(new_file), now);
                state.collect_notifications(&to.root, &to.names, false)
            };
            for (watcher, changed_url) in notifications {
                watcher.emit_change(changed_url);
            }
            Ok(())
        })
    }

    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
        let location = locate(watcher.url())?;
        let keep = match watcher.options().filter.as_ref() {
            Some(filter) => {
                let pred = create_filter(filter)?;
                Some(match filter {
                    WatchFilter::Patterns(_) => CompiledFilter::Patterns(pred),
                    WatchFilter::Predicate(_) => CompiledFilter::Predicate(pred),
                })
            }
            None => None,
        };
        let sub_id = {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            let id = state.next_sub_id;
            state.next_sub_id += 1;
            state.add_subscription(Subscription {
                id,
                watcher: Arc::clone(&watcher),
                location,
                keep,
            });
            id
        };
        watcher.emit_ready();
        let state = Arc::clone(&self.state);
        Ok(Box::new(move || {
            let mut guard = state.write().unwrap_or_else(|e| e.into_inner());
            guard.remove_subscription(sub_id);
        }))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Mutex;

    use cordis_fs::{Fs, WatchOptions, WriteOptions};
    use futures_util::TryStreamExt;

    use super::*;

    #[tokio::test]
    async fn missing_root_read_stat_readdir_access_and_nested_not_found() {
        let clock = Arc::new(AtomicI64::new(1000));
        let clock_ref = Arc::clone(&clock);
        let mem = Arc::new(
            MemoryFs::new().with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst))),
        );

        let root_url = Url::parse("memory://fresh/").unwrap();
        let root_no_slash = Url::parse("memory://fresh").unwrap();

        let s1 = mem.stat(root_url.clone(), false).await.unwrap();
        assert_eq!(s1.entry_type, EntryType::Directory);
        assert_eq!(s1.size, 0);
        assert_eq!(s1.mtime_ms, 1000);

        // Missing root is not materialized by read-only operations.
        clock.store(2000, Ordering::SeqCst);
        let s2 = mem.stat(root_no_slash.clone(), false).await.unwrap();
        assert_eq!(s2.entry_type, EntryType::Directory);
        assert_eq!(s2.mtime_ms, 2000);

        mem.access(root_url.clone(), AccessMode::Write)
            .await
            .unwrap();
        let entries: Vec<_> = mem
            .readdir(root_url.clone())
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        assert!(entries.is_empty());

        let read_root_err = mem
            .read(root_no_slash, ReadOptions::default())
            .await
            .err()
            .unwrap();
        assert_eq!(read_root_err.code, FsErrorCode::IsADirectory);

        // Nested and top-level missing paths under missing root return NotFound.
        for missing in ["memory://fresh/file.txt", "memory://fresh/sub/deep.txt"] {
            let url = Url::parse(missing).unwrap();
            assert_eq!(
                mem.stat(url.clone(), false).await.unwrap_err().code,
                FsErrorCode::NotFound
            );
            assert_eq!(
                mem.access(url.clone(), AccessMode::Write)
                    .await
                    .unwrap_err()
                    .code,
                FsErrorCode::NotFound
            );
            assert_eq!(
                mem.readdir(url.clone()).await.err().unwrap().code,
                FsErrorCode::NotFound
            );
            assert_eq!(
                mem.read(url, ReadOptions::default())
                    .await
                    .err()
                    .unwrap()
                    .code,
                FsErrorCode::NotFound
            );
        }

        // Still no roots materialized until a write occurs.
        assert!(mem.state.read().unwrap().roots.is_empty());

        // Writing a top-level file on a fresh root succeeds and materializes the root.
        mem.write(
            Url::parse("memory://fresh/hello.txt").unwrap(),
            bytes_stream(b"hi".to_vec()),
            TransferOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(mem.state.read().unwrap().roots.len(), 1);
    }

    #[test]
    fn concurrent_memory_fs_reads() {
        let mem = Arc::new(MemoryFs::new());
        let mut tree = BTreeMap::new();
        for i in 0..16 {
            tree.insert(
                format!("dir/file_{i}.txt"),
                MemoryTree::text(format!("payload-{i}")),
            );
        }
        mem.populate("memory:", &tree).unwrap();

        std::thread::scope(|scope| {
            for t in 0..4 {
                let mem = Arc::clone(&mem);
                scope.spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap();
                    rt.block_on(async move {
                        for iter in 0..32 {
                            let idx = (t + iter) % 16;
                            let url = Url::parse(&format!("memory:///dir/file_{idx}.txt")).unwrap();
                            let stats = mem.stat(url.clone(), false).await.unwrap();
                            assert_eq!(stats.entry_type, EntryType::File);
                            mem.access(url.clone(), AccessMode::Write).await.unwrap();
                            let read = mem.read(url, ReadOptions::default()).await.unwrap();
                            let bytes = collect_stream(read.stream).await.unwrap();
                            assert_eq!(bytes, format!("payload-{idx}").into_bytes());
                        }
                        let dir_entries: Vec<_> = mem
                            .readdir(Url::parse("memory:///dir").unwrap())
                            .await
                            .unwrap()
                            .try_collect()
                            .await
                            .unwrap();
                        assert_eq!(dir_entries.len(), 16);
                    });
                });
            }
        });
    }

    #[tokio::test]
    async fn prefix_trie_watchers_delivery_disposal_and_rename() {
        let mem = Arc::new(MemoryFs::new());
        let tree = BTreeMap::from([
            ("src/sub/a.txt".to_owned(), MemoryTree::text("a")),
            ("src/sub/b.log".to_owned(), MemoryTree::text("b")),
            ("src/other/c.txt".to_owned(), MemoryTree::text("c")),
            ("dst/".to_owned(), MemoryTree::empty_dir()),
            ("unrelated/".to_owned(), MemoryTree::empty_dir()),
        ]);
        mem.populate("memory:", &tree).unwrap();

        let fs = Fs::with_base_url("memory:///").unwrap();
        fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>)
            .unwrap()
            .detach();

        let attach = |path: &str, opts: WatchOptions| {
            let seen = Arc::new(Mutex::new(Vec::<String>::new()));
            let seen_cb = Arc::clone(&seen);
            let watcher = fs.watch(path, opts).unwrap();
            let unsub = watcher.on_change(move |url| {
                seen_cb.lock().unwrap().push(url.to_string());
            });
            (watcher, unsub, seen)
        };

        let (w_root, _u1, seen_root) = attach("memory:///", WatchOptions::default());
        let (w_dst, _u2, seen_dst) = attach("memory:///dst", WatchOptions::default());
        let (w_dst_sub_txt, _u3, seen_dst_sub_txt) = attach(
            "memory:///dst/sub",
            WatchOptions {
                filter: Some(WatchFilter::Patterns(vec!["*.txt".to_owned()])),
                ..Default::default()
            },
        );
        let (w_exact, _u4, seen_exact) = attach("memory:///dst/sub/a.txt", WatchOptions::default());
        let (w_unrelated, _u5, seen_unrelated) =
            attach("memory:///unrelated", WatchOptions::default());
        let (w_other_root, _u6, seen_other_root) =
            attach("memory://other-root/", WatchOptions::default());

        // Rename src -> dst exercises ancestor, destination-root, descendant, exact, and skipped subtrees.
        fs.rename("src", "dst").await.unwrap();

        assert_eq!(
            *seen_root.lock().unwrap(),
            vec![
                "memory:///dst/other/c.txt",
                "memory:///dst/sub/a.txt",
                "memory:///dst/sub/b.log",
            ]
        );
        assert_eq!(
            *seen_dst.lock().unwrap(),
            vec![
                "memory:///dst/other/c.txt",
                "memory:///dst/sub/a.txt",
                "memory:///dst/sub/b.log",
            ]
        );
        assert_eq!(
            *seen_dst_sub_txt.lock().unwrap(),
            vec!["memory:///dst/sub/a.txt"]
        );
        assert_eq!(*seen_exact.lock().unwrap(), vec!["memory:///dst/sub/a.txt"]);
        assert!(seen_unrelated.lock().unwrap().is_empty());
        assert!(seen_other_root.lock().unwrap().is_empty());

        // Dispose w_dst and w_exact; remaining watchers still receive notifications.
        w_dst.dispose();
        w_exact.dispose();

        fs.file("dst/sub/a.txt")
            .unwrap()
            .write("updated", WriteOptions::default())
            .await
            .unwrap();

        assert_eq!(seen_root.lock().unwrap().len(), 4);
        assert_eq!(seen_dst.lock().unwrap().len(), 3);
        assert_eq!(seen_dst_sub_txt.lock().unwrap().len(), 2);
        assert_eq!(seen_exact.lock().unwrap().len(), 1);

        // Dispose remaining watchers and verify full trie cleanup.
        w_root.dispose();
        w_dst_sub_txt.dispose();
        w_unrelated.dispose();
        w_other_root.dispose();

        let state = mem.state.read().unwrap();
        assert_eq!(state.subscription_count, 0);
        assert!(state.watch_roots.is_empty());
        assert!(state.subscription_paths.is_empty());
    }
}
