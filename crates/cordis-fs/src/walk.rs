//! Streaming directory traversal and zero-regex glob matching for [`crate::Fs`] and [`crate::DirRef`].

use std::collections::HashSet;
use std::pin::Pin;

use futures_util::{Stream, StreamExt, stream};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::entry::{EntryRefData, EntryType};
use crate::error::{FsError, FsErrorCode, FsResult};
use crate::fs::{Fs, FsOp, Mount, canonicalize_for_policy};
use crate::glob::GlobMatcher;
use crate::intercept::FsPermissionSet;
use crate::path::{is_hierarchical, resolve_path};
use crate::provider::DirEntryStream;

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

fn ensure_dir_url(mut url: Url) -> Url {
    if is_hierarchical(&url) && !url.path().ends_with('/') {
        let mut path = url.path().to_owned();
        path.push('/');
        url.set_path(&path);
    }
    url
}

fn normalize_glob_pattern(raw: &str, root: &Url) -> FsResult<String> {
    if raw.is_empty() || raw.starts_with('/') {
        return Err(FsError::invalid_path(
            Some(root.clone()),
            format!("invalid glob pattern {raw:?}"),
        ));
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if segments.pop().is_none() {
                return Err(FsError::invalid_path(
                    Some(root.clone()),
                    format!("glob pattern {raw:?} escapes root directory"),
                ));
            }
        } else {
            segments.push(segment);
        }
    }
    if segments.is_empty() {
        return Err(FsError::invalid_path(
            Some(root.clone()),
            format!("invalid glob pattern {raw:?}"),
        ));
    }
    Ok(segments.join("/"))
}

fn has_glob_meta(segment: &str) -> bool {
    let mut chars = segment.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let _ = chars.next();
            continue;
        }
        if matches!(c, '*' | '?' | '[' | '{' | '}') {
            return true;
        }
    }
    false
}

fn unescape_glob(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    let mut chars = segment.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Extract the leading static directory segments before the first glob metacharacter.
///
/// If the entire pattern is static (e.g. `"src/lib.rs"`), the final segment is omitted so
/// traversal starts in its parent directory (`["src"]`) rather than calling `readdir` on a file.
fn static_dir_prefix(pattern: &str) -> Vec<String> {
    let parts: Vec<&str> = pattern.split('/').collect();
    let mut prefix = Vec::new();
    let mut hit_meta = false;
    for seg in &parts {
        if has_glob_meta(seg) {
            hit_meta = true;
            break;
        }
        prefix.push(unescape_glob(seg));
    }
    if !hit_meta && !prefix.is_empty() {
        prefix.pop();
    }
    prefix
}

/// Compute the longest common segment prefix shared by all static prefixes.
fn common_prefix(prefixes: &[Vec<String>]) -> Vec<String> {
    let Some(first) = prefixes.first() else {
        return Vec::new();
    };
    let mut len = first.len();
    for p in &prefixes[1..] {
        len = len.min(p.len());
        for i in 0..len {
            if first[i] != p[i] {
                len = i;
                break;
            }
        }
        if len == 0 {
            break;
        }
    }
    first[..len].to_vec()
}

/// Returns `true` if a directory at `dir_rel` could possibly contain matches for any pattern
/// with the given static directory prefixes.
fn dir_matches_any_prefix(dir_rel: &str, prefixes: &[Vec<String>]) -> bool {
    if prefixes.is_empty() {
        return true;
    }
    for prefix in prefixes {
        if prefix.is_empty() {
            return true;
        }
        let mut matches = true;
        for (dir_seg, pre_seg) in dir_rel.split('/').zip(prefix.iter()) {
            if dir_seg != pre_seg {
                matches = false;
                break;
            }
        }
        if matches {
            return true;
        }
    }
    false
}

struct PrefixJump {
    root_url: Url,
    segments: Vec<String>,
}

struct PendingDir {
    url: Url,
    rel_prefix: String,
    /// 1-based depth of the direct children yielded by this directory.
    child_depth: usize,
    prefix_jump: Option<PrefixJump>,
}

struct ActiveDir {
    url: Url,
    rel_prefix: String,
    child_depth: usize,
    stream: DirEntryStream,
}

struct WalkState {
    fs: Fs,
    mount: Mount,
    op_name: &'static str,
    pending: Vec<PendingDir>,
    active: Option<ActiveDir>,
    include: Option<GlobMatcher>,
    exclude: Option<GlobMatcher>,
    static_prefixes: Vec<Vec<String>>,
    max_depth: Option<usize>,
    max_entries: Option<usize>,
    follow_symlinks: bool,
    include_dirs: bool,
    dot: bool,
    emitted: usize,
    visited_inodes: HashSet<(u64, u64)>,
    visited_urls: HashSet<Url>,
    root_recorded: bool,
    done: bool,
}

impl WalkState {
    fn check_mount_boundary(&self, candidate: &Url, source_url: &Url) -> FsResult<()> {
        let same_mount = self
            .fs
            .match_mount(candidate)
            .is_some_and(|m| m.id == self.mount.id);
        if same_mount {
            return Ok(());
        }
        Err(FsError::invalid_path(
            Some(source_url.clone()),
            format!(
                "path {candidate} escapes mount boundary {}",
                self.mount.prefix
            ),
        ))
    }

    async fn record_visited_dir(&mut self, canonical: &Url, source_url: &Url) -> FsResult<bool> {
        let ops = self.mount.provider.supported_ops();
        if ops.stat {
            let stats = self.mount.provider.stat(canonical.clone(), true).await?;
            if let (Some(dev), Some(ino)) = (stats.dev, stats.ino) {
                return Ok(self.visited_inodes.insert((dev, ino)));
            }
        }
        let key = ensure_dir_url(canonical.clone());
        let _ = source_url;
        Ok(self.visited_urls.insert(key))
    }

    async fn open_next_dir(&mut self) -> FsResult<Option<ActiveDir>> {
        while let Some(next) = self.pending.pop() {
            if let Some(max) = self.max_depth
                && next.child_depth > max
            {
                continue;
            }
            self.fs
                .check_policy(&next.url, FsPermissionSet::READ, self.op_name)?;
            self.check_mount_boundary(&next.url, &next.url)?;

            let provider = self.mount.provider.as_ref();
            let ops = provider.supported_ops();

            // When jumping straight to a static prefix with follow_symlinks=false,
            // refuse to follow any symlink segment below `root_url`.
            let mut skip_prefix = false;
            if let Some(ref jump) = next.prefix_jump
                && !self.follow_symlinks
                && ops.stat
            {
                let mut current_dir = jump.root_url.clone();
                for segment in &jump.segments {
                    let seg_url = resolve_path(vec![segment.clone()], Some(&current_dir))?;
                    match provider.stat(seg_url.clone(), false).await {
                        Ok(stats) if stats.entry_type == EntryType::Symlink => {
                            skip_prefix = true;
                            break;
                        }
                        Ok(_) => {
                            current_dir = ensure_dir_url(seg_url);
                        }
                        Err(err)
                            if matches!(
                                err.code,
                                FsErrorCode::NotFound | FsErrorCode::NotADirectory
                            ) =>
                        {
                            skip_prefix = true;
                            break;
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            if skip_prefix {
                continue;
            }

            let canonical = if next.prefix_jump.is_some() && ops.realpath {
                let resolved = canonicalize_for_policy(provider, &next.url).await?;
                self.fs
                    .check_policy(&resolved, FsPermissionSet::READ, self.op_name)?;
                resolved
            } else {
                self.fs
                    .resolve_policy_url(
                        &self.mount,
                        &next.url,
                        FsPermissionSet::READ,
                        self.op_name,
                        true,
                    )
                    .await?
            };
            self.check_mount_boundary(&canonical, &next.url)?;

            if self.follow_symlinks && !self.root_recorded {
                self.root_recorded = true;
                let _ = self.record_visited_dir(&canonical, &next.url).await?;
            }

            match self.mount.provider.readdir(canonical).await {
                Ok(stream) => {
                    return Ok(Some(ActiveDir {
                        url: next.url,
                        rel_prefix: next.rel_prefix,
                        child_depth: next.child_depth,
                        stream,
                    }));
                }
                Err(err)
                    if next.prefix_jump.is_some()
                        && matches!(
                            err.code,
                            FsErrorCode::NotFound | FsErrorCode::NotADirectory
                        ) =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }

    async fn resolve_followed_symlink(&mut self, child_url: &Url) -> FsResult<(EntryType, bool)> {
        self.fs
            .check_policy(child_url, FsPermissionSet::READ, self.op_name)?;
        let provider = self.mount.provider.as_ref();
        let ops = provider.supported_ops();

        let canonical = if ops.realpath {
            let resolved = canonicalize_for_policy(provider, child_url).await?;
            self.fs
                .check_policy(&resolved, FsPermissionSet::READ, self.op_name)?;
            self.check_mount_boundary(&resolved, child_url)?;
            resolved
        } else {
            self.check_mount_boundary(child_url, child_url)?;
            child_url.clone()
        };

        if !ops.stat {
            return Ok((EntryType::Symlink, false));
        }

        let stats = provider.stat(canonical.clone(), true).await?;
        if stats.entry_type == EntryType::Directory {
            let inserted = if let (Some(dev), Some(ino)) = (stats.dev, stats.ino) {
                self.visited_inodes.insert((dev, ino))
            } else {
                self.visited_urls.insert(ensure_dir_url(canonical.clone()))
            };
            if !inserted {
                return Err(FsError::invalid_path(
                    Some(child_url.clone()),
                    format!("symbolic link loop detected at {canonical}"),
                ));
            }
            return Ok((EntryType::Directory, true));
        }

        Ok((stats.entry_type, false))
    }

    async fn step(&mut self) -> Option<FsResult<WalkEntry>> {
        if self.done {
            return None;
        }
        if self.max_entries.is_some_and(|max| self.emitted >= max) {
            self.done = true;
            return None;
        }

        loop {
            if self.active.is_none() {
                match self.open_next_dir().await {
                    Ok(Some(active)) => self.active = Some(active),
                    Ok(None) => {
                        self.done = true;
                        return None;
                    }
                    Err(err) => {
                        self.done = true;
                        return Some(Err(err));
                    }
                }
            }

            let next_item = {
                let active = self.active.as_mut().expect("active dir set");
                active.stream.next().await
            };

            let dir_entry = match next_item {
                None => {
                    self.active = None;
                    continue;
                }
                Some(Err(err)) => {
                    self.done = true;
                    return Some(Err(err));
                }
                Some(Ok(entry)) => entry,
            };

            let (parent_url, rel_prefix, child_depth) = {
                let active = self.active.as_ref().expect("active dir set");
                (
                    active.url.clone(),
                    active.rel_prefix.clone(),
                    active.child_depth,
                )
            };

            if !self.dot && dir_entry.name.starts_with('.') {
                continue;
            }

            let rel_path = if rel_prefix.is_empty() {
                dir_entry.name.clone()
            } else {
                format!("{rel_prefix}/{}", dir_entry.name)
            };

            if self
                .exclude
                .as_ref()
                .is_some_and(|ex| ex.is_match(&rel_path))
            {
                continue;
            }

            let mut child_url = match resolve_path(vec![dir_entry.name.clone()], Some(&parent_url))
            {
                Ok(url) => url,
                Err(err) => {
                    self.done = true;
                    return Some(Err(err));
                }
            };

            let (effective_type, already_recorded) =
                if dir_entry.entry_type == EntryType::Symlink && self.follow_symlinks {
                    match self.resolve_followed_symlink(&child_url).await {
                        Ok(res) => res,
                        Err(err) => {
                            self.done = true;
                            return Some(Err(err));
                        }
                    }
                } else {
                    (dir_entry.entry_type, false)
                };

            if effective_type == EntryType::Directory {
                child_url = ensure_dir_url(child_url);
                let can_descend = self.max_depth.is_none_or(|max| child_depth < max)
                    && dir_matches_any_prefix(&rel_path, &self.static_prefixes);

                if can_descend {
                    if self.follow_symlinks && !already_recorded {
                        let canonical = match self
                            .fs
                            .resolve_policy_url(
                                &self.mount,
                                &child_url,
                                FsPermissionSet::READ,
                                self.op_name,
                                true,
                            )
                            .await
                        {
                            Ok(c) => c,
                            Err(err) => {
                                self.done = true;
                                return Some(Err(err));
                            }
                        };
                        if let Err(err) = self.check_mount_boundary(&canonical, &child_url) {
                            self.done = true;
                            return Some(Err(err));
                        }
                        match self.record_visited_dir(&canonical, &child_url).await {
                            Ok(true) => {}
                            Ok(false) => {
                                self.done = true;
                                return Some(Err(FsError::invalid_path(
                                    Some(child_url),
                                    format!("symbolic link loop detected at {canonical}"),
                                )));
                            }
                            Err(err) => {
                                self.done = true;
                                return Some(Err(err));
                            }
                        }
                    }
                    self.pending.push(PendingDir {
                        url: child_url.clone(),
                        rel_prefix: rel_path.clone(),
                        child_depth: child_depth + 1,
                        prefix_jump: None,
                    });
                }

                if !self.include_dirs {
                    continue;
                }
            }

            if let Some(ref inc) = self.include
                && !inc.is_match(&rel_path)
            {
                continue;
            }

            self.emitted += 1;
            return Some(Ok(WalkEntry {
                url: child_url,
                relative_path: rel_path,
                name: dir_entry.name,
                entry_type: effective_type,
                depth: child_depth,
            }));
        }
    }
}

/// Start a lazy streaming walk rooted at `root_url`.
pub(crate) fn start_walk(fs: &Fs, root_url: Url, options: WalkOptions) -> FsResult<WalkStream> {
    let root_url = ensure_dir_url(root_url);
    fs.check_policy(&root_url, FsPermissionSet::READ, "walk")?;
    let mount = fs.route(&root_url)?;
    mount.require_op(FsOp::Readdir, &root_url)?;

    if options.max_depth == Some(0) || options.max_entries == Some(0) {
        return Ok(Box::pin(stream::empty()));
    }

    let state = WalkState {
        fs: fs.clone(),
        mount,
        op_name: "walk",
        pending: vec![PendingDir {
            url: root_url,
            rel_prefix: String::new(),
            child_depth: 1,
            prefix_jump: None,
        }],
        active: None,
        include: None,
        exclude: None,
        static_prefixes: Vec::new(),
        max_depth: options.max_depth,
        max_entries: options.max_entries,
        follow_symlinks: options.follow_symlinks,
        include_dirs: options.include_dirs,
        dot: options.dot,
        emitted: 0,
        visited_inodes: HashSet::new(),
        visited_urls: HashSet::new(),
        root_recorded: false,
        done: false,
    };

    Ok(Box::pin(stream::unfold(state, |mut state| async move {
        let item = state.step().await?;
        Some((item, state))
    })))
}

/// Start a lazy streaming glob rooted at `root_url`.
pub(crate) fn start_glob(fs: &Fs, root_url: Url, options: GlobOptions) -> FsResult<WalkStream> {
    let root_url = ensure_dir_url(root_url);
    fs.check_policy(&root_url, FsPermissionSet::READ, "glob")?;
    let mount = fs.route(&root_url)?;
    mount.require_op(FsOp::Readdir, &root_url)?;

    let mut include_patterns = Vec::new();
    let mut exclude_patterns = Vec::new();

    for raw in &options.include {
        if let Some(neg) = raw.strip_prefix('!') {
            exclude_patterns.push(normalize_glob_pattern(neg, &root_url)?);
        } else {
            include_patterns.push(normalize_glob_pattern(raw, &root_url)?);
        }
    }
    for raw in &options.exclude {
        let stripped = raw.strip_prefix('!').unwrap_or(raw.as_str());
        exclude_patterns.push(normalize_glob_pattern(stripped, &root_url)?);
    }

    let include_matcher = GlobMatcher::try_new(&include_patterns).map_err(|err| {
        FsError::invalid_path(
            Some(root_url.clone()),
            format!("invalid glob pattern: {err}"),
        )
    })?;
    let exclude_matcher = if exclude_patterns.is_empty() {
        None
    } else {
        Some(GlobMatcher::try_new(&exclude_patterns).map_err(|err| {
            FsError::invalid_path(
                Some(root_url.clone()),
                format!("invalid exclude glob pattern: {err}"),
            )
        })?)
    };

    if include_patterns.is_empty() || options.max_depth == Some(0) || options.max_entries == Some(0)
    {
        return Ok(Box::pin(stream::empty()));
    }

    let static_prefixes: Vec<Vec<String>> = include_patterns
        .iter()
        .map(|p| static_dir_prefix(p))
        .collect();
    let jump_prefix = common_prefix(&static_prefixes);

    let (start_url, rel_prefix, child_depth, prefix_jump) = if jump_prefix.is_empty() {
        (root_url, String::new(), 1, None)
    } else {
        let jumped = ensure_dir_url(resolve_path(jump_prefix.clone(), Some(&root_url))?);
        let rel = jump_prefix.join("/");
        let depth = jump_prefix.len() + 1;
        (
            jumped,
            rel,
            depth,
            Some(PrefixJump {
                root_url,
                segments: jump_prefix,
            }),
        )
    };

    if exclude_matcher
        .as_ref()
        .is_some_and(|ex| !rel_prefix.is_empty() && ex.is_match(&rel_prefix))
    {
        return Ok(Box::pin(stream::empty()));
    }

    let state = WalkState {
        fs: fs.clone(),
        mount,
        op_name: "glob",
        pending: vec![PendingDir {
            url: start_url,
            rel_prefix,
            child_depth,
            prefix_jump,
        }],
        active: None,
        include: Some(include_matcher),
        exclude: exclude_matcher,
        static_prefixes,
        max_depth: options.max_depth,
        max_entries: options.max_entries,
        follow_symlinks: options.follow_symlinks,
        include_dirs: options.include_dirs,
        dot: options.dot,
        emitted: 0,
        visited_inodes: HashSet::new(),
        visited_urls: HashSet::new(),
        root_recorded: false,
        done: false,
    };

    Ok(Box::pin(stream::unfold(state, |mut state| async move {
        let item = state.step().await?;
        Some((item, state))
    })))
}
