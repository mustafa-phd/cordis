use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use url::Url;

use crate::{EntryType, FsError, FsErrorCode, FsResult, Watcher, resolve_path};

use super::types::{
    DEFAULT_FILE_MODE, DirNode, Entry, EntryMut, EntryRef, FileNode, Location, Subscription,
    WatchTrieNode, match_entry,
};

#[inline]
fn apply_delta(value: usize, delta: isize) -> usize {
    if delta >= 0 {
        value.saturating_add(delta as usize)
    } else {
        value.saturating_sub(delta.unsigned_abs())
    }
}

pub(super) struct MemoryState {
    pub(super) roots: BTreeMap<String, DirNode>,
    pub(super) total_bytes: usize,
    pub(super) total_entries: usize,
    pub(super) revision: u64,
    pub(super) next_sub_id: u64,
    pub(super) subscription_count: usize,
    pub(super) watch_roots: HashMap<String, WatchTrieNode>,
    pub(super) subscription_paths: HashMap<u64, (String, Vec<String>)>,
}

impl MemoryState {
    pub(super) fn create_file(
        &mut self,
        content: Arc<Vec<u8>>,
        mtime_ms: i64,
        mode: Option<u32>,
    ) -> FileNode {
        self.revision += 1;
        FileNode {
            content,
            mtime_ms,
            atime_ms: None,
            mode: mode.map_or(DEFAULT_FILE_MODE, |m| m & 0o7777),
            version: self.revision.to_string(),
        }
    }

    pub(super) fn ensure_root(&mut self, root: &str, now: i64) -> &mut DirNode {
        self.roots
            .entry(root.to_owned())
            .or_insert_with(|| DirNode::new(now))
    }

    /// Update `total_bytes`, `total_entries`, `root`, and every ancestor along `ancestor_names`
    /// in O(depth) time.
    pub(super) fn adjust_ancestors(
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

    /// Count how many missing directory segments exist along `dir_names`, returning `NotADirectory`
    /// if any intermediate segment is a file or `AlreadyExists` if `fail_if_leaf_file` and the
    /// final segment is a file.
    pub(super) fn count_missing_dirs(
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
                    if fail_if_leaf_file && idx + 1 == dir_names.len() {
                        return Err(FsError::new(
                            FsErrorCode::AlreadyExists,
                            Some(url.clone()),
                            format!("file already exists: {url}"),
                        ));
                    }
                    return Err(FsError::new(
                        FsErrorCode::NotADirectory,
                        Some(url.clone()),
                        format!("not a directory: {url}"),
                    ));
                }
                None => return Ok(dir_names.len() - idx),
            }
        }
        Ok(0)
    }

    /// Ensure all directories in `dir_names` exist, updating `subtree_entries` and `total_entries`
    /// in a single O(depth) pass.
    pub(super) fn ensure_dirs(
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
            match dir.children.get_mut(name) {
                Some(Entry::Directory(sub)) => {
                    sub.subtree_entries = sub.subtree_entries.saturating_add(missing);
                    dir = sub;
                }
                _ => unreachable!("verified existing directory chain"),
            }
        }
        for (offset, name) in dir_names[first_missing..].iter().enumerate() {
            let mut node = DirNode::new(now);
            node.subtree_entries = missing - 1 - offset;
            dir.children.insert(name.clone(), Entry::Directory(node));
            dir.mtime_ms = now;
            match dir.children.get_mut(name) {
                Some(Entry::Directory(sub)) => dir = sub,
                _ => unreachable!("just inserted directory"),
            }
        }
        self.total_entries = self.total_entries.saturating_add(missing);
        Ok(missing)
    }

    pub(super) fn lookup_parent_mut<'a>(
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
        let mut dir = root;
        for name in parent_names {
            match dir.children.get_mut(name) {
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
        let leaf = location.names[location.names.len() - 1].clone();
        Ok(Some((dir, leaf)))
    }

    pub(super) fn lookup_entry<'a>(
        &'a self,
        location: &Location,
        now: i64,
    ) -> FsResult<Option<EntryRef<'a>>> {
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

    pub(super) fn find_entry(&self, location: &Location, now: i64) -> FsResult<EntryRef<'_>> {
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

    pub(super) fn find_entry_mut(
        &mut self,
        location: &Location,
        now: i64,
    ) -> FsResult<EntryMut<'_>> {
        if location.names.is_empty() {
            return Ok(EntryMut::Directory(self.ensure_root(&location.root, now)));
        }
        let Some(root) = self.roots.get_mut(&location.root) else {
            return Err(FsError::new(
                FsErrorCode::NotFound,
                Some(location.url.clone()),
                format!("no such file or directory: {}", location.url),
            ));
        };
        let mut dir = root;
        for name in &location.names[..location.names.len() - 1] {
            match dir.children.get_mut(name) {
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
        let entry = dir.children.get_mut(leaf).ok_or_else(|| {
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
        Ok(entry.as_mut())
    }

    pub(super) fn check_write_target(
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

    pub(super) fn add_subscription(&mut self, sub: Subscription) {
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

    pub(super) fn remove_subscription(&mut self, id: u64) {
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

    pub(super) fn collect_notifications(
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
            let mut cached_url: Option<Url> = None;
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

    pub(super) fn collect_tree_notifications(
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
    if base >= names.len() {
        return true;
    }
    let rel = names[base..].join("/");
    filter.matches(&rel, is_directory)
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
