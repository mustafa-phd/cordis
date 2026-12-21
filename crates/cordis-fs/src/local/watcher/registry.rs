use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use notify::{RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher};
use url::Url;

use crate::{FsError, FsPolicy, FsResult};

use super::super::error::{Operation, to_fs_error};
use super::error::{
    CompiledFilter, is_symlink_loop_or_not_found, is_transient_not_found, notify_error_to_fs_error,
    passes_filter, path_to_dir_url, policy_permits_path, relative_posix,
};

/// Internal abstraction over OS directory watch registration to enable deterministic unit tests.
pub(super) trait OsWatcher: Send {
    fn watch(&mut self, path: &Path, recursive_mode: RecursiveMode) -> notify::Result<()>;
    fn unwatch(&mut self, path: &Path) -> notify::Result<()>;
}

impl OsWatcher for RecommendedWatcher {
    fn watch(&mut self, path: &Path, recursive_mode: RecursiveMode) -> notify::Result<()> {
        NotifyWatcher::watch(self, path, recursive_mode)
    }

    fn unwatch(&mut self, path: &Path) -> notify::Result<()> {
        NotifyWatcher::unwatch(self, path)
    }
}

pub(super) struct WatchRegistry {
    pub(super) notify_watcher: Option<Box<dyn OsWatcher>>,
    /// Maps each watched logical directory path to its canonical on-disk target directory.
    pub(super) logical_to_canonical: HashMap<PathBuf, PathBuf>,
    /// Reverse index mapping each canonical target directory to all logical aliases watching it.
    pub(super) canonical_to_logicals: HashMap<PathBuf, HashSet<PathBuf>>,
    /// Reference count of active logical watches per canonical OS watch handle.
    pub(super) canonical_refcounts: HashMap<PathBuf, usize>,
    /// Parent-to-children adjacency map over logical directory paths for O(k) subtree unwatch.
    pub(super) children: HashMap<PathBuf, HashSet<PathBuf>>,
    /// Reverse parent pointer for O(1) parent detachment and ancestor traversal.
    pub(super) parent_of: HashMap<PathBuf, PathBuf>,
}

impl WatchRegistry {
    pub(super) fn new(notify_watcher: Box<dyn OsWatcher>) -> Self {
        Self {
            notify_watcher: Some(notify_watcher),
            logical_to_canonical: HashMap::new(),
            canonical_to_logicals: HashMap::new(),
            canonical_refcounts: HashMap::new(),
            children: HashMap::new(),
            parent_of: HashMap::new(),
        }
    }

    pub(super) fn register_dir(
        &mut self,
        logical_dir: PathBuf,
        canonical_dir: PathBuf,
        parent_logical: Option<&Path>,
    ) -> notify::Result<bool> {
        if let Some(existing_canon) = self.logical_to_canonical.get(&logical_dir) {
            if *existing_canon == canonical_dir {
                return Ok(false);
            }
            unwatch_dir_tree(self, &logical_dir);
        }

        if let Some(count) = self.canonical_refcounts.get_mut(&canonical_dir) {
            *count += 1;
        } else {
            let Some(nw) = self.notify_watcher.as_mut() else {
                return Ok(false);
            };
            nw.watch(&canonical_dir, RecursiveMode::NonRecursive)?;
            self.canonical_refcounts.insert(canonical_dir.clone(), 1);
        }

        self.logical_to_canonical
            .insert(logical_dir.clone(), canonical_dir.clone());
        self.canonical_to_logicals
            .entry(canonical_dir)
            .or_default()
            .insert(logical_dir.clone());

        if let Some(parent) = parent_logical
            && parent != logical_dir
        {
            self.children
                .entry(parent.to_path_buf())
                .or_default()
                .insert(logical_dir.clone());
            self.parent_of.insert(logical_dir, parent.to_path_buf());
        }

        Ok(true)
    }

    pub(super) fn ancestor_canonicals(&self, start_logical: Option<&Path>) -> HashSet<PathBuf> {
        let mut ancestors = HashSet::new();
        let mut seen_logical = HashSet::new();
        let mut current = start_logical.map(Path::to_path_buf);
        while let Some(logical) = current {
            if !seen_logical.insert(logical.clone()) {
                break;
            }
            if let Some(canon) = self.logical_to_canonical.get(&logical) {
                ancestors.insert(canon.clone());
            }
            current = self.parent_of.get(&logical).cloned();
        }
        ancestors
    }

    /// Map a canonical OS event path to all logical paths aliasing it in O(1) per alias.
    pub(super) fn map_canonical_event_path(&self, event_path: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let (Some(parent), Some(file_name)) = (event_path.parent(), event_path.file_name())
            && let Some(parent_aliases) = self.canonical_to_logicals.get(parent)
        {
            for logical_parent in parent_aliases {
                out.push(logical_parent.join(file_name));
            }
        }
        if let Some(self_aliases) = self.canonical_to_logicals.get(event_path) {
            for logical_self in self_aliases {
                if !out.contains(logical_self) {
                    out.push(logical_self.clone());
                }
            }
        }
        out
    }

    pub(super) fn watched_logical_dirs(&self) -> HashSet<PathBuf> {
        self.logical_to_canonical.keys().cloned().collect()
    }

    #[cfg(test)]
    pub(super) fn watched_canonical_dirs(&self) -> HashSet<PathBuf> {
        self.canonical_refcounts.keys().cloned().collect()
    }

    pub(super) fn dispose(&mut self) {
        if let Some(mut nw) = self.notify_watcher.take() {
            for (canonical_dir, _) in self.canonical_refcounts.drain() {
                let _ = nw.unwatch(&canonical_dir);
            }
        } else {
            self.canonical_refcounts.clear();
        }
        self.logical_to_canonical.clear();
        self.canonical_to_logicals.clear();
        self.children.clear();
        self.parent_of.clear();
    }
}

enum WalkFrame {
    Enter {
        logical: PathBuf,
        canonical: PathBuf,
        parent: Option<PathBuf>,
        is_start: bool,
    },
    Exit(PathBuf),
}

#[allow(clippy::too_many_arguments)]
pub(super) fn register_dir_tree(
    registry: &mut WatchRegistry,
    watch_root: &Path,
    start_logical: &Path,
    parent_logical: Option<&Path>,
    filter: Option<&CompiledFilter>,
    policy: Option<&FsPolicy>,
    watcher_url: &Url,
    strict_start: bool,
    collect_files: bool,
    stop_flag: &AtomicBool,
    errors: &mut Vec<FsError>,
) -> FsResult<Vec<PathBuf>> {
    if stop_flag.load(Ordering::Acquire) {
        return Ok(Vec::new());
    }

    let start_canonical = match std::fs::canonicalize(start_logical) {
        Ok(canon) => canon,
        Err(err) if strict_start => {
            return Err(to_fs_error(err, watcher_url, Operation::Stat));
        }
        Err(err) if is_symlink_loop_or_not_found(&err) => {
            return Ok(Vec::new());
        }
        Err(err) => {
            let dir_url = path_to_dir_url(start_logical, watcher_url);
            errors.push(to_fs_error(err, &dir_url, Operation::Stat));
            return Ok(Vec::new());
        }
    };

    register_dir_tree_with_canonical(
        registry,
        watch_root,
        start_logical,
        start_canonical,
        parent_logical,
        filter,
        policy,
        watcher_url,
        strict_start,
        collect_files,
        stop_flag,
        errors,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn register_dir_tree_with_canonical(
    registry: &mut WatchRegistry,
    watch_root: &Path,
    start_logical: &Path,
    start_canonical: PathBuf,
    parent_logical: Option<&Path>,
    filter: Option<&CompiledFilter>,
    policy: Option<&FsPolicy>,
    watcher_url: &Url,
    strict_start: bool,
    collect_files: bool,
    stop_flag: &AtomicBool,
    errors: &mut Vec<FsError>,
) -> FsResult<Vec<PathBuf>> {
    if stop_flag.load(Ordering::Acquire) {
        return Ok(Vec::new());
    }

    if !policy_permits_path(policy, &start_canonical, true) {
        return Ok(Vec::new());
    }

    let mut visited_ancestors = registry.ancestor_canonicals(parent_logical);
    if visited_ancestors.contains(&start_canonical) {
        return Ok(Vec::new());
    }

    let mut discovered_files = Vec::new();
    let mut stack = vec![WalkFrame::Enter {
        logical: start_logical.to_path_buf(),
        canonical: start_canonical,
        parent: parent_logical.map(Path::to_path_buf),
        is_start: true,
    }];

    while let Some(frame) = stack.pop() {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        match frame {
            WalkFrame::Exit(canonical) => {
                visited_ancestors.remove(&canonical);
            }
            WalkFrame::Enter {
                logical,
                canonical,
                parent,
                is_start,
            } => {
                if !visited_ancestors.insert(canonical.clone()) {
                    continue;
                }
                stack.push(WalkFrame::Exit(canonical.clone()));

                match registry.register_dir(logical.clone(), canonical.clone(), parent.as_deref()) {
                    Ok(_) => {}
                    Err(err) if strict_start && is_start => {
                        return Err(notify_error_to_fs_error(err, watcher_url));
                    }
                    Err(err) if is_transient_not_found(&err) => {
                        continue;
                    }
                    Err(err) => {
                        let dir_url = path_to_dir_url(&logical, watcher_url);
                        errors.push(notify_error_to_fs_error(err, &dir_url));
                        continue;
                    }
                }

                let entries = match std::fs::read_dir(&canonical) {
                    Ok(entries) => entries,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        let dir_url = path_to_dir_url(&logical, watcher_url);
                        errors.push(to_fs_error(err, &dir_url, Operation::Readdir));
                        continue;
                    }
                };

                for entry_res in entries {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    let name = entry.file_name();
                    let child_logical = logical.join(&name);

                    if ft.is_dir() {
                        if let Some(f) = filter {
                            let Some(rel) = relative_posix(watch_root, &child_logical) else {
                                continue;
                            };
                            if !passes_filter(f, &rel, true) {
                                continue;
                            }
                        }
                        let child_canonical = canonical.join(&name);
                        if !policy_permits_path(policy, &child_canonical, true) {
                            continue;
                        }
                        if !visited_ancestors.contains(&child_canonical)
                            && !registry.logical_to_canonical.contains_key(&child_logical)
                        {
                            stack.push(WalkFrame::Enter {
                                logical: child_logical,
                                canonical: child_canonical,
                                parent: Some(logical.clone()),
                                is_start: false,
                            });
                        }
                    } else if ft.is_symlink() {
                        match std::fs::metadata(&child_logical) {
                            Ok(meta) if meta.is_dir() => {
                                if let Some(f) = filter {
                                    let Some(rel) = relative_posix(watch_root, &child_logical)
                                    else {
                                        continue;
                                    };
                                    if !passes_filter(f, &rel, true) {
                                        continue;
                                    }
                                }
                                match std::fs::canonicalize(&child_logical) {
                                    Ok(child_canonical) => {
                                        if !policy_permits_path(policy, &child_canonical, true) {
                                            continue;
                                        }
                                        if !visited_ancestors.contains(&child_canonical)
                                            && !registry
                                                .logical_to_canonical
                                                .contains_key(&child_logical)
                                        {
                                            stack.push(WalkFrame::Enter {
                                                logical: child_logical,
                                                canonical: child_canonical,
                                                parent: Some(logical.clone()),
                                                is_start: false,
                                            });
                                        }
                                    }
                                    Err(err) if is_symlink_loop_or_not_found(&err) => continue,
                                    Err(err) => {
                                        let dir_url = path_to_dir_url(&child_logical, watcher_url);
                                        errors.push(to_fs_error(err, &dir_url, Operation::Stat));
                                    }
                                }
                            }
                            Ok(meta) if collect_files && meta.is_file() => {
                                if let Some(f) = filter {
                                    let Some(rel) = relative_posix(watch_root, &child_logical)
                                    else {
                                        continue;
                                    };
                                    if !passes_filter(f, &rel, false) {
                                        continue;
                                    }
                                }
                                if policy.is_some() {
                                    let Ok(file_canonical) = std::fs::canonicalize(&child_logical)
                                    else {
                                        continue;
                                    };
                                    if !policy_permits_path(policy, &file_canonical, false) {
                                        continue;
                                    }
                                }
                                discovered_files.push(child_logical);
                            }
                            Ok(_) => {}
                            Err(err) if is_symlink_loop_or_not_found(&err) => continue,
                            Err(err) => {
                                let dir_url = path_to_dir_url(&child_logical, watcher_url);
                                errors.push(to_fs_error(err, &dir_url, Operation::Stat));
                            }
                        }
                    } else if collect_files && ft.is_file() {
                        if let Some(f) = filter {
                            let Some(rel) = relative_posix(watch_root, &child_logical) else {
                                continue;
                            };
                            if !passes_filter(f, &rel, false) {
                                continue;
                            }
                        }
                        if policy.is_some()
                            && !policy_permits_path(policy, &canonical.join(&name), false)
                        {
                            continue;
                        }
                        discovered_files.push(child_logical);
                    }
                }
            }
        }
    }

    Ok(discovered_files)
}

pub(super) fn unwatch_dir_tree(registry: &mut WatchRegistry, logical_path: &Path) -> bool {
    if !registry.logical_to_canonical.contains_key(logical_path) {
        return false;
    }

    // Detach from parent in O(1)
    if let Some(parent) = registry.parent_of.remove(logical_path)
        && let Some(siblings) = registry.children.get_mut(&parent)
    {
        siblings.remove(logical_path);
        if siblings.is_empty() {
            registry.children.remove(&parent);
        }
    }

    // Traverse and unwatch only descendants in O(k) time
    let mut stack = vec![logical_path.to_path_buf()];
    while let Some(curr) = stack.pop() {
        if let Some(child_set) = registry.children.remove(&curr) {
            for child in child_set {
                registry.parent_of.remove(&child);
                stack.push(child);
            }
        }
        if let Some(canonical) = registry.logical_to_canonical.remove(&curr) {
            if let Some(aliases) = registry.canonical_to_logicals.get_mut(&canonical) {
                aliases.remove(&curr);
                if aliases.is_empty() {
                    registry.canonical_to_logicals.remove(&canonical);
                }
            }
            if let Some(count) = registry.canonical_refcounts.get_mut(&canonical) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    registry.canonical_refcounts.remove(&canonical);
                    if let Some(nw) = registry.notify_watcher.as_mut() {
                        let _ = nw.unwatch(&canonical);
                    }
                }
            }
        }
    }

    true
}
