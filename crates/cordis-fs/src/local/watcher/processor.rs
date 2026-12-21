use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use notify::{Event, EventKind};
use url::Url;

use crate::{FsErrorCode, WatchEvent, WatchEventKind, Watcher};

use super::super::error::{Operation, classify_io_error, to_fs_error};
use super::error::{
    CompiledFilter, is_non_regular_special, is_temporary_path, passes_filter, path_to_dir_url,
    policy_permits_path, relative_posix,
};
use super::map_event_kind;
use super::registry::{
    WatchRegistry, register_dir_tree, register_dir_tree_with_canonical, unwatch_dir_tree,
};

pub(super) enum WatchMsg {
    Event(Event),
    Error(notify::Error),
    Dispose,
}

pub(super) struct EventProcessor {
    pub(super) watcher: Weak<Watcher>,
    pub(super) registry: Arc<Mutex<WatchRegistry>>,
    pub(super) canonical_root: PathBuf,
    pub(super) target_file: PathBuf,
    pub(super) is_file: bool,
    pub(super) keep: Option<Arc<CompiledFilter>>,
    pub(super) stop_flag: Arc<AtomicBool>,
}

impl EventProcessor {
    pub(super) fn process(&self, event: Event) -> Vec<(PathBuf, WatchEvent)> {
        let Some(watcher) = self.watcher.upgrade() else {
            self.stop_flag.store(true, Ordering::Release);
            return Vec::new();
        };
        if watcher.is_closed() {
            self.stop_flag.store(true, Ordering::Release);
            return Vec::new();
        }
        let Some(kind) = map_event_kind(&event.kind) else {
            return Vec::new();
        };
        let policy = watcher.policy().map(Arc::as_ref);
        let mut out = Vec::new();

        for raw_path in event.paths {
            if self.stop_flag.load(Ordering::Acquire) {
                break;
            }
            if self.is_file {
                if raw_path != self.target_file {
                    continue;
                }
                if is_non_regular_special(&raw_path) {
                    continue;
                }
                // Drop directory change events even in single-file watch mode.
                if let Ok(meta) = std::fs::metadata(&raw_path) {
                    if policy.is_some() {
                        let allowed = std::fs::canonicalize(&raw_path).ok().is_some_and(|canon| {
                            policy_permits_path(policy, &canon, meta.is_dir())
                        });
                        if !allowed {
                            continue;
                        }
                    }
                    if meta.is_dir() {
                        let dir_kind = match kind {
                            WatchEventKind::Create => WatchEventKind::CreateDir,
                            WatchEventKind::Remove => WatchEventKind::RemoveDir,
                            WatchEventKind::Modify
                            | WatchEventKind::Any
                            | WatchEventKind::CreateDir
                            | WatchEventKind::RemoveDir => continue,
                        };
                        if let Ok(url) = Url::from_file_path(&raw_path) {
                            out.push((
                                raw_path,
                                WatchEvent {
                                    url,
                                    kind: dir_kind,
                                },
                            ));
                        }
                        continue;
                    }
                } else if kind == WatchEventKind::Remove
                    && matches!(
                        event.kind,
                        EventKind::Remove(notify::event::RemoveKind::Folder)
                    )
                {
                    if let Ok(url) = Url::from_file_path(&raw_path) {
                        out.push((
                            raw_path,
                            WatchEvent {
                                url,
                                kind: WatchEventKind::RemoveDir,
                            },
                        ));
                    }
                    continue;
                }
                if let Ok(url) = Url::from_file_path(&raw_path) {
                    out.push((raw_path, WatchEvent { url, kind }));
                }
                continue;
            }

            let logical_paths = {
                let reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                let mapped = reg.map_canonical_event_path(&raw_path);
                if mapped.is_empty() && raw_path.starts_with(&self.canonical_root) {
                    vec![raw_path]
                } else {
                    mapped
                }
            };

            for path in logical_paths {
                if self.stop_flag.load(Ordering::Acquire) {
                    break;
                }
                if is_non_regular_special(&path) || is_temporary_path(&path) {
                    continue;
                }

                let Some(rel) = relative_posix(&self.canonical_root, &path) else {
                    if kind == WatchEventKind::Remove && path == self.canonical_root {
                        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                        unwatch_dir_tree(&mut reg, &path);
                    }
                    continue;
                };

                let emitted_kind = match kind {
                    WatchEventKind::Remove => {
                        let was_watched_dir = {
                            let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                            unwatch_dir_tree(&mut reg, &path)
                        };
                        let is_dir = was_watched_dir
                            || matches!(
                                event.kind,
                                EventKind::Remove(notify::event::RemoveKind::Folder)
                            );
                        if let Some(ref filter) = self.keep
                            && !passes_filter(filter, &rel, is_dir)
                        {
                            continue;
                        }
                        if is_dir {
                            WatchEventKind::RemoveDir
                        } else {
                            WatchEventKind::Remove
                        }
                    }
                    WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any => {
                        match std::fs::metadata(&path) {
                            Ok(meta) if meta.is_dir() => {
                                let kept = self
                                    .keep
                                    .as_deref()
                                    .is_none_or(|f| passes_filter(f, &rel, true));
                                if !kept {
                                    continue;
                                }
                                let mut scan_errors = Vec::new();
                                let canon_now = std::fs::canonicalize(&path).ok();
                                if policy.is_some() {
                                    let allowed = canon_now.as_deref().is_some_and(|canon| {
                                        policy_permits_path(policy, canon, true)
                                    });
                                    if !allowed {
                                        let mut reg =
                                            self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                        unwatch_dir_tree(&mut reg, &path);
                                        continue;
                                    }
                                }
                                let discovered_files = {
                                    let mut reg =
                                        self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                    let needs_register = match (
                                        reg.logical_to_canonical.get(&path),
                                        canon_now.as_ref(),
                                    ) {
                                        (Some(existing), Some(current)) if existing == current => {
                                            false
                                        }
                                        (Some(_), _) => {
                                            unwatch_dir_tree(&mut reg, &path);
                                            true
                                        }
                                        (None, _) => true,
                                    };
                                    if needs_register {
                                        if let Some(canon) = canon_now {
                                            register_dir_tree_with_canonical(
                                                &mut reg,
                                                &self.canonical_root,
                                                &path,
                                                canon,
                                                path.parent(),
                                                self.keep.as_deref(),
                                                policy,
                                                watcher.url(),
                                                false,
                                                true,
                                                &self.stop_flag,
                                                &mut scan_errors,
                                            )
                                            .unwrap_or_default()
                                        } else {
                                            register_dir_tree(
                                                &mut reg,
                                                &self.canonical_root,
                                                &path,
                                                path.parent(),
                                                self.keep.as_deref(),
                                                policy,
                                                watcher.url(),
                                                false,
                                                true,
                                                &self.stop_flag,
                                                &mut scan_errors,
                                            )
                                            .unwrap_or_default()
                                        }
                                    } else {
                                        Vec::new()
                                    }
                                };
                                for err in scan_errors {
                                    if self.stop_flag.load(Ordering::Acquire) || watcher.is_closed()
                                    {
                                        break;
                                    }
                                    watcher.emit_error(err);
                                }
                                for file_path in discovered_files {
                                    if is_temporary_path(&file_path) {
                                        continue;
                                    }
                                    if let Ok(file_url) = Url::from_file_path(&file_path) {
                                        out.push((
                                            file_path,
                                            WatchEvent {
                                                url: file_url,
                                                kind: WatchEventKind::Create,
                                            },
                                        ));
                                    }
                                }
                                // Drop directory Modify / Any notifications; only emit CreateDir on Create.
                                if kind == WatchEventKind::Create {
                                    WatchEventKind::CreateDir
                                } else {
                                    continue;
                                }
                            }
                            Ok(_) => {
                                // Regular file (or symlink to file). If it previously was a watched
                                // directory (e.g. symlink-to-dir replaced by file), unwatch it first.
                                {
                                    let mut reg =
                                        self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                    if reg.logical_to_canonical.contains_key(&path) {
                                        unwatch_dir_tree(&mut reg, &path);
                                    }
                                }
                                if let Some(ref filter) = self.keep
                                    && !passes_filter(filter, &rel, false)
                                {
                                    continue;
                                }
                                if policy.is_some() {
                                    let allowed =
                                        std::fs::canonicalize(&path).ok().is_some_and(|canon| {
                                            policy_permits_path(policy, &canon, false)
                                        });
                                    if !allowed {
                                        continue;
                                    }
                                }
                                kind
                            }
                            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                                let was_watched_dir = {
                                    let mut reg =
                                        self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                    unwatch_dir_tree(&mut reg, &path)
                                };
                                if policy.is_some()
                                    && std::fs::symlink_metadata(&path)
                                        .is_ok_and(|meta| meta.file_type().is_symlink())
                                {
                                    continue;
                                }
                                let is_dir = was_watched_dir
                                    || matches!(
                                        event.kind,
                                        EventKind::Create(notify::event::CreateKind::Folder)
                                            | EventKind::Remove(notify::event::RemoveKind::Folder)
                                    );
                                if let Some(ref filter) = self.keep
                                    && !passes_filter(filter, &rel, is_dir)
                                {
                                    continue;
                                }
                                if is_dir {
                                    if kind == WatchEventKind::Create {
                                        WatchEventKind::CreateDir
                                    } else {
                                        continue;
                                    }
                                } else {
                                    kind
                                }
                            }
                            Err(err) => {
                                if classify_io_error(&err, Operation::Stat)
                                    != FsErrorCode::InvalidPath
                                {
                                    let err_url = path_to_dir_url(&path, watcher.url());
                                    watcher.emit_error(to_fs_error(err, &err_url, Operation::Stat));
                                }
                                continue;
                            }
                        }
                    }
                    WatchEventKind::CreateDir | WatchEventKind::RemoveDir => kind,
                };

                if let Ok(url) = Url::from_file_path(&path) {
                    out.push((
                        path,
                        WatchEvent {
                            url,
                            kind: emitted_kind,
                        },
                    ));
                }
            }
        }

        out
    }
}
