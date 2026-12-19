use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cordis_fs::{
    create_filter, FilterPredicate, FsError, FsErrorCode, FsResult, WatchDisposer, Watcher,
};
use notify::{
    Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
};
use url::Url;

fn is_non_regular_special(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let ft = meta.file_type();
    !ft.is_file() && !ft.is_dir() && !ft.is_symlink()
}

fn should_report(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Any
    )
}

fn relative_posix(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        let s = comp.as_os_str().to_str()?;
        parts.push(s);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Start watching `filename` via `notify` and forward matching events to `watcher`.
///
/// Mirrors `packages/fs/node/src/watcher.ts:L8-L39`:
/// - For a single file (or non-directory), watches its parent directory non-recursively
///   so atomic replace-via-rename events are not lost.
/// - Excludes special entries (such as FIFOs) that are neither file, directory, nor symlink.
/// - Applies `watcher.options().filter` to paths relative to a watched directory.
pub fn watch_path(watcher: Arc<Watcher>, filename: PathBuf) -> FsResult<WatchDisposer> {
    let keep: Option<FilterPredicate> = match watcher.options().filter.as_ref() {
        Some(filter) => Some(create_filter(filter)?),
        None => None,
    };

    let filename = std::fs::canonicalize(&filename).unwrap_or(filename);
    let is_file = !std::fs::metadata(&filename)
        .map(|m| m.is_dir())
        .unwrap_or(false);
    let root = if is_file {
        filename
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| filename.clone())
    } else {
        filename.clone()
    };
    // Canonicalize root so notify's event paths match `root` and `filename` on macOS/Linux.
    let canonical_root = std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
    let target_file = if is_file {
        filename
            .file_name()
            .map(|name| canonical_root.join(name))
            .unwrap_or_else(|| filename.clone())
    } else {
        canonical_root.clone()
    };

    let watcher_cb = Arc::clone(&watcher);
    let root_cb = canonical_root.clone();
    let target_cb = target_file.clone();

    let mut notify_watcher = RecommendedWatcher::new(
        move |res: notify::Result<Event>| match res {
            Ok(event) => {
                if !should_report(&event.kind) {
                    return;
                }
                for path in event.paths {
                    if is_non_regular_special(&path) {
                        continue;
                    }
                    if is_file {
                        if path != target_cb {
                            continue;
                        }
                    } else if let Some(ref pred) = keep {
                        let Some(rel) = relative_posix(&root_cb, &path) else {
                            continue;
                        };
                        let is_dir = std::fs::metadata(&path)
                            .map(|m| m.is_dir())
                            .unwrap_or(false);
                        // Check ancestors as well as the entry itself.
                        let mut kept = true;
                        let segments: Vec<&str> = rel.split('/').collect();
                        for end in 1..=segments.len() {
                            let prefix = segments[..end].join("/");
                            let seg_is_dir = end < segments.len() || is_dir;
                            if !pred(&prefix, seg_is_dir) {
                                kept = false;
                                break;
                            }
                        }
                        if !kept {
                            continue;
                        }
                    }
                    if let Ok(url) = Url::from_file_path(&path) {
                        watcher_cb.emit_change(url);
                    }
                }
            }
            Err(err) => {
                watcher_cb.emit_error(
                    FsError::new(
                        FsErrorCode::Unknown,
                        Some(watcher_cb.url().clone()),
                        err.to_string(),
                    )
                    .with_cause(err),
                );
            }
        },
        Config::default(),
    )
    .map_err(|err| {
        FsError::new(
            FsErrorCode::Unknown,
            Some(watcher.url().clone()),
            err.to_string(),
        )
        .with_cause(err)
    })?;

    let mode = if is_file {
        RecursiveMode::NonRecursive
    } else {
        RecursiveMode::Recursive
    };
    notify_watcher.watch(&canonical_root, mode).map_err(|err| {
        FsError::new(
            FsErrorCode::Unknown,
            Some(watcher.url().clone()),
            err.to_string(),
        )
        .with_cause(err)
    })?;

    watcher.emit_ready();

    let holder = Mutex::new(Some(notify_watcher));
    Ok(Box::new(move || {
        let _ = holder.lock().unwrap_or_else(|e| e.into_inner()).take();
    }))
}
