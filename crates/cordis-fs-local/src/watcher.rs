use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cordis_fs::{
    create_filter, FilterPredicate, FsError, FsErrorCode, FsResult, WatchDisposer, WatchFilter,
    Watcher,
};
use notify::{
    Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
};
use url::Url;

use crate::error::{classify_io_error, Operation};

/// Map a [`notify::ErrorKind`] to an [`FsErrorCode`].
pub fn classify_notify_error(kind: &notify::ErrorKind) -> FsErrorCode {
    match kind {
        notify::ErrorKind::PathNotFound => FsErrorCode::NotFound,
        notify::ErrorKind::MaxFilesWatch => FsErrorCode::Busy,
        notify::ErrorKind::Io(io_err) => classify_io_error(io_err, Operation::Stat),
        notify::ErrorKind::WatchNotFound
        | notify::ErrorKind::InvalidConfig(_)
        | notify::ErrorKind::Generic(_) => FsErrorCode::Unknown,
    }
}

/// Convert a [`notify::Error`] into an [`FsError`] preserving the original error as cause.
pub fn notify_error_to_fs_error(err: notify::Error, url: &Url) -> FsError {
    let code = classify_notify_error(&err.kind);
    let message = err.to_string();
    FsError::new(code, Some(url.clone()), message).with_cause(err)
}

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

enum CompiledFilter {
    Patterns(FilterPredicate),
    Predicate(FilterPredicate),
}

fn compile_filter(filter: &WatchFilter) -> FsResult<CompiledFilter> {
    let pred = create_filter(filter)?;
    Ok(match filter {
        WatchFilter::Patterns(_) => CompiledFilter::Patterns(pred),
        WatchFilter::Predicate(_) => CompiledFilter::Predicate(pred),
    })
}

fn passes_filter(filter: &CompiledFilter, rel: &str, is_dir: bool) -> bool {
    match filter {
        CompiledFilter::Patterns(pred) => pred(rel, is_dir),
        CompiledFilter::Predicate(pred) => {
            for (pos, _) in rel.match_indices('/') {
                if !pred(&rel[..pos], true) {
                    return false;
                }
            }
            pred(rel, is_dir)
        }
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
    let keep: Option<CompiledFilter> = match watcher.options().filter.as_ref() {
        Some(filter) => Some(compile_filter(filter)?),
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
                    } else if let Some(ref filter) = keep {
                        let Some(rel) = relative_posix(&root_cb, &path) else {
                            continue;
                        };
                        let is_dir = std::fs::metadata(&path)
                            .map(|m| m.is_dir())
                            .unwrap_or(false);
                        if !passes_filter(filter, &rel, is_dir) {
                            continue;
                        }
                    }
                    if let Ok(url) = Url::from_file_path(&path) {
                        watcher_cb.emit_change(url);
                    }
                }
            }
            Err(err) => {
                watcher_cb.emit_error(notify_error_to_fs_error(err, watcher_cb.url()));
            }
        },
        Config::default(),
    )
    .map_err(|err| notify_error_to_fs_error(err, watcher.url()))?;

    let mode = if is_file {
        RecursiveMode::NonRecursive
    } else {
        RecursiveMode::Recursive
    };
    notify_watcher
        .watch(&canonical_root, mode)
        .map_err(|err| notify_error_to_fs_error(err, watcher.url()))?;

    watcher.emit_ready();

    let holder = Mutex::new(Some(notify_watcher));
    Ok(Box::new(move || {
        let _ = holder.lock().unwrap_or_else(|e| e.into_inner()).take();
    }))
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::io;

    use cordis_fs::WatchOptions;

    use super::*;

    #[test]
    fn classify_notify_error_maps_known_and_io_variants() {
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::PathNotFound),
            FsErrorCode::NotFound
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::MaxFilesWatch),
            FsErrorCode::Busy
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "permission denied",
            ))),
            FsErrorCode::PermissionDenied
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "not found",
            ))),
            FsErrorCode::NotFound
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::Io(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "busy",
            ))),
            FsErrorCode::Busy
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::WatchNotFound),
            FsErrorCode::Unknown
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::InvalidConfig(Config::default())),
            FsErrorCode::Unknown
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::Generic("unexpected".to_owned())),
            FsErrorCode::Unknown
        );
    }

    #[test]
    fn notify_error_to_fs_error_attaches_url_and_cause() {
        let url = Url::parse("file:///workspace/watched").unwrap();
        let notify_err = notify::Error::new(notify::ErrorKind::MaxFilesWatch);
        let expected_msg = notify_err.to_string();

        let fs_err = notify_error_to_fs_error(notify_err, &url);
        assert_eq!(fs_err.code, FsErrorCode::Busy);
        assert_eq!(fs_err.url(), Some(&url));
        assert_eq!(fs_err.message, expected_msg);
        assert!(fs_err.cause().is_some());
        assert!(fs_err.source().is_some());
        assert!(fs_err.to_string().contains(url.as_str()));
    }

    #[test]
    fn watch_path_missing_target_returns_not_found_with_url_and_cause() {
        let missing = std::env::temp_dir()
            .join(format!("cordis-missing-watch-{}", std::process::id()))
            .join("nonexistent.txt");
        let url = Url::from_file_path(&missing).unwrap();
        let watcher = Arc::new(Watcher::new(url.clone(), WatchOptions::default()));

        let err = match watch_path(watcher, missing) {
            Ok(disposer) => {
                disposer();
                panic!("expected watching a nonexistent path to fail");
            }
            Err(err) => err,
        };
        assert_eq!(err.code, FsErrorCode::NotFound);
        assert_eq!(err.url(), Some(&url));
        assert!(err.cause().is_some());
        assert!(err.to_string().contains(url.as_str()));
    }

    #[test]
    fn passes_filter_handles_trailing_negated_patterns_and_custom_predicates() {
        let patterns = compile_filter(&WatchFilter::Patterns(vec![
            "**".to_owned(),
            "!node_modules".to_owned(),
        ]))
        .unwrap();
        assert!(!passes_filter(&patterns, "node_modules", true));
        assert!(!passes_filter(
            &patterns,
            "node_modules/pkg/index.js",
            false
        ));
        assert!(passes_filter(&patterns, "src/index.ts", false));

        let predicate = compile_filter(&WatchFilter::Predicate(Arc::new(|rel, is_dir| {
            !(is_dir && rel == "ignored")
        })))
        .unwrap();
        assert!(!passes_filter(&predicate, "ignored", true));
        assert!(!passes_filter(&predicate, "ignored/nested/file.txt", false));
        assert!(passes_filter(&predicate, "kept/nested/file.txt", false));
    }
}
