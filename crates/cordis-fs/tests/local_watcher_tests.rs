#![cfg(all(feature = "local", not(target_arch = "wasm32")))]

use cordis_core::lock::lock;
use std::error::Error as _;
use std::io;

use cordis_fs::{WatchFilter, WatchOptions};
use notify::event::{AccessKind, CreateKind, DataChange, ModifyKind, RemoveKind};

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant as StdInstant};

use cordis_fs::{
    FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsPolicy, WatchEvent, WatchEventKind,
    Watcher,
};
use notify::{Config, Event, EventKind, RecursiveMode};
use url::Url;

use cordis_fs::local::watcher::__test_support::{
    DebounceQueue, EventProcessor, OsWatcher, WatchMsg, WatchRegistry, compile_filter,
    map_event_kind, merge_event_kind, passes_filter, policy_permits_path, register_dir_tree,
    run_async_event_loop, run_event_loop, unwatch_dir_tree,
};
use cordis_fs::local::watcher::{classify_notify_error, notify_error_to_fs_error, watch_path};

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

#[test]
fn map_event_kind_maps_create_modify_remove_and_any() {
    assert_eq!(
        map_event_kind(&EventKind::Create(CreateKind::File)),
        Some(WatchEventKind::Create)
    );
    assert_eq!(
        map_event_kind(&EventKind::Modify(ModifyKind::Data(DataChange::Content))),
        Some(WatchEventKind::Modify)
    );
    assert_eq!(
        map_event_kind(&EventKind::Remove(RemoveKind::File)),
        Some(WatchEventKind::Remove)
    );
    assert_eq!(map_event_kind(&EventKind::Any), Some(WatchEventKind::Any));
    assert_eq!(map_event_kind(&EventKind::Access(AccessKind::Any)), None);
    assert_eq!(map_event_kind(&EventKind::Other), None);
}

#[test]
fn merge_event_kind_preserves_most_significant_transition() {
    assert_eq!(
        merge_event_kind(WatchEventKind::Create, WatchEventKind::Modify),
        WatchEventKind::Create
    );
    assert_eq!(
        merge_event_kind(WatchEventKind::Modify, WatchEventKind::Remove),
        WatchEventKind::Remove
    );
    assert_eq!(
        merge_event_kind(WatchEventKind::Create, WatchEventKind::Remove),
        WatchEventKind::Remove
    );
    assert_eq!(
        merge_event_kind(WatchEventKind::Remove, WatchEventKind::Create),
        WatchEventKind::Create
    );
    assert_eq!(
        merge_event_kind(WatchEventKind::Modify, WatchEventKind::Modify),
        WatchEventKind::Modify
    );
    assert_eq!(
        merge_event_kind(WatchEventKind::Any, WatchEventKind::Modify),
        WatchEventKind::Modify
    );
    assert_eq!(
        merge_event_kind(WatchEventKind::Modify, WatchEventKind::Any),
        WatchEventKind::Modify
    );
    assert_eq!(
        merge_event_kind(WatchEventKind::CreateDir, WatchEventKind::RemoveDir),
        WatchEventKind::RemoveDir
    );
    assert_eq!(
        merge_event_kind(WatchEventKind::RemoveDir, WatchEventKind::CreateDir),
        WatchEventKind::CreateDir
    );
}

type SharedPathLog = Arc<Mutex<Vec<PathBuf>>>;
type SharedFailMap = Arc<Mutex<HashMap<PathBuf, notify::ErrorKind>>>;

struct MockOsWatcher {
    watched: SharedPathLog,
    unwatched: SharedPathLog,
    fail_watch: SharedFailMap,
}

impl MockOsWatcher {
    fn new() -> (Self, SharedPathLog, SharedPathLog, SharedFailMap) {
        let watched = Arc::new(Mutex::new(Vec::new()));
        let unwatched = Arc::new(Mutex::new(Vec::new()));
        let fail_watch = Arc::new(Mutex::new(HashMap::new()));
        (
            Self {
                watched: Arc::clone(&watched),
                unwatched: Arc::clone(&unwatched),
                fail_watch: Arc::clone(&fail_watch),
            },
            watched,
            unwatched,
            fail_watch,
        )
    }
}

impl OsWatcher for MockOsWatcher {
    fn watch(&mut self, path: &Path, _recursive_mode: RecursiveMode) -> notify::Result<()> {
        if let Some(kind) = lock(&self.fail_watch).get(path) {
            let err_kind = match kind {
                notify::ErrorKind::MaxFilesWatch => notify::ErrorKind::MaxFilesWatch,
                notify::ErrorKind::PathNotFound => notify::ErrorKind::PathNotFound,
                _ => notify::ErrorKind::Generic("mock watch failure".to_owned()),
            };
            return Err(notify::Error::new(err_kind));
        }
        lock(&self.watched).push(path.to_path_buf());
        Ok(())
    }

    fn unwatch(&mut self, path: &Path) -> notify::Result<()> {
        lock(&self.unwatched).push(path.to_path_buf());
        Ok(())
    }
}

fn make_temp_dir(label: &str) -> PathBuf {
    use std::sync::atomic::AtomicU64;
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-watcher-unit-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::canonicalize(&dir).unwrap()
}

#[test]
fn debounce_queue_handles_10000_event_burst_without_quadratic_scans() {
    let mut queue = DebounceQueue::default();
    let base = StdInstant::now();

    // Push 10,000 events across 5,000 paths (2 coalesced updates per path)
    for i in 0..5_000usize {
        let path = PathBuf::from(format!("/workspace/file_{i}.txt"));
        let url = Url::parse(&format!("file:///workspace/file_{i}.txt")).unwrap();
        queue.push(
            path.clone(),
            WatchEvent {
                url: url.clone(),
                kind: WatchEventKind::Create,
            },
            base + Duration::from_millis(10 + (i % 50) as u64),
        );
        queue.push(
            path,
            WatchEvent {
                url,
                kind: WatchEventKind::Modify,
            },
            base + Duration::from_millis(60 + (i % 50) as u64),
        );
    }

    assert_eq!(queue.len(), 5_000);
    // Earliest valid deadline is base + 60ms (stale 10ms entries are skipped lazily)
    assert_eq!(
        queue.peek_deadline(),
        Some(base + Duration::from_millis(60))
    );

    // Pop half at base + 84ms
    let mut ready = Vec::new();
    queue.pop_expired(base + Duration::from_millis(84), &mut ready);
    assert_eq!(ready.len(), 2_500);
    assert!(ready.iter().all(|ev| ev.kind == WatchEventKind::Create));

    // Pop remainder at base + 120ms
    queue.pop_expired(base + Duration::from_millis(120), &mut ready);
    assert_eq!(ready.len(), 5_000);
    assert_eq!(queue.len(), 0);
    assert_eq!(queue.peek_deadline(), None);

    // Every unique path was emitted exactly once
    let unique_urls: HashSet<Url> = ready.into_iter().map(|ev| ev.url).collect();
    assert_eq!(unique_urls.len(), 5_000);
}

#[test]
fn unwatch_dir_tree_touches_only_removed_subtree_among_1000_siblings() {
    let (mock, _watched, unwatched, _fail) = MockOsWatcher::new();
    let mut registry = WatchRegistry::new(Box::new(mock));

    let root = PathBuf::from("/workspace");
    registry
        .register_dir(root.clone(), root.clone(), None)
        .unwrap();

    for i in 0..1_000usize {
        let sib = root.join(format!("sib_{i:04}"));
        registry
            .register_dir(sib.clone(), sib, Some(&root))
            .unwrap();
    }

    let target = root.join("sib_0500");
    for c in 0..5usize {
        let child = target.join(format!("child_{c}"));
        registry
            .register_dir(child.clone(), child, Some(&target))
            .unwrap();
    }

    assert_eq!(registry.watched_logical_dirs().len(), 1 + 1_000 + 5);

    assert!(unwatch_dir_tree(&mut registry, &target));

    let unwatched_list = lock(&unwatched).clone();
    assert_eq!(
        unwatched_list.len(),
        6,
        "expected only target + 5 children to be unwatched, got {}",
        unwatched_list.len()
    );
    assert!(unwatched_list.contains(&target));
    for c in 0..5usize {
        assert!(unwatched_list.contains(&target.join(format!("child_{c}"))));
    }
    assert_eq!(registry.watched_logical_dirs().len(), 1 + 999);
    assert!(!registry.watched_logical_dirs().contains(&target));
    assert!(
        registry
            .watched_logical_dirs()
            .contains(&root.join("sib_0499"))
    );
    assert!(
        registry
            .watched_logical_dirs()
            .contains(&root.join("sib_0501"))
    );
}

#[test]
fn register_dir_tree_propagates_max_files_watch_error_for_subdir_and_fails_fast_on_root() {
    let root = make_temp_dir("max-watch");
    let ok_dir = root.join("ok");
    let fail_dir = root.join("overflow");
    std::fs::create_dir_all(&ok_dir).unwrap();
    std::fs::create_dir_all(&fail_dir).unwrap();

    let root_url = Url::from_directory_path(&root).unwrap();
    let watcher = Arc::new(Watcher::new(root_url.clone(), WatchOptions::default()));
    let errors = Arc::new(Mutex::new(Vec::<FsError>::new()));
    let err_cb = Arc::clone(&errors);
    let _unsub = watcher.on_error(move |err| lock(&err_cb).push(err));

    let (mock, _watched, _unwatched, fail_watch) = MockOsWatcher::new();
    lock(&fail_watch).insert(fail_dir.clone(), notify::ErrorKind::MaxFilesWatch);

    let mut registry = WatchRegistry::new(Box::new(mock));
    let stop_flag = AtomicBool::new(false);
    let mut scan_errors = Vec::new();
    register_dir_tree(
        &mut registry,
        &root,
        &root,
        None,
        None,
        None,
        watcher.url(),
        true,
        false,
        &stop_flag,
        &mut scan_errors,
    )
    .unwrap();
    for err in scan_errors {
        watcher.emit_error(err);
    }

    let captured = lock(&errors).clone();
    assert_eq!(captured.len(), 1, "expected 1 subdir error: {captured:?}");
    assert_eq!(captured[0].code, FsErrorCode::Busy);
    assert_eq!(
        captured[0].url(),
        Some(&Url::from_directory_path(&fail_dir).unwrap())
    );
    assert!(registry.watched_logical_dirs().contains(&ok_dir));
    assert!(!registry.watched_logical_dirs().contains(&fail_dir));

    // Fail fast on root when strict_start is true
    let (mock_root, _w, _u, fail_root) = MockOsWatcher::new();
    lock(&fail_root).insert(root.clone(), notify::ErrorKind::MaxFilesWatch);
    let mut reg_root = WatchRegistry::new(Box::new(mock_root));
    let mut root_errors = Vec::new();
    let err = register_dir_tree(
        &mut reg_root,
        &root,
        &root,
        None,
        None,
        None,
        watcher.url(),
        true,
        false,
        &stop_flag,
        &mut root_errors,
    )
    .unwrap_err();
    assert_eq!(err.code, FsErrorCode::Busy);
    assert_eq!(err.url(), Some(&root_url));

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn register_dir_tree_propagates_permission_denied_for_unreadable_subdir() {
    use std::os::unix::fs::PermissionsExt;

    // Skip if running as root (UID 0 bypasses 0o000 permissions).
    #[allow(unsafe_code)]
    let is_root = unsafe { libc::geteuid() == 0 };
    if is_root {
        return;
    }

    let root = make_temp_dir("unreadable");
    let secret = root.join("secret");
    std::fs::create_dir_all(&secret).unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();

    let root_url = Url::from_directory_path(&root).unwrap();
    let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
    let errors = Arc::new(Mutex::new(Vec::<FsError>::new()));
    let err_cb = Arc::clone(&errors);
    let _unsub = watcher.on_error(move |err| lock(&err_cb).push(err));

    let (mock, _w, _u, _f) = MockOsWatcher::new();
    let mut registry = WatchRegistry::new(Box::new(mock));
    let stop_flag = AtomicBool::new(false);
    let mut scan_errors = Vec::new();
    register_dir_tree(
        &mut registry,
        &root,
        &root,
        None,
        None,
        None,
        watcher.url(),
        true,
        false,
        &stop_flag,
        &mut scan_errors,
    )
    .unwrap();
    for err in scan_errors {
        watcher.emit_error(err);
    }

    // Restore permissions before assertions so cleanup always succeeds
    let _ = std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o755));
    let _ = std::fs::remove_dir_all(&root);

    let captured = lock(&errors).clone();
    assert_eq!(
        captured.len(),
        1,
        "expected PermissionDenied error for unreadable subdir: {captured:?}"
    );
    assert_eq!(captured[0].code, FsErrorCode::PermissionDenied);
    assert_eq!(
        captured[0].url(),
        Some(&Url::from_directory_path(&secret).unwrap())
    );
}

#[test]
fn overflow_flag_emits_coalesced_busy_error_in_event_loop() {
    let root = make_temp_dir("overflow-loop");
    let root_url = Url::from_directory_path(&root).unwrap();
    let watcher = Arc::new(Watcher::new(root_url.clone(), WatchOptions::default()));
    let errors = Arc::new(Mutex::new(Vec::<FsError>::new()));
    let err_cb = Arc::clone(&errors);
    let _unsub = watcher.on_error(move |err| lock(&err_cb).push(err));

    let (mock, _w, _u, _f) = MockOsWatcher::new();
    let registry = Arc::new(Mutex::new(WatchRegistry::new(Box::new(mock))));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let processor = EventProcessor {
        watcher: Arc::downgrade(&watcher),
        registry,
        canonical_root: root.clone(),
        target_file: root.clone(),
        is_file: false,
        keep: None,
        stop_flag: Arc::clone(&stop_flag),
    };

    let (tx, rx) = mpsc::sync_channel::<WatchMsg>(1);
    let overflow = Arc::new(AtomicBool::new(true));
    tx.try_send(WatchMsg::Dispose).unwrap();

    run_event_loop(processor, rx, None, overflow, stop_flag);

    let captured = lock(&errors).clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].code, FsErrorCode::Busy);
    assert_eq!(captured[0].url(), Some(&root_url));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn event_processor_drops_directory_modify_events_in_dir_and_file_modes() {
    let root = make_temp_dir("drop-dir-modify");
    let sub = root.join("sub");
    std::fs::create_dir_all(&sub).unwrap();

    let root_url = Url::from_directory_path(&root).unwrap();
    let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
    let (mock, _w, _u, _f) = MockOsWatcher::new();
    let mut reg = WatchRegistry::new(Box::new(mock));
    reg.register_dir(root.clone(), root.clone(), None).unwrap();
    reg.register_dir(sub.clone(), sub.clone(), Some(&root))
        .unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let stop_flag = Arc::new(AtomicBool::new(false));

    // Directory watch mode
    let dir_processor = EventProcessor {
        watcher: Arc::downgrade(&watcher),
        registry: Arc::clone(&registry),
        canonical_root: root.clone(),
        target_file: root.clone(),
        is_file: false,
        keep: None,
        stop_flag: Arc::clone(&stop_flag),
    };
    let modify_dir = Event::new(EventKind::Modify(ModifyKind::Metadata(
        notify::event::MetadataKind::Any,
    )))
    .add_path(sub.clone());
    assert!(dir_processor.process(modify_dir).is_empty());

    let any_dir = Event::new(EventKind::Any).add_path(sub.clone());
    assert!(dir_processor.process(any_dir).is_empty());

    // Single-file watch mode targeting a path that is a directory
    let file_processor = EventProcessor {
        watcher: Arc::downgrade(&watcher),
        registry,
        canonical_root: root.clone(),
        target_file: sub.clone(),
        is_file: true,
        keep: None,
        stop_flag,
    };
    let modify_target_dir = Event::new(EventKind::Modify(ModifyKind::Any)).add_path(sub);
    assert!(file_processor.process(modify_target_dir).is_empty());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn watch_registry_refcounts_shared_canonical_symlink_targets() {
    let (mock, watched, unwatched, _fail) = MockOsWatcher::new();
    let mut registry = WatchRegistry::new(Box::new(mock));

    let root = PathBuf::from("/workspace");
    let target = PathBuf::from("/external/shared");
    let alias1 = root.join("alias1");
    let alias2 = root.join("alias2");

    registry
        .register_dir(root.clone(), root.clone(), None)
        .unwrap();
    registry
        .register_dir(alias1.clone(), target.clone(), Some(&root))
        .unwrap();
    registry
        .register_dir(alias2.clone(), target.clone(), Some(&root))
        .unwrap();

    // OS watch on `target` was registered only ONCE despite 2 logical aliases
    assert_eq!(lock(&watched).iter().filter(|p| *p == &target).count(), 1);
    assert_eq!(registry.watched_canonical_dirs().len(), 2);

    // Events on `/external/shared/a.txt` fan out to BOTH logical aliases in O(1)
    let mapped = registry.map_canonical_event_path(&target.join("a.txt"));
    assert_eq!(mapped.len(), 2);
    assert!(mapped.contains(&alias1.join("a.txt")));
    assert!(mapped.contains(&alias2.join("a.txt")));

    // Removing first alias decrements refcount to 1 without unwatching OS handle
    assert!(unwatch_dir_tree(&mut registry, &alias1));
    assert!(lock(&unwatched).is_empty());
    assert!(registry.watched_canonical_dirs().contains(&target));

    // Removing second alias drops refcount to 0 and unwatches OS handle
    assert!(unwatch_dir_tree(&mut registry, &alias2));
    assert_eq!(lock(&unwatched).as_slice(), &[target]);
    assert!(
        !registry
            .watched_canonical_dirs()
            .contains(&PathBuf::from("/external/shared"))
    );
}

#[cfg(unix)]
#[test]
fn register_dir_tree_terminates_immediately_on_cyclic_symlinks() {
    use std::os::unix::fs::symlink;

    let root = make_temp_dir("cyclic-symlinks");
    let dir_a = root.join("a");
    let dir_b = root.join("b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();

    // Self-cycle, root-cycle, and mutual cycle
    symlink(&root, dir_a.join("to_root")).unwrap();
    symlink(&dir_a, dir_a.join("to_self")).unwrap();
    symlink(&dir_b, dir_a.join("to_b")).unwrap();
    symlink(&dir_a, dir_b.join("to_a")).unwrap();

    let root_url = Url::from_directory_path(&root).unwrap();
    let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
    let (mock, watched, _unwatched, _fail) = MockOsWatcher::new();
    let mut registry = WatchRegistry::new(Box::new(mock));
    let stop_flag = AtomicBool::new(false);

    let mut scan_errors = Vec::new();
    register_dir_tree(
        &mut registry,
        &root,
        &root,
        None,
        None,
        None,
        watcher.url(),
        true,
        false,
        &stop_flag,
        &mut scan_errors,
    )
    .unwrap();

    // Each canonical directory (`root`, `dir_a`, `dir_b`) must be OS-watched exactly once
    let watched_list = lock(&watched).clone();
    let unique_watched: HashSet<PathBuf> = watched_list.iter().cloned().collect();
    assert_eq!(
        watched_list.len(),
        unique_watched.len(),
        "duplicate OS watches registered: {watched_list:?}"
    );
    assert!(unique_watched.contains(&root));
    assert!(unique_watched.contains(&dir_a));
    assert!(unique_watched.contains(&dir_b));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn dropping_watcher_exits_event_loop_and_disposes_registry() {
    let root = make_temp_dir("drop-loop-exit");
    let root_url = Url::from_directory_path(&root).unwrap();
    let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));

    let (mock, _w, unwatched, _f) = MockOsWatcher::new();
    let mut reg = WatchRegistry::new(Box::new(mock));
    reg.register_dir(root.clone(), root.clone(), None).unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let stop_flag = Arc::new(AtomicBool::new(false));

    let processor = EventProcessor {
        watcher: Arc::downgrade(&watcher),
        registry: Arc::clone(&registry),
        canonical_root: root.clone(),
        target_file: root.clone(),
        is_file: false,
        keep: None,
        stop_flag: Arc::clone(&stop_flag),
    };

    let (_tx, rx) = mpsc::sync_channel::<WatchMsg>(4);
    let overflow = Arc::new(AtomicBool::new(false));

    // Drop watcher before running the event loop; loop must exit immediately,
    // set stop_flag, and dispose registry without requiring Dispose message.
    drop(watcher);

    run_event_loop(processor, rx, None, overflow, Arc::clone(&stop_flag));

    assert!(stop_flag.load(Ordering::Acquire));
    assert!(lock(&registry).watched_logical_dirs().is_empty());
    assert_eq!(lock(&unwatched).as_slice(), std::slice::from_ref(&root));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn on_error_calling_dispose_during_scan_does_not_deadlock() {
    let root = make_temp_dir("on-error-dispose");
    let new_dir = root.join("created");
    let fail_sub = new_dir.join("overflow");
    std::fs::create_dir_all(&fail_sub).unwrap();

    let root_url = Url::from_directory_path(&root).unwrap();
    let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));

    let (mock, _w, _u, fail_watch) = MockOsWatcher::new();
    lock(&fail_watch).insert(fail_sub.clone(), notify::ErrorKind::MaxFilesWatch);

    let mut reg = WatchRegistry::new(Box::new(mock));
    reg.register_dir(root.clone(), root.clone(), None).unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let stop_flag = Arc::new(AtomicBool::new(false));

    // Wire a disposer matching session.rs that acquires registry.lock().
    let reg_dispose = Arc::clone(&registry);
    let stop_dispose = Arc::clone(&stop_flag);
    assert!(
        watcher
            .set_disposer(Some(Box::new(move || {
                stop_dispose.store(true, Ordering::Release);
                let mut reg = reg_dispose.lock().unwrap_or_else(|e| e.into_inner());
                reg.dispose();
            })))
            .is_none()
    );

    let disposed_in_callback = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&disposed_in_callback);
    let weak_watcher = Arc::downgrade(&watcher);
    let _unsub = watcher.on_error(move |_err| {
        if let Some(w) = weak_watcher.upgrade() {
            w.dispose();
            flag.store(true, Ordering::SeqCst);
        }
    });

    let processor = EventProcessor {
        watcher: Arc::downgrade(&watcher),
        registry: Arc::clone(&registry),
        canonical_root: root.clone(),
        target_file: root.clone(),
        is_file: false,
        keep: None,
        stop_flag: Arc::clone(&stop_flag),
    };

    // Processing the Create event for `new_dir` scans `new_dir` under registry.lock()
    // and hits `fail_watch` on `fail_sub`. Emitting the error must happen AFTER
    // releasing registry.lock() so `w.dispose()` inside on_error does not deadlock.
    let create_dir_event =
        Event::new(EventKind::Create(CreateKind::Folder)).add_path(new_dir.clone());
    let _ = processor.process(create_dir_event);

    assert!(disposed_in_callback.load(Ordering::SeqCst));
    assert!(watcher.is_closed());
    assert!(stop_flag.load(Ordering::Acquire));
    assert!(lock(&registry).watched_logical_dirs().is_empty());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn policy_permits_path_fails_closed_on_unconvertible_relative_path() {
    let policy = FsPolicy::compile(FsIntercept::allow("file:///", FsPermissionSet::ALL)).unwrap();
    // Relative paths cannot be converted via Url::from_file_path / Url::from_directory_path.
    assert!(!policy_permits_path(
        Some(&policy),
        Path::new("relative/dir"),
        true
    ));
    assert!(!policy_permits_path(
        Some(&policy),
        Path::new("relative/file.txt"),
        false
    ));
    // Without an active policy, permits returns true.
    assert!(policy_permits_path(None, Path::new("relative/dir"), true));
}

#[cfg(unix)]
#[test]
fn register_dir_tree_and_processor_gate_out_of_policy_symlinks_without_registering_refcounts() {
    use std::os::unix::fs::symlink;

    let root = make_temp_dir("policy-symlink-gate");
    let allowed = root.join("allowed");
    let internal_sub = allowed.join("sub");
    let secret = root.join("secret");
    std::fs::create_dir_all(&internal_sub).unwrap();
    std::fs::create_dir_all(&secret).unwrap();
    std::fs::write(allowed.join("inner.txt"), "ok").unwrap();
    std::fs::write(internal_sub.join("sub_file.txt"), "ok-sub").unwrap();
    std::fs::write(secret.join("preexisting_canary.txt"), "secret").unwrap();

    // Pre-existing out-of-policy symlinks and allowed internal symlinks
    symlink(&secret, allowed.join("dir_escape")).unwrap();
    symlink(
        secret.join("preexisting_canary.txt"),
        allowed.join("file_escape"),
    )
    .unwrap();
    symlink(&internal_sub, allowed.join("internal_dir_link")).unwrap();
    symlink(
        allowed.join("inner.txt"),
        allowed.join("internal_file_link"),
    )
    .unwrap();

    let allowed_url = Url::from_directory_path(&allowed).unwrap();
    let policy = Arc::new(
        FsPolicy::compile(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap(),
    );
    let watcher = Arc::new(
        Watcher::new(allowed_url.clone(), WatchOptions::default())
            .with_policy(Some(Arc::clone(&policy))),
    );

    let (mock, watched, _unwatched, _fail) = MockOsWatcher::new();
    let mut reg = WatchRegistry::new(Box::new(mock));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut scan_errors = Vec::new();

    let discovered = register_dir_tree(
        &mut reg,
        &allowed,
        &allowed,
        None,
        None,
        Some(&policy),
        watcher.url(),
        true,
        true,
        &stop_flag,
        &mut scan_errors,
    )
    .unwrap();

    assert!(scan_errors.is_empty());
    // Out-of-policy canonical target `secret` must NEVER be in canonical_refcounts or OS watches.
    assert!(!reg.watched_canonical_dirs().contains(&secret));
    assert!(!lock(&watched).contains(&secret));
    assert!(
        !reg.watched_logical_dirs()
            .contains(&allowed.join("dir_escape"))
    );
    // Allowed dirs and internal directory symlink must be registered.
    assert!(reg.watched_canonical_dirs().contains(&allowed));
    assert!(reg.watched_canonical_dirs().contains(&internal_sub));
    assert!(
        reg.watched_logical_dirs()
            .contains(&allowed.join("internal_dir_link"))
    );
    // Discovered files must include internal files/symlinks and exclude out-of-policy file/dir symlinks.
    assert!(discovered.contains(&allowed.join("inner.txt")));
    assert!(discovered.contains(&allowed.join("internal_file_link")));
    assert!(!discovered.contains(&allowed.join("file_escape")));
    assert!(
        !discovered
            .iter()
            .any(|p| p.to_string_lossy().contains("preexisting_canary"))
    );

    // Now test EventProcessor with dynamically created out-of-policy directory and file symlinks.
    let registry = Arc::new(Mutex::new(reg));
    let processor = EventProcessor {
        watcher: Arc::downgrade(&watcher),
        registry: Arc::clone(&registry),
        canonical_root: allowed.clone(),
        target_file: allowed.clone(),
        is_file: false,
        keep: None,
        stop_flag: Arc::clone(&stop_flag),
    };

    let dyn_escape = allowed.join("dyn_escape");
    symlink(&secret, &dyn_escape).unwrap();
    let create_dyn_escape =
        Event::new(EventKind::Create(CreateKind::Folder)).add_path(dyn_escape.clone());
    let emitted = processor.process(create_dyn_escape);
    assert!(
        emitted.is_empty(),
        "dynamic out-of-policy directory symlink must emit no events, got: {emitted:?}"
    );
    assert!(
        !lock(&registry).watched_canonical_dirs().contains(&secret),
        "dynamic out-of-policy symlink target must never enter canonical_refcounts"
    );

    let dyn_file_escape = allowed.join("dyn_file_escape");
    symlink(secret.join("preexisting_canary.txt"), &dyn_file_escape).unwrap();
    let create_dyn_file = Event::new(EventKind::Create(CreateKind::File)).add_path(dyn_file_escape);
    let emitted_file = processor.process(create_dyn_file);
    assert!(
        emitted_file.is_empty(),
        "dynamic out-of-policy file symlink must emit no events, got: {emitted_file:?}"
    );

    // Retargeting a previously watched in-policy symlink to an out-of-policy directory must
    // unwatch the stale registration and emit no events.
    let retarget_link = allowed.join("internal_dir_link");
    std::fs::remove_file(&retarget_link).unwrap();
    symlink(&secret, &retarget_link).unwrap();
    let modify_retarget =
        Event::new(EventKind::Modify(ModifyKind::Any)).add_path(retarget_link.clone());
    let emitted_retarget = processor.process(modify_retarget);
    assert!(emitted_retarget.is_empty());
    assert!(
        !lock(&registry)
            .watched_logical_dirs()
            .contains(&retarget_link),
        "retargeted symlink must be unwatched"
    );
    assert!(!lock(&registry).watched_canonical_dirs().contains(&secret));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn sync_event_loop_honors_stop_flag_set_during_process() {
    let root = make_temp_dir("sync-stop-during-process");
    let file = root.join("a.txt");
    std::fs::write(&file, "hello").unwrap();

    let root_url = Url::from_directory_path(&root).unwrap();
    let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
    let emitted = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let emitted_cb = Arc::clone(&emitted);
    let _unsub = watcher.on_event(move |ev| lock(&emitted_cb).push(ev));

    let (mock, _w, unwatched, _f) = MockOsWatcher::new();
    let mut reg = WatchRegistry::new(Box::new(mock));
    reg.register_dir(root.clone(), root.clone(), None).unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let stop_flag = Arc::new(AtomicBool::new(false));

    // Flip stop_flag inside the filter predicate while processor.process(event) is running,
    // keeping watcher open so only the post-process stop_flag check can stop emission.
    let stop_in_filter = Arc::clone(&stop_flag);
    let keep = Arc::new(
        compile_filter(&WatchFilter::Predicate(Arc::new(move |_rel, _is_dir| {
            stop_in_filter.store(true, Ordering::Release);
            true
        })))
        .unwrap(),
    );

    let processor = EventProcessor {
        watcher: Arc::downgrade(&watcher),
        registry: Arc::clone(&registry),
        canonical_root: root.clone(),
        target_file: root.clone(),
        is_file: false,
        keep: Some(keep),
        stop_flag: Arc::clone(&stop_flag),
    };

    let (tx, rx) = mpsc::sync_channel::<WatchMsg>(4);
    let overflow = Arc::new(AtomicBool::new(false));
    let create_event = Event::new(EventKind::Create(CreateKind::File)).add_path(file);
    tx.try_send(WatchMsg::Event(create_event)).unwrap();

    // Keep `tx` alive across run_event_loop; the loop must exit immediately due to stop_flag
    // rather than emitting the event or blocking on rx.recv().
    run_event_loop(processor, rx, None, overflow, Arc::clone(&stop_flag));
    drop(tx);

    assert!(lock(&emitted).is_empty());
    assert!(stop_flag.load(Ordering::Acquire));
    assert!(lock(&registry).watched_logical_dirs().is_empty());
    assert_eq!(lock(&unwatched).as_slice(), std::slice::from_ref(&root));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn sync_event_loop_flushes_expired_debounced_events() {
    let root = make_temp_dir("sync-debounce-flush");
    let file = root.join("a.txt");
    std::fs::write(&file, "hello").unwrap();

    let root_url = Url::from_directory_path(&root).unwrap();
    let file_url = Url::from_file_path(&file).unwrap();
    let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
    let (ev_tx, ev_rx) = mpsc::channel::<WatchEvent>();
    let _unsub = watcher.on_event(move |ev| {
        let _ = ev_tx.send(ev);
    });

    let (mock, _w, unwatched, _f) = MockOsWatcher::new();
    let mut reg = WatchRegistry::new(Box::new(mock));
    reg.register_dir(root.clone(), root.clone(), None).unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let stop_flag = Arc::new(AtomicBool::new(false));

    let processor = EventProcessor {
        watcher: Arc::downgrade(&watcher),
        registry: Arc::clone(&registry),
        canonical_root: root.clone(),
        target_file: root.clone(),
        is_file: false,
        keep: None,
        stop_flag: Arc::clone(&stop_flag),
    };

    let (tx, rx) = mpsc::sync_channel::<WatchMsg>(8);
    let overflow = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop_flag);
    let handle = std::thread::spawn(move || {
        run_event_loop(
            processor,
            rx,
            Some(Duration::from_millis(25)),
            overflow,
            stop_worker,
        );
    });

    tx.send(WatchMsg::Event(
        Event::new(EventKind::Create(CreateKind::File)).add_path(file.clone()),
    ))
    .unwrap();
    tx.send(WatchMsg::Event(
        Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Content))).add_path(file),
    ))
    .unwrap();

    let flushed = ev_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("expected debounced event to flush in sync loop");
    assert_eq!(flushed.url, file_url);
    assert_eq!(flushed.kind, WatchEventKind::Create);

    tx.send(WatchMsg::Dispose).unwrap();
    handle.join().unwrap();

    assert!(ev_rx.try_recv().is_err());
    assert!(stop_flag.load(Ordering::Acquire));
    assert!(lock(&registry).watched_logical_dirs().is_empty());
    assert_eq!(lock(&unwatched).as_slice(), std::slice::from_ref(&root));

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn async_event_loop_flushes_expired_debounced_events() {
    let root = make_temp_dir("async-debounce-flush");
    let file = root.join("a.txt");
    std::fs::write(&file, "hello").unwrap();

    let root_url = Url::from_directory_path(&root).unwrap();
    let file_url = Url::from_file_path(&file).unwrap();
    let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
    let _unsub = watcher.on_event(move |ev| {
        let _ = ev_tx.send(ev);
    });

    let (mock, _w, unwatched, _f) = MockOsWatcher::new();
    let mut reg = WatchRegistry::new(Box::new(mock));
    reg.register_dir(root.clone(), root.clone(), None).unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let stop_flag = Arc::new(AtomicBool::new(false));

    let processor = Arc::new(EventProcessor {
        watcher: Arc::downgrade(&watcher),
        registry: Arc::clone(&registry),
        canonical_root: root.clone(),
        target_file: root.clone(),
        is_file: false,
        keep: None,
        stop_flag: Arc::clone(&stop_flag),
    });

    let (tx, rx) = tokio::sync::mpsc::channel::<WatchMsg>(8);
    let overflow = Arc::new(AtomicBool::new(false));
    let task = tokio::spawn(run_async_event_loop(
        processor,
        rx,
        Some(Duration::from_millis(25)),
        overflow,
        Arc::clone(&stop_flag),
    ));

    tx.send(WatchMsg::Event(
        Event::new(EventKind::Create(CreateKind::File)).add_path(file.clone()),
    ))
    .await
    .unwrap();
    tx.send(WatchMsg::Event(
        Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Content))).add_path(file),
    ))
    .await
    .unwrap();

    let flushed = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
        .await
        .expect("timed out waiting for async debounced event")
        .expect("event channel closed unexpectedly");
    assert_eq!(flushed.url, file_url);
    assert_eq!(flushed.kind, WatchEventKind::Create);

    tx.send(WatchMsg::Dispose).await.unwrap();
    task.await.unwrap();

    assert!(ev_rx.try_recv().is_err());
    assert!(stop_flag.load(Ordering::Acquire));
    assert!(lock(&registry).watched_logical_dirs().is_empty());
    assert_eq!(lock(&unwatched).as_slice(), std::slice::from_ref(&root));

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn async_event_loop_emits_overflow_and_honors_stop_flag() {
    let root = make_temp_dir("async-overflow-stop");
    let root_url = Url::from_directory_path(&root).unwrap();
    let watcher = Arc::new(Watcher::new(root_url.clone(), WatchOptions::default()));
    let errors = Arc::new(Mutex::new(Vec::<FsError>::new()));
    let err_cb = Arc::clone(&errors);
    let _unsub = watcher.on_error(move |err| lock(&err_cb).push(err));

    let (mock, _w, unwatched, _f) = MockOsWatcher::new();
    let mut reg = WatchRegistry::new(Box::new(mock));
    reg.register_dir(root.clone(), root.clone(), None).unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let stop_flag = Arc::new(AtomicBool::new(false));

    let processor = Arc::new(EventProcessor {
        watcher: Arc::downgrade(&watcher),
        registry: Arc::clone(&registry),
        canonical_root: root.clone(),
        target_file: root.clone(),
        is_file: false,
        keep: None,
        stop_flag: Arc::clone(&stop_flag),
    });

    let (tx, rx) = tokio::sync::mpsc::channel::<WatchMsg>(4);
    let overflow = Arc::new(AtomicBool::new(true));
    tx.send(WatchMsg::Dispose).await.unwrap();

    run_async_event_loop(processor, rx, None, overflow, Arc::clone(&stop_flag)).await;

    let captured = lock(&errors).clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].code, FsErrorCode::Busy);
    assert_eq!(captured[0].url(), Some(&root_url));
    assert!(stop_flag.load(Ordering::Acquire));
    assert!(lock(&registry).watched_logical_dirs().is_empty());
    assert_eq!(lock(&unwatched).as_slice(), std::slice::from_ref(&root));

    let _ = std::fs::remove_dir_all(&root);
}
