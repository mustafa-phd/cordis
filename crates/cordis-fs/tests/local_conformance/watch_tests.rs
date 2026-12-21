use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_fs::local::LocalFs;
use cordis_fs::local::watcher::start_watch;
use cordis_fs::{Fs, WatchEvent, WatchEventKind, WatchFilter, WatchOptions, Watcher, WriteOptions};
use url::Url;

use super::harness::TempDir;

async fn wait_for_ready(watcher: &Arc<Watcher>) {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));
    let _unsub = watcher.on_ready(move || {
        if let Some(tx) = tx_cell.lock().unwrap().take() {
            let _ = tx.send(());
        }
    });
    tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("timed out waiting for watcher on_ready")
        .expect("watcher on_ready channel");
}

#[tokio::test]
async fn local_watch_trailing_negated_rule_and_custom_predicate_exclusions() {
    let dir = TempDir::new("watch-filters");
    std::fs::create_dir_all(dir.path().join("node_modules/pkg")).unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::create_dir_all(dir.path().join("ignored/sub")).unwrap();
    std::fs::create_dir_all(dir.path().join("kept/sub")).unwrap();

    let fs = Fs::new();
    fs.mount("file:", Arc::new(LocalFs::new()))
        .unwrap()
        .detach();

    // 1. Trailing negated pattern: ["**", "!node_modules"]
    let seen_pat = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_pat_cb = Arc::clone(&seen_pat);
    let (tx_pat, rx_pat) = tokio::sync::oneshot::channel::<()>();
    let tx_pat_cell = Arc::new(Mutex::new(Some(tx_pat)));
    let watcher_pat = fs
        .watch(
            dir.url(""),
            WatchOptions {
                filter: Some(WatchFilter::Patterns(vec![
                    "**".to_owned(),
                    "!node_modules".to_owned(),
                ])),
                ..Default::default()
            },
        )
        .unwrap();
    let _unsub_pat = watcher_pat.on_change(move |url| {
        let s = url.to_string();
        let done = s.ends_with("/src/index.ts");
        seen_pat_cb.lock().unwrap().push(s);
        if done && let Some(tx) = tx_pat_cell.lock().unwrap().take() {
            let _ = tx.send(());
        }
    });

    // 2. Custom WatchFilter::Predicate excluding an ancestor directory
    let seen_pred = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_pred_cb = Arc::clone(&seen_pred);
    let (tx_pred, rx_pred) = tokio::sync::oneshot::channel::<()>();
    let tx_pred_cell = Arc::new(Mutex::new(Some(tx_pred)));
    let watcher_pred = fs
        .watch(
            dir.url(""),
            WatchOptions {
                filter: Some(WatchFilter::Predicate(Arc::new(|rel, is_dir| {
                    !(is_dir && rel == "ignored")
                }))),
                ..Default::default()
            },
        )
        .unwrap();
    let _unsub_pred = watcher_pred.on_change(move |url| {
        let s = url.to_string();
        let done = s.ends_with("/kept/sub/ok.txt");
        seen_pred_cb.lock().unwrap().push(s);
        if done && let Some(tx) = tx_pred_cell.lock().unwrap().take() {
            let _ = tx.send(());
        }
    });

    wait_for_ready(&watcher_pat).await;
    wait_for_ready(&watcher_pred).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    fs.file(dir.url("node_modules/pkg/index.js"))
        .unwrap()
        .write("excluded", WriteOptions::default())
        .await
        .unwrap();
    fs.file(dir.url("ignored/sub/skip.txt"))
        .unwrap()
        .write("excluded", WriteOptions::default())
        .await
        .unwrap();
    fs.file(dir.url("src/index.ts"))
        .unwrap()
        .write("kept", WriteOptions::default())
        .await
        .unwrap();
    fs.file(dir.url("kept/sub/ok.txt"))
        .unwrap()
        .write("kept", WriteOptions::default())
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), rx_pat)
        .await
        .expect("timed out waiting for pattern watcher event")
        .expect("pattern watcher channel");
    tokio::time::timeout(Duration::from_secs(3), rx_pred)
        .await
        .expect("timed out waiting for predicate watcher event")
        .expect("predicate watcher channel");

    let pat_events = seen_pat.lock().unwrap().clone();
    assert!(
        pat_events.iter().any(|u| u.ends_with("/src/index.ts")),
        "expected /src/index.ts in {pat_events:?}"
    );
    assert!(
        !pat_events.iter().any(|u| u.contains("/node_modules")),
        "unexpected node_modules event in {pat_events:?}"
    );

    let pred_events = seen_pred.lock().unwrap().clone();
    assert!(
        pred_events.iter().any(|u| u.ends_with("/kept/sub/ok.txt")),
        "expected /kept/sub/ok.txt in {pred_events:?}"
    );
    assert!(
        !pred_events.iter().any(|u| u.contains("/ignored")),
        "unexpected ignored event in {pred_events:?}"
    );

    watcher_pat.dispose();
    watcher_pred.dispose();
}

#[tokio::test]
async fn local_watch_debounce_coalesces_rapid_burst_writes() {
    let dir = TempDir::new("watch-debounce");
    let file_path = dir.path().join("burst.txt");
    std::fs::write(&file_path, "v0").unwrap();

    let fs = Fs::new();
    fs.mount("file:", Arc::new(LocalFs::new()))
        .unwrap()
        .detach();

    let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let changes = Arc::new(Mutex::new(Vec::<Url>::new()));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));

    let watcher = fs
        .watch(
            dir.url("burst.txt"),
            WatchOptions {
                filter: None,
                debounce_ms: Some(150),
            },
        )
        .unwrap();

    let ev_cb = Arc::clone(&events);
    let _unsub_ev = watcher.on_event(move |ev| {
        ev_cb.lock().unwrap().push(ev);
        if let Some(tx) = tx_cell.lock().unwrap().take() {
            let _ = tx.send(());
        }
    });
    let ch_cb = Arc::clone(&changes);
    let _unsub_ch = watcher.on_change(move |url| {
        ch_cb.lock().unwrap().push(url);
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    // Perform 5 rapid burst writes well within the 150ms debounce window
    for i in 1..=5 {
        std::fs::write(&file_path, format!("v{i}")).unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    tokio::time::timeout(Duration::from_secs(3), rx)
        .await
        .expect("timed out waiting for coalesced debounce event")
        .expect("debounce channel");

    // Wait an additional window to confirm no duplicate trailing events arrive
    tokio::time::sleep(Duration::from_millis(220)).await;

    let captured_events = events.lock().unwrap().clone();
    let captured_changes = changes.lock().unwrap().clone();
    assert_eq!(
        captured_events.len(),
        1,
        "expected 1 coalesced event, got {captured_events:?}"
    );
    assert!(captured_events[0].url.as_str().ends_with("/burst.txt"));
    assert_eq!(
        captured_changes.len(),
        1,
        "expected 1 coalesced change callback, got {captured_changes:?}"
    );

    watcher.dispose();
}

#[tokio::test]
async fn local_watch_reports_file_removal_to_on_event_and_on_change() {
    let dir = TempDir::new("watch-remove");
    let file_path = dir.path().join("delete_me.txt");
    std::fs::write(&file_path, "bye").unwrap();

    let fs = Fs::new();
    fs.mount("file:", Arc::new(LocalFs::new()))
        .unwrap()
        .detach();

    let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let changes = Arc::new(Mutex::new(Vec::<Url>::new()));
    let (tx, rx) = tokio::sync::oneshot::channel::<WatchEvent>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));

    let watcher = fs.watch(dir.url(""), WatchOptions::default()).unwrap();

    let ev_cb = Arc::clone(&events);
    let _unsub_ev = watcher.on_event(move |ev| {
        ev_cb.lock().unwrap().push(ev.clone());
        if ev.kind == WatchEventKind::Remove
            && ev.url.as_str().ends_with("/delete_me.txt")
            && let Some(tx) = tx_cell.lock().unwrap().take()
        {
            let _ = tx.send(ev);
        }
    });
    let ch_cb = Arc::clone(&changes);
    let _unsub_ch = watcher.on_change(move |url| {
        ch_cb.lock().unwrap().push(url);
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::remove_file(&file_path).unwrap();

    let remove_ev = tokio::time::timeout(Duration::from_secs(3), rx)
        .await
        .expect("timed out waiting for Remove event")
        .expect("remove event channel");
    assert_eq!(remove_ev.kind, WatchEventKind::Remove);
    assert!(remove_ev.url.as_str().ends_with("/delete_me.txt"));

    let captured_changes = changes.lock().unwrap().clone();
    assert!(
        captured_changes
            .iter()
            .any(|u| u.as_str().ends_with("/delete_me.txt")),
        "expected legacy on_change to receive removed file URL, got {captured_changes:?}"
    );

    watcher.dispose();
}

#[tokio::test]
async fn local_watch_prunes_excluded_dirs_and_dynamically_watches_new_subdirs() {
    let dir = TempDir::new("watch-prune");
    std::fs::create_dir_all(dir.path().join("node_modules/pkg/deep")).unwrap();
    std::fs::create_dir_all(dir.path().join(".git/objects")).unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();

    let canonical_root = std::fs::canonicalize(dir.path()).unwrap();
    let root_url = Url::from_directory_path(&canonical_root).unwrap();
    let watcher = Arc::new(Watcher::new(
        root_url,
        WatchOptions {
            filter: Some(WatchFilter::Patterns(vec![
                "**".to_owned(),
                "!node_modules".to_owned(),
                "!.git".to_owned(),
            ])),
            debounce_ms: None,
        },
    ));

    let mut session = start_watch(Arc::clone(&watcher), canonical_root.clone()).unwrap();
    wait_for_ready(&watcher).await;

    // Verify excluded directories are NOT registered with notify
    let initial_dirs = session.watched_dirs();
    assert!(
        initial_dirs.contains(&canonical_root),
        "expected root dir to be watched: {initial_dirs:?}"
    );
    assert!(
        initial_dirs.contains(&canonical_root.join("src")),
        "expected src dir to be watched: {initial_dirs:?}"
    );
    assert!(
        !initial_dirs
            .iter()
            .any(|p| p.components().any(|c| c.as_os_str() == "node_modules")),
        "node_modules must not be registered with notify: {initial_dirs:?}"
    );
    assert!(
        !initial_dirs
            .iter()
            .any(|p| p.components().any(|c| c.as_os_str() == ".git")),
        ".git must not be registered with notify: {initial_dirs:?}"
    );

    // Dynamically create a new non-excluded subdirectory and write a file inside it
    let (tx, rx) = tokio::sync::oneshot::channel::<WatchEvent>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));
    let _unsub = watcher.on_event(move |ev| {
        if ev.url.as_str().ends_with("/src/dynamic/hello.ts")
            && let Some(tx) = tx_cell.lock().unwrap().take()
        {
            let _ = tx.send(ev);
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    let dynamic_dir = canonical_root.join("src/dynamic");
    std::fs::create_dir_all(&dynamic_dir).unwrap();
    // Allow dynamic subdirectory watch registration to settle before writing inside
    tokio::time::sleep(Duration::from_millis(80)).await;
    std::fs::write(dynamic_dir.join("hello.ts"), "export const x = 1;").unwrap();

    let ev = tokio::time::timeout(Duration::from_secs(3), rx)
        .await
        .expect("timed out waiting for event in newly created subdirectory")
        .expect("dynamic subdir channel");
    assert!(ev.url.as_str().ends_with("/src/dynamic/hello.ts"));

    let updated_dirs = session.watched_dirs();
    assert!(
        updated_dirs.contains(&dynamic_dir),
        "expected newly created subdir to be in watched_dirs: {updated_dirs:?}"
    );

    // Removing the dynamic directory unwatches it cleanly
    std::fs::remove_dir_all(&dynamic_dir).unwrap();
    let mut unwatched = false;
    for _ in 0..30 {
        if !session.watched_dirs().contains(&dynamic_dir) {
            unwatched = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        unwatched,
        "expected removed subdir to be unwatched from watched_dirs"
    );

    session.dispose();
    watcher.dispose();
}

#[tokio::test]
async fn local_watch_dispose_cancels_pending_debounce_and_releases_handles() {
    let dir = TempDir::new("watch-dispose");
    let file_path = dir.path().join("pending.txt");
    std::fs::write(&file_path, "initial").unwrap();

    let canonical_root = std::fs::canonicalize(dir.path()).unwrap();
    let root_url = Url::from_directory_path(&canonical_root).unwrap();
    let watcher = Arc::new(Watcher::new(
        root_url,
        WatchOptions {
            filter: None,
            debounce_ms: Some(250),
        },
    ));

    let mut session = start_watch(Arc::clone(&watcher), canonical_root.clone()).unwrap();
    assert!(!session.watched_dirs().is_empty());

    let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let ev_cb = Arc::clone(&events);
    let _unsub = watcher.on_event(move |ev| {
        ev_cb.lock().unwrap().push(ev);
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    // Trigger an event that enters the 250ms debounce buffer
    std::fs::write(&file_path, "modified-before-dispose").unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Dispose before the debounce timer fires
    watcher.dispose();
    session.dispose();
    assert!(
        session.watched_dirs().is_empty(),
        "expected all OS watch handles to be released after dispose"
    );

    // All OS watch handles must be released immediately
    // (watched_dirs is drained synchronously during dispose)
    tokio::time::sleep(Duration::from_millis(320)).await;

    let captured = events.lock().unwrap().clone();
    assert!(
        captured.is_empty(),
        "expected 0 events after disposing before debounce elapsed, got {captured:?}"
    );
}

#[tokio::test]
async fn local_watch_keeps_tokio_responsive_during_large_directory_creation() {
    let dir = TempDir::new("watch-tokio-responsive");
    let canonical_root = std::fs::canonicalize(dir.path()).unwrap();
    let root_url = Url::from_directory_path(&canonical_root).unwrap();
    let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));

    let mut session = start_watch(Arc::clone(&watcher), canonical_root.clone()).unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel::<Url>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));
    let _unsub = watcher.on_change(move |url| {
        if url.as_str().ends_with("/sentinel.txt")
            && let Some(tx) = tx_cell.lock().unwrap().take()
        {
            let _ = tx.send(url);
        }
    });

    // Concurrently measure Tokio timer responsiveness while creating a large directory tree
    let max_jitter = Arc::new(Mutex::new(Duration::ZERO));
    let jitter_handle = {
        let max_jitter = Arc::clone(&max_jitter);
        tokio::spawn(async move {
            for _ in 0..15 {
                let start = std::time::Instant::now();
                tokio::time::sleep(Duration::from_millis(5)).await;
                let elapsed = start.elapsed();
                let mut guard = max_jitter.lock().unwrap();
                if elapsed > *guard {
                    *guard = elapsed;
                }
            }
        })
    };

    let bulk_root = canonical_root.join("bulk");
    tokio::task::spawn_blocking(move || {
        for i in 0..40 {
            let sub = bulk_root.join(format!("dir_{i:03}/nested"));
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join("file.txt"), "payload").unwrap();
        }
        std::fs::write(bulk_root.join("sentinel.txt"), "done").unwrap();
    })
    .await
    .unwrap();

    jitter_handle.await.unwrap();
    let observed_jitter = *max_jitter.lock().unwrap();
    assert!(
        observed_jitter < Duration::from_millis(250),
        "Tokio worker stalled during directory burst: max 5ms sleep took {observed_jitter:?}"
    );

    let sentinel_url = tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("timed out waiting for sentinel file event")
        .expect("sentinel channel");
    assert!(sentinel_url.as_str().ends_with("/sentinel.txt"));

    session.dispose();
    watcher.dispose();
}

#[tokio::test]
async fn local_watch_filters_directory_modify_and_excludes_dirs_from_on_change() {
    let dir = TempDir::new("watch-dir-filter");
    let sub = dir.path().join("subdir");
    std::fs::create_dir_all(&sub).unwrap();

    let fs = Fs::new();
    fs.mount("file:", Arc::new(LocalFs::new()))
        .unwrap()
        .detach();

    let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let changes = Arc::new(Mutex::new(Vec::<Url>::new()));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));

    let watcher = fs.watch(dir.url(""), WatchOptions::default()).unwrap();
    let ev_cb = Arc::clone(&events);
    let _unsub_ev = watcher.on_event(move |ev| {
        ev_cb.lock().unwrap().push(ev);
    });
    let ch_cb = Arc::clone(&changes);
    let _unsub_ch = watcher.on_change(move |url| {
        ch_cb.lock().unwrap().push(url.clone());
        if url.as_str().ends_with("/marker.txt")
            && let Some(tx) = tx_cell.lock().unwrap().take()
        {
            let _ = tx.send(());
        }
    });

    wait_for_ready(&watcher).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Create and remove a new empty directory, and touch metadata on existing subdir
    let transient_dir = dir.path().join("ephemeral_dir");
    std::fs::create_dir_all(&transient_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    std::fs::remove_dir(&transient_dir).unwrap();

    // Write a marker file so we know the watcher has processed all prior events
    std::fs::write(dir.path().join("marker.txt"), "ok").unwrap();

    tokio::time::timeout(Duration::from_secs(3), rx)
        .await
        .expect("timed out waiting for marker file event")
        .expect("marker channel");

    let captured_changes = changes.lock().unwrap().clone();
    assert!(
        !captured_changes
            .iter()
            .any(|u| u.as_str().ends_with("/subdir") || u.as_str().ends_with("/ephemeral_dir")),
        "on_change must never receive directory URLs: {captured_changes:?}"
    );

    let captured_events = events.lock().unwrap().clone();
    assert!(
        !captured_events.iter().any(|ev| {
            (ev.url.as_str().ends_with("/subdir") || ev.url.as_str().ends_with("/ephemeral_dir"))
                && ev.kind == WatchEventKind::Modify
        }),
        "directory Modify events must be dropped: {captured_events:?}"
    );

    watcher.dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn local_watch_follows_directory_symlinks_and_file_to_symlink_replacements() {
    use std::os::unix::fs::symlink;

    let workspace = TempDir::new("watch-symlink-ws");
    let external1 = TempDir::new("watch-symlink-ext1");
    let external2 = TempDir::new("watch-symlink-ext2");

    let canonical_ws = std::fs::canonicalize(workspace.path()).unwrap();
    let canonical_ext1 = std::fs::canonicalize(external1.path()).unwrap();
    let canonical_ext2 = std::fs::canonicalize(external2.path()).unwrap();

    // Initial directory symlink inside watched root
    let linked = canonical_ws.join("linked");
    symlink(&canonical_ext1, &linked).unwrap();

    // Regular file that will later be replaced by a symlink to `external2`
    let swap_path = canonical_ws.join("swap");
    std::fs::write(&swap_path, "regular file").unwrap();
    std::fs::write(canonical_ext2.join("inside.txt"), "from ext2").unwrap();

    let root_url = Url::from_directory_path(&canonical_ws).unwrap();
    let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
    let mut session = start_watch(Arc::clone(&watcher), canonical_ws.clone()).unwrap();
    wait_for_ready(&watcher).await;

    assert!(
        session.watched_dirs().contains(&linked),
        "expected symlinked directory to be watched: {:?}",
        session.watched_dirs()
    );

    let (tx_ext1, rx_ext1) = tokio::sync::oneshot::channel::<Url>();
    let tx_ext1 = Arc::new(Mutex::new(Some(tx_ext1)));
    let (tx_swap_inside, rx_swap_inside) = tokio::sync::oneshot::channel::<Url>();
    let tx_swap_inside = Arc::new(Mutex::new(Some(tx_swap_inside)));
    let (tx_swap_next, rx_swap_next) = tokio::sync::oneshot::channel::<Url>();
    let tx_swap_next = Arc::new(Mutex::new(Some(tx_swap_next)));

    let _unsub = watcher.on_change(move |url| {
        let s = url.as_str();
        if s.ends_with("/linked/hello.txt") {
            if let Some(tx) = tx_ext1.lock().unwrap().take() {
                let _ = tx.send(url);
            }
        } else if s.ends_with("/swap/inside.txt") {
            if let Some(tx) = tx_swap_inside.lock().unwrap().take() {
                let _ = tx.send(url);
            }
        } else if s.ends_with("/swap/next.txt")
            && let Some(tx) = tx_swap_next.lock().unwrap().take()
        {
            let _ = tx.send(url);
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    // 1. Write inside external1 -> must emit under logical URL `/linked/hello.txt`
    std::fs::write(canonical_ext1.join("hello.txt"), "hi").unwrap();
    let url1 = tokio::time::timeout(Duration::from_secs(3), rx_ext1)
        .await
        .expect("timed out waiting for symlinked directory file event")
        .expect("ext1 channel");
    assert!(url1.as_str().ends_with("/linked/hello.txt"));

    // 2. Removing the symlink cleans up the watched directory entry
    std::fs::remove_file(&linked).unwrap();
    let mut removed = false;
    for _ in 0..30 {
        if !session.watched_dirs().contains(&linked) {
            removed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        removed,
        "expected removed directory symlink to be unwatched"
    );

    // 3. Replace regular file `swap` with a symlink to `external2`
    std::fs::remove_file(&swap_path).unwrap();
    symlink(&canonical_ext2, &swap_path).unwrap();

    let url_inside = tokio::time::timeout(Duration::from_secs(3), rx_swap_inside)
        .await
        .expect("timed out waiting for discovered file inside replaced symlink dir")
        .expect("swap inside channel");
    assert!(url_inside.as_str().ends_with("/swap/inside.txt"));

    // Subsequent writes in `external2` emit under `/swap/next.txt`
    std::fs::write(canonical_ext2.join("next.txt"), "after swap").unwrap();
    let url_next = tokio::time::timeout(Duration::from_secs(3), rx_swap_next)
        .await
        .expect("timed out waiting for new file event inside replaced symlink dir")
        .expect("swap next channel");
    assert!(url_next.as_str().ends_with("/swap/next.txt"));

    session.dispose();
    watcher.dispose();
}

#[test]
fn local_watch_zero_blocking_pool_starvation_above_max_blocking_threads() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let dir = TempDir::new("watch-no-starve");
        let fs = Fs::new();
        fs.mount("file:", Arc::new(LocalFs::new()))
            .unwrap()
            .detach();

        let mut watchers = Vec::new();
        for i in 0..12usize {
            let sub = dir.path().join(format!("w_{i:02}"));
            std::fs::create_dir_all(&sub).unwrap();
            let w = fs
                .watch(dir.url(&format!("w_{i:02}")), WatchOptions::default())
                .unwrap();
            watchers.push(w);
        }

        for w in &watchers {
            wait_for_ready(w).await;
        }

        let start = std::time::Instant::now();
        let probe = tokio::time::timeout(
            Duration::from_millis(200),
            tokio::task::spawn_blocking(|| 42usize),
        )
        .await
        .expect("spawn_blocking probe timed out due to blocking-pool starvation")
        .expect("spawn_blocking probe panicked");
        assert_eq!(probe, 42);
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "spawn_blocking probe was delayed by {:?}",
            start.elapsed()
        );

        for w in watchers {
            w.dispose();
        }
    });
}

#[tokio::test]
async fn local_watch_directory_startup_is_non_blocking_and_emits_ready_after_scan() {
    let dir = TempDir::new("watch-bg-scan");
    for i in 0..200usize {
        std::fs::create_dir_all(dir.path().join(format!("sub_{i:03}"))).unwrap();
    }
    std::fs::create_dir_all(dir.path().join("node_modules/ignored_pkg")).unwrap();

    let canonical_root = std::fs::canonicalize(dir.path()).unwrap();
    let root_url = Url::from_directory_path(&canonical_root).unwrap();
    let watcher = Arc::new(Watcher::new(
        root_url,
        WatchOptions {
            filter: Some(WatchFilter::Patterns(vec![
                "**".to_owned(),
                "!node_modules".to_owned(),
            ])),
            debounce_ms: None,
        },
    ));

    let mut session = start_watch(Arc::clone(&watcher), canonical_root.clone()).unwrap();
    assert!(
        session.watched_dirs().contains(&canonical_root),
        "root directory must be registered synchronously before start_watch returns"
    );

    wait_for_ready(&watcher).await;
    assert!(watcher.is_ready());

    let dirs = session.watched_dirs();
    assert!(
        dirs.len() >= 201,
        "expected root + 200 subdirs to be watched on ready, got {}",
        dirs.len()
    );
    for i in 0..200usize {
        assert!(dirs.contains(&canonical_root.join(format!("sub_{i:03}"))));
    }
    assert!(
        !dirs
            .iter()
            .any(|p| p.components().any(|c| c.as_os_str() == "node_modules")),
        "excluded node_modules must not be watched"
    );

    session.dispose();
    watcher.dispose();
    assert!(session.watched_dirs().is_empty());
}

#[tokio::test]
async fn local_watch_dispose_during_background_scan_emits_zero_events_and_drains_handles() {
    let dir = TempDir::new("watch-dispose-bg-scan");
    for i in 0..200usize {
        std::fs::create_dir_all(dir.path().join(format!("sub_{i:03}"))).unwrap();
    }

    let canonical_root = std::fs::canonicalize(dir.path()).unwrap();
    let root_url = Url::from_directory_path(&canonical_root).unwrap();
    let watcher = Arc::new(Watcher::new(
        root_url,
        WatchOptions {
            filter: None,
            debounce_ms: Some(150),
        },
    ));

    let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let ev_cb = Arc::clone(&events);
    let _unsub = watcher.on_event(move |ev| {
        ev_cb.lock().unwrap().push(ev);
    });

    let mut session = start_watch(Arc::clone(&watcher), canonical_root.clone()).unwrap();
    // Dispose immediately while the background tree scan is in flight
    watcher.dispose();
    session.dispose();
    assert!(
        session.watched_dirs().is_empty(),
        "expected watched_dirs() to be empty immediately after dispose"
    );

    std::fs::write(canonical_root.join("after_dispose.txt"), "ignored").unwrap();
    tokio::time::sleep(Duration::from_millis(220)).await;

    assert!(
        session.watched_dirs().is_empty(),
        "expected watched_dirs() to remain empty after cancelled background scan"
    );
    assert!(
        events.lock().unwrap().is_empty(),
        "expected zero events after disposal, got {:?}",
        events.lock().unwrap()
    );
}
