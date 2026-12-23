use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_fs::local::LocalFs;
use cordis_fs::local::watcher::watch_path;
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

    let changes = Arc::new(Mutex::new(Vec::<Url>::new()));
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
    let _keep_tx = ev_tx.clone();

    let watcher = fs
        .watch(
            dir.url("burst.txt"),
            WatchOptions {
                filter: None,
                debounce_ms: Some(150),
            },
        )
        .unwrap();

    let _unsub_ev = watcher.on_event(move |ev| {
        let _ = ev_tx.send(ev);
    });
    let ch_cb = Arc::clone(&changes);
    let _unsub_ch = watcher.on_change(move |url| {
        ch_cb.lock().unwrap().push(url);
    });

    wait_for_ready(&watcher).await;

    // Perform 5 rapid burst writes well within the 150ms debounce window
    for i in 1..=5 {
        std::fs::write(&file_path, format!("v{i}")).unwrap();
    }

    let first_event = tokio::time::timeout(Duration::from_secs(3), ev_rx.recv())
        .await
        .expect("timed out waiting for coalesced debounce event")
        .expect("debounce channel closed");
    assert!(first_event.url.as_str().ends_with("/burst.txt"));

    // Confirm no duplicate trailing events arrive over an additional debounce window
    let trailing = tokio::time::timeout(Duration::from_millis(220), ev_rx.recv()).await;
    assert!(
        trailing.is_err(),
        "expected 1 coalesced event, got unexpected trailing event {trailing:?}"
    );

    let captured_changes = changes.lock().unwrap().clone();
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

    wait_for_ready(&watcher).await;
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

    let dispose = watch_path(Arc::clone(&watcher), canonical_root.clone()).unwrap();
    wait_for_ready(&watcher).await;

    // Dynamically create a new non-excluded subdirectory and write a file inside it
    let (dir_tx, dir_rx) = tokio::sync::oneshot::channel::<()>();
    let dir_tx_cell = Arc::new(Mutex::new(Some(dir_tx)));
    let (tx, rx) = tokio::sync::oneshot::channel::<WatchEvent>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));
    let _unsub = watcher.on_event(move |ev| {
        if ev.kind == WatchEventKind::CreateDir
            && ev
                .url
                .as_str()
                .trim_end_matches('/')
                .ends_with("/src/dynamic")
            && let Some(tx) = dir_tx_cell.lock().unwrap().take()
        {
            let _ = tx.send(());
        }
        if ev.url.as_str().ends_with("/src/dynamic/hello.ts")
            && let Some(tx) = tx_cell.lock().unwrap().take()
        {
            let _ = tx.send(ev);
        }
    });

    let dynamic_dir = canonical_root.join("src/dynamic");
    std::fs::create_dir_all(&dynamic_dir).unwrap();
    tokio::time::timeout(Duration::from_secs(3), dir_rx)
        .await
        .expect("timed out waiting for dynamic subdir creation event")
        .expect("dynamic subdir ready channel");
    std::fs::write(dynamic_dir.join("hello.ts"), "export const x = 1;").unwrap();

    let ev = tokio::time::timeout(Duration::from_secs(3), rx)
        .await
        .expect("timed out waiting for event in newly created subdirectory")
        .expect("dynamic subdir channel");
    assert!(ev.url.as_str().ends_with("/src/dynamic/hello.ts"));

    std::fs::remove_dir_all(&dynamic_dir).unwrap();
    dispose();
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

    let dispose = watch_path(Arc::clone(&watcher), canonical_root.clone()).unwrap();

    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
    let _keep_tx = ev_tx.clone();
    let _unsub = watcher.on_event(move |ev| {
        let _ = ev_tx.send(ev);
    });

    wait_for_ready(&watcher).await;
    // Trigger an event that enters the 250ms debounce buffer
    std::fs::write(&file_path, "modified-before-dispose").unwrap();

    // Dispose before the debounce timer fires
    watcher.dispose();
    dispose();

    let leaked = tokio::time::timeout(Duration::from_millis(320), ev_rx.recv()).await;
    assert!(
        leaked.is_err(),
        "expected 0 events after disposing before debounce elapsed, got {leaked:?}"
    );
}

#[tokio::test]
async fn local_watch_keeps_tokio_responsive_during_large_directory_creation() {
    let dir = TempDir::new("watch-tokio-responsive");
    let canonical_root = std::fs::canonicalize(dir.path()).unwrap();
    let root_url = Url::from_directory_path(&canonical_root).unwrap();
    let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));

    let dispose = watch_path(Arc::clone(&watcher), canonical_root.clone()).unwrap();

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

    dispose();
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
    let (dir_tx, dir_rx) = tokio::sync::oneshot::channel::<()>();
    let dir_tx_cell = Arc::new(Mutex::new(Some(dir_tx)));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));

    let watcher = fs.watch(dir.url(""), WatchOptions::default()).unwrap();
    let ev_cb = Arc::clone(&events);
    let _unsub_ev = watcher.on_event(move |ev| {
        if ev.kind == WatchEventKind::CreateDir
            && ev
                .url
                .as_str()
                .trim_end_matches('/')
                .ends_with("/ephemeral_dir")
            && let Some(tx) = dir_tx_cell.lock().unwrap().take()
        {
            let _ = tx.send(());
        }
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

    // Create and remove a new empty directory, and touch metadata on existing subdir
    let transient_dir = dir.path().join("ephemeral_dir");
    std::fs::create_dir_all(&transient_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    tokio::time::timeout(Duration::from_secs(3), dir_rx)
        .await
        .expect("timed out waiting for ephemeral_dir CreateDir event")
        .expect("ephemeral_dir ready channel");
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

    let dispose = watch_path(Arc::clone(&watcher), canonical_root.clone()).unwrap();

    wait_for_ready(&watcher).await;
    assert!(watcher.is_ready());

    dispose();
    watcher.dispose();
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

    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
    let _keep_tx = ev_tx.clone();
    let _unsub = watcher.on_event(move |ev| {
        let _ = ev_tx.send(ev);
    });

    let dispose = watch_path(Arc::clone(&watcher), canonical_root.clone()).unwrap();
    watcher.dispose();
    dispose();

    std::fs::write(canonical_root.join("after_dispose.txt"), "ignored").unwrap();
    let leaked = tokio::time::timeout(Duration::from_millis(220), ev_rx.recv()).await;
    assert!(
        leaked.is_err(),
        "expected zero events after disposal, got {leaked:?}"
    );
}
