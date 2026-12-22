#![forbid(unsafe_code)]
#![cfg(all(feature = "local", not(target_arch = "wasm32")))]

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cordis_fs::local::LocalFs;
use cordis_fs::local::watcher::watch_path;
use cordis_fs::{
    Fs, FsErrorCode, FsIntercept, FsPermissionSet, WatchEvent, WatchFilter, WatchOptions, Watcher,
};
use url::Url;

fn make_temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-watcher-pub-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::canonicalize(&dir).unwrap()
}

#[test]
fn watch_path_missing_target_returns_not_found_with_url() {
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
}

#[tokio::test]
async fn watch_path_emits_ready_and_filters_events() {
    let root = make_temp_dir("ready-filter");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("ignored")).unwrap();

    let url = Url::from_directory_path(&root).unwrap();
    let watcher = Arc::new(Watcher::new(
        url,
        WatchOptions {
            filter: Some(WatchFilter::Patterns(vec![
                "**".to_owned(),
                "!ignored".to_owned(),
            ])),
            debounce_ms: Some(25),
        },
    ));

    let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let ev_cb = Arc::clone(&events);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));
    let _unsub = watcher.on_event(move |ev| {
        let done = ev.url.as_str().ends_with("/src/ok.txt");
        ev_cb.lock().unwrap().push(ev);
        if done && let Some(tx) = tx_cell.lock().unwrap().take() {
            let _ = tx.send(());
        }
    });

    let dispose = watch_path(Arc::clone(&watcher), root.clone()).unwrap();
    assert!(watcher.is_ready());

    std::fs::write(root.join("ignored/skip.txt"), b"skip").unwrap();
    std::fs::write(root.join("src/ok.txt"), b"ok").unwrap();

    tokio::time::timeout(Duration::from_secs(3), rx)
        .await
        .expect("timed out waiting for watch event")
        .expect("watch event channel");

    let seen = events.lock().unwrap().clone();
    assert!(seen.iter().any(|e| e.url.as_str().ends_with("/src/ok.txt")));
    assert!(!seen.iter().any(|e| e.url.as_str().contains("/ignored/")));

    watcher.dispose();
    dispose();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn watch_async_keeps_single_worker_tokio_responsive_with_policy() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let root = make_temp_dir("watch-async-jitter");
        let denied = make_temp_dir("watch-async-denied");
        let mut dirs = Vec::new();
        for i in 0..30usize {
            let sub = root.join(format!("proj_{i:02}"));
            for j in 0..5usize {
                std::fs::create_dir_all(sub.join(format!("nested_{j}"))).unwrap();
            }
            dirs.push(sub);
        }

        let base_fs = Fs::new();
        base_fs
            .mount("file:", Arc::new(LocalFs::new()))
            .unwrap()
            .detach();
        let root_url = Url::from_directory_path(&root).unwrap();
        let fs = base_fs
            .with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL))
            .unwrap();

        // Out-of-policy watch_async must fail with InterceptDenied.
        let denied_url = Url::from_directory_path(&denied).unwrap();
        let err = match fs.watch_async(denied_url, WatchOptions::default()).await {
            Ok(w) => {
                w.dispose();
                panic!("expected out-of-policy watch_async to fail");
            }
            Err(err) => err,
        };
        assert_eq!(err.code, FsErrorCode::InterceptDenied);

        let done = Arc::new(AtomicBool::new(false));
        let done_timer = Arc::clone(&done);
        let max_jitter = Arc::new(Mutex::new(Duration::ZERO));
        let max_jitter_cb = Arc::clone(&max_jitter);

        let timer_task = tokio::spawn(async move {
            let interval = Duration::from_millis(5);
            while !done_timer.load(Ordering::Acquire) {
                let start = Instant::now();
                tokio::time::sleep(interval).await;
                let jitter = start.elapsed().saturating_sub(interval);
                let mut guard = max_jitter_cb.lock().unwrap();
                if jitter > *guard {
                    *guard = jitter;
                }
            }
        });

        let mut watchers = Vec::with_capacity(dirs.len());
        for dir in &dirs {
            let url = Url::from_directory_path(dir).unwrap();
            let w = fs
                .watch_async(
                    url,
                    WatchOptions {
                        filter: None,
                        debounce_ms: Some(20),
                    },
                )
                .await
                .unwrap();
            assert!(w.is_ready());
            watchers.push(w);
        }

        done.store(true, Ordering::Release);
        timer_task.await.unwrap();

        let observed_jitter = *max_jitter.lock().unwrap();
        assert!(
            observed_jitter < Duration::from_millis(50),
            "1-worker Tokio timer jitter too high during watch_async: {observed_jitter:?}"
        );

        // Verify a watcher created via watch_async delivers real filesystem events.
        let (tx, rx) = tokio::sync::oneshot::channel::<WatchEvent>();
        let tx_cell = Arc::new(Mutex::new(Some(tx)));
        let _unsub = watchers[0].on_event(move |ev| {
            if ev.url.as_str().ends_with("/hello_async.txt")
                && let Some(tx) = tx_cell.lock().unwrap().take()
            {
                let _ = tx.send(ev);
            }
        });

        std::fs::write(dirs[0].join("hello_async.txt"), b"async-ok").unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .expect("timed out waiting for watch_async event")
            .expect("watch_async event channel");
        assert!(ev.url.as_str().ends_with("/hello_async.txt"));

        for w in watchers {
            w.dispose();
        }
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&denied);
    });
}

#[tokio::test]
async fn watch_path_burst_event_delivery_ordering_and_batching() {
    let root = make_temp_dir("burst-batch");
    let url = Url::from_directory_path(&root).unwrap();
    let watcher = Arc::new(Watcher::new(
        url,
        WatchOptions {
            filter: None,
            debounce_ms: Some(30),
        },
    ));

    let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let ev_cb = Arc::clone(&events);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));
    let _unsub = watcher.on_event(move |ev| {
        let is_sentinel = ev.url.as_str().ends_with("/sentinel.txt");
        ev_cb.lock().unwrap().push(ev);
        if is_sentinel && let Some(tx) = tx_cell.lock().unwrap().take() {
            let _ = tx.send(());
        }
    });

    let dispose = watch_path(Arc::clone(&watcher), root.clone()).unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Rapid writes to a single file should coalesce under debounce.
    let coalesce_path = root.join("coalesce.txt");
    for i in 0..10usize {
        std::fs::write(&coalesce_path, format!("rev-{i}")).unwrap();
    }

    // Burst of 200 distinct files.
    const BURST_COUNT: usize = 200;
    for i in 0..BURST_COUNT {
        std::fs::write(root.join(format!("burst_{i:03}.txt")), b"x").unwrap();
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
    std::fs::write(root.join("sentinel.txt"), b"done").unwrap();

    tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("timed out waiting for burst sentinel event")
        .expect("burst sentinel channel");
    tokio::time::sleep(Duration::from_millis(80)).await;

    let seen = events.lock().unwrap().clone();
    let unique_burst: HashSet<String> = seen
        .iter()
        .filter_map(|ev| {
            let name = ev.url.path().rsplit('/').next()?;
            name.starts_with("burst_").then(|| name.to_owned())
        })
        .collect();
    assert_eq!(
        unique_burst.len(),
        BURST_COUNT,
        "expected all {BURST_COUNT} burst files to be delivered, got {}",
        unique_burst.len()
    );

    let coalesce_count = seen
        .iter()
        .filter(|ev| ev.url.as_str().ends_with("/coalesce.txt"))
        .count();
    assert!(
        (1..=3).contains(&coalesce_count),
        "expected rapid writes to coalesce.txt to be debounced, got {coalesce_count} events"
    );

    watcher.dispose();
    dispose();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn watch_path_dispose_completes_promptly_during_burst_activity() {
    let root = make_temp_dir("dispose-burst");
    for i in 0..100usize {
        std::fs::create_dir_all(root.join(format!("sub_{i:03}"))).unwrap();
    }

    let url = Url::from_directory_path(&root).unwrap();
    let watcher = Arc::new(Watcher::new(
        url,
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

    let dispose = watch_path(Arc::clone(&watcher), root.clone()).unwrap();

    for i in 0..100usize {
        std::fs::write(root.join(format!("sub_{i:03}/item.txt")), b"burst").unwrap();
    }

    let start = Instant::now();
    watcher.dispose();
    dispose();
    let dispose_elapsed = start.elapsed();

    assert!(
        dispose_elapsed < Duration::from_millis(50),
        "watcher disposal took too long during burst activity: {dispose_elapsed:?}"
    );

    let count_at_dispose = events.lock().unwrap().len();
    std::fs::write(root.join("after_dispose.txt"), b"ignored").unwrap();
    tokio::time::sleep(Duration::from_millis(220)).await;

    assert_eq!(
        events.lock().unwrap().len(),
        count_at_dispose,
        "expected zero events emitted after disposal"
    );
    let _ = std::fs::remove_dir_all(&root);
}
