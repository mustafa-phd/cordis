#![cfg(all(feature = "local", not(target_arch = "wasm32")))]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_fs::local::watcher::watch_path;
use cordis_fs::{FsErrorCode, WatchEvent, WatchFilter, WatchOptions, Watcher};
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
