use std::sync::Arc;

use url::Url;

#[cfg(feature = "local")]
use cordis_fs::entry::{EntryType, MkdirOptions, RemoveOptions, StatOptions, WriteOptions};
use cordis_fs::error::{FsError, FsErrorCode, FsResult};
use cordis_fs::intercept::{FsIntercept, FsPermissionSet};
use cordis_fs::provider::{BoxFuture, FsProvider, SupportedOps};
#[cfg(feature = "local")]
use cordis_fs::watcher::WatchOptions;

use cordis_fs::fs::Fs;

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_symlink_policy_blocks_all_escape_vectors() {
    use std::os::unix::fs::symlink;

    let unique = format!(
        "cordis-fs-symlink-policy-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let raw_root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(raw_root.join("allowed")).unwrap();
    std::fs::create_dir_all(raw_root.join("secret")).unwrap();
    let root = std::fs::canonicalize(&raw_root).unwrap();

    let allowed_dir = root.join("allowed");
    let secret_dir = root.join("secret");
    std::fs::write(secret_dir.join("marker.txt"), "top-secret").unwrap();
    std::fs::write(secret_dir.join("removable.txt"), "keep-me").unwrap();
    std::fs::write(allowed_dir.join("inner.txt"), "inside-ok").unwrap();

    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
    let secret_url = Url::from_directory_path(&secret_dir).unwrap();

    let fs = Fs::new();
    let _guard = fs
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();

    // Plant pre-existing symlinks on disk.
    symlink("../secret/marker.txt", allowed_dir.join("escape_marker")).unwrap();
    symlink("../secret", allowed_dir.join("dir_escape")).unwrap();
    symlink(
        "../secret/dangling_new.txt",
        allowed_dir.join("dangling_escape"),
    )
    .unwrap();
    symlink(
        "../secret/missing_dir/deep.txt",
        allowed_dir.join("dangling_deep"),
    )
    .unwrap();
    symlink("inner.txt", allowed_dir.join("internal_link")).unwrap();

    let scoped = fs
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();

    // 0. Baseline lexical escape fails.
    assert_eq!(
        scoped
            .file(secret_url.join("marker.txt").unwrap())
            .unwrap()
            .text(None)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );

    // 1. read_stream through leaf and parent symlinks fails; internal symlink succeeds.
    assert_eq!(
        scoped
            .file(allowed_url.join("escape_marker").unwrap())
            .unwrap()
            .text(None)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .file(allowed_url.join("dir_escape/marker.txt").unwrap())
            .unwrap()
            .text(None)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .file(allowed_url.join("internal_link").unwrap())
            .unwrap()
            .text(None)
            .await
            .unwrap(),
        "inside-ok"
    );

    // 2. write_file (non-staged, staged atomic, exclusive) through leaf, parent, and dangling symlinks fails.
    for opts in [
        WriteOptions::default(),
        WriteOptions {
            atomic: true,
            ..WriteOptions::default()
        },
        WriteOptions {
            exclusive: true,
            ..WriteOptions::default()
        },
    ] {
        for target in [
            "escape_marker",
            "dir_escape/new.txt",
            "dangling_escape",
            "dangling_deep",
        ] {
            assert_eq!(
                scoped
                    .file(allowed_url.join(target).unwrap())
                    .unwrap()
                    .write("inert", opts.clone())
                    .await
                    .unwrap_err()
                    .code,
                FsErrorCode::InterceptDenied,
                "write_file({target}, {opts:?}) must be denied"
            );
        }
    }
    assert_eq!(
        std::fs::read_to_string(secret_dir.join("marker.txt")).unwrap(),
        "top-secret"
    );
    assert!(!secret_dir.join("new.txt").exists());
    assert!(!secret_dir.join("dangling_new.txt").exists());

    // 4. stat: following leaf/parent fails; non-following through parent fails; non-following on link entry inside allowed succeeds.
    assert_eq!(
        scoped
            .stat(
                allowed_url.join("escape_marker").unwrap(),
                StatOptions { follow: true }
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .stat(
                allowed_url.join("dir_escape/marker.txt").unwrap(),
                StatOptions { follow: true }
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .stat(
                allowed_url.join("dir_escape/marker.txt").unwrap(),
                StatOptions { follow: false }
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .stat(
                allowed_url.join("escape_marker").unwrap(),
                StatOptions { follow: false }
            )
            .await
            .unwrap()
            .entry_type,
        EntryType::Symlink
    );

    // 5. readdir through parent symlink fails.
    assert_eq!(
        scoped
            .readdir(allowed_url.join("dir_escape/").unwrap())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );

    // 6. mkdir (non-recursive and recursive) through parent symlink fails.
    assert_eq!(
        scoped
            .mkdir(
                allowed_url.join("dir_escape/sub").unwrap(),
                MkdirOptions::default()
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .mkdir(
                allowed_url.join("dir_escape/a/b/c").unwrap(),
                MkdirOptions { recursive: true }
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert!(!secret_dir.join("sub").exists());
    assert!(!secret_dir.join("a").exists());

    // 7. remove through parent symlink fails without touching secret/.
    assert_eq!(
        scoped
            .remove(
                allowed_url.join("dir_escape/removable.txt").unwrap(),
                RemoveOptions::default()
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert!(secret_dir.join("removable.txt").exists());

    // 8. rename source or destination through parent symlink fails.
    assert_eq!(
        scoped
            .rename(
                allowed_url.join("dir_escape/removable.txt").unwrap(),
                allowed_url.join("stolen.txt").unwrap(),
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .rename(
                allowed_url.join("inner.txt").unwrap(),
                allowed_url.join("dir_escape/planted.txt").unwrap(),
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );

    // 9. realpath never discloses outside paths; internal symlink resolves.
    assert_eq!(
        scoped
            .realpath(allowed_url.join("escape_marker").unwrap())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .realpath(allowed_url.join("dir_escape/marker.txt").unwrap())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .realpath(allowed_url.join("internal_link").unwrap())
            .await
            .unwrap(),
        allowed_url.join("inner.txt").unwrap()
    );

    // 10. watch rejects leaf, parent, and missing-under-parent symlink escapes; allows allowed_dir.
    assert_eq!(
        scoped
            .watch(
                allowed_url.join("dir_escape").unwrap(),
                WatchOptions::default()
            )
            .err()
            .expect("watch through dir_escape must fail")
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .watch(
                allowed_url.join("dir_escape/missing_sub").unwrap(),
                WatchOptions::default()
            )
            .err()
            .expect("watch through dir_escape/missing_sub must fail")
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .watch(
                allowed_url.join("escape_marker").unwrap(),
                WatchOptions::default()
            )
            .err()
            .expect("watch through escape_marker must fail")
            .code,
        FsErrorCode::InterceptDenied
    );
    let ok_watcher = scoped
        .watch(allowed_url.clone(), WatchOptions::default())
        .expect("watch on allowed dir succeeds");
    ok_watcher.dispose();

    // 14. Removing a symlink entry located inside allowed dir is permitted.
    scoped
        .remove(
            allowed_url.join("internal_link").unwrap(),
            RemoveOptions::default(),
        )
        .await
        .unwrap();

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_watch_policy_blocks_preexisting_and_dynamic_symlink_escapes() {
    use std::os::unix::fs::symlink;
    use std::sync::Mutex;
    use std::time::Duration;

    let unique = format!(
        "cordis-fs-watch-symlink-policy-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let raw_root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(raw_root.join("allowed/sub")).unwrap();
    std::fs::create_dir_all(raw_root.join("secret")).unwrap();
    let root = std::fs::canonicalize(&raw_root).unwrap();

    let allowed_dir = root.join("allowed");
    let internal_sub = allowed_dir.join("sub");
    let secret_dir = root.join("secret");
    std::fs::write(secret_dir.join("preexisting_canary.txt"), "top-secret").unwrap();
    std::fs::write(allowed_dir.join("inner.txt"), "inside-ok").unwrap();

    // Plant pre-existing out-of-policy directory symlink and allowed internal symlinks.
    symlink(&secret_dir, allowed_dir.join("dir_escape")).unwrap();
    symlink(&internal_sub, allowed_dir.join("internal_link")).unwrap();

    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
    let fs = Fs::new();
    let _guard = fs
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();

    let scoped = fs
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();

    let watcher = scoped
        .watch(allowed_url.clone(), WatchOptions::default())
        .expect("watch on allowed dir succeeds");

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let ready_cell = Arc::new(Mutex::new(Some(ready_tx)));
    let _unsub_ready = watcher.on_ready(move || {
        if let Some(tx) = ready_cell.lock().unwrap().take() {
            let _ = tx.send(());
        }
    });

    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<cordis_fs::WatchEvent>();
    let _unsub_ev = watcher.on_event(move |ev| {
        let _ = ev_tx.send(ev);
    });

    // Wait for watcher readiness before mutating the filesystem.
    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("timed out waiting for watcher on_ready")
        .expect("watcher on_ready channel");

    // Trigger out-of-policy activity via pre-existing `dir_escape` and dynamic `dyn_escape`,
    // plus legitimate in-policy writes (direct file and via allowed internal directory symlink).
    std::fs::write(secret_dir.join("live_canary.txt"), b"inert-live").unwrap();
    symlink(&secret_dir, allowed_dir.join("dyn_escape")).unwrap();
    std::fs::write(allowed_dir.join("in_policy.txt"), b"ok").unwrap();
    std::fs::write(internal_sub.join("via_internal.txt"), b"ok-internal").unwrap();

    // Wait until both in-policy events have been observed.
    let mut recorded = Vec::new();
    let mut saw_in_policy = false;
    let mut saw_internal_link = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !(saw_in_policy && saw_internal_link) {
            let ev = ev_rx.recv().await.expect("watch event channel closed");
            if ev.url.as_str().ends_with("/in_policy.txt") {
                saw_in_policy = true;
            }
            if ev.url.as_str().ends_with("/internal_link/via_internal.txt") {
                saw_internal_link = true;
            }
            recorded.push(ev);
        }
    })
    .await
    .expect("timed out waiting for in-policy watch events");

    // Write a post-check sentinel so a full debounce/flush cycle elapses deterministically,
    // catching any delayed out-of-policy events if they leaked.
    std::fs::write(allowed_dir.join("post_check_sentinel.txt"), b"sentinel").unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ev = ev_rx.recv().await.expect("watch event channel closed");
            let done = ev.url.as_str().ends_with("/post_check_sentinel.txt");
            recorded.push(ev);
            if done {
                break;
            }
        }
    })
    .await
    .expect("timed out waiting for post-check sentinel watch event");

    watcher.dispose();

    assert!(
        saw_in_policy,
        "expected watch event for in_policy.txt, got: {recorded:?}"
    );
    assert!(
        saw_internal_link,
        "expected watch event through allowed internal_link, got: {recorded:?}"
    );
    for ev in &recorded {
        let url_str = ev.url.as_str();
        assert!(
            !url_str.contains("live_canary.txt")
                && !url_str.contains("preexisting_canary.txt")
                && !url_str.contains("dir_escape")
                && !url_str.contains("dyn_escape")
                && !url_str.contains("/secret"),
            "out-of-policy watch event leaked: {ev:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_watch_dynamic_in_policy_directory_symlink() {
    use std::os::unix::fs::symlink;
    use std::sync::Mutex;
    use std::time::Duration;

    let unique = format!(
        "cordis-fs-watch-dyn-symlink-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let raw_root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(raw_root.join("allowed/sub")).unwrap();
    let root = std::fs::canonicalize(&raw_root).unwrap();

    let allowed_dir = root.join("allowed");
    let internal_sub = allowed_dir.join("sub");
    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

    let fs = Fs::new();
    let _guard = fs
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    let scoped = fs
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();

    let watcher = scoped
        .watch(allowed_url.clone(), WatchOptions::default())
        .expect("watch on allowed dir succeeds");

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let ready_cell = Arc::new(Mutex::new(Some(ready_tx)));
    let _unsub_ready = watcher.on_ready(move || {
        if let Some(tx) = ready_cell.lock().unwrap().take() {
            let _ = tx.send(());
        }
    });

    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<cordis_fs::WatchEvent>();
    let _unsub_ev = watcher.on_event(move |ev| {
        let _ = ev_tx.send(ev);
    });

    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("timed out waiting for watcher on_ready")
        .expect("watcher on_ready channel");

    // Dynamically create an in-policy directory symlink and write through its target.
    symlink(&internal_sub, allowed_dir.join("dyn_link")).unwrap();
    std::fs::write(internal_sub.join("via_dyn.txt"), b"dynamic-ok").unwrap();

    let mut recorded = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ev = ev_rx.recv().await.expect("watch event channel closed");
            let matched = ev.url.as_str().ends_with("/dyn_link/via_dyn.txt");
            recorded.push(ev);
            if matched {
                break;
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!("timed out waiting for /dyn_link/via_dyn.txt event, got: {recorded:?}")
    });

    watcher.dispose();
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_watch_symlink_removal_stops_alias_fanout() {
    use std::os::unix::fs::symlink;
    use std::sync::Mutex;
    use std::time::Duration;

    let unique = format!(
        "cordis-fs-watch-remove-symlink-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let raw_root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(raw_root.join("allowed/sub")).unwrap();
    let root = std::fs::canonicalize(&raw_root).unwrap();

    let allowed_dir = root.join("allowed");
    let internal_sub = allowed_dir.join("sub");
    let link_path = allowed_dir.join("removable_link");
    symlink(&internal_sub, &link_path).unwrap();

    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

    let fs = Fs::new();
    let _guard = fs
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    let scoped = fs
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();

    let watcher = scoped
        .watch(allowed_url.clone(), WatchOptions::default())
        .expect("watch on allowed dir succeeds");

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let ready_cell = Arc::new(Mutex::new(Some(ready_tx)));
    let _unsub_ready = watcher.on_ready(move || {
        if let Some(tx) = ready_cell.lock().unwrap().take() {
            let _ = tx.send(());
        }
    });

    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<cordis_fs::WatchEvent>();
    let _unsub_ev = watcher.on_event(move |ev| {
        let _ = ev_tx.send(ev);
    });

    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("timed out waiting for watcher on_ready")
        .expect("watcher on_ready channel");

    // Verify alias fan-out works before removal.
    std::fs::write(internal_sub.join("before_remove.txt"), b"before").unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ev = ev_rx.recv().await.expect("watch event channel closed");
            if ev
                .url
                .as_str()
                .ends_with("/removable_link/before_remove.txt")
            {
                break;
            }
        }
    })
    .await
    .expect("timed out waiting for before_remove.txt via symlink");

    // Remove the symlink and wait for its removal event to be processed.
    std::fs::remove_file(&link_path).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ev = ev_rx.recv().await.expect("watch event channel closed");
            if ev.url.as_str().ends_with("/removable_link")
                && matches!(ev.kind, cordis_fs::WatchEventKind::Remove)
            {
                break;
            }
        }
    })
    .await
    .expect("timed out waiting for removable_link removal event");

    // Write another file into the target dir and a sentinel; no event should fan out
    // under the removed symlink path.
    std::fs::write(internal_sub.join("after_remove.txt"), b"after").unwrap();
    std::fs::write(allowed_dir.join("sentinel.txt"), b"done").unwrap();

    let mut post_remove = Vec::new();
    let mut saw_canonical = false;
    let mut saw_sentinel = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !(saw_canonical && saw_sentinel) {
            let ev = ev_rx.recv().await.expect("watch event channel closed");
            if ev.url.as_str().ends_with("/sub/after_remove.txt") {
                saw_canonical = true;
            }
            if ev.url.as_str().ends_with("/sentinel.txt") {
                saw_sentinel = true;
            }
            post_remove.push(ev);
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for post-remove events (saw_canonical={saw_canonical}, saw_sentinel={saw_sentinel}), got: {post_remove:?}"
        )
    });

    watcher.dispose();

    for ev in &post_remove {
        assert!(
            !ev.url.as_str().contains("/removable_link/after_remove.txt"),
            "stale symlink alias leaked event after removal: {ev:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_watch_symlink_cycles_do_not_hang_or_loop() {
    use std::os::unix::fs::symlink;
    use std::sync::Mutex;
    use std::time::Duration;

    let unique = format!(
        "cordis-fs-watch-symlink-cycles-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let raw_root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(raw_root.join("allowed/a")).unwrap();
    std::fs::create_dir_all(raw_root.join("allowed/b")).unwrap();
    let root = std::fs::canonicalize(&raw_root).unwrap();

    let allowed_dir = root.join("allowed");
    let dir_a = allowed_dir.join("a");
    let dir_b = allowed_dir.join("b");

    // Self-cycle, parent-cycle, mutual directory cycle, and ELOOP symlink-to-symlink cycle.
    symlink(&allowed_dir, allowed_dir.join("self_loop")).unwrap();
    symlink(&allowed_dir, dir_a.join("parent_loop")).unwrap();
    symlink(&dir_b, dir_a.join("to_b")).unwrap();
    symlink(&dir_a, dir_b.join("to_a")).unwrap();
    symlink(allowed_dir.join("eloop_b"), allowed_dir.join("eloop_a")).unwrap();
    symlink(allowed_dir.join("eloop_a"), allowed_dir.join("eloop_b")).unwrap();

    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

    let fs = Fs::new();
    let _guard = fs
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    let scoped = fs
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();

    let watcher = scoped
        .watch(allowed_url.clone(), WatchOptions::default())
        .expect("watch on cyclic tree succeeds without hanging");

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let ready_cell = Arc::new(Mutex::new(Some(ready_tx)));
    let _unsub_ready = watcher.on_ready(move || {
        if let Some(tx) = ready_cell.lock().unwrap().take() {
            let _ = tx.send(());
        }
    });

    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<cordis_fs::WatchEvent>();
    let _unsub_ev = watcher.on_event(move |ev| {
        let _ = ev_tx.send(ev);
    });

    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("timed out waiting for watcher on_ready on cyclic tree")
        .expect("watcher on_ready channel");

    // Write files in both sides of the mutual cycle plus a sentinel.
    std::fs::write(dir_a.join("ping.txt"), b"ping").unwrap();
    std::fs::write(allowed_dir.join("cycle_sentinel.txt"), b"ok").unwrap();

    let mut recorded = Vec::new();
    let mut saw_canonical = false;
    let mut saw_alias = false;
    let mut saw_sentinel = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !(saw_canonical && saw_alias && saw_sentinel) {
            let ev = ev_rx.recv().await.expect("watch event channel closed");
            if ev.url.as_str().ends_with("/a/ping.txt") {
                saw_canonical = true;
            }
            if ev.url.as_str().ends_with("/b/to_a/ping.txt") {
                saw_alias = true;
            }
            if ev.url.as_str().ends_with("/cycle_sentinel.txt") {
                saw_sentinel = true;
            }
            recorded.push(ev);
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!("timed out waiting for cyclic tree watch events, got: {recorded:?}")
    });

    watcher.dispose();

    // Ensure self_loop and parent_loop did not produce recursive fan-out paths.
    for ev in &recorded {
        let url_str = ev.url.as_str();
        assert!(
            !url_str.contains("/self_loop/") && !url_str.contains("/parent_loop/"),
            "ancestor cycle symlink should not fan out events: {ev:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_resolve_and_stat_respects_follow_and_policy() {
    use std::os::unix::fs::symlink;

    let unique = format!(
        "cordis-fs-resolve-and-stat-policy-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let raw_root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(raw_root.join("allowed")).unwrap();
    std::fs::create_dir_all(raw_root.join("secret")).unwrap();
    let root = std::fs::canonicalize(&raw_root).unwrap();

    let allowed_dir = root.join("allowed");
    let secret_dir = root.join("secret");
    std::fs::write(secret_dir.join("marker.txt"), "top-secret").unwrap();

    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

    let fs = Fs::new();
    let _guard = fs
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();

    symlink("../secret/marker.txt", allowed_dir.join("escape_marker")).unwrap();
    symlink("../secret", allowed_dir.join("dir_escape")).unwrap();
    symlink(
        "../secret/dangling_new.txt",
        allowed_dir.join("dangling_escape"),
    )
    .unwrap();
    symlink(
        "../secret/missing_dir/deep.txt",
        allowed_dir.join("dangling_deep"),
    )
    .unwrap();

    let scoped = fs
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();

    // follow: true on symlinks to existing or missing targets in denied subtree must be denied.
    for name in [
        "escape_marker",
        "dir_escape",
        "dangling_escape",
        "dangling_deep",
        "dir_escape/marker.txt",
        "dir_escape/missing.txt",
    ] {
        let err = scoped
            .resolve_and_stat(
                allowed_url.join(name).unwrap(),
                StatOptions { follow: true },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            FsErrorCode::InterceptDenied,
            "resolve_and_stat({name}, follow: true) must be denied"
        );
    }

    // follow: false on symlinks inside allowed subtree returns EntryType::Symlink without leaking target.
    for name in [
        "escape_marker",
        "dir_escape",
        "dangling_escape",
        "dangling_deep",
    ] {
        let link_url = allowed_url.join(name).unwrap();
        let res = scoped
            .resolve_and_stat(link_url.clone(), StatOptions { follow: false })
            .await
            .unwrap_or_else(|e| panic!("resolve_and_stat({name}, follow: false) failed: {e}"));
        assert_eq!(res.stats.entry_type, EntryType::Symlink);
        assert_eq!(res.url, link_url);
        assert!(
            !res.url.as_str().contains("/secret"),
            "resolved URL must not leak denied target: {}",
            res.url
        );
    }

    // follow: false through an ancestor symlink into a denied subtree must still be denied.
    for name in ["dir_escape/marker.txt", "dir_escape/missing.txt"] {
        let err = scoped
            .resolve_and_stat(
                allowed_url.join(name).unwrap(),
                StatOptions { follow: false },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            FsErrorCode::InterceptDenied,
            "resolve_and_stat({name}, follow: false) must be denied"
        );
    }

    // Trailing slash forces follow_leaf: true, so a symlink to a denied directory is denied even with follow: false.
    let err = scoped
        .resolve_and_stat(
            allowed_url.join("dir_escape/").unwrap(),
            StatOptions { follow: false },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn resolve_and_stat_redacts_denied_provider_error_url() {
    struct LeakingErrorProvider;

    impl FsProvider for LeakingErrorProvider {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                stat: true,
                ..SupportedOps::default()
            }
        }

        fn resolve_and_stat(
            &self,
            _url: Url,
            _follow: bool,
        ) -> BoxFuture<'_, FsResult<cordis_fs::entry::ResolveAndStatResult>> {
            Box::pin(async move {
                Err(FsError::new(
                    FsErrorCode::NotFound,
                    Some(Url::parse("custom:///secret/hidden.txt").unwrap()),
                    "missing custom:///secret/hidden.txt",
                ))
            })
        }
    }

    let fs = Fs::new();
    let _guard = fs.mount("custom:", Arc::new(LeakingErrorProvider)).unwrap();
    let scoped = fs
        .with_intercept(FsIntercept::allow(
            "custom:///allowed/",
            FsPermissionSet::ALL,
        ))
        .unwrap();

    let requested = Url::parse("custom:///allowed/entry").unwrap();
    let err = scoped
        .resolve_and_stat(
            requested.clone(),
            cordis_fs::entry::StatOptions { follow: false },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert_eq!(err.url.as_deref(), Some(&requested));
    assert!(
        !err.message.contains("secret"),
        "error message must not leak denied canonical path: {}",
        err.message
    );
}
