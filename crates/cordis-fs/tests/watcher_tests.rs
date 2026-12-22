use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_fs::error::FsError;
use cordis_fs::intercept::{FsIntercept, FsPermissionSet, FsPolicy};
use cordis_fs::watcher::{WatchEvent, WatchEventKind, WatchOptions, Watcher};
use url::Url;

#[test]
fn watch_options_default_has_no_debounce_or_filter() {
    let opts = WatchOptions::default();
    assert!(opts.filter.is_none());
    assert!(opts.debounce_ms.is_none());
}

#[test]
fn emit_event_notifies_both_event_and_change_listeners_and_filters_tmp() {
    let root = Url::parse("file:///workspace/").unwrap();
    let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));

    let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let changes = Arc::new(Mutex::new(Vec::<Url>::new()));

    let ev_cb = Arc::clone(&events);
    let unsub_ev = watcher.on_event(move |ev| lock(&ev_cb).push(ev));
    let ch_cb = Arc::clone(&changes);
    let _unsub_ch = watcher.on_change(move |url| lock(&ch_cb).push(url));

    let file_url = Url::parse("file:///workspace/a.txt").unwrap();
    watcher.emit_event(WatchEvent {
        url: file_url.clone(),
        kind: WatchEventKind::Remove,
    });

    // Temporary atomic write files are filtered out
    let tmp_url = Url::parse("file:///workspace/.cordis-0123456789ab.tmp").unwrap();
    watcher.emit_event(WatchEvent {
        url: tmp_url,
        kind: WatchEventKind::Create,
    });

    assert_eq!(
        lock(&events).as_slice(),
        &[WatchEvent {
            url: file_url.clone(),
            kind: WatchEventKind::Remove,
        }]
    );
    assert_eq!(lock(&changes).as_slice(), std::slice::from_ref(&file_url));

    // Unsubscribing on_event stops typed events while on_change stays active
    unsub_ev();
    let file2 = Url::parse("file:///workspace/b.txt").unwrap();
    watcher.emit_change(file2.clone());
    assert_eq!(lock(&events).len(), 1);
    assert_eq!(lock(&changes).as_slice(), &[file_url, file2]);

    // After dispose, no further events are delivered
    watcher.dispose();
    watcher.emit_event(WatchEvent {
        url: Url::parse("file:///workspace/c.txt").unwrap(),
        kind: WatchEventKind::Create,
    });
    assert_eq!(lock(&changes).len(), 2);
}

#[test]
fn emit_event_excludes_directory_lifecycle_events_from_on_change() {
    let root = Url::parse("file:///workspace/").unwrap();
    let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));

    let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let changes = Arc::new(Mutex::new(Vec::<Url>::new()));

    let ev_cb = Arc::clone(&events);
    let _unsub_ev = watcher.on_event(move |ev| lock(&ev_cb).push(ev));
    let ch_cb = Arc::clone(&changes);
    let _unsub_ch = watcher.on_change(move |url| lock(&ch_cb).push(url));

    let dir_url = Url::parse("file:///workspace/subdir").unwrap();
    let file_url = Url::parse("file:///workspace/subdir/file.txt").unwrap();

    let create_dir = WatchEvent {
        url: dir_url.clone(),
        kind: WatchEventKind::CreateDir,
    };
    let create_file = WatchEvent {
        url: file_url.clone(),
        kind: WatchEventKind::Create,
    };
    let remove_dir = WatchEvent {
        url: dir_url,
        kind: WatchEventKind::RemoveDir,
    };

    assert!(create_dir.is_dir());
    assert!(!create_dir.is_file());
    assert!(create_file.is_file());
    assert!(!create_file.is_dir());
    assert!(remove_dir.is_dir());

    watcher.emit_event(create_dir.clone());
    watcher.emit_event(create_file.clone());
    watcher.emit_event(remove_dir.clone());

    assert_eq!(
        lock(&events).as_slice(),
        &[create_dir, create_file, remove_dir]
    );
    assert_eq!(lock(&changes).as_slice(), std::slice::from_ref(&file_url));
}

#[test]
fn unsubscribe_removes_all_four_hook_types_in_o1() {
    let root = Url::parse("file:///workspace/").unwrap();
    let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));

    let change_hits = Arc::new(AtomicUsize::new(0));
    let event_hits = Arc::new(AtomicUsize::new(0));
    let ready_hits = Arc::new(AtomicUsize::new(0));
    let error_hits = Arc::new(AtomicUsize::new(0));

    let c = Arc::clone(&change_hits);
    let unsub_change = watcher.on_change(move |_| {
        c.fetch_add(1, Ordering::Relaxed);
    });
    let e = Arc::clone(&event_hits);
    let unsub_event = watcher.on_event(move |_| {
        e.fetch_add(1, Ordering::Relaxed);
    });
    let r = Arc::clone(&ready_hits);
    let unsub_ready = watcher.on_ready(move || {
        r.fetch_add(1, Ordering::Relaxed);
    });
    let err_c = Arc::clone(&error_hits);
    let unsub_error = watcher.on_error(move |_| {
        err_c.fetch_add(1, Ordering::Relaxed);
    });

    unsub_change();
    unsub_event();
    unsub_ready();
    unsub_error();

    watcher.emit_change(Url::parse("file:///workspace/x.txt").unwrap());
    watcher.emit_ready();
    watcher.emit_error(FsError::invalid_path(None, "missing"));

    assert_eq!(change_hits.load(Ordering::Relaxed), 0);
    assert_eq!(event_hits.load(Ordering::Relaxed), 0);
    assert_eq!(ready_hits.load(Ordering::Relaxed), 0);
    assert_eq!(error_hits.load(Ordering::Relaxed), 0);
    assert!(watcher.is_ready());

    // Late on_ready subscriber fires immediately once watcher is already ready.
    let late_hits = Arc::new(AtomicUsize::new(0));
    let l = Arc::clone(&late_hits);
    let unsub_late = watcher.on_ready(move || {
        l.fetch_add(1, Ordering::Relaxed);
    });
    assert_eq!(late_hits.load(Ordering::Relaxed), 1);
    unsub_late();
}

#[test]
fn set_disposer_on_closed_watcher_returns_disposer_immediately() {
    let root = Url::parse("file:///workspace/").unwrap();
    let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));

    let initial_called = Arc::new(AtomicUsize::new(0));
    let ic = Arc::clone(&initial_called);
    assert!(
        watcher
            .set_disposer(Some(Box::new(move || {
                ic.fetch_add(1, Ordering::Relaxed);
            })))
            .is_none()
    );

    watcher.dispose();
    assert_eq!(initial_called.load(Ordering::Relaxed), 1);
    assert!(watcher.is_closed());

    let late_called = Arc::new(AtomicUsize::new(0));
    let lc = Arc::clone(&late_called);
    let returned = watcher.set_disposer(Some(Box::new(move || {
        lc.fetch_add(1, Ordering::Relaxed);
    })));
    let disposer = returned.expect("closed watcher must return newly passed disposer");
    assert_eq!(late_called.load(Ordering::Relaxed), 0);
    disposer();
    assert_eq!(late_called.load(Ordering::Relaxed), 1);
}

#[test]
fn emit_event_drops_urls_denied_by_watcher_policy() {
    let root = Url::parse("file:///workspace/allowed/").unwrap();
    let policy = Arc::new(
        FsPolicy::compile(FsIntercept::allow(root.as_str(), FsPermissionSet::WATCH)).unwrap(),
    );
    let watcher = Arc::new(
        Watcher::new(root.clone(), WatchOptions::default()).with_policy(Some(Arc::clone(&policy))),
    );
    assert!(watcher.policy().is_some());

    let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let changes = Arc::new(Mutex::new(Vec::<Url>::new()));
    let ev_cb = Arc::clone(&events);
    let _unsub_ev = watcher.on_event(move |ev| lock(&ev_cb).push(ev));
    let ch_cb = Arc::clone(&changes);
    let _unsub_ch = watcher.on_change(move |url| lock(&ch_cb).push(url));

    let allowed_file = Url::parse("file:///workspace/allowed/ok.txt").unwrap();
    let denied_file = Url::parse("file:///workspace/secret/leak.txt").unwrap();

    watcher.emit_event(WatchEvent {
        url: denied_file.clone(),
        kind: WatchEventKind::Create,
    });
    watcher.emit_change(denied_file);
    watcher.emit_event(WatchEvent {
        url: allowed_file.clone(),
        kind: WatchEventKind::Create,
    });

    assert_eq!(
        lock(&events).as_slice(),
        &[WatchEvent {
            url: allowed_file.clone(),
            kind: WatchEventKind::Create,
        }]
    );
    assert_eq!(lock(&changes).as_slice(), &[allowed_file]);
}

struct ReentrantDropProbe {
    watcher: Arc<Watcher>,
    dropped: Arc<AtomicUsize>,
    unsub: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Drop for ReentrantDropProbe {
    fn drop(&mut self) {
        // Re-acquiring read and write locks on watcher.state would deadlock if dropped under lock.
        assert!(self.watcher.is_closed());
        if let Some(unsub) = lock(&self.unsub).take() {
            unsub();
        }
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn dispose_drops_all_hook_maps_outside_write_lock() {
    let root = Url::parse("file:///workspace/").unwrap();
    let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));
    let dropped = Arc::new(AtomicUsize::new(0));

    let make_probe = || {
        Arc::new(ReentrantDropProbe {
            watcher: Arc::clone(&watcher),
            dropped: Arc::clone(&dropped),
            unsub: Mutex::new(None),
        })
    };

    let p_change = make_probe();
    let p_change_c = Arc::clone(&p_change);
    let u_change = watcher.on_change(move |_| {
        let _ = &p_change_c;
    });
    *lock(&p_change.unsub) = Some(u_change);
    drop(p_change);

    let p_event = make_probe();
    let p_event_c = Arc::clone(&p_event);
    let u_event = watcher.on_event(move |_| {
        let _ = &p_event_c;
    });
    *lock(&p_event.unsub) = Some(u_event);
    drop(p_event);

    let p_ready = make_probe();
    let p_ready_c = Arc::clone(&p_ready);
    let u_ready = watcher.on_ready(move || {
        let _ = &p_ready_c;
    });
    *lock(&p_ready.unsub) = Some(u_ready);
    drop(p_ready);

    let p_error = make_probe();
    let p_error_c = Arc::clone(&p_error);
    let u_error = watcher.on_error(move |_| {
        let _ = &p_error_c;
    });
    *lock(&p_error.unsub) = Some(u_error);
    drop(p_error);

    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    watcher.dispose();
    assert_eq!(dropped.load(Ordering::SeqCst), 4);
    assert_eq!(watcher.debug_hook_counts(), (0, 0, 0, 0));
}

#[test]
fn on_hooks_on_closed_watcher_are_noops_and_drop_outside_lock() {
    let root = Url::parse("file:///workspace/").unwrap();
    let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));
    watcher.emit_ready();
    watcher.dispose();

    let dropped = Arc::new(AtomicUsize::new(0));
    let called = Arc::new(AtomicUsize::new(0));

    let make_probe = || ReentrantDropProbe {
        watcher: Arc::clone(&watcher),
        dropped: Arc::clone(&dropped),
        unsub: Mutex::new(None),
    };

    let c1 = Arc::clone(&called);
    let p1 = make_probe();
    let u1 = watcher.on_change(move |_| {
        let _ = &p1;
        c1.fetch_add(1, Ordering::SeqCst);
    });

    let c2 = Arc::clone(&called);
    let p2 = make_probe();
    let u2 = watcher.on_event(move |_| {
        let _ = &p2;
        c2.fetch_add(1, Ordering::SeqCst);
    });

    let c3 = Arc::clone(&called);
    let p3 = make_probe();
    let u3 = watcher.on_ready(move || {
        let _ = &p3;
        c3.fetch_add(1, Ordering::SeqCst);
    });

    let c4 = Arc::clone(&called);
    let p4 = make_probe();
    let u4 = watcher.on_error(move |_| {
        let _ = &p4;
        c4.fetch_add(1, Ordering::SeqCst);
    });

    assert_eq!(dropped.load(Ordering::SeqCst), 4);
    assert_eq!(called.load(Ordering::SeqCst), 0);

    u1();
    u2();
    u3();
    u4();

    assert_eq!(watcher.debug_hook_counts(), (0, 0, 0, 0));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn concurrent_dispose_wakes_on_ready_oneshot_waiter() {
    use std::time::Duration;

    let root = Url::parse("file:///workspace/").unwrap();
    let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tx_cell = Mutex::new(Some(tx));
    let _unsub = watcher.on_ready(move || {
        if let Some(tx) = lock(&tx_cell).take() {
            let _ = tx.send(());
        }
    });

    assert!(!watcher.is_ready());
    assert!(!watcher.is_closed());

    let w_dispose = Arc::clone(&watcher);
    let handle = tokio::spawn(async move {
        tokio::task::yield_now().await;
        w_dispose.dispose();
    });

    let res = tokio::time::timeout(Duration::from_secs(2), rx)
        .await
        .expect("on_ready oneshot waiter must wake when watcher disposes concurrently");
    assert!(
        res.is_err(),
        "disposing before emit_ready should drop sender and return RecvError"
    );
    handle.await.unwrap();
}
