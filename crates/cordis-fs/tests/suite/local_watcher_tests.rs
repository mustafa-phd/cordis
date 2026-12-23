use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cordis_fs::local::LocalFs;
use cordis_fs::local::watcher::{classify_event_kind, watch_path};
use cordis_fs::{Fs, FsErrorCode, FsIntercept, FsPermissionSet, WatchEvent, WatchEventKind, WatchFilter, WatchOptions, Watcher, WriteOptions};
use notify::event::{CreateKind, EventKind, ModifyKind, RemoveKind, RenameMode};
use url::Url;

#[cfg(unix)]
use crate::common::assert_no_event_matching;
use crate::common::{TempDir, sync_watcher_with_sentinel, wait_for_event_suffix, wait_for_ready};

#[test]
fn watch_path_missing_target_returns_not_found_with_url() {
  let dir = TempDir::new("missing-watch");
  let missing = dir.path().join("nonexistent.txt");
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
  let root_dir = TempDir::new("watcher-pub-ready-filter");
  let root = root_dir.path();
  std::fs::create_dir_all(root.join("src")).unwrap();
  std::fs::create_dir_all(root.join("ignored")).unwrap();

  let url = Url::from_directory_path(root).unwrap();
  let watcher = Arc::new(Watcher::new(url, WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".to_owned(), "!ignored".to_owned()])), debounce_ms: Some(25) }));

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

  let dispose = watch_path(Arc::clone(&watcher), root.to_path_buf()).unwrap();
  assert!(watcher.is_ready());

  std::fs::write(root.join("ignored/skip.txt"), b"skip").unwrap();
  std::fs::write(root.join("src/ok.txt"), b"ok").unwrap();

  tokio::time::timeout(Duration::from_secs(3), rx).await.expect("timed out waiting for watch event").expect("watch event channel");

  let seen = events.lock().unwrap().clone();
  assert!(seen.iter().any(|e| e.url.as_str().ends_with("/src/ok.txt")));
  assert!(!seen.iter().any(|e| e.url.as_str().contains("/ignored/")));

  watcher.dispose();
  dispose();
}

#[test]
fn watch_async_keeps_single_worker_tokio_responsive_with_policy() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

  rt.block_on(async {
    let root_dir = TempDir::new("watcher-pub-watch-async-jitter");
    let denied_dir = TempDir::new("watcher-pub-watch-async-denied");
    let root = root_dir.path();
    let denied = denied_dir.path();
    let mut dirs = Vec::new();
    for i in 0..30usize {
      let sub = root.join(format!("proj_{i:02}"));
      for j in 0..5usize {
        std::fs::create_dir_all(sub.join(format!("nested_{j}"))).unwrap();
      }
      dirs.push(sub);
    }

    let base_fs = Fs::new();
    base_fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();
    let root_url = Url::from_directory_path(root).unwrap();
    let fs = base_fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).unwrap();

    // Out-of-policy watch_async must fail with InterceptDenied.
    let denied_url = Url::from_directory_path(denied).unwrap();
    let err = match fs.watch_async(denied_url, WatchOptions::default()).await {
      Ok(w) => {
        w.dispose();
        panic!("expected out-of-policy watch_async to fail");
      }
      Err(err) => err,
    };
    assert_eq!(err.code, FsErrorCode::InterceptDenied);

    let (ping_tx, mut ping_rx) = tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<usize>>(1);
    let progress_task = tokio::spawn(async move {
      let mut handled = 0usize;
      while let Some(reply) = ping_rx.recv().await {
        handled += 1;
        let _ = reply.send(handled);
      }
      handled
    });

    let mut watchers = Vec::with_capacity(dirs.len());
    for (idx, dir) in dirs.iter().enumerate() {
      let url = Url::from_directory_path(dir).unwrap();
      let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<usize>();
      let (watch_res, ping_res) = tokio::join!(fs.watch_async(url, WatchOptions { filter: None, debounce_ms: Some(20) }), async {
        ping_tx.send(reply_tx).await.expect("progress task channel open");
        reply_rx.await.expect("progress reply received")
      });
      let w = watch_res.unwrap();
      assert!(w.is_ready());
      assert_eq!(ping_res, idx + 1, "concurrent async task must keep making progress on 1-worker runtime");
      watchers.push(w);
    }

    drop(ping_tx);
    assert_eq!(progress_task.await.unwrap(), dirs.len());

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
    let ev = tokio::time::timeout(Duration::from_secs(3), rx).await.expect("timed out waiting for watch_async event").expect("watch_async event channel");
    assert!(ev.url.as_str().ends_with("/hello_async.txt"));

    for w in watchers {
      w.dispose();
      assert!(w.is_closed());
    }
  });
}

#[tokio::test]
async fn watch_path_burst_event_delivery_ordering_and_batching() {
  let root_dir = TempDir::new("watcher-pub-burst-batch");
  let root = root_dir.path();
  let url = Url::from_directory_path(root).unwrap();
  let watcher = Arc::new(Watcher::new(url, WatchOptions { filter: None, debounce_ms: Some(30) }));

  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });

  let dispose = watch_path(Arc::clone(&watcher), root.to_path_buf()).unwrap();
  assert!(watcher.is_ready());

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
  std::fs::write(root.join("sentinel.txt"), b"done").unwrap();

  let mut unique_burst = HashSet::new();
  let mut coalesce_count = 0usize;
  let mut saw_sentinel = false;
  tokio::time::timeout(Duration::from_secs(5), async {
    while !(unique_burst.len() == BURST_COUNT && saw_sentinel && coalesce_count >= 1) {
      let ev = ev_rx.recv().await.expect("burst event channel closed");
      if ev.url.as_str().ends_with("/sentinel.txt") {
        saw_sentinel = true;
      } else if ev.url.as_str().ends_with("/coalesce.txt") {
        coalesce_count += 1;
      } else if let Some(name) = ev.url.path().rsplit('/').next()
        && name.starts_with("burst_")
      {
        unique_burst.insert(name.to_owned());
      }
    }
  })
  .await
  .expect("timed out waiting for burst, coalesce, and sentinel events");

  assert_eq!(unique_burst.len(), BURST_COUNT, "expected all {BURST_COUNT} burst files to be delivered, got {}", unique_burst.len());
  assert!((1..=3).contains(&coalesce_count), "expected rapid writes to coalesce.txt to be debounced, got {coalesce_count} events");

  watcher.dispose();
  dispose();
}

#[tokio::test]
async fn watch_path_dispose_completes_promptly_during_burst_activity() {
  let root_dir = TempDir::new("watcher-pub-dispose-burst");
  let root = root_dir.path();
  for i in 0..100usize {
    std::fs::create_dir_all(root.join(format!("sub_{i:03}"))).unwrap();
  }

  let url = Url::from_directory_path(root).unwrap();
  let watcher = Arc::new(Watcher::new(url, WatchOptions { filter: None, debounce_ms: Some(150) }));

  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });

  let dispose = watch_path(Arc::clone(&watcher), root.to_path_buf()).unwrap();

  for i in 0..100usize {
    std::fs::write(root.join(format!("sub_{i:03}/item.txt")), b"burst").unwrap();
  }

  let watcher_to_dispose = Arc::clone(&watcher);
  tokio::time::timeout(
    Duration::from_secs(5),
    tokio::task::spawn_blocking(move || {
      watcher_to_dispose.dispose();
      dispose();
    }),
  )
  .await
  .expect("watcher disposal hung during burst activity")
  .expect("watcher disposal panicked");

  assert!(watcher.is_closed(), "watcher must report closed immediately after disposal");

  // Drain any events emitted before disposal completed; the listener sender must now be dropped.
  while ev_rx.try_recv().is_ok() {}
  assert!(ev_rx.recv().await.is_none(), "watcher disposal must drop all registered event listeners");

  // Post-disposal mutations, listener registration, and manual emissions must deliver zero events.
  let post_dispose_events = Arc::new(AtomicUsize::new(0));
  let post_dispose_cb = Arc::clone(&post_dispose_events);
  let _late_unsub = watcher.on_event(move |_| {
    post_dispose_cb.fetch_add(1, Ordering::SeqCst);
  });
  std::fs::write(root.join("after_dispose.txt"), b"ignored").unwrap();
  watcher.emit_change(Url::from_file_path(root.join("after_dispose.txt")).unwrap());
  assert_eq!(post_dispose_events.load(Ordering::SeqCst), 0, "disposed watcher must not invoke listeners");
}

#[cfg(unix)]
#[tokio::test]
async fn watch_path_symlink_enforces_root_containment_for_external_nested_symlinks() {
  use std::os::unix::fs::symlink;

  let root_dir = TempDir::new("watcher-pub-symlink-contain-root");
  let ext_dir = TempDir::new("watcher-pub-symlink-contain-ext");
  let ext_nested_dir = TempDir::new("watcher-pub-symlink-contain-nested");
  let root = root_dir.path();
  let ext = ext_dir.path();
  let ext_nested = ext_nested_dir.path();

  symlink(ext, root.join("link_ext")).unwrap();

  let root_url = Url::from_directory_path(root).unwrap();
  let ext_url = Url::from_directory_path(ext).unwrap();
  let watcher = Arc::new(Watcher::new(root_url.clone(), WatchOptions { filter: None, debounce_ms: Some(15) }));
  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });
  let dispose = watch_path(Arc::clone(&watcher), root.to_path_buf()).unwrap();

  // Create a directory symlink inside the external target pointing to ext_nested.
  // Because this symlink is outside `root`, it must NOT be registered as a root alias
  // and must NOT emit out-of-root URLs.
  symlink(ext_nested, ext.join("inner_link")).unwrap();
  sync_watcher_with_sentinel(ext, &mut ev_rx, "sync_inner_link.txt", "/link_ext/sync_inner_link.txt").await;
  std::fs::write(ext_nested.join("secret.txt"), b"hidden").unwrap();

  // Trigger a valid in-root event through link_ext to confirm the watcher is alive.
  std::fs::write(ext.join("visible.txt"), b"ok").unwrap();
  let ev = wait_for_event_suffix(&mut ev_rx, "/link_ext/visible.txt", Duration::from_secs(3)).await;
  assert!(ev.url.as_str().starts_with(root_url.as_str()));

  // Ensure no out-of-root event referencing `ext` or `ext_nested` leaked.
  assert_no_event_matching(&mut ev_rx, |e| !e.url.as_str().starts_with(root_url.as_str()) || e.url.as_str().starts_with(ext_url.as_str()), Duration::from_millis(250)).await;

  watcher.dispose();
  dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn watch_path_symlink_retarget_to_ancestor_cleans_up_old_external_watch() {
  use std::os::unix::fs::symlink;

  let root_dir = TempDir::new("watcher-pub-symlink-cycle-root");
  let ext_dir = TempDir::new("watcher-pub-symlink-cycle-ext");
  let root = root_dir.path();
  let ext = ext_dir.path();
  let link_path = root.join("alias");
  symlink(ext, &link_path).unwrap();

  let root_url = Url::from_directory_path(root).unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions { filter: None, debounce_ms: Some(15) }));
  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });
  let dispose = watch_path(Arc::clone(&watcher), root.to_path_buf()).unwrap();

  // Confirm initial external alias works.
  std::fs::write(ext.join("before.txt"), b"1").unwrap();
  wait_for_event_suffix(&mut ev_rx, "/alias/before.txt", Duration::from_secs(3)).await;

  // Atomically retarget `alias` to `root` (an ancestor cycle).
  let tmp_link = root.join("alias_tmp_swap");
  symlink(root, &tmp_link).unwrap();
  std::fs::rename(&tmp_link, &link_path).unwrap();
  sync_watcher_with_sentinel(root, &mut ev_rx, "sync_after_retarget.txt", "/sync_after_retarget.txt").await;
  while ev_rx.try_recv().is_ok() {}

  // Writing to the old external target must no longer emit events through `/alias/`.
  std::fs::write(ext.join("after_retarget.txt"), b"2").unwrap();
  assert_no_event_matching(&mut ev_rx, |e| e.url.as_str().contains("after_retarget.txt"), Duration::from_millis(250)).await;

  watcher.dispose();
  dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn watch_path_directory_rename_out_cleans_up_nested_symlink_watches() {
  use std::os::unix::fs::symlink;

  let root_dir = TempDir::new("watcher-pub-symlink-rename-out-root");
  let outside_dir = TempDir::new("watcher-pub-symlink-rename-out-outside");
  let ext_dir = TempDir::new("watcher-pub-symlink-rename-out-ext");
  let root = root_dir.path();
  let outside = outside_dir.path();
  let ext = ext_dir.path();
  let container = root.join("container");
  std::fs::create_dir_all(&container).unwrap();
  symlink(ext, container.join("ext_link")).unwrap();

  let root_url = Url::from_directory_path(root).unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions { filter: None, debounce_ms: Some(15) }));
  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });
  let dispose = watch_path(Arc::clone(&watcher), root.to_path_buf()).unwrap();

  // Confirm initial nested external alias works.
  std::fs::write(ext.join("before_move.txt"), b"1").unwrap();
  wait_for_event_suffix(&mut ev_rx, "/container/ext_link/before_move.txt", Duration::from_secs(3)).await;

  // Rename `container` out of `root` -> RenameMode::From must clean up nested aliases.
  std::fs::rename(&container, outside.join("container_moved")).unwrap();
  sync_watcher_with_sentinel(root, &mut ev_rx, "sync_after_move.txt", "/sync_after_move.txt").await;
  while ev_rx.try_recv().is_ok() {}

  // Edits to `ext` must no longer produce events under `root`.
  std::fs::write(ext.join("after_move.txt"), b"2").unwrap();
  assert_no_event_matching(&mut ev_rx, |e| e.url.as_str().contains("after_move.txt"), Duration::from_millis(250)).await;

  watcher.dispose();
  dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn watch_path_overlapping_external_targets_preserve_remaining_watches() {
  use std::os::unix::fs::symlink;

  let root_dir = TempDir::new("watcher-pub-symlink-overlap-root");
  let ext_parent_dir = TempDir::new("watcher-pub-symlink-overlap-ext");
  let root = root_dir.path();
  let ext_parent = ext_parent_dir.path();
  let ext_child = ext_parent.join("child");
  std::fs::create_dir_all(&ext_child).unwrap();

  let parent_link = root.join("link_parent");
  let child_link = root.join("link_child");
  symlink(ext_parent, &parent_link).unwrap();
  symlink(&ext_child, &child_link).unwrap();

  let root_url = Url::from_directory_path(root).unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions { filter: None, debounce_ms: Some(15) }));
  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });
  let dispose = watch_path(Arc::clone(&watcher), root.to_path_buf()).unwrap();

  // Remove the parent link -> child_link must still receive events (re-watched if needed).
  std::fs::remove_file(&parent_link).unwrap();
  sync_watcher_with_sentinel(root, &mut ev_rx, "sync_remove_parent.txt", "/sync_remove_parent.txt").await;
  while ev_rx.try_recv().is_ok() {}

  std::fs::write(ext_child.join("still_watched.txt"), b"child-ok").unwrap();
  wait_for_event_suffix(&mut ev_rx, "/link_child/still_watched.txt", Duration::from_secs(3)).await;

  // Re-add parent_link, then remove child_link -> parent_link must still watch ext_child.
  symlink(ext_parent, &parent_link).unwrap();
  sync_watcher_with_sentinel(root, &mut ev_rx, "sync_readd_parent.txt", "/sync_readd_parent.txt").await;
  std::fs::remove_file(&child_link).unwrap();
  sync_watcher_with_sentinel(root, &mut ev_rx, "sync_remove_child.txt", "/sync_remove_child.txt").await;
  while ev_rx.try_recv().is_ok() {}

  std::fs::write(ext_child.join("via_parent.txt"), b"parent-ok").unwrap();
  wait_for_event_suffix(&mut ev_rx, "/link_parent/child/via_parent.txt", Duration::from_secs(3)).await;

  watcher.dispose();
  dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn watch_path_deleted_and_recreated_external_target_rewatches_cleanly() {
  use std::os::unix::fs::symlink;

  let root_dir = TempDir::new("watcher-pub-symlink-recreate-root");
  let ext_base_dir = TempDir::new("watcher-pub-symlink-recreate-base");
  let root = root_dir.path();
  let ext_base = ext_base_dir.path();
  let ext_target = ext_base.join("target");
  std::fs::create_dir_all(&ext_target).unwrap();

  let link_path = root.join("ext_link");
  symlink(&ext_target, &link_path).unwrap();

  let root_url = Url::from_directory_path(root).unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions { filter: None, debounce_ms: Some(15) }));
  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });
  let dispose = watch_path(Arc::clone(&watcher), root.to_path_buf()).unwrap();

  // Confirm initial target works.
  std::fs::write(ext_target.join("v1.txt"), b"v1").unwrap();
  wait_for_event_suffix(&mut ev_rx, "/ext_link/v1.txt", Duration::from_secs(3)).await;

  // Delete external target so watched_targets prunes the stale watch.
  std::fs::remove_dir_all(&ext_target).unwrap();
  sync_watcher_with_sentinel(root, &mut ev_rx, "sync_after_delete.txt", "/sync_after_delete.txt").await;

  // Recreate external target and recreate symlink to re-register a fresh OS watch.
  std::fs::create_dir_all(&ext_target).unwrap();
  std::fs::remove_file(&link_path).unwrap();
  symlink(&ext_target, &link_path).unwrap();
  sync_watcher_with_sentinel(root, &mut ev_rx, "sync_after_recreate.txt", "/sync_after_recreate.txt").await;
  while ev_rx.try_recv().is_ok() {}

  std::fs::write(ext_target.join("v2.txt"), b"v2").unwrap();
  wait_for_event_suffix(&mut ev_rx, "/ext_link/v2.txt", Duration::from_secs(3)).await;

  watcher.dispose();
  dispose();
}

#[test]
fn classify_event_kind_handles_generic_remove_and_rename_out_for_dirs_and_files() {
  assert_eq!(classify_event_kind(&EventKind::Remove(RemoveKind::Any), false, false, true), Some(WatchEventKind::RemoveDir));
  assert_eq!(classify_event_kind(&EventKind::Remove(RemoveKind::Any), false, false, false), Some(WatchEventKind::Remove));
  assert_eq!(classify_event_kind(&EventKind::Remove(RemoveKind::Folder), false, false, false), Some(WatchEventKind::RemoveDir));
  assert_eq!(classify_event_kind(&EventKind::Modify(ModifyKind::Name(RenameMode::From)), false, false, true), Some(WatchEventKind::RemoveDir));
  assert_eq!(classify_event_kind(&EventKind::Modify(ModifyKind::Name(RenameMode::From)), false, false, false), Some(WatchEventKind::Modify));
  assert_eq!(classify_event_kind(&EventKind::Modify(ModifyKind::Name(RenameMode::Any)), false, false, true), Some(WatchEventKind::RemoveDir));
  assert_eq!(classify_event_kind(&EventKind::Modify(ModifyKind::Name(RenameMode::Any)), true, true, false), None);
  assert_eq!(classify_event_kind(&EventKind::Modify(ModifyKind::Name(RenameMode::Both)), false, false, true), Some(WatchEventKind::RemoveDir));
  assert_eq!(classify_event_kind(&EventKind::Modify(ModifyKind::Name(RenameMode::Both)), false, false, false), Some(WatchEventKind::Modify));
  assert_eq!(classify_event_kind(&EventKind::Modify(ModifyKind::Name(RenameMode::Both)), true, true, false), None);
  assert_eq!(classify_event_kind(&EventKind::Create(CreateKind::Folder), true, true, false), Some(WatchEventKind::CreateDir));
}

#[tokio::test]
async fn watch_path_moved_out_and_removed_dirs_emit_remove_dir_without_on_change() {
  let root_dir = TempDir::new("watcher-pub-dir-move-remove-root");
  let outside_dir = TempDir::new("watcher-pub-dir-move-remove-outside");
  let root = root_dir.path();
  let outside = outside_dir.path();

  let pre_existing = root.join("pre_existing");
  std::fs::create_dir(&pre_existing).unwrap();

  let root_url = Url::from_directory_path(root).unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions { filter: None, debounce_ms: Some(15) }));
  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _ev_unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });
  let changes = Arc::new(Mutex::new(Vec::<Url>::new()));
  let changes_cb = Arc::clone(&changes);
  let (ch_tx, mut ch_rx) = tokio::sync::mpsc::unbounded_channel::<Url>();
  let _ch_unsub = watcher.on_change(move |url| {
    changes_cb.lock().unwrap().push(url.clone());
    let _ = ch_tx.send(url);
  });

  let dispose = watch_path(Arc::clone(&watcher), root.to_path_buf()).unwrap();
  assert!(watcher.is_ready());

  // Move pre-existing directory out of the watched root.
  std::fs::rename(&pre_existing, outside.join("pre_existing_moved")).unwrap();
  let moved_ev = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/pre_existing/") && ev.kind == WatchEventKind::RemoveDir {
        return ev;
      }
    }
  })
  .await
  .expect("timed out waiting for RemoveDir on moved-out directory");
  assert_eq!(moved_ev.kind, WatchEventKind::RemoveDir);

  // Create a directory while watching, then remove it.
  let dynamic_dir = root.join("dynamic_dir");
  std::fs::create_dir(&dynamic_dir).unwrap();
  tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/dynamic_dir/") && ev.kind == WatchEventKind::CreateDir {
        return;
      }
    }
  })
  .await
  .expect("timed out waiting for CreateDir on dynamic directory");

  std::fs::remove_dir(&dynamic_dir).unwrap();
  let removed_ev = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/dynamic_dir/") && ev.kind == WatchEventKind::RemoveDir {
        return ev;
      }
    }
  })
  .await
  .expect("timed out waiting for RemoveDir on removed directory");
  assert_eq!(removed_ev.kind, WatchEventKind::RemoveDir);

  // Regular file edits must still fire on_change.
  std::fs::write(root.join("edited.txt"), b"hello").unwrap();
  let file_change = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let url = ch_rx.recv().await.expect("on_change channel closed");
      if url.as_str().ends_with("/edited.txt") {
        return url;
      }
    }
  })
  .await
  .expect("timed out waiting for on_change on edited.txt");
  assert!(file_change.as_str().ends_with("/edited.txt"));

  let recorded = changes.lock().unwrap().clone();
  assert!(!recorded.iter().any(|u| u.as_str().contains("pre_existing")), "on_change must not fire for moved-out directory: {recorded:?}");
  assert!(!recorded.iter().any(|u| u.as_str().contains("dynamic_dir")), "on_change must not fire for removed directory: {recorded:?}");

  watcher.dispose();
  dispose();
}

#[tokio::test]
async fn watch_path_moved_in_nested_directory_tree_classifies_nested_dir_removals() {
  let root_dir = TempDir::new("watcher-pub-move-in-nested-root");
  let outside_dir = TempDir::new("watcher-pub-move-in-nested-outside");
  let root = root_dir.path();
  let outside = outside_dir.path();

  // Prepare a nested directory tree outside the watched root, including a symlink loop on Unix.
  let staged_tree = outside.join("moved_in");
  let staged_sub = staged_tree.join("sub");
  let staged_deep = staged_sub.join("deep");
  std::fs::create_dir_all(&staged_deep).unwrap();
  #[cfg(unix)]
  std::os::unix::fs::symlink(&staged_tree, staged_sub.join("loop_to_parent")).unwrap();

  let root_url = Url::from_directory_path(root).unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions { filter: None, debounce_ms: Some(15) }));
  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _ev_unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });
  let changes = Arc::new(Mutex::new(Vec::<Url>::new()));
  let changes_cb = Arc::clone(&changes);
  let _ch_unsub = watcher.on_change(move |url| {
    changes_cb.lock().unwrap().push(url);
  });

  let dispose = watch_path(Arc::clone(&watcher), root.to_path_buf()).unwrap();
  assert!(watcher.is_ready());

  // Move the nested directory tree into the watched root, then sync via a sentinel in `root`
  // so notify attaches recursive watches and the watcher thread scans `known_dirs`.
  let moved_in = root.join("moved_in");
  std::fs::rename(&staged_tree, &moved_in).unwrap();
  sync_watcher_with_sentinel(root, &mut ev_rx, "sync_move_in.txt", "/sync_move_in.txt").await;

  // Move the nested `deep` directory out of the watched root -> must emit RemoveDir, not file Modify.
  std::fs::rename(moved_in.join("sub").join("deep"), outside.join("deep_out")).unwrap();
  let deep_ev = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/moved_in/sub/deep/") && ev.kind == WatchEventKind::RemoveDir {
        return ev;
      }
    }
  })
  .await
  .expect("timed out waiting for RemoveDir on moved-out nested directory `deep`");
  assert_eq!(deep_ev.kind, WatchEventKind::RemoveDir);

  // Move `sub` out of the watched root -> must also emit RemoveDir.
  std::fs::rename(moved_in.join("sub"), outside.join("sub_out")).unwrap();
  let sub_ev = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/moved_in/sub/") && ev.kind == WatchEventKind::RemoveDir {
        return ev;
      }
    }
  })
  .await
  .expect("timed out waiting for RemoveDir on moved-out nested directory `sub`");
  assert_eq!(sub_ev.kind, WatchEventKind::RemoveDir);

  let recorded = changes.lock().unwrap().clone();
  assert!(
    !recorded.iter().any(|u| {
      let s = u.as_str();
      s.ends_with("/moved_in") || s.ends_with("/moved_in/") || s.ends_with("/moved_in/sub") || s.ends_with("/moved_in/sub/") || s.ends_with("/moved_in/sub/deep") || s.ends_with("/moved_in/sub/deep/")
    }),
    "on_change must not fire for moved-in nested directories: {recorded:?}"
  );

  watcher.dispose();
  dispose();
}

#[tokio::test]
async fn watch_path_moved_out_directory_tree_prunes_nested_known_dirs() {
  let root_dir = TempDir::new("watcher-pub-prune-nested-root");
  let outside_dir = TempDir::new("watcher-pub-prune-nested-outside");
  let root = root_dir.path();
  let outside = outside_dir.path();

  // Pre-existing nested directory tree inside watched root.
  let tree = root.join("tree");
  let nested = tree.join("nested");
  std::fs::create_dir_all(&nested).unwrap();

  let root_url = Url::from_directory_path(root).unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions { filter: None, debounce_ms: Some(15) }));
  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _ev_unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });
  let (ch_tx, mut ch_rx) = tokio::sync::mpsc::unbounded_channel::<Url>();
  let _ch_unsub = watcher.on_change(move |url| {
    let _ = ch_tx.send(url);
  });

  let dispose = watch_path(Arc::clone(&watcher), root.to_path_buf()).unwrap();
  assert!(watcher.is_ready());

  // Move `tree` (containing `nested`) out of the watched root -> prunes `tree` and `tree/nested`.
  std::fs::rename(&tree, outside.join("tree_moved_out")).unwrap();
  tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/tree/") && ev.kind == WatchEventKind::RemoveDir {
        return;
      }
    }
  })
  .await
  .expect("timed out waiting for RemoveDir on moved-out `tree`");

  // Recreate `tree` as a directory and wait for CreateDir so notify attaches a watch to `tree`.
  // Then create a regular file at `tree/nested` and remove it: because `tree/nested` was pruned
  // from `known_dirs`, its removal must be classified as a file removal (`Remove`) and trigger
  // `on_change`, not `RemoveDir`.
  std::fs::create_dir(&tree).unwrap();
  tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/tree/") && ev.kind == WatchEventKind::CreateDir {
        return;
      }
    }
  })
  .await
  .expect("timed out waiting for CreateDir on recreated `tree`");

  let nested_file = tree.join("nested");
  std::fs::write(&nested_file, b"now-a-file").unwrap();
  tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/tree/nested") && matches!(ev.kind, WatchEventKind::Create | WatchEventKind::Modify) {
        return;
      }
    }
  })
  .await
  .expect("timed out waiting for file create event on recreated `tree/nested`");

  while ch_rx.try_recv().is_ok() {}
  std::fs::remove_file(&nested_file).unwrap();
  let removed_ev = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/tree/nested") || ev.url.as_str().ends_with("/tree/nested/") {
        return ev;
      }
    }
  })
  .await
  .expect("timed out waiting for remove event on `tree/nested` file");
  assert_eq!(removed_ev.kind, WatchEventKind::Remove, "recreated file at former nested dir path must not be classified as RemoveDir");

  let changed_url = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let url = ch_rx.recv().await.expect("on_change channel closed");
      if url.as_str().ends_with("/tree/nested") {
        return url;
      }
    }
  })
  .await
  .expect("timed out waiting for on_change on removed `tree/nested` file");
  assert!(changed_url.as_str().ends_with("/tree/nested"));

  watcher.dispose();
  dispose();
}

#[tokio::test]
async fn confined_watch_and_watch_async_reject_escapes_and_deliver_in_root_events() {
  let root_dir = TempDir::new("watcher-confined-root");
  let outside_dir = TempDir::new("watcher-confined-outside");
  let root = root_dir.path();
  let outside = outside_dir.path();
  std::fs::create_dir_all(root.join("sub")).unwrap();
  std::fs::write(outside.join("secret.txt"), "top-secret").unwrap();

  let root_url = Url::from_directory_path(root).unwrap();
  let outside_url = Url::from_directory_path(outside).unwrap();
  let outside_file_url = Url::from_file_path(outside.join("secret.txt")).unwrap();

  let fs = Fs::new();
  let _mount = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let confined = fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).unwrap();

  // 1. Direct outside paths are rejected by both watch and watch_async.
  for bad in [&outside_url, &outside_file_url] {
    let err = confined.watch(bad, WatchOptions::default()).err().expect("expected watch error");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    let err = confined.watch_async(bad, WatchOptions::default()).await.err().expect("expected watch_async error");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
  }

  // 2. Traversal via `..` is rejected by both watch and watch_async.
  let traversal = Url::parse(&format!("{}../{}", root_url, outside.file_name().unwrap().to_string_lossy())).unwrap();
  assert_eq!(confined.watch(&traversal, WatchOptions::default()).err().expect("expected traversal watch error").code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.watch_async(&traversal, WatchOptions::default()).await.err().expect("expected traversal watch_async error").code, FsErrorCode::InterceptDenied);

  // 3. Escaping symlinks (directory and file) are rejected by both watch and watch_async.
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(outside, root.join("escape_dir")).unwrap();
    std::os::unix::fs::symlink(outside.join("secret.txt"), root.join("escape_file")).unwrap();
    let esc_dir_url = root_url.join("escape_dir").unwrap();
    let esc_file_url = root_url.join("escape_file").unwrap();
    for bad in [&esc_dir_url, &esc_file_url] {
      assert_eq!(confined.watch(bad, WatchOptions::default()).err().expect("expected escaping symlink watch error").code, FsErrorCode::InterceptDenied);
      assert_eq!(confined.watch_async(bad, WatchOptions::default()).await.err().expect("expected escaping symlink watch_async error").code, FsErrorCode::InterceptDenied);
    }
  }

  // 4. Watching an in-root directory via watch_async (which runs setup in spawn_blocking)
  // succeeds and delivers in-root events while ignoring escaping symlink subdirs.
  let sub_url = root_url.join("sub").unwrap();
  let watcher = confined.watch_async(&sub_url, WatchOptions::default()).await.expect("confined watch_async on in-root dir should succeed");

  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _off = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev.clone());
  });

  // Trigger an outside modification through the escaping symlink (should NOT leak).
  std::fs::write(outside.join("secret.txt"), "mutated-outside").unwrap();
  // Trigger an in-root modification (MUST be delivered).
  std::fs::write(root.join("sub/hello.txt"), "inside").unwrap();

  let seen = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch channel closed");
      assert!(!ev.url.as_str().contains("secret.txt"), "confined watcher must never leak outside events: {}", ev.url);
      if ev.url.as_str().ends_with("/sub/hello.txt") {
        return ev;
      }
    }
  })
  .await
  .expect("timed out waiting for in-root watch_async event");
  assert!(seen.url.as_str().ends_with("/sub/hello.txt"));

  watcher.dispose();
}

#[tokio::test]
async fn watch_path_dir_eviction_preserves_prefix_siblings_and_handles_many_dirs() {
  let root_dir = TempDir::new("watcher-dir-eviction-siblings");
  let root = std::fs::canonicalize(root_dir.path()).unwrap();

  // Create target subtree `dir` and prefix-colliding siblings (`dir!`, `dir-other`, `dir2`)
  // plus a large set of tracked directories to exercise sub-linear eviction.
  std::fs::create_dir_all(root.join("dir/sub_a/leaf")).unwrap();
  std::fs::create_dir_all(root.join("dir/sub_b")).unwrap();
  std::fs::create_dir_all(root.join("dir!/nested")).unwrap();
  std::fs::create_dir_all(root.join("dir-other/nested")).unwrap();
  std::fs::create_dir_all(root.join("dir2/nested")).unwrap();
  for i in 0..300usize {
    std::fs::create_dir_all(root.join(format!("pool_{i:03}/child"))).unwrap();
  }

  let url = Url::from_directory_path(&root).unwrap();
  let watcher = Arc::new(Watcher::new(url, WatchOptions { filter: None, debounce_ms: Some(25) }));
  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });

  let dispose = watch_path(Arc::clone(&watcher), root.clone()).unwrap();
  assert!(watcher.is_ready());

  // 1. Remove `dir` subtree — must evict `dir` and its descendants without touching siblings.
  std::fs::remove_dir_all(root.join("dir")).unwrap();
  std::fs::write(root.join("step1.txt"), b"ok").unwrap();

  let mut saw_dir_remove = false;
  let mut saw_step1 = false;
  tokio::time::timeout(Duration::from_secs(5), async {
    while !(saw_dir_remove && saw_step1) {
      let ev = ev_rx.recv().await.expect("watcher channel closed");
      if ev.kind == WatchEventKind::RemoveDir && ev.url.as_str().ends_with("/dir/") {
        saw_dir_remove = true;
      } else if ev.url.as_str().ends_with("/step1.txt") {
        saw_step1 = true;
      }
    }
  })
  .await
  .expect("timed out waiting for `dir` removal and step1 sentinel");

  // 2. Now remove the nested directories inside `dir!`, `dir-other`, and `dir2`.
  //    Because they were preserved in `known_dirs`, each must be classified as `RemoveDir`.
  std::fs::remove_dir(root.join("dir!/nested")).unwrap();
  std::fs::remove_dir(root.join("dir-other/nested")).unwrap();
  std::fs::remove_dir(root.join("dir2/nested")).unwrap();
  std::fs::write(root.join("step2.txt"), b"done").unwrap();

  let mut removed_siblings = HashSet::new();
  let mut saw_step2 = false;
  tokio::time::timeout(Duration::from_secs(5), async {
    while !(removed_siblings.len() == 3 && saw_step2) {
      let ev = ev_rx.recv().await.expect("watcher channel closed");
      if ev.kind == WatchEventKind::RemoveDir {
        for sib in ["dir!/nested/", "dir-other/nested/", "dir2/nested/"] {
          if ev.url.as_str().ends_with(sib) {
            removed_siblings.insert(sib);
          }
        }
      } else if ev.url.as_str().ends_with("/step2.txt") {
        saw_step2 = true;
      }
    }
  })
  .await
  .expect("timed out waiting for prefix-colliding sibling RemoveDir events");

  assert_eq!(removed_siblings.len(), 3, "all prefix-colliding siblings must remain tracked after `dir` eviction");

  watcher.dispose();
  dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn watch_path_symlink_alias_pruning_preserves_prefix_siblings_and_rewatches_descendants() {
  use std::os::unix::fs::symlink;

  let root_dir = TempDir::new("watcher-symlink-alias-siblings-root");
  let ext_base_dir = TempDir::new("watcher-symlink-alias-siblings-ext");
  let root = std::fs::canonicalize(root_dir.path()).unwrap();
  let ext_base = std::fs::canonicalize(ext_base_dir.path()).unwrap();

  let ext = ext_base.join("ext");
  let ext_child = ext.join("child");
  let ext_grandchild = ext_child.join("grandchild");
  let ext_bang = ext_base.join("ext!");
  let ext_other = ext_base.join("ext-other");
  let ext_two = ext_base.join("ext2");
  for dir in [&ext_grandchild, &ext_bang, &ext_other, &ext_two] {
    std::fs::create_dir_all(dir).unwrap();
  }

  let link_ext = root.join("link_ext");
  let link_child = root.join("link_child");
  let link_grandchild = root.join("link_grandchild");
  let link_bang = root.join("link_bang");
  let link_other = root.join("link_other");
  let link_two = root.join("link_two");
  symlink(&ext, &link_ext).unwrap();
  symlink(&ext_child, &link_child).unwrap();
  symlink(&ext_grandchild, &link_grandchild).unwrap();
  symlink(&ext_bang, &link_bang).unwrap();
  symlink(&ext_other, &link_other).unwrap();
  symlink(&ext_two, &link_two).unwrap();

  let root_url = Url::from_directory_path(&root).unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions { filter: None, debounce_ms: Some(15) }));
  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });
  let dispose = watch_path(Arc::clone(&watcher), root.clone()).unwrap();
  assert!(watcher.is_ready());

  // 1. Removing `link_ext` must unwatch `ext` and re-watch `ext/child` (covering `grandchild`),
  //    without disturbing prefix-colliding sibling watches (`ext!`, `ext-other`, `ext2`).
  std::fs::remove_file(&link_ext).unwrap();
  sync_watcher_with_sentinel(&root, &mut ev_rx, "sync_step1.txt", "/sync_step1.txt").await;
  while ev_rx.try_recv().is_ok() {}

  std::fs::write(ext.join("ignored_top.txt"), b"gone").unwrap();
  std::fs::write(ext_child.join("c1.txt"), b"child").unwrap();
  std::fs::write(ext_grandchild.join("g1.txt"), b"grand").unwrap();
  std::fs::write(ext_bang.join("s1.txt"), b"bang").unwrap();
  std::fs::write(ext_other.join("s2.txt"), b"other").unwrap();
  std::fs::write(ext_two.join("s3.txt"), b"two").unwrap();

  let expected_step1 = ["/link_child/c1.txt", "/link_grandchild/g1.txt", "/link_bang/s1.txt", "/link_other/s2.txt", "/link_two/s3.txt"];
  let mut seen_step1 = HashSet::new();
  tokio::time::timeout(Duration::from_secs(5), async {
    while seen_step1.len() < expected_step1.len() {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      assert!(!ev.url.as_str().contains("ignored_top.txt"), "removed parent link must not emit events: {ev:?}");
      for suffix in expected_step1 {
        if ev.url.as_str().ends_with(suffix) {
          seen_step1.insert(suffix);
        }
      }
    }
  })
  .await
  .expect("timed out waiting for step1 descendant and sibling events");

  // 2. Removing `link_child` must re-watch `ext/child/grandchild` directly while preserving siblings.
  std::fs::remove_file(&link_child).unwrap();
  sync_watcher_with_sentinel(&root, &mut ev_rx, "sync_step2.txt", "/sync_step2.txt").await;
  while ev_rx.try_recv().is_ok() {}

  std::fs::write(ext_grandchild.join("g2.txt"), b"grand2").unwrap();
  wait_for_event_suffix(&mut ev_rx, "/link_grandchild/g2.txt", Duration::from_secs(3)).await;

  // 3. Deleting `ext` (and its remaining watched target `ext/child/grandchild`) triggers
  //    `prune_watched_target`, which must not unwatch prefix-colliding siblings.
  std::fs::remove_dir_all(&ext).unwrap();
  sync_watcher_with_sentinel(&root, &mut ev_rx, "sync_step3.txt", "/sync_step3.txt").await;
  while ev_rx.try_recv().is_ok() {}

  std::fs::write(ext_bang.join("after_prune_1.txt"), b"bang").unwrap();
  std::fs::write(ext_other.join("after_prune_2.txt"), b"other").unwrap();
  std::fs::write(ext_two.join("after_prune_3.txt"), b"two").unwrap();

  let expected_step3 = ["/link_bang/after_prune_1.txt", "/link_other/after_prune_2.txt", "/link_two/after_prune_3.txt"];
  let mut seen_step3 = HashSet::new();
  tokio::time::timeout(Duration::from_secs(5), async {
    while seen_step3.len() < expected_step3.len() {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      for suffix in expected_step3 {
        if ev.url.as_str().ends_with(suffix) {
          seen_step3.insert(suffix);
        }
      }
    }
  })
  .await
  .expect("timed out waiting for prefix-colliding sibling events after target prune");

  watcher.dispose();
  dispose();
}

#[cfg(unix)]
#[test]
fn classify_notify_error_maps_unix_eloop_to_invalid_path() {
  let err = std::io::Error::from_raw_os_error(libc::ELOOP);
  assert_eq!(cordis_fs::local::watcher::classify_notify_error(&notify::ErrorKind::Io(err)), FsErrorCode::InvalidPath);
}

#[test]
fn debounce_queue_coalesces_orders_handles_early_wakeups_and_cap() {
  use std::path::PathBuf;

  use cordis_fs::local::watcher::DebounceQueue;

  let base = Instant::now();
  let debounce = Duration::from_millis(50);
  let mut q = DebounceQueue::new(debounce, 3);
  let mut out = Vec::new();

  // Zero-debounce queue emits immediately.
  let mut zero = DebounceQueue::new(Duration::ZERO, 8);
  let immediate = zero.push(PathBuf::from("/a"), WatchEventKind::Create, base);
  assert_eq!(immediate, Some((PathBuf::from("/a"), WatchEventKind::Create)));
  assert!(zero.is_empty());

  // Push three distinct paths at t0, t0+10ms, t0+20ms.
  assert_eq!(q.push(PathBuf::from("/p1"), WatchEventKind::Create, base), None);
  assert_eq!(q.push(PathBuf::from("/p2"), WatchEventKind::Modify, base + Duration::from_millis(10)), None);
  assert_eq!(q.push(PathBuf::from("/p3"), WatchEventKind::Create, base + Duration::from_millis(20)), None);
  assert_eq!(q.len(), 3);

  // At max_pending cap, a new distinct path is emitted immediately.
  let overflow = q.push(PathBuf::from("/p4"), WatchEventKind::Modify, base + Duration::from_millis(25));
  assert_eq!(overflow, Some((PathBuf::from("/p4"), WatchEventKind::Modify)));
  assert_eq!(q.len(), 3);

  // Coalescing an existing path at cap updates in place and extends its deadline.
  // Create + Modify -> Create; p1 moves behind p2 and p3.
  assert_eq!(q.push(PathBuf::from("/p1"), WatchEventKind::Modify, base + Duration::from_millis(30)), None);
  // Create + Remove -> Remove; p3 moves behind p1.
  assert_eq!(q.push(PathBuf::from("/p3"), WatchEventKind::Remove, base + Duration::from_millis(40)), None);
  assert_eq!(q.len(), 3);

  // Next due should be p2 at t0+60ms.
  assert_eq!(q.next_due(), Some(base + Duration::from_millis(60)));

  // Spurious early wakeup drains nothing.
  q.drain_due(base + Duration::from_millis(59), &mut out);
  assert!(out.is_empty());
  assert_eq!(q.len(), 3);

  // At t0+60ms only p2 is due.
  q.drain_due(base + Duration::from_millis(60), &mut out);
  assert_eq!(out, vec![(PathBuf::from("/p2"), WatchEventKind::Modify)]);
  out.clear();
  assert_eq!(q.next_due(), Some(base + Duration::from_millis(80)));

  // At t0+90ms both p1 and p3 are due in deadline order.
  q.drain_due(base + Duration::from_millis(90), &mut out);
  assert_eq!(out, vec![(PathBuf::from("/p1"), WatchEventKind::Create), (PathBuf::from("/p3"), WatchEventKind::Remove)]);
  assert!(q.is_empty());
  assert_eq!(q.next_due(), None);
}

#[test]
fn debounce_queue_scales_under_repeated_deadline_extensions_and_early_wakeups() {
  use std::path::PathBuf;

  use cordis_fs::local::watcher::DebounceQueue;

  let base = Instant::now();
  let debounce = Duration::from_millis(100);
  let total = 16_384usize;
  let mut q = DebounceQueue::new(debounce, total);

  for i in 0..total {
    assert!(q.push(PathBuf::from(format!("/f/{i}")), WatchEventKind::Create, base).is_none());
  }
  assert_eq!(q.len(), total);

  // Extend the deadline of all even paths to base + 50ms.
  let t_ext = base + Duration::from_millis(50);
  for i in (0..total).step_by(2) {
    assert!(q.push(PathBuf::from(format!("/f/{i}")), WatchEventKind::Modify, t_ext).is_none());
  }
  assert_eq!(q.len(), total);

  // 1,000 spurious early wakeups must be O(1) and drain nothing.
  let mut out = Vec::new();
  for _ in 0..1_000 {
    assert_eq!(q.next_due(), Some(base + debounce));
    q.drain_due(t_ext, &mut out);
    assert!(out.is_empty());
  }

  // Drain odd paths due at base + 100ms.
  q.drain_due(base + debounce, &mut out);
  assert_eq!(out.len(), total / 2);
  assert_eq!(out[0], (PathBuf::from("/f/1"), WatchEventKind::Create));
  assert_eq!(out[out.len() - 1], (PathBuf::from(format!("/f/{}", total - 1)), WatchEventKind::Create));
  out.clear();

  // Drain extended even paths due at t_ext + 100ms.
  assert_eq!(q.next_due(), Some(t_ext + debounce));
  q.drain_due(t_ext + debounce, &mut out);
  assert_eq!(out.len(), total / 2);
  assert_eq!(out[0], (PathBuf::from("/f/0"), WatchEventKind::Create));
  assert_eq!(out[out.len() - 1], (PathBuf::from(format!("/f/{}", total - 2)), WatchEventKind::Create));
  assert!(q.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn confined_watcher_reuses_root_across_burst_and_fails_closed_if_root_replaced() {
  use std::os::unix::fs::symlink;

  let dir = TempDir::new("watcher-confined-root-reuse");
  let allowed = dir.path().join("allowed");
  let outside = dir.path().join("outside");
  std::fs::create_dir_all(allowed.join("sub")).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let base_fs = Fs::new();
  base_fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();
  let allowed_url = Url::from_directory_path(&allowed).unwrap();
  let confined = base_fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

  let watcher = confined.watch_async(allowed_url.clone(), WatchOptions { filter: None, debounce_ms: Some(15) }).await.unwrap();
  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });

  // Burst of file writes + newly created subdir + in-root symlink.
  let nested = allowed.join("sub/nested");
  std::fs::create_dir_all(&nested).unwrap();
  // Wait for the watcher to observe `sub/nested` so the OS backend (e.g. Linux inotify)
  // has installed a watch on `nested` before the burst writes begin.
  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/sub/nested/") || ev.url.as_str().ends_with("/sub/nested") {
        return;
      }
    }
  })
  .await
  .expect("timed out waiting for `sub/nested` directory creation event");
  symlink("sub/nested", allowed.join("in_root_link")).unwrap();
  let mut expected = HashSet::new();
  for i in 0..20usize {
    let name = format!("burst_{i:02}.txt");
    std::fs::write(nested.join(&name), format!("v{i}")).unwrap();
    expected.insert(format!("/sub/nested/{name}"));
  }

  let mut seen = HashSet::new();
  tokio::time::timeout(Duration::from_secs(5), async {
    while seen.len() < expected.len() {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      for suffix in &expected {
        if ev.url.as_str().ends_with(suffix) {
          seen.insert(suffix.clone());
        }
      }
    }
  })
  .await
  .expect("timed out waiting for confined burst events");

  // Replace the confinement root with a symlink pointing outside; new watcher setup must fail closed.
  watcher.dispose();
  std::fs::remove_dir_all(&allowed).unwrap();
  symlink(&outside, &allowed).unwrap();

  let err = match confined.watch_async(allowed_url, WatchOptions::default()).await {
    Ok(w) => {
      w.dispose();
      panic!("watching replaced symlink root must fail closed");
    }
    Err(err) => err,
  };
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
}

#[tokio::test]
async fn local_watch_trailing_negated_rule_and_custom_predicate_exclusions() {
  let dir = TempDir::new("watch-filters");
  std::fs::create_dir_all(dir.path().join("node_modules/pkg")).unwrap();
  std::fs::create_dir_all(dir.path().join("src")).unwrap();
  std::fs::create_dir_all(dir.path().join("ignored/sub")).unwrap();
  std::fs::create_dir_all(dir.path().join("kept/sub")).unwrap();

  let fs = Fs::new();
  fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();

  // 1. Trailing negated pattern: ["**", "!node_modules"]
  let seen_pat = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_pat_cb = Arc::clone(&seen_pat);
  let (tx_pat, rx_pat) = tokio::sync::oneshot::channel::<()>();
  let tx_pat_cell = Arc::new(Mutex::new(Some(tx_pat)));
  let watcher_pat = fs.watch(dir.url(""), WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".to_owned(), "!node_modules".to_owned()])), ..Default::default() }).unwrap();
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
  let watcher_pred = fs.watch(dir.url(""), WatchOptions { filter: Some(WatchFilter::Predicate(Arc::new(|rel, is_dir| !(is_dir && rel == "ignored")))), ..Default::default() }).unwrap();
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

  fs.file(dir.url("node_modules/pkg/index.js")).unwrap().write("excluded", WriteOptions::default()).await.unwrap();
  fs.file(dir.url("ignored/sub/skip.txt")).unwrap().write("excluded", WriteOptions::default()).await.unwrap();
  fs.file(dir.url("src/index.ts")).unwrap().write("kept", WriteOptions::default()).await.unwrap();
  fs.file(dir.url("kept/sub/ok.txt")).unwrap().write("kept", WriteOptions::default()).await.unwrap();

  tokio::time::timeout(Duration::from_secs(3), rx_pat).await.expect("timed out waiting for pattern watcher event").expect("pattern watcher channel");
  tokio::time::timeout(Duration::from_secs(3), rx_pred).await.expect("timed out waiting for predicate watcher event").expect("predicate watcher channel");

  let pat_events = seen_pat.lock().unwrap().clone();
  assert!(pat_events.iter().any(|u| u.ends_with("/src/index.ts")), "expected /src/index.ts in {pat_events:?}");
  assert!(!pat_events.iter().any(|u| u.contains("/node_modules")), "unexpected node_modules event in {pat_events:?}");

  let pred_events = seen_pred.lock().unwrap().clone();
  assert!(pred_events.iter().any(|u| u.ends_with("/kept/sub/ok.txt")), "expected /kept/sub/ok.txt in {pred_events:?}");
  assert!(!pred_events.iter().any(|u| u.contains("/ignored")), "unexpected ignored event in {pred_events:?}");

  watcher_pat.dispose();
  watcher_pred.dispose();
}

#[tokio::test]
async fn local_watch_debounce_coalesces_rapid_burst_writes() {
  let dir = TempDir::new("watch-debounce");
  let file_path = dir.path().join("burst.txt");
  std::fs::write(&file_path, "v0").unwrap();

  let fs = Fs::new();
  fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();

  let changes = Arc::new(Mutex::new(Vec::<Url>::new()));
  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _keep_tx = ev_tx.clone();

  let watcher = fs.watch(dir.url("burst.txt"), WatchOptions { filter: None, debounce_ms: Some(150) }).unwrap();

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

  let first_event = tokio::time::timeout(Duration::from_secs(3), ev_rx.recv()).await.expect("timed out waiting for coalesced debounce event").expect("debounce channel closed");
  assert!(first_event.url.as_str().ends_with("/burst.txt"));

  // Confirm no duplicate trailing events arrive over an additional debounce window
  let trailing = tokio::time::timeout(Duration::from_millis(220), ev_rx.recv()).await;
  assert!(trailing.is_err(), "expected 1 coalesced event, got unexpected trailing event {trailing:?}");

  let captured_changes = changes.lock().unwrap().clone();
  assert_eq!(captured_changes.len(), 1, "expected 1 coalesced change callback, got {captured_changes:?}");

  watcher.dispose();
}

#[tokio::test]
async fn local_watch_reports_file_removal_to_on_event_and_on_change() {
  let dir = TempDir::new("watch-remove");
  let file_path = dir.path().join("delete_me.txt");
  std::fs::write(&file_path, "bye").unwrap();

  let fs = Fs::new();
  fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();

  let (ev_tx, ev_rx) = tokio::sync::oneshot::channel::<WatchEvent>();
  let ev_tx_cell = Arc::new(Mutex::new(Some(ev_tx)));
  let (ch_tx, ch_rx) = tokio::sync::oneshot::channel::<Url>();
  let ch_tx_cell = Arc::new(Mutex::new(Some(ch_tx)));

  let watcher = fs.watch(dir.url(""), WatchOptions::default()).unwrap();

  let _unsub_ev = watcher.on_event(move |ev| {
    if ev.kind == WatchEventKind::Remove
      && ev.url.as_str().ends_with("/delete_me.txt")
      && let Some(tx) = ev_tx_cell.lock().unwrap().take()
    {
      let _ = tx.send(ev);
    }
  });
  let _unsub_ch = watcher.on_change(move |url| {
    if url.as_str().ends_with("/delete_me.txt")
      && let Some(tx) = ch_tx_cell.lock().unwrap().take()
    {
      let _ = tx.send(url);
    }
  });

  wait_for_ready(&watcher).await;
  std::fs::remove_file(&file_path).unwrap();

  let remove_ev = tokio::time::timeout(Duration::from_secs(3), ev_rx).await.expect("timed out waiting for Remove event").expect("remove event channel");
  assert_eq!(remove_ev.kind, WatchEventKind::Remove);
  assert!(remove_ev.url.as_str().ends_with("/delete_me.txt"));

  let changed_url = tokio::time::timeout(Duration::from_secs(3), ch_rx).await.expect("timed out waiting for legacy on_change on removed file").expect("remove change channel");
  assert!(changed_url.as_str().ends_with("/delete_me.txt"));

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
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".to_owned(), "!node_modules".to_owned(), "!.git".to_owned()])), debounce_ms: None }));

  let dispose = watch_path(Arc::clone(&watcher), canonical_root.clone()).unwrap();
  wait_for_ready(&watcher).await;

  // Dynamically create a new non-excluded subdirectory and write a file inside it
  let (dir_tx, dir_rx) = tokio::sync::oneshot::channel::<()>();
  let dir_tx_cell = Arc::new(Mutex::new(Some(dir_tx)));
  let (tx, rx) = tokio::sync::oneshot::channel::<WatchEvent>();
  let tx_cell = Arc::new(Mutex::new(Some(tx)));
  let _unsub = watcher.on_event(move |ev| {
    if ev.kind == WatchEventKind::CreateDir
      && ev.url.as_str().trim_end_matches('/').ends_with("/src/dynamic")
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
  tokio::time::timeout(Duration::from_secs(3), dir_rx).await.expect("timed out waiting for dynamic subdir creation event").expect("dynamic subdir ready channel");
  std::fs::write(dynamic_dir.join("hello.ts"), "export const x = 1;").unwrap();

  let ev = tokio::time::timeout(Duration::from_secs(3), rx).await.expect("timed out waiting for event in newly created subdirectory").expect("dynamic subdir channel");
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
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions { filter: None, debounce_ms: Some(250) }));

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
  assert!(leaked.is_err(), "expected 0 events after disposing before debounce elapsed, got {leaked:?}");
}

#[tokio::test]
async fn local_watch_keeps_tokio_responsive_during_large_directory_creation() {
  let dir = TempDir::new("watch-tokio-responsive");
  let canonical_root = std::fs::canonicalize(dir.path()).unwrap();
  let root_url = Url::from_directory_path(&canonical_root).unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));

  let dispose = watch_path(Arc::clone(&watcher), canonical_root.clone()).unwrap();
  wait_for_ready(&watcher).await;

  let (tx, rx) = tokio::sync::oneshot::channel::<Url>();
  let tx_cell = Arc::new(Mutex::new(Some(tx)));
  let _unsub = watcher.on_change(move |url| {
    if url.as_str().ends_with("/sentinel.txt")
      && let Some(tx) = tx_cell.lock().unwrap().take()
    {
      let _ = tx.send(url);
    }
  });

  // Concurrently verify Tokio async task progress while creating a large directory tree
  let (ping_tx, mut ping_rx) = tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<usize>>(4);
  let progress_handle = tokio::spawn(async move {
    let mut handled = 0usize;
    while let Some(reply) = ping_rx.recv().await {
      handled += 1;
      let _ = reply.send(handled);
    }
    handled
  });

  let bulk_root = canonical_root.join("bulk");
  let burst_handle = tokio::task::spawn_blocking(move || {
    for i in 0..40 {
      let sub = bulk_root.join(format!("dir_{i:03}/nested"));
      std::fs::create_dir_all(&sub).unwrap();
      std::fs::write(sub.join("file.txt"), "payload").unwrap();
    }
    std::fs::write(bulk_root.join("sentinel.txt"), "done").unwrap();
  });

  const PINGS: usize = 16;
  let (burst_res, pings_done) = tokio::join!(burst_handle, async {
    let mut completed = 0usize;
    for expected in 1..=PINGS {
      let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
      ping_tx.send(reply_tx).await.expect("progress task channel open");
      let got = reply_rx.await.expect("progress reply received");
      assert_eq!(got, expected);
      completed = got;
    }
    completed
  });
  burst_res.unwrap();
  drop(ping_tx);
  assert_eq!(pings_done, PINGS);
  assert_eq!(progress_handle.await.unwrap(), PINGS);

  let sentinel_url = tokio::time::timeout(Duration::from_secs(5), rx).await.expect("timed out waiting for sentinel file event").expect("sentinel channel");
  assert!(sentinel_url.as_str().ends_with("/sentinel.txt"));

  dispose();
  watcher.dispose();
  assert!(watcher.is_closed());
}

#[tokio::test]
async fn local_watch_filters_directory_modify_and_excludes_dirs_from_on_change() {
  let dir = TempDir::new("watch-dir-filter");
  let sub = dir.path().join("subdir");
  std::fs::create_dir_all(&sub).unwrap();

  let fs = Fs::new();
  fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();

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
      && ev.url.as_str().trim_end_matches('/').ends_with("/ephemeral_dir")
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
  tokio::time::timeout(Duration::from_secs(3), dir_rx).await.expect("timed out waiting for ephemeral_dir CreateDir event").expect("ephemeral_dir ready channel");
  std::fs::remove_dir(&transient_dir).unwrap();

  // Write a marker file so we know the watcher has processed all prior events
  std::fs::write(dir.path().join("marker.txt"), "ok").unwrap();

  tokio::time::timeout(Duration::from_secs(3), rx).await.expect("timed out waiting for marker file event").expect("marker channel");

  let captured_changes = changes.lock().unwrap().clone();
  assert!(!captured_changes.iter().any(|u| u.as_str().ends_with("/subdir") || u.as_str().ends_with("/ephemeral_dir")), "on_change must never receive directory URLs: {captured_changes:?}");

  let captured_events = events.lock().unwrap().clone();
  assert!(
    !captured_events.iter().any(|ev| { (ev.url.as_str().ends_with("/subdir") || ev.url.as_str().ends_with("/ephemeral_dir")) && ev.kind == WatchEventKind::Modify }),
    "directory Modify events must be dropped: {captured_events:?}"
  );

  watcher.dispose();
}

#[test]
fn local_watch_zero_blocking_pool_starvation_above_max_blocking_threads() {
  let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(8).enable_all().build().unwrap();

  rt.block_on(async {
    let dir = TempDir::new("watch-no-starve");
    let fs = Fs::new();
    fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();

    let mut watchers = Vec::new();
    for i in 0..12usize {
      let sub = dir.path().join(format!("w_{i:02}"));
      std::fs::create_dir_all(&sub).unwrap();
      let w = fs.watch(dir.url(&format!("w_{i:02}")), WatchOptions::default()).unwrap();
      watchers.push(w);
    }

    for w in &watchers {
      wait_for_ready(w).await;
    }

    let probes: Vec<_> = (0..8usize).map(|idx| tokio::task::spawn_blocking(move || 42usize + idx)).collect();
    for (idx, handle) in probes.into_iter().enumerate() {
      let value = tokio::time::timeout(Duration::from_secs(5), handle).await.expect("spawn_blocking probe timed out due to blocking-pool starvation").expect("spawn_blocking probe panicked");
      assert_eq!(value, 42 + idx);
    }

    for w in watchers {
      w.dispose();
      assert!(w.is_closed());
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
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".to_owned(), "!node_modules".to_owned()])), debounce_ms: None }));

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
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions { filter: None, debounce_ms: Some(150) }));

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
  assert!(leaked.is_err(), "expected zero events after disposal, got {leaked:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn local_watch_rejects_ancestor_symlink_above_confinement_parent() {
  let tmp = TempDir::new("watch-ancestor-symlink");
  let base = std::fs::canonicalize(tmp.path()).unwrap();
  let real_anc = base.join("real_anc");
  let real_root = real_anc.join("mid").join("root");
  std::fs::create_dir_all(&real_root).unwrap();

  let link_anc = base.join("link_anc");
  std::os::unix::fs::symlink(&real_anc, &link_anc).unwrap();
  let sym_root = link_anc.join("mid").join("root");
  let sym_root_url = Url::from_directory_path(&sym_root).unwrap();

  let base_fs = Fs::new();
  let _guard = base_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let confined = base_fs.with_intercept(FsIntercept::allow(sym_root_url.as_str(), FsPermissionSet::WATCH)).unwrap();

  let err = confined.watch(sym_root_url, WatchOptions::default()).err().expect("watcher must reject symlink ancestor");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
}

#[tokio::test]
async fn watch_path_intra_root_dir_rename_emits_remove_dir_without_on_change() {
  let root_dir = TempDir::new("watcher-pub-intra-root-dir-rename");
  let root = root_dir.path();
  let old_dir = root.join("old_dir");
  let new_dir = root.join("new_dir");
  std::fs::create_dir(&old_dir).unwrap();
  std::fs::write(old_dir.join("nested.txt"), b"inside").unwrap();

  let root_url = Url::from_directory_path(root).unwrap();
  let watcher = Arc::new(Watcher::new(root_url, WatchOptions { filter: None, debounce_ms: Some(15) }));
  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _ev_unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });
  let changes = Arc::new(Mutex::new(Vec::<Url>::new()));
  let changes_cb = Arc::clone(&changes);
  let _ch_unsub = watcher.on_change(move |url| {
    changes_cb.lock().unwrap().push(url);
  });

  let dispose = watch_path(Arc::clone(&watcher), root.to_path_buf()).unwrap();
  assert!(watcher.is_ready());

  // Intra-root directory rename (Linux inotify emits RenameMode::Both([old_dir, new_dir])).
  std::fs::rename(&old_dir, &new_dir).unwrap();
  let rem_ev = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/old_dir/") && ev.kind == WatchEventKind::RemoveDir {
        return ev;
      }
    }
  })
  .await
  .expect("timed out waiting for RemoveDir on renamed source directory");
  assert_eq!(rem_ev.kind, WatchEventKind::RemoveDir);

  sync_watcher_with_sentinel(root, &mut ev_rx, "sync_rename.txt", "/sync_rename.txt").await;

  // Removing the renamed destination directory must also emit RemoveDir (confirming destination tracking).
  std::fs::remove_dir_all(&new_dir).unwrap();
  let rem_new = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/new_dir/") && ev.kind == WatchEventKind::RemoveDir {
        return ev;
      }
    }
  })
  .await
  .expect("timed out waiting for RemoveDir on removed destination directory");
  assert_eq!(rem_new.kind, WatchEventKind::RemoveDir);

  sync_watcher_with_sentinel(root, &mut ev_rx, "sync_remove.txt", "/sync_remove.txt").await;

  let recorded = changes.lock().unwrap().clone();
  assert!(
    !recorded.iter().any(|u| {
      let s = u.as_str();
      s.ends_with("/old_dir") || s.ends_with("/old_dir/") || s.ends_with("/new_dir") || s.ends_with("/new_dir/")
    }),
    "on_change must not fire for intra-root renamed directories: {recorded:?}"
  );

  watcher.dispose();
  dispose();
}

#[tokio::test]
async fn watch_path_emits_create_for_preexisting_files_in_new_directory_subtree() {
  let root_dir = TempDir::new("watcher-new-dir-files-root");
  let stage_dir = TempDir::new("watcher-new-dir-files-stage");
  let root = std::fs::canonicalize(root_dir.path()).unwrap();
  let stage = std::fs::canonicalize(stage_dir.path()).unwrap();

  let staged = stage.join("incoming");
  std::fs::create_dir_all(staged.join("sub/nested")).unwrap();
  std::fs::create_dir_all(staged.join("ignored")).unwrap();
  std::fs::write(staged.join("sub/a.txt"), b"alpha").unwrap();
  std::fs::write(staged.join("sub/nested/b.txt"), b"beta").unwrap();
  std::fs::write(staged.join("sub/.cordis-0123456789ab.tmp"), b"temp").unwrap();
  std::fs::write(staged.join("ignored/skip.txt"), b"filtered").unwrap();
  #[cfg(unix)]
  {
    let outside_dir = stage.join("outside_dir");
    std::fs::create_dir_all(&outside_dir).unwrap();
    let outside_secret = outside_dir.join("outside_secret.txt");
    std::fs::write(&outside_secret, b"secret").unwrap();
    std::os::unix::fs::symlink(&outside_secret, staged.join("sub/escape_link.txt")).unwrap();
    std::os::unix::fs::symlink(&outside_dir, staged.join("sub/escape_dir")).unwrap();
  }

  let root_url = Url::from_directory_path(&root).unwrap();
  let base_fs = Fs::new();
  base_fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();
  let confined = base_fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).unwrap();

  let watcher =
    confined.watch_async(root_url.clone(), WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".to_owned(), "!incoming/ignored".to_owned()])), debounce_ms: Some(15) }).await.unwrap();

  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
  let _ev_unsub = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });
  let changes = Arc::new(Mutex::new(Vec::<Url>::new()));
  let ch_cb = Arc::clone(&changes);
  let _ch_unsub = watcher.on_change(move |url| {
    ch_cb.lock().unwrap().push(url);
  });

  std::fs::rename(&staged, root.join("incoming")).unwrap();
  std::fs::write(root.join("sentinel.txt"), b"done").unwrap();

  let mut created = HashSet::new();
  let mut saw_sentinel = false;
  let mut all_events = Vec::new();
  tokio::time::timeout(Duration::from_secs(5), async {
    while !(created.len() == 2 && saw_sentinel) {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.kind == WatchEventKind::Create {
        for suffix in ["/incoming/sub/a.txt", "/incoming/sub/nested/b.txt"] {
          if ev.url.as_str().ends_with(suffix) {
            created.insert(suffix);
          }
        }
      }
      if ev.url.as_str().ends_with("/sentinel.txt") {
        saw_sentinel = true;
      }
      all_events.push(ev);
    }
  })
  .await
  .expect("timed out waiting for Create events on pre-existing regular files in new subtree");

  assert_eq!(created.len(), 2, "expected Create events for both regular files, got {created:?}");
  for forbidden in [".cordis-0123456789ab.tmp", "/incoming/ignored/skip.txt", "escape_link.txt", "escape_dir", "outside_secret.txt"] {
    assert!(!all_events.iter().any(|ev| ev.url.as_str().contains(forbidden)), "unexpected event matching {forbidden:?}: {all_events:?}");
  }
  let recorded_changes = changes.lock().unwrap().clone();
  assert!(recorded_changes.iter().any(|u| u.as_str().ends_with("/incoming/sub/a.txt")));
  assert!(recorded_changes.iter().any(|u| u.as_str().ends_with("/incoming/sub/nested/b.txt")));

  watcher.dispose();
}
