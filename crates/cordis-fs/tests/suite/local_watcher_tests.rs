use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cordis_fs::local::watcher::{DebounceQueue, classify_event_kind, watch_path};
use cordis_fs::{FsErrorCode, FsIntercept, FsPermissionSet, FsPolicy, WatchEvent, WatchEventKind, WatchFilter, WatchOptions, Watcher, WriteOptions};
use notify::event::{CreateKind, EventKind, ModifyKind, RemoveKind, RenameMode};
use url::Url;

#[cfg(unix)]
use crate::common::assert_no_event_matching;
use crate::common::{TempDir, local_fs, sync_watcher_with_sentinel, wait_for_event_suffix, wait_for_ready, wait_for_suffixes, watch_events};

type Unsub = Box<dyn FnOnce() + Send>;

fn start_watch(root: &Path, opts: WatchOptions) -> (Arc<Watcher>, tokio::sync::mpsc::UnboundedReceiver<WatchEvent>, Unsub, Unsub) {
  let w = Arc::new(Watcher::new(Url::from_directory_path(root).unwrap(), opts));
  let (rx, unsub) = watch_events(&w);
  let dispose = watch_path(Arc::clone(&w), root.to_path_buf()).unwrap();
  (w, rx, unsub, dispose)
}

async fn wait_kind(rx: &mut tokio::sync::mpsc::UnboundedReceiver<WatchEvent>, suffix: &str, kind: WatchEventKind) -> WatchEvent {
  tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = rx.recv().await.expect("watch channel closed");
      if ev.url.as_str().ends_with(suffix) && ev.kind == kind {
        return ev;
      }
    }
  })
  .await
  .unwrap_or_else(|_| panic!("timed out waiting for {kind:?} on {suffix}"))
}

fn record_changes(w: &Arc<Watcher>) -> (Arc<Mutex<Vec<Url>>>, tokio::sync::mpsc::UnboundedReceiver<Url>, Unsub) {
  let log = Arc::new(Mutex::new(Vec::new()));
  let log_cb = Arc::clone(&log);
  let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
  let u = w.on_change(move |url| {
    log_cb.lock().unwrap().push(url.clone());
    let _ = tx.send(url);
  });
  (log, rx, Box::new(u))
}

#[test]
fn watch_path_missing_target_classify_and_debounce_queue() {
  // Missing target -> NotFound with URL
  let dir = TempDir::new("missing-watch");
  let missing = dir.join("nonexistent.txt");
  let url = Url::from_file_path(&missing).unwrap();
  let err = watch_path(Arc::new(Watcher::new(url.clone(), WatchOptions::default())), missing).err().unwrap();
  assert_eq!((err.code, err.url()), (FsErrorCode::NotFound, Some(&url)));

  // classify_event_kind matrix
  for (kind, exists, is_dir, was_dir, exp) in [
    (EventKind::Remove(RemoveKind::Any), false, false, true, Some(WatchEventKind::RemoveDir)),
    (EventKind::Remove(RemoveKind::Any), false, false, false, Some(WatchEventKind::Remove)),
    (EventKind::Remove(RemoveKind::Folder), false, false, false, Some(WatchEventKind::RemoveDir)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::From)), false, false, true, Some(WatchEventKind::RemoveDir)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::From)), false, false, false, Some(WatchEventKind::Modify)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::Any)), false, false, true, Some(WatchEventKind::RemoveDir)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::Any)), true, true, false, None),
    (EventKind::Modify(ModifyKind::Name(RenameMode::Both)), false, false, true, Some(WatchEventKind::RemoveDir)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::Both)), false, false, false, Some(WatchEventKind::Modify)),
    (EventKind::Modify(ModifyKind::Name(RenameMode::Both)), true, true, false, None),
    (EventKind::Create(CreateKind::Folder), true, true, false, Some(WatchEventKind::CreateDir)),
  ] {
    assert_eq!(classify_event_kind(&kind, exists, is_dir, was_dir), exp);
  }
  #[cfg(unix)]
  assert_eq!(cordis_fs::local::watcher::classify_notify_error(&notify::ErrorKind::Io(std::io::Error::from_raw_os_error(libc::ELOOP))), FsErrorCode::InvalidPath);

  // DebounceQueue: zero debounce, cap overflow, coalescing, early wakeups, deadline ordering
  let base = Instant::now();
  let mut zero = DebounceQueue::new(Duration::ZERO, 8);
  assert_eq!(zero.push(PathBuf::from("/a"), WatchEventKind::Create, base), Some((PathBuf::from("/a"), WatchEventKind::Create)));
  assert!(zero.is_empty());

  let mut q = DebounceQueue::new(Duration::from_millis(50), 3);
  let mut out = Vec::new();
  assert!(q.push(PathBuf::from("/p1"), WatchEventKind::Create, base).is_none());
  assert!(q.push(PathBuf::from("/p2"), WatchEventKind::Modify, base + Duration::from_millis(10)).is_none());
  assert!(q.push(PathBuf::from("/p3"), WatchEventKind::Create, base + Duration::from_millis(20)).is_none());
  assert_eq!(q.push(PathBuf::from("/p4"), WatchEventKind::Modify, base + Duration::from_millis(25)), Some((PathBuf::from("/p4"), WatchEventKind::Modify)));
  assert!(q.push(PathBuf::from("/p1"), WatchEventKind::Modify, base + Duration::from_millis(30)).is_none());
  assert!(q.push(PathBuf::from("/p3"), WatchEventKind::Remove, base + Duration::from_millis(40)).is_none());
  assert_eq!((q.len(), q.next_due()), (3, Some(base + Duration::from_millis(60))));

  q.drain_due(base + Duration::from_millis(59), &mut out);
  assert!(out.is_empty());
  q.drain_due(base + Duration::from_millis(60), &mut out);
  assert_eq!(out, vec![(PathBuf::from("/p2"), WatchEventKind::Modify)]);
  out.clear();
  q.drain_due(base + Duration::from_millis(90), &mut out);
  assert_eq!(out, vec![(PathBuf::from("/p1"), WatchEventKind::Create), (PathBuf::from("/p3"), WatchEventKind::Remove)]);
  assert!(q.is_empty() && q.next_due().is_none());

  // Scaling under 16k entries, deadline extensions, and 1,000 early wakeups
  let (total, debounce) = (16_384usize, Duration::from_millis(100));
  let mut big = DebounceQueue::new(debounce, total);
  for i in 0..total {
    assert!(big.push(PathBuf::from(format!("/f/{i}")), WatchEventKind::Create, base).is_none());
  }
  let t_ext = base + Duration::from_millis(50);
  for i in (0..total).step_by(2) {
    assert!(big.push(PathBuf::from(format!("/f/{i}")), WatchEventKind::Modify, t_ext).is_none());
  }
  out.clear();
  for _ in 0..1_000 {
    assert_eq!(big.next_due(), Some(base + debounce));
    big.drain_due(t_ext, &mut out);
    assert!(out.is_empty());
  }
  big.drain_due(base + debounce, &mut out);
  assert_eq!((out.len(), &out[0], &out[out.len() - 1]), (total / 2, &(PathBuf::from("/f/1"), WatchEventKind::Create), &(PathBuf::from(format!("/f/{}", total - 1)), WatchEventKind::Create)));
  out.clear();
  big.drain_due(t_ext + debounce, &mut out);
  assert_eq!((out.len(), &out[0], &out[out.len() - 1]), (total / 2, &(PathBuf::from("/f/0"), WatchEventKind::Create), &(PathBuf::from(format!("/f/{}", total - 2)), WatchEventKind::Create)));
  assert!(big.is_empty());
}

#[tokio::test]
async fn watch_path_ready_filters_predicates_pruning_and_removal() {
  let dir = TempDir::new("watch-filters");
  for d in ["src", "ignored/sub", "kept/sub", "node_modules/pkg/deep", ".git/objects"] {
    dir.mkdir(d);
  }
  dir.write("delete_me.txt", "bye");
  let fs = local_fs();

  // 1. Pattern & custom predicate exclusions + file removal on_event/on_change
  let w_pat = fs.watch(dir.url(""), WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".into(), "!node_modules".into(), "!.git".into()])), debounce_ms: Some(20) }).unwrap();
  let w_pred = fs.watch(dir.url(""), WatchOptions { filter: Some(WatchFilter::Predicate(Arc::new(|rel, is_dir| !(is_dir && rel == "ignored")))), debounce_ms: Some(20) }).unwrap();
  wait_for_ready(&w_pat).await;
  wait_for_ready(&w_pred).await;
  assert!(w_pat.is_ready() && w_pred.is_ready());

  let (mut rx_pat, _up1) = watch_events(&w_pat);
  let (mut rx_pred, _up2) = watch_events(&w_pred);
  let (ch_log, mut ch_rx, _uc) = record_changes(&w_pat);

  fs.write_file(dir.url("node_modules/pkg/index.js"), "skip", WriteOptions::default()).await.unwrap();
  fs.write_file(dir.url("ignored/sub/skip.txt"), "skip", WriteOptions::default()).await.unwrap();
  fs.write_file(dir.url("src/index.ts"), "kept", WriteOptions::default()).await.unwrap();
  fs.write_file(dir.url("kept/sub/ok.txt"), "kept", WriteOptions::default()).await.unwrap();
  std::fs::remove_file(dir.join("delete_me.txt")).unwrap();

  wait_for_event_suffix(&mut rx_pat, "/src/index.ts", Duration::from_secs(3)).await;
  wait_for_event_suffix(&mut rx_pred, "/kept/sub/ok.txt", Duration::from_secs(3)).await;
  while let Ok(e) = rx_pat.try_recv() {
    assert!(!e.url.as_str().contains("/node_modules"));
  }
  while let Ok(e) = rx_pred.try_recv() {
    assert!(!e.url.as_str().contains("/ignored"));
  }

  // Dynamic new subdir watched cleanly
  dir.mkdir("src/dynamic");
  wait_kind(&mut rx_pat, "/src/dynamic/", WatchEventKind::CreateDir).await;
  dir.write("src/dynamic/hello.ts", "export const x = 1;");
  wait_for_event_suffix(&mut rx_pat, "/src/dynamic/hello.ts", Duration::from_secs(3)).await;

  // Verify delete_me.txt triggered on_change
  if !ch_log.lock().unwrap().iter().any(|u| u.as_str().ends_with("/delete_me.txt")) {
    tokio::time::timeout(Duration::from_secs(3), async { while !ch_rx.recv().await.unwrap().as_str().ends_with("/delete_me.txt") {} }).await.unwrap();
  }
  w_pat.dispose();
  w_pred.dispose();

  // 2. Startup with 200 subdirs + excluded dir emits ready cleanly
  let big = TempDir::new("watch-bg-scan");
  for i in 0..200usize {
    big.mkdir(format!("sub_{i:03}"));
  }
  big.mkdir("node_modules/ignored_pkg");
  let (wb, _rxb, _ub, db) = start_watch(big.path(), WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".into(), "!node_modules".into()])), debounce_ms: None });
  wait_for_ready(&wb).await;
  assert!(wb.is_ready());
  db();
  wb.dispose();
}

#[test]
fn watch_async_keeps_single_worker_tokio_responsive_with_policy() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  rt.block_on(async {
    let root_dir = TempDir::new("watch-async-jitter");
    let denied_dir = TempDir::new("watch-async-denied");
    let dirs: Vec<_> = (0..30usize)
      .map(|i| {
        for j in 0..5usize {
          root_dir.mkdir(format!("proj_{i:02}/nested_{j}"));
        }
        root_dir.join(format!("proj_{i:02}"))
      })
      .collect();

    let fs = local_fs().with_intercept(FsIntercept::allow(root_dir.url("").as_str(), FsPermissionSet::ALL)).unwrap();
    assert_eq!(fs.watch_async(denied_dir.url(""), WatchOptions::default()).await.err().unwrap().code, FsErrorCode::InterceptDenied);

    let (ping_tx, mut ping_rx) = tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<usize>>(1);
    let progress = tokio::spawn(async move {
      let mut n = 0;
      while let Some(reply) = ping_rx.recv().await {
        n += 1;
        let _ = reply.send(n);
      }
      n
    });

    let mut watchers = Vec::with_capacity(dirs.len());
    for (idx, d) in dirs.iter().enumerate() {
      let (rtx, rrx) = tokio::sync::oneshot::channel();
      let (w_res, p_res) = tokio::join!(fs.watch_async(Url::from_directory_path(d).unwrap(), WatchOptions { filter: None, debounce_ms: Some(20) }), async {
        ping_tx.send(rtx).await.unwrap();
        rrx.await.unwrap()
      });
      let w = w_res.unwrap();
      assert!(w.is_ready() && p_res == idx + 1);
      watchers.push(w);
    }
    drop(ping_tx);
    assert_eq!(progress.await.unwrap(), dirs.len());

    let (mut rx, _u) = watch_events(&watchers[0]);
    std::fs::write(dirs[0].join("hello_async.txt"), b"async-ok").unwrap();
    wait_for_event_suffix(&mut rx, "/hello_async.txt", Duration::from_secs(3)).await;
    for w in watchers {
      w.dispose();
      assert!(w.is_closed());
    }
  });
}

#[test]
fn local_watch_zero_blocking_pool_starvation_above_max_blocking_threads() {
  let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(8).enable_all().build().unwrap();
  rt.block_on(async {
    let dir = TempDir::new("watch-no-starve");
    let fs = local_fs();
    let watchers: Vec<_> = (0..12usize)
      .map(|i| {
        dir.mkdir(format!("w_{i:02}"));
        fs.watch(dir.url(&format!("w_{i:02}")), WatchOptions::default()).unwrap()
      })
      .collect();
    for w in &watchers {
      wait_for_ready(w).await;
    }
    let probes: Vec<_> = (0..8usize).map(|idx| tokio::task::spawn_blocking(move || 42 + idx)).collect();
    for (idx, h) in probes.into_iter().enumerate() {
      assert_eq!(tokio::time::timeout(Duration::from_secs(5), h).await.unwrap().unwrap(), 42 + idx);
    }
    for w in watchers {
      w.dispose();
      assert!(w.is_closed());
    }
  });
}

#[tokio::test]
async fn watch_path_burst_debounce_dispose_and_tokio_responsiveness() {
  // 1. Burst of 200 distinct files + rapid coalesced writes
  let dir = TempDir::new("watch-burst");
  let (w, mut rx, _u, dispose) = start_watch(dir.path(), WatchOptions { filter: None, debounce_ms: Some(30) });
  for i in 0..10usize {
    dir.write("coalesce.txt", format!("rev-{i}"));
  }
  for i in 0..200usize {
    dir.write(format!("burst_{i:03}.txt"), b"x");
  }
  dir.write("sentinel.txt", b"done");

  let (mut unique, mut coalesce, mut sentinel) = (HashSet::new(), 0usize, false);
  tokio::time::timeout(Duration::from_secs(5), async {
    while !(unique.len() == 200 && sentinel && coalesce >= 1) {
      let ev = rx.recv().await.unwrap();
      if ev.url.as_str().ends_with("/sentinel.txt") {
        sentinel = true;
      } else if ev.url.as_str().ends_with("/coalesce.txt") {
        coalesce += 1;
      } else if let Some(n) = ev.url.path().rsplit('/').next()
        && n.starts_with("burst_")
      {
        unique.insert(n.to_owned());
      }
    }
  })
  .await
  .unwrap();
  assert!((1..=3).contains(&coalesce));
  w.dispose();
  dispose();

  // 2. Single-file 150ms debounce coalesces 5 rapid writes into 1 event
  let d_deb = TempDir::new("watch-debounce");
  let fp = d_deb.write("burst.txt", "v0");
  let fs = local_fs();
  let wd = fs.watch(d_deb.url("burst.txt"), WatchOptions { filter: None, debounce_ms: Some(150) }).unwrap();
  let (mut rx_d, _ud) = watch_events(&wd);
  let (ch_d, _crx, _ucd) = record_changes(&wd);
  wait_for_ready(&wd).await;
  for i in 1..=5 {
    std::fs::write(&fp, format!("v{i}")).unwrap();
  }
  let first = tokio::time::timeout(Duration::from_secs(3), rx_d.recv()).await.unwrap().unwrap();
  assert!(first.url.as_str().ends_with("/burst.txt"));
  assert!(tokio::time::timeout(Duration::from_millis(220), rx_d.recv()).await.is_err());
  assert_eq!(ch_d.lock().unwrap().len(), 1);
  wd.dispose();

  // 3. Prompt disposal during burst & pending debounce cancels listeners and delivers zero post-dispose events
  let d_disp = TempDir::new("watch-dispose-burst");
  for i in 0..100usize {
    d_disp.mkdir(format!("sub_{i:03}"));
  }
  let (w2, mut rx2, _u2, d2) = start_watch(d_disp.path(), WatchOptions { filter: None, debounce_ms: Some(200) });
  for i in 0..100usize {
    d_disp.write(format!("sub_{i:03}/item.txt"), b"burst");
  }
  let w2c = Arc::clone(&w2);
  tokio::time::timeout(
    Duration::from_secs(5),
    tokio::task::spawn_blocking(move || {
      w2c.dispose();
      d2();
    }),
  )
  .await
  .unwrap()
  .unwrap();
  assert!(w2.is_closed());
  while rx2.try_recv().is_ok() {}
  assert!(rx2.recv().await.is_none());
  let post = Arc::new(AtomicUsize::new(0));
  let pc = Arc::clone(&post);
  let _late = w2.on_event(move |_| {
    pc.fetch_add(1, Ordering::SeqCst);
  });
  d_disp.write("after_dispose.txt", b"ignored");
  w2.emit_change(d_disp.url("after_dispose.txt"));
  assert_eq!(post.load(Ordering::SeqCst), 0);

  // 4. Tokio stays responsive during bulk directory creation
  let d_resp = TempDir::new("watch-tokio-resp");
  let (w3, mut rx3, _u3, d3) = start_watch(d_resp.path(), WatchOptions::default());
  wait_for_ready(&w3).await;
  let (ptx, mut prx) = tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<usize>>(4);
  let prog = tokio::spawn(async move {
    let mut n = 0;
    while let Some(r) = prx.recv().await {
      n += 1;
      let _ = r.send(n);
    }
    n
  });
  let bulk_root = d_resp.join("bulk");
  let burst = tokio::task::spawn_blocking(move || {
    for i in 0..40 {
      let s = bulk_root.join(format!("dir_{i:03}/nested"));
      std::fs::create_dir_all(&s).unwrap();
      std::fs::write(s.join("file.txt"), "payload").unwrap();
    }
    std::fs::write(bulk_root.join("sentinel.txt"), "done").unwrap();
  });
  let (bres, pings) = tokio::join!(burst, async {
    for exp in 1..=16 {
      let (tx, rx) = tokio::sync::oneshot::channel();
      ptx.send(tx).await.unwrap();
      assert_eq!(rx.await.unwrap(), exp);
    }
    16usize
  });
  bres.unwrap();
  drop(ptx);
  assert_eq!((pings, prog.await.unwrap()), (16, 16));
  wait_for_event_suffix(&mut rx3, "/sentinel.txt", Duration::from_secs(5)).await;
  d3();
  w3.dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn watch_path_symlink_containment_retarget_rename_overlap_and_recreate() {
  use std::os::unix::fs::symlink;

  // 1. Root containment for nested external symlinks
  let (r1, ext1, ext_nested) = (TempDir::new("sym-c-root"), TempDir::new("sym-c-ext"), TempDir::new("sym-c-nested"));
  r1.symlink(ext1.path(), "link_ext");
  let (w1, mut rx1, _u1, d1) = start_watch(r1.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
  ext1.symlink(ext_nested.path(), "inner_link");
  sync_watcher_with_sentinel(ext1.path(), &mut rx1, "sync_inner.txt", "/link_ext/sync_inner.txt").await;
  ext_nested.write("secret.txt", b"hidden");
  ext1.write("visible.txt", b"ok");
  let ev = wait_for_event_suffix(&mut rx1, "/link_ext/visible.txt", Duration::from_secs(3)).await;
  assert!(ev.url.as_str().starts_with(r1.url("").as_str()));
  assert_no_event_matching(&mut rx1, |e| !e.url.as_str().starts_with(r1.url("").as_str()) || e.url.as_str().starts_with(ext1.url("").as_str()), Duration::from_millis(200)).await;
  w1.dispose();
  d1();

  // 2. Retarget symlink to ancestor cleans up old external watch
  let (r2, ext2) = (TempDir::new("sym-ret-root"), TempDir::new("sym-ret-ext"));
  let alias = r2.symlink(ext2.path(), "alias");
  let (w2, mut rx2, _u2, d2) = start_watch(r2.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
  ext2.write("before.txt", b"1");
  wait_for_event_suffix(&mut rx2, "/alias/before.txt", Duration::from_secs(3)).await;
  let tmp = r2.symlink(r2.path(), "alias_tmp");
  std::fs::rename(&tmp, &alias).unwrap();
  sync_watcher_with_sentinel(r2.path(), &mut rx2, "sync_ret.txt", "/sync_ret.txt").await;
  while rx2.try_recv().is_ok() {}
  ext2.write("after_retarget.txt", b"2");
  assert_no_event_matching(&mut rx2, |e| e.url.as_str().contains("after_retarget.txt"), Duration::from_millis(200)).await;
  w2.dispose();
  d2();

  // 3. Directory rename out cleans up nested symlink watches
  let (r3, out3, ext3) = (TempDir::new("sym-mv-root"), TempDir::new("sym-mv-out"), TempDir::new("sym-mv-ext"));
  let container = r3.mkdir("container");
  r3.symlink(ext3.path(), "container/ext_link");
  let (w3, mut rx3, _u3, d3) = start_watch(r3.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
  ext3.write("before_move.txt", b"1");
  wait_for_event_suffix(&mut rx3, "/container/ext_link/before_move.txt", Duration::from_secs(3)).await;
  std::fs::rename(&container, out3.join("container_moved")).unwrap();
  sync_watcher_with_sentinel(r3.path(), &mut rx3, "sync_mv.txt", "/sync_mv.txt").await;
  while rx3.try_recv().is_ok() {}
  ext3.write("after_move.txt", b"2");
  assert_no_event_matching(&mut rx3, |e| e.url.as_str().contains("after_move.txt"), Duration::from_millis(200)).await;
  w3.dispose();
  d3();

  // 4. Overlapping external targets preserve remaining watches
  let (r4, ext4) = (TempDir::new("sym-ov-root"), TempDir::new("sym-ov-ext"));
  let ext_child = ext4.mkdir("child");
  let pl = r4.symlink(ext4.path(), "link_parent");
  let cl = r4.symlink(&ext_child, "link_child");
  let (w4, mut rx4, _u4, d4) = start_watch(r4.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
  std::fs::remove_file(&pl).unwrap();
  sync_watcher_with_sentinel(r4.path(), &mut rx4, "s1.txt", "/s1.txt").await;
  while rx4.try_recv().is_ok() {}
  ext4.write("child/still_watched.txt", b"ok");
  wait_for_event_suffix(&mut rx4, "/link_child/still_watched.txt", Duration::from_secs(3)).await;
  symlink(ext4.path(), &pl).unwrap();
  sync_watcher_with_sentinel(r4.path(), &mut rx4, "s2.txt", "/s2.txt").await;
  std::fs::remove_file(&cl).unwrap();
  sync_watcher_with_sentinel(r4.path(), &mut rx4, "s3.txt", "/s3.txt").await;
  while rx4.try_recv().is_ok() {}
  ext4.write("child/via_parent.txt", b"ok");
  wait_for_event_suffix(&mut rx4, "/link_parent/child/via_parent.txt", Duration::from_secs(3)).await;
  w4.dispose();
  d4();

  // 5. Deleted and recreated external target rewatches cleanly
  let (r5, ext5) = (TempDir::new("sym-rec-root"), TempDir::new("sym-rec-ext"));
  let target5 = ext5.mkdir("target");
  let link5 = r5.symlink(&target5, "ext_link");
  let (w5, mut rx5, _u5, d5) = start_watch(r5.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
  ext5.write("target/v1.txt", b"v1");
  wait_for_event_suffix(&mut rx5, "/ext_link/v1.txt", Duration::from_secs(3)).await;
  std::fs::remove_dir_all(&target5).unwrap();
  sync_watcher_with_sentinel(r5.path(), &mut rx5, "sd.txt", "/sd.txt").await;
  std::fs::create_dir_all(&target5).unwrap();
  std::fs::remove_file(&link5).unwrap();
  symlink(&target5, &link5).unwrap();
  sync_watcher_with_sentinel(r5.path(), &mut rx5, "sr.txt", "/sr.txt").await;
  while rx5.try_recv().is_ok() {}
  ext5.write("target/v2.txt", b"v2");
  wait_for_event_suffix(&mut rx5, "/ext_link/v2.txt", Duration::from_secs(3)).await;
  w5.dispose();
  d5();
}

#[cfg(unix)]
#[tokio::test]
async fn watch_path_symlink_alias_pruning_preserves_prefix_siblings_and_rewatches_descendants() {
  let (r, ext_base) = (TempDir::new("sym-sib-root"), TempDir::new("sym-sib-ext"));
  let ext = ext_base.join("ext");
  let ext_child = ext_base.mkdir("ext/child");
  let ext_grand = ext_base.mkdir("ext/child/grandchild");
  let (ext_bang, ext_other, ext_two) = (ext_base.mkdir("ext!"), ext_base.mkdir("ext-other"), ext_base.mkdir("ext2"));

  let link_ext = r.symlink(&ext, "link_ext");
  let link_child = r.symlink(&ext_child, "link_child");
  r.symlink(&ext_grand, "link_grandchild");
  r.symlink(&ext_bang, "link_bang");
  r.symlink(&ext_other, "link_other");
  r.symlink(&ext_two, "link_two");

  let (w, mut rx, _u, dispose) = start_watch(r.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
  std::fs::remove_file(&link_ext).unwrap();
  sync_watcher_with_sentinel(r.path(), &mut rx, "sync_step1.txt", "/sync_step1.txt").await;
  while rx.try_recv().is_ok() {}

  for (p, data) in [
    (ext.join("ignored_top.txt"), b"gone".as_slice()),
    (ext_child.join("c1.txt"), b"c"),
    (ext_grand.join("g1.txt"), b"g"),
    (ext_bang.join("s1.txt"), b"1"),
    (ext_other.join("s2.txt"), b"2"),
    (ext_two.join("s3.txt"), b"3"),
  ] {
    std::fs::write(p, data).unwrap();
  }
  let s1 = wait_for_suffixes(&mut rx, &["/link_child/c1.txt", "/link_grandchild/g1.txt", "/link_bang/s1.txt", "/link_other/s2.txt", "/link_two/s3.txt"], Duration::from_secs(5)).await;
  assert!(!s1.iter().any(|e| e.url.as_str().contains("ignored_top.txt")));

  std::fs::remove_file(&link_child).unwrap();
  sync_watcher_with_sentinel(r.path(), &mut rx, "sync_step2.txt", "/sync_step2.txt").await;
  while rx.try_recv().is_ok() {}
  std::fs::write(ext_grand.join("g2.txt"), b"g2").unwrap();
  wait_for_event_suffix(&mut rx, "/link_grandchild/g2.txt", Duration::from_secs(3)).await;

  std::fs::remove_dir_all(&ext).unwrap();
  sync_watcher_with_sentinel(r.path(), &mut rx, "sync_step3.txt", "/sync_step3.txt").await;
  while rx.try_recv().is_ok() {}
  std::fs::write(ext_bang.join("a1.txt"), b"1").unwrap();
  std::fs::write(ext_other.join("a2.txt"), b"2").unwrap();
  std::fs::write(ext_two.join("a3.txt"), b"3").unwrap();
  wait_for_suffixes(&mut rx, &["/link_bang/a1.txt", "/link_other/a2.txt", "/link_two/a3.txt"], Duration::from_secs(5)).await;

  w.dispose();
  dispose();
}

#[tokio::test]
async fn watch_path_dir_move_remove_rename_nested_and_dir_modify_filtering() {
  let (r, out) = (TempDir::new("dir-events-root"), TempDir::new("dir-events-out"));
  let pre = r.mkdir("pre_existing");
  let tree = r.mkdir("tree");
  r.mkdir("tree/nested");
  let old_dir = r.mkdir("old_dir");
  r.write("old_dir/nested.txt", b"inside");
  let sub_meta = r.mkdir("subdir");

  // Stage nested tree outside with unix symlink loop
  let staged = out.mkdir("moved_in/sub/deep");
  #[cfg(unix)]
  out.symlink(out.join("moved_in"), "moved_in/sub/loop_to_parent");
  let _ = staged;

  let (w, mut rx, _u, dispose) = start_watch(r.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
  let (changes, mut ch_rx, _uc) = record_changes(&w);
  let all_evs = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
  let all_cb = Arc::clone(&all_evs);
  let _u_all = w.on_event(move |e| all_cb.lock().unwrap().push(e));

  // 1. Move pre-existing dir out + dynamic dir create/remove + dir metadata touch
  std::fs::rename(&pre, out.join("pre_moved")).unwrap();
  wait_kind(&mut rx, "/pre_existing/", WatchEventKind::RemoveDir).await;
  let dyn_dir = r.mkdir("dynamic_dir");
  #[cfg(unix)]
  std::fs::set_permissions(&sub_meta, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
  wait_kind(&mut rx, "/dynamic_dir/", WatchEventKind::CreateDir).await;
  std::fs::remove_dir(&dyn_dir).unwrap();
  wait_kind(&mut rx, "/dynamic_dir/", WatchEventKind::RemoveDir).await;

  // 2. Move nested tree in -> move deep & sub out -> RemoveDir
  std::fs::rename(out.join("moved_in"), r.join("moved_in")).unwrap();
  sync_watcher_with_sentinel(r.path(), &mut rx, "sync_in.txt", "/sync_in.txt").await;
  std::fs::rename(r.join("moved_in/sub/deep"), out.join("deep_out")).unwrap();
  wait_kind(&mut rx, "/moved_in/sub/deep/", WatchEventKind::RemoveDir).await;
  std::fs::rename(r.join("moved_in/sub"), out.join("sub_out")).unwrap();
  wait_kind(&mut rx, "/moved_in/sub/", WatchEventKind::RemoveDir).await;

  // 3. Move `tree` out -> recreate `tree` -> create/remove regular file at `tree/nested` -> Remove (not RemoveDir) + on_change
  std::fs::rename(&tree, out.join("tree_out")).unwrap();
  wait_kind(&mut rx, "/tree/", WatchEventKind::RemoveDir).await;
  std::fs::create_dir(&tree).unwrap();
  wait_kind(&mut rx, "/tree/", WatchEventKind::CreateDir).await;
  let nf = r.write("tree/nested", b"now-a-file");
  tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = rx.recv().await.unwrap();
      if ev.url.as_str().ends_with("/tree/nested") && matches!(ev.kind, WatchEventKind::Create | WatchEventKind::Modify) {
        return;
      }
    }
  })
  .await
  .unwrap();
  while ch_rx.try_recv().is_ok() {}
  std::fs::remove_file(&nf).unwrap();
  let rem = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let ev = rx.recv().await.unwrap();
      if ev.url.as_str().ends_with("/tree/nested") || ev.url.as_str().ends_with("/tree/nested/") {
        return ev;
      }
    }
  })
  .await
  .unwrap();
  assert_eq!(rem.kind, WatchEventKind::Remove);
  tokio::time::timeout(Duration::from_secs(3), async { while !ch_rx.recv().await.unwrap().as_str().ends_with("/tree/nested") {} }).await.unwrap();

  // 4. Intra-root dir rename -> RemoveDir on old_dir, then RemoveDir on new_dir
  let new_dir = r.join("new_dir");
  std::fs::rename(&old_dir, &new_dir).unwrap();
  wait_kind(&mut rx, "/old_dir/", WatchEventKind::RemoveDir).await;
  sync_watcher_with_sentinel(r.path(), &mut rx, "sync_ren.txt", "/sync_ren.txt").await;
  std::fs::remove_dir_all(&new_dir).unwrap();
  wait_kind(&mut rx, "/new_dir/", WatchEventKind::RemoveDir).await;
  sync_watcher_with_sentinel(r.path(), &mut rx, "sync_end.txt", "/sync_end.txt").await;

  let ch = changes.lock().unwrap().clone();
  for dir_name in ["/pre_existing", "/dynamic_dir", "/moved_in", "/moved_in/sub", "/moved_in/sub/deep", "/old_dir", "/new_dir", "/subdir"] {
    assert!(!ch.iter().any(|u| u.as_str().trim_end_matches('/').ends_with(dir_name)), "on_change must not fire for dir {dir_name}: {ch:?}");
  }
  assert!(!all_evs.lock().unwrap().iter().any(|e| (e.url.as_str().ends_with("/subdir") || e.url.as_str().ends_with("/dynamic_dir")) && e.kind == WatchEventKind::Modify));

  w.dispose();
  dispose();
}

#[tokio::test]
async fn watch_path_dir_eviction_preserves_prefix_siblings_and_handles_many_dirs() {
  let dir = TempDir::new("dir-eviction-siblings");
  for d in ["dir/sub_a/leaf", "dir/sub_b", "dir!/nested", "dir-other/nested", "dir2/nested"] {
    dir.mkdir(d);
  }
  for i in 0..300usize {
    dir.mkdir(format!("pool_{i:03}/child"));
  }
  let (w, mut rx, _u, dispose) = start_watch(dir.path(), WatchOptions { filter: None, debounce_ms: Some(25) });

  std::fs::remove_dir_all(dir.join("dir")).unwrap();
  dir.write("step1.txt", b"ok");
  wait_for_suffixes(&mut rx, &["/dir/", "/step1.txt"], Duration::from_secs(5)).await;

  for sib in ["dir!/nested", "dir-other/nested", "dir2/nested"] {
    std::fs::remove_dir(dir.join(sib)).unwrap();
  }
  let evs = wait_for_suffixes(&mut rx, &["dir!/nested/", "dir-other/nested/", "dir2/nested/"], Duration::from_secs(5)).await;
  for sib in ["dir!/nested/", "dir-other/nested/", "dir2/nested/"] {
    assert!(evs.iter().any(|e| e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with(sib)));
  }
  w.dispose();
  dispose();
}

#[tokio::test]
async fn confined_watch_escapes_ancestor_symlink_root_reuse_and_new_subtree_files() {
  let (root_dir, out_dir) = (TempDir::new("conf-watch-root"), TempDir::new("conf-watch-out"));
  root_dir.mkdir("sub");
  out_dir.write("secret.txt", "top-secret");

  let fs = local_fs();
  let root_url = root_dir.url("");
  let confined = fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).unwrap();

  // 1. Direct outside paths, traversal, and escaping symlinks rejected by watch & watch_async
  let traversal = Url::parse(&format!("{}../{}", root_url, out_dir.path().file_name().unwrap().to_string_lossy())).unwrap();
  let mut bad_urls = vec![out_dir.url(""), out_dir.url("secret.txt"), traversal];
  #[cfg(unix)]
  {
    root_dir.symlink(out_dir.path(), "escape_dir");
    root_dir.symlink(out_dir.join("secret.txt"), "escape_file");
    bad_urls.push(root_dir.url("escape_dir"));
    bad_urls.push(root_dir.url("escape_file"));
  }
  for bad in &bad_urls {
    assert_eq!(confined.watch(bad, WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);
    assert_eq!(confined.watch_async(bad, WatchOptions::default()).await.err().unwrap().code, FsErrorCode::InterceptDenied);
  }

  // 2. Confined watch_async on in-root dir delivers in-root events and ignores outside mutations
  let w = confined.watch_async(root_dir.url("sub"), WatchOptions::default()).await.unwrap();
  let (mut rx, _u) = watch_events(&w);
  out_dir.write("secret.txt", "mutated");
  root_dir.write("sub/hello.txt", "inside");
  let ev = wait_for_event_suffix(&mut rx, "/sub/hello.txt", Duration::from_secs(3)).await;
  assert!(!ev.url.as_str().contains("secret.txt"));
  w.dispose();

  // 3. New directory subtree move emits Create for pre-existing regular files while filtering temps/ignored/escapes
  let stage = TempDir::new("new-subtree-stage");
  stage.mkdir("incoming/sub/nested");
  stage.mkdir("incoming/ignored");
  stage.write("incoming/sub/a.txt", b"alpha");
  stage.write("incoming/sub/nested/b.txt", b"beta");
  stage.write("incoming/sub/.cordis-0123456789ab.tmp", b"temp");
  stage.write("incoming/ignored/skip.txt", b"filtered");
  #[cfg(unix)]
  {
    let ext_d = stage.mkdir("outside_dir");
    let ext_f = stage.write("outside_dir/outside_secret.txt", b"secret");
    stage.symlink(&ext_f, "incoming/sub/escape_link.txt");
    stage.symlink(&ext_d, "incoming/sub/escape_dir");
  }
  let ws = confined.watch_async(&root_url, WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".into(), "!incoming/ignored".into()])), debounce_ms: Some(15) }).await.unwrap();
  let (mut rxs, _us) = watch_events(&ws);
  let (chs, _crx, _ucs) = record_changes(&ws);
  std::fs::rename(stage.join("incoming"), root_dir.join("incoming")).unwrap();
  root_dir.write("sentinel.txt", b"done");
  let evs = wait_for_suffixes(&mut rxs, &["/incoming/sub/a.txt", "/incoming/sub/nested/b.txt", "/sentinel.txt"], Duration::from_secs(5)).await;
  for f in [".cordis-0123456789ab.tmp", "/incoming/ignored/skip.txt", "escape_link.txt", "escape_dir", "outside_secret.txt"] {
    assert!(!evs.iter().any(|e| e.url.as_str().contains(f)), "unexpected event {f}");
  }
  let ch = chs.lock().unwrap().clone();
  assert!(ch.iter().any(|u| u.as_str().ends_with("/incoming/sub/a.txt")) && ch.iter().any(|u| u.as_str().ends_with("/incoming/sub/nested/b.txt")));
  ws.dispose();

  // 4. Ancestor symlink & replaced root fail closed (Unix)
  #[cfg(unix)]
  {
    let anc = TempDir::new("watch-anc");
    anc.mkdir("real_anc/mid/root");
    let link_anc = anc.symlink(anc.join("real_anc"), "link_anc");
    let sym_root_url = Url::from_directory_path(link_anc.join("mid/root")).unwrap();
    let c_anc = fs.with_intercept(FsIntercept::allow(sym_root_url.as_str(), FsPermissionSet::WATCH)).unwrap();
    assert_eq!(c_anc.watch(sym_root_url, WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);

    let d_reuse = TempDir::new("watch-reuse");
    let allowed = d_reuse.mkdir("allowed");
    let outside = d_reuse.mkdir("outside");
    d_reuse.mkdir("allowed/sub");
    let allowed_url = d_reuse.url("allowed/");
    let c_reuse = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();
    let wr = c_reuse.watch_async(&allowed_url, WatchOptions { filter: None, debounce_ms: Some(15) }).await.unwrap();
    let (mut rxr, _ur) = watch_events(&wr);
    let nested = d_reuse.mkdir("allowed/sub/nested");
    wait_for_event_suffix(&mut rxr, "/sub/nested/", Duration::from_secs(5)).await;
    d_reuse.symlink("sub/nested", "allowed/in_root_link");
    let suffixes: Vec<String> = (0..20usize)
      .map(|i| {
        let n = format!("b_{i:02}.txt");
        std::fs::write(nested.join(&n), format!("v{i}")).unwrap();
        format!("/sub/nested/{n}")
      })
      .collect();
    let s_refs: Vec<&str> = suffixes.iter().map(String::as_str).collect();
    wait_for_suffixes(&mut rxr, &s_refs, Duration::from_secs(5)).await;
    wr.dispose();
    std::fs::remove_dir_all(&allowed).unwrap();
    d_reuse.symlink(&outside, "allowed");
    assert_eq!(c_reuse.watch_async(allowed_url, WatchOptions::default()).await.err().unwrap().code, FsErrorCode::InterceptDenied);
  }
}

#[test]
fn watch_path_rejects_invalid_or_unconfined_targets_and_saturates_debounce_cap() {
  let dir = TempDir::new("watch-neg-targets");
  let outside = TempDir::new("watch-neg-outside");
  let inside = dir.mkdir("inside");
  let outside_file = outside.write("secret.txt", b"secret");

  // 1. Escaping filter pattern rejected cleanly by watch_path
  let w_bad_filter = Arc::new(Watcher::new(dir.url("inside/"), WatchOptions { filter: Some(WatchFilter::Patterns(vec!["../outside".into()])), debounce_ms: None }));
  let err = watch_path(w_bad_filter, inside.clone()).err().expect("escaping filter must fail");
  assert_eq!(err.code, FsErrorCode::InvalidPath);

  // 2. Direct watch_path with confined policy rejects out-of-root path cleanly
  let conf_pol = Arc::new(FsPolicy::compile(FsIntercept::allow(dir.url("inside/").as_str(), FsPermissionSet::WATCH)).unwrap());
  let w_out = Arc::new(Watcher::new(dir.url("inside/"), WatchOptions::default()).with_policy(Some(Arc::clone(&conf_pol))));
  let err = watch_path(w_out, outside_file.clone()).err().expect("out-of-root watch_path must fail");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);

  #[cfg(unix)]
  {
    // 3. Non-regular FIFO target rejected immediately with NotSupported
    let fifo = dir.join("pipe.fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    let fifo_url = Url::from_file_path(&fifo).unwrap();
    let err = watch_path(Arc::new(Watcher::new(fifo_url.clone(), WatchOptions::default())), fifo.clone()).err().expect("FIFO watch must fail");
    assert_eq!(err.code, FsErrorCode::NotSupported);
    let fs = local_fs();
    assert_eq!(fs.watch(&fifo_url, WatchOptions::default()).err().expect("Fs::watch FIFO must fail").code, FsErrorCode::NotSupported);

    // 4. Dangling symlink -> NotFound, symlink cycle -> InvalidPath, escaping symlink under confined watch_path -> InterceptDenied
    let dangling = dir.symlink(dir.join("missing_target"), "dangling_link");
    let err = watch_path(Arc::new(Watcher::new(Url::from_file_path(&dangling).unwrap(), WatchOptions::default())), dangling).err().expect("dangling symlink watch must fail");
    assert_eq!(err.code, FsErrorCode::NotFound);

    let loop_link = dir.symlink("loop_link", "loop_link");
    let err = watch_path(Arc::new(Watcher::new(Url::from_file_path(&loop_link).unwrap(), WatchOptions::default())), loop_link).err().expect("symlink loop watch must fail");
    assert_eq!(err.code, FsErrorCode::InvalidPath);

    let esc_link = dir.symlink(outside.path(), "inside/escape_dir");
    let esc_url = Url::from_file_path(&esc_link).unwrap();
    let w_esc = Arc::new(Watcher::new(esc_url, WatchOptions::default()).with_policy(Some(Arc::clone(&conf_pol))));
    let err = watch_path(w_esc, esc_link).err().expect("escaping symlink watch_path must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
  }

  // 5. MAX_DEBOUNCE_PENDING (16_384) cap saturation: bounds pending entries without unbounded growth or panic
  let base = Instant::now();
  let debounce = Duration::from_millis(100);
  let max_pending = 16_384usize;
  let mut q = DebounceQueue::new(debounce, max_pending);
  for i in 0..max_pending {
    assert!(q.push(PathBuf::from(format!("/cap/{i}")), WatchEventKind::Create, base).is_none());
  }
  assert_eq!(q.len(), max_pending);

  // Additional distinct paths beyond cap are immediately emitted rather than growing pending map
  for i in max_pending..(max_pending + 256) {
    let p = PathBuf::from(format!("/cap/{i}"));
    assert_eq!(q.push(p.clone(), WatchEventKind::Modify, base + Duration::from_millis(5)), Some((p, WatchEventKind::Modify)));
    assert_eq!(q.len(), max_pending);
  }

  // Existing pending keys still coalesce in-place at capacity and compact stale deadlines safely
  for round in 1..=6u64 {
    let t = base + Duration::from_millis(10 * round);
    for i in 0..16usize {
      assert!(q.push(PathBuf::from(format!("/cap/{i}")), WatchEventKind::Modify, t).is_none());
    }
    assert_eq!(q.len(), max_pending);
  }
  assert!(q.push(PathBuf::from("/cap/0"), WatchEventKind::Remove, base + Duration::from_millis(70)).is_none());
  assert_eq!(q.len(), max_pending);

  // Drain all pending entries once deadlines elapse and verify queue recovers cleanly
  let mut drained = Vec::new();
  q.drain_due(base + Duration::from_millis(200), &mut drained);
  assert_eq!(drained.len(), max_pending);
  assert!(q.is_empty() && q.next_due().is_none());
  assert!(drained.iter().any(|(p, k)| p == Path::new("/cap/0") && *k == WatchEventKind::Remove));

  // Fresh entries are accepted again after draining
  assert!(q.push(PathBuf::from("/cap/fresh"), WatchEventKind::Create, base + Duration::from_millis(250)).is_none());
  assert_eq!(q.len(), 1);

  // Zero-capacity queue immediately passes through every event
  let mut zero_cap = DebounceQueue::new(debounce, 0);
  assert_eq!(zero_cap.push(PathBuf::from("/zero/a"), WatchEventKind::Create, base), Some((PathBuf::from("/zero/a"), WatchEventKind::Create)));
  assert!(zero_cap.is_empty());
}

#[tokio::test]
async fn watch_path_partial_and_denied_fs_policy_filters_events_deterministically() {
  let root = TempDir::new("watch-policy-partial");
  let stage = TempDir::new("watch-policy-stage");
  root.mkdir("allowed");
  root.mkdir("denied");
  stage.write("moved_denied/secret.txt", b"secret-subtree");
  stage.write("moved_allowed/ok.txt", b"allowed-subtree");

  let fs = local_fs();

  // 1. Deny-all and read/write-only (no WATCH) policies reject Fs::watch and Fs::watch_async
  let deny_all_fs = fs.with_intercept(FsIntercept::deny_all()).unwrap();
  assert_eq!(deny_all_fs.watch(root.url(""), WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);
  assert_eq!(deny_all_fs.watch_async(root.url(""), WatchOptions::default()).await.err().unwrap().code, FsErrorCode::InterceptDenied);

  let no_watch_fs = fs.with_intercept(FsIntercept::allow(root.url("").as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
  assert_eq!(no_watch_fs.watch(root.url(""), WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);
  assert_eq!(no_watch_fs.watch_async(root.url("allowed/"), WatchOptions::default()).await.err().unwrap().code, FsErrorCode::InterceptDenied);

  // Direct Watcher with deny-all policy suppresses emit_event for all files
  let deny_pol = Arc::new(FsPolicy::compile(FsIntercept::deny_all()).unwrap());
  let w_deny = Arc::new(Watcher::new(root.url(""), WatchOptions::default()).with_policy(Some(deny_pol)));
  let (mut rx_deny, _ud) = watch_events(&w_deny);
  w_deny.emit_event(WatchEvent { url: root.url("allowed/suppressed.txt"), kind: WatchEventKind::Create });
  assert!(rx_deny.try_recv().is_err());
  w_deny.dispose();

  // 2. Partial FsPolicy (WATCH only on allowed/) on watch_path over parent root suppresses denied/ events and moved subtrees
  let partial_pol = Arc::new(FsPolicy::compile(FsIntercept::allow(root.url("allowed/").as_str(), FsPermissionSet::WATCH).with_rule(root.url("denied/").as_str(), FsPermissionSet::READ)).unwrap());
  let w = Arc::new(Watcher::new(root.url(""), WatchOptions { filter: None, debounce_ms: Some(15) }).with_policy(Some(partial_pol)));
  let (mut rx, _u) = watch_events(&w);
  let dispose = watch_path(Arc::clone(&w), root.path().to_path_buf()).unwrap();
  wait_for_ready(&w).await;

  // Mutate denied/ and move a subtree into denied/ BEFORE mutating allowed/ and writing sentinel
  root.write("denied/secret.txt", b"must-not-emit");
  std::fs::rename(stage.join("moved_denied"), root.join("denied/moved_denied")).unwrap();
  std::fs::rename(stage.join("moved_allowed"), root.join("allowed/moved_allowed")).unwrap();
  root.write("allowed/permitted.txt", b"must-emit");
  root.write("allowed/sentinel.txt", b"done");

  let mut recorded = wait_for_suffixes(&mut rx, &["/allowed/moved_allowed/ok.txt", "/allowed/permitted.txt", "/allowed/sentinel.txt"], Duration::from_secs(5)).await;
  while let Ok(ev) = rx.try_recv() {
    recorded.push(ev);
  }
  assert!(!recorded.iter().any(|e| e.url.as_str().contains("/denied/")), "denied policy path must not emit watch events: {recorded:?}");

  w.dispose();
  dispose();
}
