#[cfg(target_os = "linux")]
use crate::common::count_inotify_watches;
use crate::common::{DropNotify, WatchHarness, temp_url as dir_url, wait_ready, watch_hub_lock};
use crate::common_temp_dir::TempDir;
use cordis_fs::{Fs, LocalFs, MountGuard, WatchEventKind, WatchFilter, WatchOptions, Watcher};
use std::{sync::Arc, time::Duration};
use tokio::sync::{mpsc, oneshot};

struct HubWorkerPauser {
  resume_tx: std::sync::mpsc::SyncSender<()>,
  harness: WatchHarness,
  _mount: MountGuard,
  _fs: Fs,
  _dir: TempDir,
}

impl HubWorkerPauser {
  async fn start(prefix: &str) -> Self {
    let dir = TempDir::new_canonical(prefix);
    let fs = Fs::new();
    let mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    let (paused_tx, paused_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let paused_tx = std::sync::Mutex::new(Some(paused_tx));
    let resume_rx = std::sync::Mutex::new(Some(resume_rx));

    let harness = WatchHarness::start_exclusive(
      &fs,
      &dir_url(&dir, ""),
      WatchOptions {
        debounce_ms: Some(5),
        filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
          if rel.ends_with("pause.txt")
            && let Some(tx) = paused_tx.lock().unwrap().take()
          {
            let _ = tx.send(());
            if let Some(rx) = resume_rx.lock().unwrap().take() {
              let _ = rx.recv();
            }
          }
          true
        }))),
        recursive: false,

        ..Default::default()
      },
    )
    .await;

    dir.write_file("pause.txt", "1");
    tokio::time::timeout(Duration::from_secs(3), paused_rx).await.expect("pauser did not trigger").unwrap();
    Self { resume_tx, harness, _mount: mount, _fs: fs, _dir: dir }
  }

  fn resume(&self) {
    let _ = self.resume_tx.send(());
  }

  fn dispose(self) {
    self.harness.dispose();
    drop(self._mount);
    drop(self._fs);
    drop(self._dir);
  }
}

#[cfg(target_os = "linux")]
fn count_watcher_threads() -> usize {
  std::fs::read_dir("/proc/self/task")
    .unwrap()
    .flatten()
    .filter(|e| std::fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim() == "cordis-fs-watcher" || c.trim() == "cordis-fs-watch"))
    .count()
}

#[tokio::test]
async fn local_watch_hub_multiplexes_200_concurrent_watches_and_shuts_down() {
  let _test_guard = watch_hub_lock().write().await;

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-hub-200-watches");
  let opts = WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() };

  let mut harnesses = Vec::with_capacity(200);
  for i in 0..200 {
    let name = format!("d{i:03}");
    dir.create_dir(&name);
    harnesses.push(WatchHarness::start_exclusive(&fs, &dir_url(&dir, &format!("{name}/")), opts.clone()).await);
  }

  #[cfg(target_os = "linux")]
  assert_eq!(count_watcher_threads(), 1, "expected exactly 1 shared cordis-fs-watcher thread for 200 watches");

  // Verify ancestor-walk dispatch to first and last directories without cross-delivery.
  dir.write_file("d000/first.txt", "hello");
  dir.write_file("d199/last.txt", "world");
  let ev0 = harnesses[0].expect(WatchEventKind::Create, "/d000/first.txt").await;
  let ev199 = harnesses[199].expect(WatchEventKind::Create, "/d199/last.txt").await;
  assert!(ev0.is_file() && ev199.is_file());

  // Verify OS watch deduplication + NonRecursive -> Recursive upgrade on the same canonical root.
  dir.create_dir("shared/nested");
  let mut non_rec = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "shared/"), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
  let mut rec = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "shared/"), WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await;
  dir.write_file("shared/nested/deep.txt", "v1");
  rec.expect(WatchEventKind::Create, "/shared/nested/deep.txt").await;
  rec.dispose();
  WatchHarness::start_exclusive(&fs, &dir_url(&dir, "shared/"), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await.dispose();
  dir.write_file("shared/top.txt", "v2");
  non_rec.expect(WatchEventKind::Create, "/shared/top.txt").await;
  non_rec.dispose();

  // Dispose all watches and verify the hub drops the last subscriber and shuts down promptly.
  let (exit_tx, exit_rx) = oneshot::channel();
  let guard = Arc::new(DropNotify(Some(exit_tx)));
  let sentinel = WatchHarness::start_exclusive(
    &fs,
    &dir_url(&dir, "d000/"),
    WatchOptions {
      debounce_ms: Some(10),
      filter: Some(WatchFilter::Predicate(Arc::new(move |_, _| {
        let _keep = &guard;
        true
      }))),
      recursive: false,

      ..Default::default()
    },
  )
  .await;
  for wh in harnesses {
    wh.dispose();
  }
  sentinel.dispose();
  tokio::time::timeout(Duration::from_secs(2), exit_rx).await.expect("hub did not shut down after last watch disposed").unwrap();

  // Run overflow burst-then-idle wakeup cycles in the same isolated test so no other test is starved.
  #[cfg(target_os = "linux")]
  for cycle in 0..3 {
    let odir = TempDir::new_canonical(&format!("fs-hub-overflow-wakeup-{cycle}"));
    let (paused_tx, paused_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let paused_tx = std::sync::Mutex::new(Some(paused_tx));
    let resume_rx = std::sync::Mutex::new(Some(resume_rx));
    let mut wh = WatchHarness::start_exclusive(
      &fs,
      &dir_url(&odir, ""),
      WatchOptions {
        debounce_ms: Some(5),
        filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
          if rel.ends_with("trigger.txt")
            && let Some(tx) = paused_tx.lock().unwrap().take()
          {
            let _ = tx.send(());
            if let Some(rx) = resume_rx.lock().unwrap().take() {
              let _ = rx.recv();
            }
          }
          true
        }))),
        recursive: true,

        ..Default::default()
      },
    )
    .await;
    odir.write_file("trigger.txt", "go");
    tokio::time::timeout(Duration::from_secs(3), paused_rx).await.expect("worker did not pause on trigger").unwrap();
    let (fa, fb) = (odir.join("a.txt"), odir.join("b.txt"));
    for i in 0..5_000u32 {
      std::fs::write(if i % 2 == 0 { &fa } else { &fb }, i.to_le_bytes()).unwrap();
    }
    let _ = resume_tx.send(());
    let root_url = dir_url(&odir, "");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_any = false;
    while !saw_any {
      let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
      let Ok(Some(ev)) = tokio::time::timeout(rem, wh.rx.recv()).await else { break };
      if ev.kind == WatchEventKind::Any && ev.url == root_url {
        saw_any = true;
      }
    }
    assert!(saw_any, "cycle {cycle}: expected WatchEventKind::Any overflow wakeup without follow-up writes");
    wh.dispose();
  }
}

#[tokio::test]
async fn watch_hub_tenant_isolation_downgrade_and_async_quota_release() {
  let _test_guard = watch_hub_lock().write().await;
  use cordis_fs::{FsErrorCode, FsProvider};

  // 1. Recursive -> NonRecursive OS watch downgrade when last recursive subscriber detaches.
  {
    let fs = Fs::new();
    let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    let dir = TempDir::new_canonical("fs-hub-downgrade");
    dir.create_dir("shared");
    for i in 0..24 {
      dir.create_dir(format!("shared/sub{i:02}"));
    }
    let mut non_rec = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "shared/"), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
    #[cfg(target_os = "linux")]
    let before_rec = count_inotify_watches();

    let mut rec = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "shared/"), WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await;
    #[cfg(target_os = "linux")]
    let with_rec = count_inotify_watches();
    #[cfg(target_os = "linux")]
    assert!(with_rec >= before_rec + 24, "expected recursive watch to add >=24 inotify watches (before={before_rec}, with_rec={with_rec})");

    dir.write_file("shared/sub00/deep.txt", "deep");
    rec.expect(WatchEventKind::Create, "/shared/sub00/deep.txt").await;
    rec.dispose();
    WatchHarness::start_exclusive(&fs, &dir_url(&dir, "shared/"), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await.dispose();

    // Verify non-recursive subscriber still receives direct events after downgrade.
    dir.write_file("shared/after_downgrade.txt", "top");
    non_rec.expect(WatchEventKind::Create, "/shared/after_downgrade.txt").await;

    #[cfg(target_os = "linux")]
    {
      let after_downgrade = count_inotify_watches();
      assert!(after_downgrade + 20 <= with_rec, "expected OS watch downgrade to release recursive inotify watches (with_rec={with_rec}, after_downgrade={after_downgrade})");
    }
    non_rec.dispose();
  }

  // 2. Tenant-scoped overflow isolation across confined roots sharing the global watch hub.
  #[cfg(target_os = "linux")]
  {
    let dir_a = TempDir::new_canonical("fs-hub-tenant-a-overflow");
    let dir_b = TempDir::new_canonical("fs-hub-tenant-b-isolated");
    let fs_a = Fs::new();
    let _ma = fs_a.mount("file:///", Arc::new(LocalFs::confined(dir_a.path()))).unwrap();
    let fs_b = Fs::new();
    let _mb = fs_b.mount("file:///", Arc::new(LocalFs::confined(dir_b.path()))).unwrap();

    let (paused_tx, paused_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let paused_tx = std::sync::Mutex::new(Some(paused_tx));
    let resume_rx = std::sync::Mutex::new(Some(resume_rx));

    let mut wh_a = WatchHarness::start_exclusive(
      &fs_a,
      &dir_url(&dir_a, ""),
      WatchOptions {
        debounce_ms: Some(5),
        filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
          if rel.ends_with("trigger.txt")
            && let Some(tx) = paused_tx.lock().unwrap().take()
          {
            let _ = tx.send(());
            if let Some(rx) = resume_rx.lock().unwrap().take() {
              let _ = rx.recv();
            }
          }
          true
        }))),
        recursive: true,

        ..Default::default()
      },
    )
    .await;
    let mut wh_b = WatchHarness::start_exclusive(&fs_b, &dir_url(&dir_b, ""), WatchOptions { debounce_ms: Some(5), filter: None, recursive: true, ..Default::default() }).await;

    dir_a.write_file("trigger.txt", "go");
    tokio::time::timeout(Duration::from_secs(3), paused_rx).await.expect("worker did not pause").unwrap();
    let (fa, fb) = (dir_a.join("a.txt"), dir_a.join("b.txt"));
    for i in 0..5_000u32 {
      std::fs::write(if i % 2 == 0 { &fa } else { &fb }, i.to_le_bytes()).unwrap();
    }
    let _ = resume_tx.send(());

    // Tenant A must observe the overflow rescan (WatchEventKind::Any).
    let root_a = wh_a.watcher.url().clone();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_any_a = false;
    while !saw_any_a {
      let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
      let Ok(Some(ev)) = tokio::time::timeout(rem, wh_a.rx.recv()).await else { break };
      if ev.kind == WatchEventKind::Any && ev.url == root_a {
        saw_any_a = true;
      }
    }
    assert!(saw_any_a, "tenant A must receive WatchEventKind::Any on overflow");

    // Tenant B must receive its own probe event WITHOUT any spurious WatchEventKind::Any from Tenant A.
    dir_b.write_file("probe.txt", "ok");
    let mut saw_probe_b = false;
    let deadline_b = tokio::time::Instant::now() + Duration::from_secs(5);
    while !saw_probe_b {
      let rem = deadline_b.saturating_duration_since(tokio::time::Instant::now());
      let ev = tokio::time::timeout(rem, wh_b.rx.recv()).await.expect("tenant B timed out").expect("tenant B closed");
      assert_ne!(ev.kind, WatchEventKind::Any, "tenant B must not receive overflow WatchEventKind::Any from tenant A: {ev:?}");
      if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/probe.txt") {
        saw_probe_b = true;
      }
    }
    assert!(saw_probe_b);
    wh_a.dispose();
    wh_b.dispose();
  }

  // 3. Tenant-scoped OS error isolation across confined roots (Unix non-root).
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;

    let dir_a = TempDir::new_canonical("fs-hub-tenant-a-err");
    let dir_b = TempDir::new_canonical("fs-hub-tenant-b-err");
    let staging = TempDir::new_canonical("fs-hub-tenant-a-staging");
    let fs_a = Fs::new();
    let _ma = fs_a.mount("file:///", Arc::new(LocalFs::confined(dir_a.path()))).unwrap();
    let fs_b = Fs::new();
    let _mb = fs_b.mount("file:///", Arc::new(LocalFs::confined(dir_b.path()))).unwrap();

    let wh_a = WatchHarness::start_exclusive(&fs_a, &dir_url(&dir_a, ""), WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await;
    let mut wh_b = WatchHarness::start_exclusive(&fs_b, &dir_url(&dir_b, ""), WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await;

    let (err_a_tx, _err_a_rx) = mpsc::unbounded_channel();
    let _ua = wh_a.watcher.on_error(move |e| {
      let _ = err_a_tx.send(e);
    });
    let (err_b_tx, mut err_b_rx) = mpsc::unbounded_channel();
    let _ub = wh_b.watcher.on_error(move |e| {
      let _ = err_b_tx.send(e);
    });

    // Move an unreadable directory into Tenant A to provoke an inotify error scoped to Tenant A.
    let locked_src = staging.join("locked");
    std::fs::create_dir(&locked_src).unwrap();
    std::fs::set_permissions(&locked_src, std::fs::Permissions::from_mode(0o000)).unwrap();
    let locked_dst = dir_a.join("locked");
    let _ = std::fs::rename(&locked_src, &locked_dst);

    // Synchronize via a normal event on Tenant B and assert Tenant B received zero errors.
    dir_b.write_file("clean.txt", "ok");
    wh_b.expect(WatchEventKind::Create, "/clean.txt").await;
    assert_eq!(err_b_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty), "tenant B must not receive OS errors originating from tenant A");

    // Restore permissions before TempDir cleanup.
    let _ = std::fs::set_permissions(&locked_dst, std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::set_permissions(&locked_src, std::fs::Permissions::from_mode(0o700));
    wh_a.dispose();
    wh_b.dispose();
  }

  // 4. Immediate watcher quota release in LocalFs when asynchronous watch registration fails.
  {
    let victim_dir = TempDir::new_canonical("fs-hub-quota-victim");
    let ok_dir = TempDir::new_canonical("fs-hub-quota-ok");

    // Pause HubWorker so victim_dir can be deleted before async add_os_watch runs.
    let pauser = HubWorkerPauser::start("fs-hub-quota-pauser").await;

    let capped = LocalFs::new().with_max_watchers(1);
    let w_fail = Arc::new(Watcher::new(dir_url(&victim_dir, ""), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }));
    let (err_tx, err_rx) = oneshot::channel();
    let err_tx = std::sync::Mutex::new(Some(err_tx));
    let _err_unsub = w_fail.on_error(move |e| {
      if let Some(tx) = err_tx.lock().unwrap().take() {
        let _ = tx.send(e);
      }
    });

    // Synchronous registration succeeds and occupies the single quota slot (1/1).
    let d_fail = {
      let (c, w) = (capped.clone(), Arc::clone(&w_fail));
      crate::common::watch_off_runtime(move || c.watch(w)).expect("initial watch should acquire quota slot")
    };
    let w_busy = Arc::new(Watcher::new(dir_url(&ok_dir, ""), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }));
    {
      let (c, w) = (capped.clone(), Arc::clone(&w_busy));
      assert_eq!(crate::common::watch_off_runtime(move || c.watch(w)).err().expect("quota should be full").code, FsErrorCode::Busy);
    }

    // Delete victim_dir while HubWorker is paused, then resume so async add_os_watch fails.
    std::fs::remove_dir_all(victim_dir.path()).unwrap();
    pauser.resume();

    let async_err = tokio::time::timeout(Duration::from_secs(5), err_rx).await.expect("timed out waiting for async watch error").unwrap();
    assert!(matches!(async_err.code, FsErrorCode::NotFound | FsErrorCode::Unknown), "unexpected async error: {async_err:?}");

    // Without calling d_fail() or disposing/dropping w_fail, the quota slot MUST already be released!
    let w_ok = Arc::new(Watcher::new(dir_url(&ok_dir, ""), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }));
    let d_ok = {
      let (c, w) = (capped.clone(), Arc::clone(&w_ok));
      crate::common::watch_off_runtime(move || c.watch(w)).expect("quota slot must be released immediately after async watch failure")
    };

    // Subsequent disposal of failed watcher must be idempotent and not underflow quota.
    d_fail();
    {
      let (c, w) = (capped.clone(), Arc::clone(&w_busy));
      assert_eq!(crate::common::watch_off_runtime(move || c.watch(w)).err().expect("quota should still be 1/1 occupied by w_ok").code, FsErrorCode::Busy);
    }
    d_ok();
    pauser.dispose();
  }
}

#[cfg(target_os = "linux")]
fn count_root_watch_threads() -> usize {
  let Ok(rd) = std::fs::read_dir("/proc/self/task") else { return 0 };
  rd.flatten().filter(|e| std::fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim() == "cordis-fs-root")).count()
}

#[cfg(target_os = "linux")]
fn read_nofile_soft_limit() -> Option<usize> {
  let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
  let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
  let soft = line.strip_prefix("Max open files")?.split_whitespace().next()?;
  if soft == "unlimited" { Some(usize::MAX) } else { soft.parse::<usize>().ok() }
}

#[cfg(target_os = "linux")]
#[ignore = "invoked by confined_root_falls_back_to_dir_is_live_when_inotify_quota_exhausted"]
#[tokio::test]
async fn confined_root_inotify_exhaustion_child_helper() {
  use cordis_fs::FsErrorCode;
  use rustix::fs::inotify::{self, CreateFlags};
  use rustix::io::Errno;

  assert!(std::env::var_os("CORDIS_FS_INOTIFY_EXHAUST_CHILD").is_some(), "confined_root_inotify_exhaustion_child_helper requires CORDIS_FS_INOTIFY_EXHAUST_CHILD=1");
  assert_eq!(count_root_watch_threads(), 0, "expected 0 cordis-fs-root threads initially");
  assert_eq!(count_inotify_watches(), 0, "expected 0 inotify watches initially");

  let Some(max_instances) = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_instances").ok().and_then(|s| s.trim().parse::<usize>().ok()) else {
    eprintln!("skipping inotify exhaustion check: unable to read /proc/sys/fs/inotify/max_user_instances");
    return;
  };
  let Some(soft_nofile) = read_nofile_soft_limit() else {
    eprintln!("skipping inotify exhaustion check: unable to read Max open files from /proc/self/limits");
    return;
  };
  if max_instances > 4096 || soft_nofile < max_instances.saturating_add(64) {
    eprintln!("skipping inotify exhaustion check: insufficient headroom (max_user_instances={max_instances}, soft_nofile={soft_nofile})");
    return;
  }

  let mut held_inotify_fds = Vec::with_capacity(max_instances);
  let mut exhausted = false;
  for _ in 0..max_instances.saturating_add(16) {
    match inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK) {
      Ok(fd) => held_inotify_fds.push(fd),
      Err(Errno::MFILE | Errno::NFILE) => {
        exhausted = true;
        break;
      }
      Err(err) => panic!("unexpected inotify::init error while exhausting quota: {err:?}"),
    }
  }
  assert!(exhausted, "expected inotify::init to hit EMFILE/ENFILE within bounded loop (max_user_instances={max_instances}, opened={})", held_inotify_fds.len());

  let base = TempDir::new_canonical("fs-inotify-exhaust");
  let outside = TempDir::new_canonical("fs-inotify-outside");
  outside.write_file("secret.txt", "outside-secret");
  base.create_dir("root");
  base.write_file("root/ok.txt", "fallback-ok");
  let root_path = base.join("root");
  let ok_url = dir_url(&base, "root/ok.txt");
  let secret_url = dir_url(&base, "root/secret.txt");

  let fs = Fs::new();
  let mount = fs.mount("file:///", Arc::new(LocalFs::confined(&root_path))).unwrap();
  // LocalFs::confined must still open and read even after OS inotify instance quota is exhausted.
  assert_eq!(fs.read_text(&ok_url).await.unwrap(), "fallback-ok");
  assert_eq!(count_root_watch_threads(), 0, "expected 0 cordis-fs-root threads when inotify quota is exhausted");
  assert_eq!(count_inotify_watches(), 0, "expected 0 inotify watches when inotify quota is exhausted");

  // With WATCH_ACTIVE unset, symlink swap must be rejected synchronously via dir_is_live without waiting.
  std::fs::remove_dir_all(&root_path).unwrap();
  std::os::unix::fs::symlink(outside.path(), &root_path).unwrap();
  assert_eq!(fs.read_text(&secret_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(fs.stat(&secret_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  // Drop the fallback mount and release all held inotify instances.
  drop(mount);
  drop(fs);
  drop(held_inotify_fds);
  assert_eq!(count_root_watch_threads(), 0, "expected 0 cordis-fs-root threads after dropping fallback mount");
  assert_eq!(count_inotify_watches(), 0, "expected 0 inotify watches after dropping fallback mount");

  // Verify normal watcher recovery once inotify quota is available again.
  std::fs::remove_file(&root_path).unwrap();
  base.create_dir("root");
  base.write_file("root/ok.txt", "recovered-ok");
  let recovered_fs = Fs::new();
  let recovered_mount = recovered_fs.mount("file:///", Arc::new(LocalFs::confined(&root_path))).unwrap();
  assert_eq!(recovered_fs.read_text(&ok_url).await.unwrap(), "recovered-ok");
  assert!(count_inotify_watches() > 0, "expected active inotify watches after quota recovery");
  crate::common::wait_until("cordis-fs-root thread active after quota recovery", || async { count_root_watch_threads() == 1 }).await;

  drop(recovered_mount);
  drop(recovered_fs);
  assert_eq!(count_root_watch_threads(), 0, "expected 0 cordis-fs-root threads after dropping recovered mount");
  assert_eq!(count_inotify_watches(), 0, "expected 0 inotify watches after dropping recovered mount");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn confined_root_falls_back_to_dir_is_live_when_inotify_quota_exhausted() {
  let _test_guard = watch_hub_lock().write().await;

  let exe = std::env::current_exe().expect("current_exe");
  let output = std::process::Command::new(exe)
    .env("CORDIS_FS_INOTIFY_EXHAUST_CHILD", "1")
    .args(["--exact", "watch_hub::confined_root_inotify_exhaustion_child_helper", "--ignored", "--nocapture"])
    .output()
    .expect("spawn child test");
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "isolated inotify exhaustion child failed:\nstdout:\n{stdout}\nstderr:\n{stderr}");
  assert!(stdout.contains("1 passed"), "isolated inotify exhaustion child did not execute target test (expected '1 passed'):\nstdout:\n{stdout}\nstderr:\n{stderr}");
}

#[cfg(target_os = "linux")]
async fn wait_for_watcher_threads(expected: usize) {
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while count_watcher_threads() != expected {
    assert!(tokio::time::Instant::now() < deadline, "timed out waiting for cordis-fs-watcher thread count to reach {expected} (current={})", count_watcher_threads());
    tokio::task::yield_now().await;
  }
}

#[tokio::test]
async fn pruning_dead_subscriber_releases_active_hub_count_and_exits_watcher_thread() {
  let _test_guard = watch_hub_lock().write().await;

  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;

  let dir = TempDir::new_canonical("fs-hub-pruned-exit");
  let root_url = dir_url(&dir, "");

  // 1. Drop WatchDisposer uninvoked, drop Watcher, trigger an event to prune the dead subscriber,
  //    and verify the cordis-fs-watcher thread exits cleanly.
  let (pruned_tx, pruned_rx) = oneshot::channel();
  let guard = Arc::new(DropNotify(Some(pruned_tx)));
  let watcher = Arc::new(Watcher::new(
    root_url.clone(),
    WatchOptions {
      debounce_ms: Some(10),
      filter: Some(WatchFilter::Predicate(Arc::new(move |_, _| {
        let _keep = &guard;
        true
      }))),
      recursive: false,

      ..Default::default()
    },
  ));
  let disposer = cordis_fs::local::watcher::watch_path(&watcher, dir.path().to_path_buf()).unwrap();
  wait_ready(&watcher).await;

  #[cfg(target_os = "linux")]
  assert_eq!(count_watcher_threads(), 1, "expected 1 cordis-fs-watcher thread while watch is active");

  drop(disposer);
  drop(watcher);
  dir.write_file("prune.txt", "trigger");

  tokio::time::timeout(Duration::from_secs(5), pruned_rx).await.expect("dead subscriber was not pruned").unwrap();
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;

  // 2. Verify a subsequent watch starts cleanly on a fresh hub thread and receives events.
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let mut next = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
  #[cfg(target_os = "linux")]
  assert_eq!(count_watcher_threads(), 1, "expected 1 cordis-fs-watcher thread after restarting hub");
  dir.write_file("after_restart.txt", "ok");
  next.expect(WatchEventKind::Create, "/after_restart.txt").await;
  next.dispose();
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;

  // 3. Verify invoking a stale WatchDisposer after dead-subscriber pruning is idempotent and
  //    does not decrement the active count of a newly started hub epoch.
  let (pruned2_tx, pruned2_rx) = oneshot::channel();
  let guard2 = Arc::new(DropNotify(Some(pruned2_tx)));
  let watcher2 = Arc::new(Watcher::new(
    root_url.clone(),
    WatchOptions {
      debounce_ms: Some(10),
      filter: Some(WatchFilter::Predicate(Arc::new(move |_, _| {
        let _keep = &guard2;
        true
      }))),
      recursive: false,

      ..Default::default()
    },
  ));
  let stale_disposer = cordis_fs::local::watcher::watch_path(&watcher2, dir.path().to_path_buf()).unwrap();
  wait_ready(&watcher2).await;
  drop(watcher2);
  dir.write_file("prune2.txt", "trigger");

  tokio::time::timeout(Duration::from_secs(5), pruned2_rx).await.expect("second dead subscriber was not pruned").unwrap();
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;

  let mut active = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
  stale_disposer();
  #[cfg(target_os = "linux")]
  assert_eq!(count_watcher_threads(), 1, "invoking stale disposer must not shut down active hub");
  dir.write_file("after_stale_dispose.txt", "ok");
  active.expect(WatchEventKind::Create, "/after_stale_dispose.txt").await;
  active.dispose();
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;
}

#[tokio::test]
async fn watch_hub_deep_tree_downgrade_releases_nested_watches_and_reasserts_descendant() {
  let _test_guard = watch_hub_lock().write().await;
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-hub-deep-downgrade");
  for i in 0..4 {
    for j in 0..4 {
      dir.create_dir(format!("tree/a{i}/b{j}/c0"));
      dir.create_dir(format!("tree/a{i}/b{j}/c1"));
    }
  }

  let root_url = dir_url(&dir, "tree/");
  let desc_url = dir_url(&dir, "tree/a0/b0/c0/");
  let mut non_rec = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
  let mut desc = WatchHarness::start_exclusive(&fs, &desc_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;

  #[cfg(target_os = "linux")]
  let before_rec = count_inotify_watches();

  let mut rec = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await;
  #[cfg(target_os = "linux")]
  {
    let with_rec = count_inotify_watches();
    assert!(with_rec >= before_rec + 40, "expected recursive watch on depth-3 tree to add >=40 inotify watches (before={before_rec}, with_rec={with_rec})");
  }

  dir.write_file("tree/a2/b2/c1/deep.txt", "deep");
  rec.expect(WatchEventKind::Create, "/tree/a2/b2/c1/deep.txt").await;

  // Downgrade recursive watch and synchronize on worker draining the removal.
  rec.dispose();
  WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await.dispose();

  #[cfg(target_os = "linux")]
  {
    let after_downgrade = count_inotify_watches();
    assert!(after_downgrade <= before_rec + 2, "expected downgrade to release all depth>=2 inotify watches (before={before_rec}, after={after_downgrade})");
  }

  // Root non-recursive watcher still receives direct events.
  dir.write_file("tree/top_after.txt", "top");
  non_rec.expect(WatchEventKind::Create, "/tree/top_after.txt").await;

  // Independent deep descendant watcher was reasserted and still receives events.
  dir.write_file("tree/a0/b0/c0/desc_after.txt", "desc");
  desc.expect(WatchEventKind::Create, "/tree/a0/b0/c0/desc_after.txt").await;

  desc.dispose();
  non_rec.dispose();
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;
}

#[tokio::test]
async fn watch_hub_repeated_downgrade_cycles_do_not_leak_descriptors() {
  let _test_guard = watch_hub_lock().write().await;
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-hub-downgrade-stress");
  for i in 0..3 {
    for j in 0..3 {
      dir.create_dir(format!("root/d{i}/e{j}/f"));
    }
  }
  let root_url = dir_url(&dir, "root/");
  let non_rec = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
  #[cfg(target_os = "linux")]
  let baseline = count_inotify_watches();

  for _ in 0..20 {
    let rec = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await;
    rec.dispose();
    WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await.dispose();
  }

  #[cfg(target_os = "linux")]
  {
    let after = count_inotify_watches();
    assert!(after <= baseline + 2, "repeated downgrade cycles leaked inotify watches (baseline={baseline}, after={after})");
  }

  non_rec.dispose();
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;
}

#[tokio::test]
async fn watch_hub_downgrade_with_concurrent_writes_drops_zero_events() {
  let _test_guard = watch_hub_lock().write().await;
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-hub-downgrade-concurrent");
  for i in 0..8 {
    dir.create_dir(format!("root/sub{i}/leaf"));
  }
  let root_url = dir_url(&dir, "root/");
  let mut non_rec = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
  #[cfg(target_os = "linux")]
  let baseline = count_inotify_watches();

  for cycle in 0..15 {
    let rec = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await;
    let write_path = dir.join(format!("root/concurrent_{cycle}.txt"));
    let (go_tx, go_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let writer = std::thread::spawn(move || {
      let _ = go_rx.recv();
      std::fs::write(&write_path, format!("v{cycle}")).unwrap();
    });
    rec.dispose();
    let _ = go_tx.send(());
    dir.write_file(format!("root/after_{cycle}.txt"), format!("a{cycle}"));
    writer.join().unwrap();
    let want_c = format!("/root/concurrent_{cycle}.txt");
    let want_a = format!("/root/after_{cycle}.txt");
    let (mut saw_c, mut saw_a) = (false, false);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(saw_c && saw_a) {
      let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
      let ev = tokio::time::timeout(rem, non_rec.rx.recv()).await.unwrap_or_else(|_| panic!("cycle {cycle}: timed out waiting for concurrent={saw_c}, after={saw_a}")).expect("watcher channel closed");
      if ev.kind == WatchEventKind::Create {
        if ev.url.as_str().ends_with(&want_c) {
          saw_c = true;
        }
        if ev.url.as_str().ends_with(&want_a) {
          saw_a = true;
        }
      }
    }
  }

  // Synchronize worker drain before checking descriptor count.
  WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await.dispose();
  #[cfg(target_os = "linux")]
  {
    let after = count_inotify_watches();
    assert!(after <= baseline + 2, "concurrent downgrade cycles leaked inotify watches (baseline={baseline}, after={after})");
  }

  non_rec.dispose();
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;
}

#[tokio::test]
async fn watch_hub_recursive_ancestor_unwatch_preserves_descendants_under_concurrent_writes() {
  let _test_guard = watch_hub_lock().write().await;
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-hub-ancestor-unwatch");
  dir.create_dir("root/keep_rec/nested");
  dir.create_dir("root/keep_nonrec/child");
  dir.create_dir("root/prune_a/deep");
  dir.create_dir("root/prune_b/deep");

  let root_url = dir_url(&dir, "root/");
  let keep_rec_url = dir_url(&dir, "root/keep_rec/");
  let keep_nonrec_url = dir_url(&dir, "root/keep_nonrec/");
  let mut keep_rec = WatchHarness::start_exclusive(&fs, &keep_rec_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await;
  let mut keep_nonrec = WatchHarness::start_exclusive(&fs, &keep_nonrec_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
  #[cfg(target_os = "linux")]
  let baseline = count_inotify_watches();

  for cycle in 0..10 {
    let parent_rec = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await;
    let rec_file = dir.join(format!("root/keep_rec/nested/r{cycle}.txt"));
    let nonrec_file = dir.join(format!("root/keep_nonrec/n{cycle}.txt"));
    let (go_tx, go_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let writer = std::thread::spawn(move || {
      let _ = go_rx.recv();
      std::fs::write(&rec_file, format!("r{cycle}")).unwrap();
      std::fs::write(&nonrec_file, format!("n{cycle}")).unwrap();
    });
    parent_rec.dispose();
    let _ = go_tx.send(());
    writer.join().unwrap();
    keep_rec.expect(WatchEventKind::Create, &format!("/root/keep_rec/nested/r{cycle}.txt")).await;
    keep_nonrec.expect(WatchEventKind::Create, &format!("/root/keep_nonrec/n{cycle}.txt")).await;
  }

  WatchHarness::start_exclusive(&fs, &keep_nonrec_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await.dispose();
  #[cfg(target_os = "linux")]
  {
    let after = count_inotify_watches();
    assert!(after <= baseline + 2, "ancestor unwatch leaked uncovered descendant watches (baseline={baseline}, after={after})");
  }

  keep_rec.dispose();
  keep_nonrec.dispose();
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;
}

#[tokio::test]
async fn watch_hub_child_changes_under_recursive_ancestor_preserve_parent_and_new_subdirs() {
  let _test_guard = watch_hub_lock().write().await;
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-hub-child-under-ancestor");
  dir.create_dir("root/child");

  let root_url = dir_url(&dir, "root/");
  let child_url = dir_url(&dir, "root/child/");
  let mut parent_rec = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await;

  // Add and dispose a non-recursive child watch under the active recursive ancestor.
  for _ in 0..3 {
    let child_nonrec = WatchHarness::start_exclusive(&fs, &child_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
    child_nonrec.dispose();
  }
  // Also exercise child recursive -> non-recursive downgrade under the active recursive ancestor.
  let child_nonrec = WatchHarness::start_exclusive(&fs, &child_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
  let child_rec = WatchHarness::start_exclusive(&fs, &child_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await;
  child_rec.dispose();
  child_nonrec.dispose();

  // Synchronize worker drain, then create nested subdirectories under `root/child`.
  WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await.dispose();
  dir.write_file("root/child/direct.txt", "direct");
  parent_rec.expect(WatchEventKind::Create, "/root/child/direct.txt").await;

  dir.create_dir("root/child/new_sub");
  parent_rec.expect(WatchEventKind::CreateDir, "/root/child/new_sub/").await;
  dir.create_dir("root/child/new_sub/deep");
  parent_rec.expect(WatchEventKind::CreateDir, "/root/child/new_sub/deep/").await;
  dir.write_file("root/child/new_sub/deep/nested.txt", "nested");
  parent_rec.expect(WatchEventKind::Create, "/root/child/new_sub/deep/nested.txt").await;

  parent_rec.dispose();
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;
}

#[tokio::test]
async fn async_watch_error_callback_can_immediately_reacquire_quota_slot() {
  let _test_guard = watch_hub_lock().write().await;
  use cordis_fs::{FsErrorCode, FsProvider};

  let victim_dir = TempDir::new_canonical("fs-hub-quota-cb-victim");
  let ok_dir = TempDir::new_canonical("fs-hub-quota-cb-ok");
  let pauser = HubWorkerPauser::start("fs-hub-quota-cb-pauser").await;

  let capped = LocalFs::new().with_max_watchers(1);
  let w_fail = Arc::new(Watcher::new(dir_url(&victim_dir, ""), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }));
  let w_ok = Arc::new(Watcher::new(dir_url(&ok_dir, ""), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }));

  let (res_tx, res_rx) = oneshot::channel();
  let res_tx = std::sync::Mutex::new(Some(res_tx));
  let capped_cb = capped.clone();
  let w_ok_cb = Arc::clone(&w_ok);
  let _err_unsub = w_fail.on_error(move |err| {
    let reacquire = capped_cb.watch(Arc::clone(&w_ok_cb));
    if let Some(tx) = res_tx.lock().unwrap().take() {
      let _ = tx.send((err, reacquire));
    }
  });

  // Occupy the single quota slot (1/1).
  let d_fail = {
    let (c, w) = (capped.clone(), Arc::clone(&w_fail));
    crate::common::watch_off_runtime(move || c.watch(w)).expect("initial watch should acquire quota slot")
  };

  // Delete victim_dir while HubWorker is paused, then resume so async os_watches.add fails.
  std::fs::remove_dir_all(victim_dir.path()).unwrap();
  pauser.resume();

  let (async_err, reacquire) = tokio::time::timeout(Duration::from_secs(5), res_rx).await.expect("timed out waiting for async watch error callback").unwrap();
  assert!(matches!(async_err.code, FsErrorCode::NotFound | FsErrorCode::Unknown), "unexpected async error: {async_err:?}");

  // Re-acquiring the single quota slot directly inside on_error must succeed deterministically.
  let d_ok = reacquire.expect("quota slot must already be released before on_error runs");

  // The re-acquired watch must become ready, and disposing the failed watcher must not underflow quota.
  wait_ready(&w_ok).await;
  d_fail();
  let w_busy = Arc::new(Watcher::new(dir_url(&ok_dir, ""), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }));
  {
    let c = capped.clone();
    assert_eq!(crate::common::watch_off_runtime(move || c.watch(w_busy)).err().expect("quota should still be 1/1 occupied by w_ok").code, FsErrorCode::Busy);
  }

  d_ok();
  pauser.dispose();
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;
}

#[tokio::test]
async fn disposed_pending_watcher_does_not_leak_os_watches_or_emit_stale_events() {
  use cordis_fs::FsProvider;
  let _guard = watch_hub_lock().write().await;
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;
  #[cfg(target_os = "linux")]
  let baseline_watches = count_inotify_watches();

  let pause_dir = TempDir::new_canonical("fs-hub-pending-dispose-pause");
  let pending_dir = TempDir::new_canonical("fs-hub-pending-dispose-target");
  let remount_old = TempDir::new_canonical("fs-hub-pending-remount-old");
  let remount_new = TempDir::new_canonical("fs-hub-pending-remount-new");
  let fs = Fs::new();
  let local = Arc::new(LocalFs::new());
  let _m = fs.mount("file:///", Arc::clone(&local) as Arc<dyn FsProvider>).unwrap();

  let (paused_tx, paused_rx) = oneshot::channel();
  let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
  let paused_tx = std::sync::Mutex::new(Some(paused_tx));
  let resume_rx = std::sync::Mutex::new(Some(resume_rx));

  let pauser = WatchHarness::start_exclusive(
    &fs,
    &dir_url(&pause_dir, ""),
    WatchOptions {
      debounce_ms: Some(10),
      filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
        if rel.ends_with("pause.txt")
          && let Some(tx) = paused_tx.lock().unwrap().take()
        {
          let _ = tx.send(());
          if let Some(rx) = resume_rx.lock().unwrap().take() {
            let _ = rx.recv();
          }
        }
        true
      }))),
      recursive: false,

      ..Default::default()
    },
  )
  .await;

  pause_dir.write_file("pause.txt", "1");
  tokio::time::timeout(Duration::from_secs(3), paused_rx).await.expect("pauser did not trigger").unwrap();

  // Case 1: Register and immediately dispose a pending watcher while HubWorker is paused.
  let pending = fs.watch_async_with(dir_url(&pending_dir, ""), WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await.unwrap();
  pending.dispose();

  // Case 2: Mount a live Watcher onto remount_old, release that mount while still pending, and keep the Watcher alive.
  let live_w = Arc::new(Watcher::new(dir_url(&remount_old, ""), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }));
  let stale_events = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let stale_cb = Arc::clone(&stale_events);
  let _unsub = live_w.on_event(move |ev| stale_cb.lock().unwrap().push(ev.url.to_string()));
  let release_old = {
    let (l, w) = (Arc::clone(&local), Arc::clone(&live_w));
    crate::common::watch_off_runtime(move || l.watch(w)).unwrap()
  };
  release_old();

  // Resume HubWorker so it drains pending_registers and pending_removals.
  let _ = resume_tx.send(());

  // Wait for a fresh watcher on remount_new to become ready, ensuring the hub processed the queued controls.
  let mut sentinel = WatchHarness::start_exclusive(&fs, &dir_url(&remount_new, ""), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false, ..Default::default() }).await;
  pending_dir.write_file("ghost.txt", "no-watch");
  remount_old.write_file("stale.txt", "no-event");
  remount_new.write_file("sync.txt", "ok");
  sentinel.expect(WatchEventKind::Create, "/sync.txt").await;

  assert!(stale_events.lock().unwrap().is_empty(), "released pending mount emitted stale events: {:?}", *stale_events.lock().unwrap());
  live_w.dispose();
  sentinel.dispose();
  pauser.dispose();

  #[cfg(target_os = "linux")]
  {
    wait_for_watcher_threads(0).await;
    assert_eq!(count_inotify_watches(), baseline_watches, "disposed pending watchers leaked zombie OS inotify watches");
  }
}

#[tokio::test]
async fn watch_hub_large_tree_downgrade_and_unwatch_preserves_responsiveness_and_releases_watches() {
  let _test_guard = watch_hub_lock().write().await;
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-hub-large-prune");
  dir.create_dir("unrelated");
  dir.create_dir("tree");
  for i in 0..1_000usize {
    dir.create_dir(format!("tree/d{i:04}"));
  }
  dir.create_dir("tree/d0000/nested");

  let unrelated_url = dir_url(&dir, "unrelated/");
  let tree_url = dir_url(&dir, "tree/");
  let keep_rec_url = dir_url(&dir, "tree/d0000/");
  let keep_nonrec_url = dir_url(&dir, "tree/d0001/");

  let mut unrelated_w = WatchHarness::start_exclusive(&fs, &unrelated_url, WatchOptions { debounce_ms: Some(5), filter: None, recursive: false, ..Default::default() }).await;
  let mut non_rec = WatchHarness::start_exclusive(&fs, &tree_url, WatchOptions { debounce_ms: Some(5), filter: None, recursive: false, ..Default::default() }).await;
  let mut keep_rec = WatchHarness::start_exclusive(&fs, &keep_rec_url, WatchOptions { debounce_ms: Some(5), filter: None, recursive: true, ..Default::default() }).await;
  let mut keep_nonrec = WatchHarness::start_exclusive(&fs, &keep_nonrec_url, WatchOptions { debounce_ms: Some(5), filter: None, recursive: false, ..Default::default() }).await;

  #[cfg(target_os = "linux")]
  let baseline_wd = count_inotify_watches();

  // 1. Recursive -> NonRecursive downgrade over 1,000 subdirectories.
  let rec = WatchHarness::start_exclusive(&fs, &tree_url, WatchOptions { debounce_ms: Some(5), filter: None, recursive: true, ..Default::default() }).await;
  #[cfg(target_os = "linux")]
  assert!(count_inotify_watches() >= baseline_wd + 990, "expected >=990 added inotify watches on 1,000-dir tree");

  rec.dispose();
  // Concurrent unrelated registration and event delivery must stay responsive without stalling.
  let probe = WatchHarness::start_exclusive(&fs, &unrelated_url, WatchOptions { debounce_ms: Some(5), filter: None, recursive: false, ..Default::default() }).await;
  dir.write_file("unrelated/ping1.txt", "ok");
  unrelated_w.expect(WatchEventKind::Create, "/unrelated/ping1.txt").await;
  probe.dispose();

  // Kept root and descendant watchers must continue receiving events.
  dir.write_file("tree/top_after.txt", "top");
  dir.write_file("tree/d0000/nested/rec_after.txt", "rec");
  dir.write_file("tree/d0001/nonrec_after.txt", "nonrec");
  non_rec.expect(WatchEventKind::Create, "/tree/top_after.txt").await;
  keep_rec.expect(WatchEventKind::Create, "/tree/d0000/nested/rec_after.txt").await;
  keep_nonrec.expect(WatchEventKind::Create, "/tree/d0001/nonrec_after.txt").await;

  #[cfg(target_os = "linux")]
  crate::common::wait_until("downgrade inotify drain", || async { count_inotify_watches() <= baseline_wd + 4 }).await;

  // 2. Recursive ancestor unwatch with kept descendants over 1,000 subdirectories.
  non_rec.dispose();
  let rec2 = WatchHarness::start_exclusive(&fs, &tree_url, WatchOptions { debounce_ms: Some(5), filter: None, recursive: true, ..Default::default() }).await;
  #[cfg(target_os = "linux")]
  assert!(count_inotify_watches() >= baseline_wd + 990, "expected >=990 added inotify watches on second recursive attach");

  rec2.dispose();
  let probe2 = WatchHarness::start_exclusive(&fs, &unrelated_url, WatchOptions { debounce_ms: Some(5), filter: None, recursive: false, ..Default::default() }).await;
  dir.write_file("unrelated/ping2.txt", "ok");
  unrelated_w.expect(WatchEventKind::Create, "/unrelated/ping2.txt").await;
  probe2.dispose();

  dir.write_file("tree/d0000/nested/rec_after2.txt", "rec2");
  dir.write_file("tree/d0001/nonrec_after2.txt", "nonrec2");
  keep_rec.expect(WatchEventKind::Create, "/tree/d0000/nested/rec_after2.txt").await;
  keep_nonrec.expect(WatchEventKind::Create, "/tree/d0001/nonrec_after2.txt").await;

  #[cfg(target_os = "linux")]
  crate::common::wait_until("unwatch inotify drain", || async { count_inotify_watches() <= baseline_wd + 4 }).await;

  keep_rec.dispose();
  keep_nonrec.dispose();
  unrelated_w.dispose();
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;
}

#[tokio::test]
async fn unconfined_policy_watcher_caches_dirs_and_preserves_symlink_and_rename_invalidation() {
  use cordis_fs::{FsIntercept, FsPermissionSet};

  let _test_guard = watch_hub_lock().write().await;
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;

  let dir = TempDir::new_canonical("fs-hub-unconf-pol");
  let outside = TempDir::new_canonical("fs-hub-unconf-pol-outside");
  outside.write_file("secret.txt", "outside-secret");
  dir.create_dir("sub");
  dir.create_dir("swap_dir");

  let base_fs = Fs::new();
  let _mount = base_fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  // Scheme-level file: policy has w.policy() == Some(...) and conf == None (unconfined policy-checked watcher).
  let pol_fs = base_fs.with_intercept(FsIntercept::deny_all().with_scheme("file", FsPermissionSet::ALL)).unwrap();

  let root_url = dir_url(&dir, "");
  let mut wh = WatchHarness::start_exclusive(&pol_fs, &root_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;

  // Burst regular files in the same directory to exercise CanonDirCache hits.
  for i in 0..32usize {
    dir.write_file(format!("sub/f{i:02}.txt"), format!("v{i}"));
  }
  for i in 0..32usize {
    wh.expect(WatchEventKind::Create, &format!("/sub/f{i:02}.txt")).await;
  }

  // Directory rename invalidates cached canonical entries; recreated directory continues delivering events.
  std::fs::rename(dir.join("sub"), dir.join("sub_old")).unwrap();
  wh.expect_dir_rename("/sub/", "/sub_old/").await;
  dir.create_dir("sub");
  wh.expect(WatchEventKind::CreateDir, "/sub/").await;
  dir.write_file("sub/after_recreate.txt", "ok");
  wh.expect(WatchEventKind::Create, "/sub/after_recreate.txt").await;

  // Symlink events (live and broken) and directory-to-symlink swaps remain safe and consistent.
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(outside.join("secret.txt"), dir.join("sub/link_out.txt")).unwrap();
    wh.expect(WatchEventKind::Create, "/sub/link_out.txt").await;
    std::os::unix::fs::symlink(outside.join("missing.txt"), dir.join("sub/broken_link.txt")).unwrap();
    wh.expect(WatchEventKind::Create, "/sub/broken_link.txt").await;

    std::fs::rename(dir.join("swap_dir"), dir.join("swap_dir_old")).unwrap();
    std::os::unix::fs::symlink(outside.path(), dir.join("swap_dir")).unwrap();
    dir.write_file("sub/post_swap.txt", "still-ok");
    wh.expect(WatchEventKind::Create, "/sub/post_swap.txt").await;

    // Confined policy watcher must still reject symlink targets escaping the allowed root.
    let conf_fs = base_fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::WATCH)).unwrap();
    let mut conf_wh = WatchHarness::start_exclusive(&conf_fs, &root_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).await;
    std::os::unix::fs::symlink(outside.join("secret.txt"), dir.join("sub/escape.txt")).unwrap();
    dir.write_file("sub/inside_sentinel.txt", "ok");
    let mut saw_escape = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
      let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
      let ev = tokio::time::timeout(rem, conf_wh.rx.recv()).await.expect("confined watcher timed out").expect("confined watcher closed");
      if ev.url.as_str().ends_with("/sub/escape.txt") {
        saw_escape = true;
      }
      if ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/sub/inside_sentinel.txt") {
        break;
      }
    }
    assert!(!saw_escape, "confined policy watcher must not emit events for symlinks escaping root");
    conf_wh.dispose();
  }

  wh.dispose();
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_pending_watch_slices_cover_burst_nested_dirs_and_create_delete_races() {
  let _test_guard = watch_hub_lock().write().await;
  wait_for_watcher_threads(0).await;

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-hub-pending-watch-burst");
  dir.create_dir("root");
  let root_url = dir_url(&dir, "root/");
  let mut wh = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(5), filter: None, recursive: true, ..Default::default() }).await;
  let baseline_wd = count_inotify_watches();

  // 1. Create a nested burst of 101 directories (burst + 4 a + 16 b + 80 c > WATCH_SLICE_DIRS) so multiple watch slices execute.
  for a in 0..4usize {
    for b in 0..4usize {
      for c in 0..5usize {
        dir.create_dir(format!("root/burst/a{a}/b{b}/c{c}"));
      }
    }
  }
  crate::common::wait_until("burst nested inotify watches", || async { count_inotify_watches() >= baseline_wd + 101 }).await;

  dir.write_file("root/burst/a0/b0/c0/first.txt", "1");
  dir.write_file("root/burst/a3/b3/c4/last.txt", "2");
  wh.expect(WatchEventKind::Create, "/root/burst/a0/b0/c0/first.txt").await;
  wh.expect(WatchEventKind::Create, "/root/burst/a3/b3/c4/last.txt").await;

  // 2. Rapid create-then-delete race while pending_watch is draining.
  for i in 0..64usize {
    dir.create_dir(format!("root/ephemeral/d{i:02}/leaf"));
  }
  std::fs::remove_dir_all(dir.join("root/ephemeral")).unwrap();
  dir.create_dir("root/survivor");
  wh.expect(WatchEventKind::CreateDir, "/root/survivor/").await;
  crate::common::wait_until("survivor dir watched", || async { count_inotify_watches() == baseline_wd + 102 }).await;
  dir.create_dir("root/survivor/deep");
  wh.expect(WatchEventKind::CreateDir, "/root/survivor/deep/").await;
  crate::common::wait_until("survivor/deep dir watched", || async { count_inotify_watches() == baseline_wd + 103 }).await;
  dir.write_file("root/survivor/deep/ok.txt", "alive");
  wh.expect(WatchEventKind::Create, "/root/survivor/deep/ok.txt").await;

  wh.dispose();
  wait_for_watcher_threads(0).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_pending_watch_slices_rewatch_renamed_subtrees_and_shutdown_cleanly() {
  let _test_guard = watch_hub_lock().write().await;
  wait_for_watcher_threads(0).await;
  let initial_wd = count_inotify_watches();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-hub-pending-watch-rename");
  dir.create_dir("root");
  dir.create_dir("staging/moved_in");
  for a in 0..4usize {
    for b in 0..8usize {
      dir.create_dir(format!("staging/moved_in/a{a}/b{b}"));
    }
  }
  let root_url = dir_url(&dir, "root/");
  let mut wh = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(5), filter: None, recursive: true, ..Default::default() }).await;
  let base_wd = count_inotify_watches();

  // 1. Move a 37-dir subtree into watched root (MOVED_TO) and verify deep watch coverage across slices.
  std::fs::rename(dir.join("staging/moved_in"), dir.join("root/moved_in")).unwrap();
  crate::common::wait_until("moved_in subtree watched", || async { count_inotify_watches() >= base_wd + 37 }).await;
  dir.write_file("root/moved_in/a3/b7/inside.txt", "in");
  wh.expect(WatchEventKind::Create, "/root/moved_in/a3/b7/inside.txt").await;

  // 2. Rename the subtree internally (MOVED_FROM + MOVED_TO) and verify re-watching at destination.
  std::fs::rename(dir.join("root/moved_in"), dir.join("root/renamed_dst")).unwrap();
  wh.expect_dir_rename("/root/moved_in/", "/root/renamed_dst/").await;
  crate::common::wait_until("renamed_dst subtree watched", || async { count_inotify_watches() >= base_wd + 37 }).await;
  dir.write_file("root/renamed_dst/a0/b0/after_rename.txt", "ok");
  wh.expect(WatchEventKind::Create, "/root/renamed_dst/a0/b0/after_rename.txt").await;

  // 3. Inject a large 120-dir subtree and immediately dispose the watcher while pending_watch is draining.
  dir.create_dir("staging/shutdown_tree");
  for i in 0..120usize {
    dir.create_dir(format!("staging/shutdown_tree/s{i:03}"));
  }
  std::fs::rename(dir.join("staging/shutdown_tree"), dir.join("root/shutdown_tree")).unwrap();
  wh.dispose();

  wait_for_watcher_threads(0).await;
  assert_eq!(count_inotify_watches(), initial_wd, "hub shutdown with pending watch slices leaked inotify watches");
}

#[tokio::test]
async fn paired_rename_events_cover_files_dirs_cross_root_temp_saves_and_policy_confinement() {
  use cordis_fs::{FsIntercept, FsPermissionSet, FsPolicy, WatchEvent};

  let _test_guard = watch_hub_lock().write().await;
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;

  let dir = TempDir::new_canonical("fs-paired-rename");
  let outside = TempDir::new_canonical("fs-paired-rename-outside");
  dir.write_file("a.txt", "hello");
  dir.create_dir("sub_a");
  dir.write_file("sub_a/child.txt", "nested");
  dir.write_file("moving_out.txt", "bye");
  dir.create_dir("dir_out");
  outside.write_file("moving_in.txt", "hi");
  outside.create_dir("dir_in");

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let root_url = dir_url(&dir, "");
  let mut wh = WatchHarness::start_exclusive(&fs, &root_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await;
  let changes = Arc::new(std::sync::Mutex::new(Vec::<url::Url>::new()));
  let changes_cb = Arc::clone(&changes);
  let _unsub_change = wh.watcher.on_change(move |u| changes_cb.lock().unwrap().push(u));

  // 1. Atomic file rename within watched root emits paired Rename with from_url and fires ChangeListener.
  std::fs::rename(dir.join("a.txt"), dir.join("b.txt")).unwrap();
  let ev = crate::common::next_matching_event(
    &mut wh.rx,
    Duration::from_secs(5),
    |e| {
      #[cfg(target_os = "linux")]
      assert!(!(e.kind == WatchEventKind::Remove && e.url.as_str().ends_with("/a.txt")), "paired rename must not emit stray Remove for src: {e:?}");
    },
    |e| e.kind == WatchEventKind::Rename && e.url.as_str().ends_with("/b.txt"),
  )
  .await
  .expect("expected paired WatchEventKind::Rename for a.txt -> b.txt");
  assert!(ev.is_file() && !ev.is_dir());
  assert!(ev.from_url.as_ref().is_some_and(|u| u.as_str().ends_with("/a.txt")), "expected from_url ending with /a.txt, got {ev:?}");
  assert!(changes.lock().unwrap().iter().any(|u| u.as_str().ends_with("/b.txt")), "expected ChangeListener to fire for file rename");

  // 2. Directory rename within watched root emits paired RenameDir with from_url and does NOT fire ChangeListener.
  changes.lock().unwrap().clear();
  std::fs::rename(dir.join("sub_a"), dir.join("sub_b")).unwrap();
  let dir_ev = crate::common::next_matching_event(
    &mut wh.rx,
    Duration::from_secs(5),
    |e| {
      #[cfg(target_os = "linux")]
      assert!(!(e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with("/sub_a/")), "paired dir rename must not emit stray RemoveDir for src: {e:?}");
    },
    |e| e.kind == WatchEventKind::RenameDir && e.url.as_str().ends_with("/sub_b/"),
  )
  .await
  .expect("expected paired WatchEventKind::RenameDir for sub_a -> sub_b");
  assert!(dir_ev.is_dir() && !dir_ev.is_file());
  assert!(dir_ev.from_url.as_ref().is_some_and(|u| u.as_str().ends_with("/sub_a/")), "expected from_url ending with /sub_a/, got {dir_ev:?}");
  assert!(changes.lock().unwrap().is_empty(), "RenameDir must not fire ChangeListener: {:?}", *changes.lock().unwrap());

  // 3. Cross-root moves fall back to Remove/RemoveDir (out) and Modify/CreateDir with from_url: None (in).
  std::fs::rename(dir.join("moving_out.txt"), outside.join("moved_out.txt")).unwrap();
  let out_ev = wh.expect(WatchEventKind::Remove, "/moving_out.txt").await;
  assert_eq!(out_ev.from_url, None);

  std::fs::rename(dir.join("dir_out"), outside.join("dir_out_moved")).unwrap();
  let dir_out_ev = wh.expect(WatchEventKind::RemoveDir, "/dir_out/").await;
  assert_eq!(dir_out_ev.from_url, None);

  std::fs::rename(outside.join("moving_in.txt"), dir.join("moving_in.txt")).unwrap();
  let in_ev = wh.expect(WatchEventKind::Modify, "/moving_in.txt").await;
  assert_eq!(in_ev.from_url, None);

  std::fs::rename(outside.join("dir_in"), dir.join("dir_in")).unwrap();
  let dir_in_ev = wh.expect(WatchEventKind::CreateDir, "/dir_in/").await;
  assert_eq!(dir_in_ev.from_url, None);

  // 4. Temporary-file atomic save (.cordis-<hex>.tmp -> saved.txt) falls back to Modify with from_url: None.
  dir.write_file(".cordis-0123456789ab.tmp", "draft");
  std::fs::rename(dir.join(".cordis-0123456789ab.tmp"), dir.join("saved.txt")).unwrap();
  let save_ev = wh.expect(WatchEventKind::Modify, "/saved.txt").await;
  assert_eq!(save_ev.from_url, None, "temp-file atomic save must not leak temp source in from_url");

  wh.dispose();

  // 5. Policy confinement on from_url in Watcher::emit_event and local watcher fallback.
  let pol_dir = TempDir::new_canonical("fs-paired-rename-policy");
  pol_dir.create_dir("allowed");
  pol_dir.create_dir("secret");
  pol_dir.write_file("secret/private.txt", "secret");
  let allowed_url = dir_url(&pol_dir, "allowed/");
  let secret_url = dir_url(&pol_dir, "secret/private.txt");
  let target_url = dir_url(&pol_dir, "allowed/public.txt");

  let policy = Arc::new(FsPolicy::compile(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::WATCH)).unwrap());
  let w = Arc::new(Watcher::new(allowed_url.clone(), WatchOptions::default()).with_policy(Some(policy)));
  let seen = Arc::new(std::sync::Mutex::new(Vec::<WatchEvent>::new()));
  let seen_cb = Arc::clone(&seen);
  let _unsub = w.on_event(move |ev| seen_cb.lock().unwrap().push(ev));

  // Direct emit_event with unauthorized from_url must be dropped by Watcher::emit_event.
  w.emit_event(WatchEvent { url: target_url.clone(), kind: WatchEventKind::Rename, from_url: Some(secret_url) });
  assert!(seen.lock().unwrap().is_empty(), "Watcher::emit_event must drop Rename with unauthorized from_url");

  // Direct emit_event with authorized from_url must be delivered.
  let allowed_from = dir_url(&pol_dir, "allowed/old.txt");
  w.emit_event(WatchEvent { url: target_url.clone(), kind: WatchEventKind::Rename, from_url: Some(allowed_from.clone()) });
  {
    let rec = seen.lock().unwrap();
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].kind, WatchEventKind::Rename);
    assert_eq!(rec[0].from_url.as_ref(), Some(&allowed_from));
    assert_eq!(rec[0].url, target_url);
  }
  w.dispose();

  // Confined local watcher: moving from outside allowed dir into allowed dir emits Modify with from_url: None.
  let conf_fs = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::WATCH)).unwrap();
  let mut conf_wh = WatchHarness::start_exclusive(&conf_fs, &allowed_url, WatchOptions { debounce_ms: Some(10), filter: None, recursive: true, ..Default::default() }).await;
  std::fs::rename(pol_dir.join("secret/private.txt"), pol_dir.join("allowed/imported.txt")).unwrap();
  let imp_ev = conf_wh.expect(WatchEventKind::Modify, "/allowed/imported.txt").await;
  assert_eq!(imp_ev.from_url, None, "confined watcher must not leak out-of-policy from_url");
  conf_wh.dispose();

  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_paired_rename_events_match_local_fs_scope_filter_and_policy_rules() {
  use cordis_fs::{FsIntercept, FsPermissionSet, MemoryFs, WatchEvent};

  fn drain_events(rx: &mut mpsc::UnboundedReceiver<WatchEvent>) -> Vec<WatchEvent> {
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
      out.push(ev);
    }
    out
  }

  let fs = Fs::new();
  let _mount = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///ws/sub_a/deep").await.unwrap();
  fs.mkdir_all("memory:///ws/dir_out").await.unwrap();
  fs.mkdir_all("memory:///outside/dir_in").await.unwrap();
  fs.write_file("memory:///ws/a.txt", "hello").await.unwrap();
  fs.write_file("memory:///ws/sub_a/child.txt", "nested").await.unwrap();
  fs.write_file("memory:///ws/sub_a/deep/leaf.txt", "leaf").await.unwrap();
  fs.write_file("memory:///ws/moving_out.txt", "bye").await.unwrap();
  fs.write_file("memory:///ws/existing_target.txt", "old").await.unwrap();
  fs.write_file("memory:///outside/moving_in.txt", "hi").await.unwrap();
  fs.write_file("memory:///outside/overwrite_in.txt", "new").await.unwrap();

  let w_rec = fs.watch_with("memory:///ws/", WatchOptions { debounce_ms: None, filter: None, recursive: true, ..Default::default() }).unwrap();
  let (mut rx_rec, _u_rec) = crate::common::watch_rx(&w_rec);
  let changes = Arc::new(std::sync::Mutex::new(Vec::<url::Url>::new()));
  let changes_cb = Arc::clone(&changes);
  let _u_chg = w_rec.on_change(move |u| changes_cb.lock().unwrap().push(u));

  // 1. In-scope file rename emits a single paired Rename with from_url and fires ChangeListener.
  fs.rename("memory:///ws/a.txt", "memory:///ws/b.txt").await.unwrap();
  let evs = drain_events(&mut rx_rec);
  assert_eq!(evs.len(), 1, "expected exactly 1 paired rename event without duplicates: {evs:?}");
  assert_eq!(evs[0].kind, WatchEventKind::Rename);
  assert_eq!(evs[0].url.as_str(), "memory:///ws/b.txt");
  assert_eq!(evs[0].from_url.as_ref().map(url::Url::as_str), Some("memory:///ws/a.txt"));
  assert_eq!(changes.lock().unwrap().iter().map(url::Url::as_str).collect::<Vec<_>>(), vec!["memory:///ws/b.txt"]);

  // 2. In-scope directory rename emits paired RenameDir/Rename events with from_url; RenameDir does not fire ChangeListener.
  changes.lock().unwrap().clear();
  fs.rename("memory:///ws/sub_a", "memory:///ws/sub_b").await.unwrap();
  let evs = drain_events(&mut rx_rec);
  assert_eq!(evs.len(), 4, "expected 4 paired events for moved subtree: {evs:?}");
  assert_eq!(evs[0].kind, WatchEventKind::RenameDir);
  assert_eq!(evs[0].url.as_str(), "memory:///ws/sub_b/");
  assert_eq!(evs[0].from_url.as_ref().map(url::Url::as_str), Some("memory:///ws/sub_a/"));
  assert!(
    evs.iter().any(|e| { e.kind == WatchEventKind::Rename && e.url.as_str() == "memory:///ws/sub_b/child.txt" && e.from_url.as_ref().map(url::Url::as_str) == Some("memory:///ws/sub_a/child.txt") })
  );
  assert!(evs.iter().any(|e| { e.kind == WatchEventKind::RenameDir && e.url.as_str() == "memory:///ws/sub_b/deep/" && e.from_url.as_ref().map(url::Url::as_str) == Some("memory:///ws/sub_a/deep/") }));
  assert!(
    evs
      .iter()
      .any(|e| { e.kind == WatchEventKind::Rename && e.url.as_str() == "memory:///ws/sub_b/deep/leaf.txt" && e.from_url.as_ref().map(url::Url::as_str) == Some("memory:///ws/sub_a/deep/leaf.txt") })
  );
  let chg_urls: Vec<String> = changes.lock().unwrap().iter().map(|u| u.as_str().to_owned()).collect();
  assert!(!chg_urls.iter().any(|u| u.ends_with('/')), "RenameDir must not fire ChangeListener: {chg_urls:?}");
  assert_eq!(chg_urls.len(), 2, "only the 2 moved files should fire ChangeListener: {chg_urls:?}");

  // 3. Cross-watch-root moves fall back to Remove/RemoveDir (out) and Create/CreateDir/Modify (in) with from_url: None.
  fs.rename("memory:///ws/moving_out.txt", "memory:///outside/moved_out.txt").await.unwrap();
  let evs = drain_events(&mut rx_rec);
  assert_eq!(evs.len(), 1);
  assert_eq!((evs[0].kind, evs[0].url.as_str(), evs[0].from_url.as_ref()), (WatchEventKind::Remove, "memory:///ws/moving_out.txt", None));

  fs.rename("memory:///ws/dir_out", "memory:///outside/dir_out_moved").await.unwrap();
  let evs = drain_events(&mut rx_rec);
  assert_eq!(evs.len(), 1);
  assert_eq!((evs[0].kind, evs[0].url.as_str(), evs[0].from_url.as_ref()), (WatchEventKind::RemoveDir, "memory:///ws/dir_out/", None));

  fs.rename("memory:///outside/moving_in.txt", "memory:///ws/moving_in.txt").await.unwrap();
  let evs = drain_events(&mut rx_rec);
  assert_eq!(evs.len(), 1);
  assert_eq!((evs[0].kind, evs[0].url.as_str(), evs[0].from_url.as_ref()), (WatchEventKind::Create, "memory:///ws/moving_in.txt", None));

  fs.rename("memory:///outside/overwrite_in.txt", "memory:///ws/existing_target.txt").await.unwrap();
  let evs = drain_events(&mut rx_rec);
  assert_eq!(evs.len(), 1);
  assert_eq!((evs[0].kind, evs[0].url.as_str(), evs[0].from_url.as_ref()), (WatchEventKind::Modify, "memory:///ws/existing_target.txt", None));

  fs.rename("memory:///outside/dir_in", "memory:///ws/dir_in").await.unwrap();
  let evs = drain_events(&mut rx_rec);
  assert_eq!(evs.len(), 1);
  assert_eq!((evs[0].kind, evs[0].url.as_str(), evs[0].from_url.as_ref()), (WatchEventKind::CreateDir, "memory:///ws/dir_in/", None));

  // 4. Temporary-file atomic save (.cordis-<hex>.tmp -> saved.txt) falls back to Create/Modify with from_url: None.
  fs.write_file("memory:///ws/.cordis-0123456789ab.tmp", "draft").await.unwrap();
  drain_events(&mut rx_rec);
  fs.rename("memory:///ws/.cordis-0123456789ab.tmp", "memory:///ws/saved.txt").await.unwrap();
  let evs = drain_events(&mut rx_rec);
  assert_eq!(evs.len(), 1);
  assert_eq!((evs[0].kind, evs[0].url.as_str(), evs[0].from_url.as_ref()), (WatchEventKind::Create, "memory:///ws/saved.txt", None));

  fs.write_file("memory:///ws/.cordis-abcdef012345.tmp", "v2").await.unwrap();
  drain_events(&mut rx_rec);
  fs.rename("memory:///ws/.cordis-abcdef012345.tmp", "memory:///ws/saved.txt").await.unwrap();
  let evs = drain_events(&mut rx_rec);
  assert_eq!(evs.len(), 1);
  assert_eq!((evs[0].kind, evs[0].url.as_str(), evs[0].from_url.as_ref()), (WatchEventKind::Modify, "memory:///ws/saved.txt", None));

  w_rec.dispose();

  // 5. Filter boundary transitions: matched->matched (Rename), matched->excluded (Remove), excluded->matched (Create/Modify), excluded->excluded (none).
  fs.mkdir_all("memory:///flt").await.unwrap();
  fs.write_file("memory:///flt/a.rs", "fn a() {}").await.unwrap();
  fs.write_file("memory:///flt/raw.txt", "raw").await.unwrap();
  fs.write_file("memory:///flt/keep.rs", "old").await.unwrap();
  fs.write_file("memory:///flt/raw2.txt", "new").await.unwrap();
  fs.write_file("memory:///flt/skip.md", "md").await.unwrap();
  let w_flt = fs.watch_with("memory:///flt/", WatchOptions { debounce_ms: None, filter: Some(WatchFilter::Patterns(vec!["**/*.rs".into()])), recursive: true, ..Default::default() }).unwrap();
  let (mut rx_flt, _u_flt) = crate::common::watch_rx(&w_flt);

  fs.rename("memory:///flt/a.rs", "memory:///flt/b.rs").await.unwrap();
  let evs = drain_events(&mut rx_flt);
  assert_eq!(evs.len(), 1);
  assert_eq!(evs[0].kind, WatchEventKind::Rename);
  assert_eq!(evs[0].url.as_str(), "memory:///flt/b.rs");
  assert_eq!(evs[0].from_url.as_ref().map(url::Url::as_str), Some("memory:///flt/a.rs"));

  fs.rename("memory:///flt/b.rs", "memory:///flt/b.txt").await.unwrap();
  let evs = drain_events(&mut rx_flt);
  assert_eq!(evs.len(), 1);
  assert_eq!((evs[0].kind, evs[0].url.as_str(), evs[0].from_url.as_ref()), (WatchEventKind::Remove, "memory:///flt/b.rs", None));

  fs.rename("memory:///flt/raw.txt", "memory:///flt/promoted.rs").await.unwrap();
  let evs = drain_events(&mut rx_flt);
  assert_eq!(evs.len(), 1);
  assert_eq!((evs[0].kind, evs[0].url.as_str(), evs[0].from_url.as_ref()), (WatchEventKind::Create, "memory:///flt/promoted.rs", None));

  fs.rename("memory:///flt/raw2.txt", "memory:///flt/keep.rs").await.unwrap();
  let evs = drain_events(&mut rx_flt);
  assert_eq!(evs.len(), 1);
  assert_eq!((evs[0].kind, evs[0].url.as_str(), evs[0].from_url.as_ref()), (WatchEventKind::Modify, "memory:///flt/keep.rs", None));

  fs.rename("memory:///flt/skip.md", "memory:///flt/skip2.md").await.unwrap();
  assert!(drain_events(&mut rx_flt).is_empty(), "excluded->excluded rename must emit nothing");
  w_flt.dispose();

  // 6. Non-recursive vs recursive watchers on the same directory prefix.
  fs.mkdir_all("memory:///nr/nested").await.unwrap();
  fs.write_file("memory:///nr/top.txt", "top").await.unwrap();
  fs.write_file("memory:///nr/nested/deep.txt", "deep").await.unwrap();
  let w_nonrec = fs.watch_with("memory:///nr/", WatchOptions { debounce_ms: None, filter: None, recursive: false, ..Default::default() }).unwrap();
  let w_both_rec = fs.watch_with("memory:///nr/", WatchOptions { debounce_ms: None, filter: None, recursive: true, ..Default::default() }).unwrap();
  let (mut rx_nr, _u_nr) = crate::common::watch_rx(&w_nonrec);
  let (mut rx_br, _u_br) = crate::common::watch_rx(&w_both_rec);

  // Nested-to-nested rename: ignored by non-recursive, paired Rename for recursive.
  fs.rename("memory:///nr/nested/deep.txt", "memory:///nr/nested/deeper.txt").await.unwrap();
  assert!(drain_events(&mut rx_nr).is_empty(), "non-recursive watcher must ignore nested renames");
  let evs = drain_events(&mut rx_br);
  assert_eq!(evs.len(), 1);
  assert_eq!(evs[0].kind, WatchEventKind::Rename);
  assert_eq!(evs[0].url.as_str(), "memory:///nr/nested/deeper.txt");
  assert_eq!(evs[0].from_url.as_ref().map(url::Url::as_str), Some("memory:///nr/nested/deep.txt"));

  // Direct-to-nested rename: Remove for non-recursive, paired Rename for recursive.
  fs.rename("memory:///nr/top.txt", "memory:///nr/nested/demoted.txt").await.unwrap();
  let evs_nr = drain_events(&mut rx_nr);
  assert_eq!(evs_nr.len(), 1);
  assert_eq!((evs_nr[0].kind, evs_nr[0].url.as_str(), evs_nr[0].from_url.as_ref()), (WatchEventKind::Remove, "memory:///nr/top.txt", None));
  let evs_br = drain_events(&mut rx_br);
  assert_eq!(evs_br.len(), 1);
  assert_eq!(evs_br[0].kind, WatchEventKind::Rename);
  assert_eq!(evs_br[0].url.as_str(), "memory:///nr/nested/demoted.txt");
  assert_eq!(evs_br[0].from_url.as_ref().map(url::Url::as_str), Some("memory:///nr/top.txt"));

  // Nested-to-direct rename: Create for non-recursive, paired Rename for recursive (no duplicates on either).
  fs.rename("memory:///nr/nested/demoted.txt", "memory:///nr/promoted.txt").await.unwrap();
  let evs_nr = drain_events(&mut rx_nr);
  assert_eq!(evs_nr.len(), 1);
  assert_eq!((evs_nr[0].kind, evs_nr[0].url.as_str(), evs_nr[0].from_url.as_ref()), (WatchEventKind::Create, "memory:///nr/promoted.txt", None));
  let evs_br = drain_events(&mut rx_br);
  assert_eq!(evs_br.len(), 1);
  assert_eq!(evs_br[0].kind, WatchEventKind::Rename);
  assert_eq!(evs_br[0].url.as_str(), "memory:///nr/promoted.txt");
  assert_eq!(evs_br[0].from_url.as_ref().map(url::Url::as_str), Some("memory:///nr/nested/demoted.txt"));

  // Direct sibling rename: paired Rename for both non-recursive and recursive.
  fs.rename("memory:///nr/promoted.txt", "memory:///nr/sibling.txt").await.unwrap();
  for rx in [&mut rx_nr, &mut rx_br] {
    let evs = drain_events(rx);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].kind, WatchEventKind::Rename);
    assert_eq!(evs[0].url.as_str(), "memory:///nr/sibling.txt");
    assert_eq!(evs[0].from_url.as_ref().map(url::Url::as_str), Some("memory:///nr/promoted.txt"));
  }
  w_nonrec.dispose();
  w_both_rec.dispose();

  // 7. Policy confinement: watcher covering both prefixes with policy allowing only /pol/allowed/
  //    falls back to Create with from_url: None instead of dropping or leaking from_url.
  {
    use cordis_fs::{FsPolicy, FsProvider};
    let mem = Arc::new(MemoryFs::new());
    let fs_pol = Fs::new();
    let _m_pol = fs_pol.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap();
    fs_pol.mkdir_all("memory:///pol/secret").await.unwrap();
    fs_pol.mkdir_all("memory:///pol/allowed").await.unwrap();
    fs_pol.write_file("memory:///pol/secret/private.txt", "secret").await.unwrap();
    let policy = Arc::new(FsPolicy::compile(FsIntercept::allow("memory:///pol/allowed/", FsPermissionSet::WATCH)).unwrap());
    let w_pol = Arc::new(Watcher::new(url::Url::parse("memory:///pol/").unwrap(), WatchOptions { debounce_ms: None, filter: None, recursive: true, ..Default::default() }).with_policy(Some(policy)));
    let (mut rx_pol, _u_pol) = crate::common::watch_rx(&w_pol);
    let disp_pol = mem.watch(Arc::clone(&w_pol)).unwrap();

    fs_pol.rename("memory:///pol/secret/private.txt", "memory:///pol/allowed/public.txt").await.unwrap();
    let evs = drain_events(&mut rx_pol);
    assert_eq!(evs.len(), 1, "policy-confined move into allowed subtree must fall back to Create without leaking from_url: {evs:?}");
    assert_eq!((evs[0].kind, evs[0].url.as_str(), evs[0].from_url.as_ref()), (WatchEventKind::Create, "memory:///pol/allowed/public.txt", None));
    disp_pol();
    w_pol.dispose();
  }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_pending_queue_pruned_on_unwatch_downgrade_and_subtree_removal() {
  let _test_guard = watch_hub_lock().write().await;
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-hub-pending-prune");
  dir.create_dir("outer/keep_nested/sub");
  dir.create_dir("outer/removed_branch");
  dir.create_dir("sibling");

  let outer_url = dir_url(&dir, "outer/");
  let nested_url = dir_url(&dir, "outer/keep_nested/");
  let sibling_url = dir_url(&dir, "sibling/");

  let mut w_nested = WatchHarness::start_exclusive(&fs, &nested_url, WatchOptions { debounce_ms: Some(5), recursive: true, ..Default::default() }).await;
  let mut w_sibling = WatchHarness::start_exclusive(&fs, &sibling_url, WatchOptions { debounce_ms: Some(5), recursive: true, ..Default::default() }).await;
  let baseline_wd = count_inotify_watches();

  // 1. Unwatch + subtree removal while worker is paused prunes pending subdirs while preserving nested recursive watch.
  let w_outer = WatchHarness::start_exclusive(&fs, &outer_url, WatchOptions { debounce_ms: Some(5), recursive: true, ..Default::default() }).await;
  let pauser = HubWorkerPauser::start("fs-hub-pending-prune-pause-1").await;
  for i in 0..30 {
    dir.create_dir(format!("outer/prune_me/d{i}"));
  }
  for i in 0..10 {
    dir.create_dir(format!("outer/keep_nested/sub/k{i}"));
  }
  for i in 0..20 {
    dir.create_dir(format!("outer/removed_branch/r{i}"));
  }
  std::fs::remove_dir_all(dir.join("outer/removed_branch")).unwrap();
  w_outer.dispose();
  pauser.resume();
  pauser.dispose();

  // Wait for k9 directory creation to be processed and nested k0..k9 watches to be installed.
  w_nested.expect(WatchEventKind::CreateDir, "/outer/keep_nested/sub/k9/").await;
  crate::common::wait_until("nested k0..k9 watched", || async { count_inotify_watches() >= baseline_wd + 10 }).await;

  dir.write_file("outer/keep_nested/sub/k9/ok.txt", "nested");
  w_nested.expect(WatchEventKind::Create, "/outer/keep_nested/sub/k9/ok.txt").await;
  dir.write_file("sibling/alive.txt", "ok");
  w_sibling.expect(WatchEventKind::Create, "/sibling/alive.txt").await;

  let wd_after_unwatch = count_inotify_watches();
  // Only the 10 new k0..k9 dirs under keep_nested should remain watched (not the 30 prune_me or 20 removed_branch dirs).
  assert!(wd_after_unwatch <= baseline_wd + 15, "pending queue was not pruned on unwatch/subtree removal (baseline={baseline_wd}, after={wd_after_unwatch})");

  // 2. Downgrade (recursive -> non-recursive) prunes pending subdirs while preserving root non-recursive & nested recursive watches.
  let mut w_outer_nr = WatchHarness::start_exclusive(&fs, &outer_url, WatchOptions { debounce_ms: Some(5), recursive: false, ..Default::default() }).await;
  let w_outer_rec = WatchHarness::start_exclusive(&fs, &outer_url, WatchOptions { debounce_ms: Some(5), recursive: true, ..Default::default() }).await;
  let pauser2 = HubWorkerPauser::start("fs-hub-pending-prune-pause-2").await;
  for i in 0..30 {
    dir.create_dir(format!("outer/downgrade_burst/d{i}"));
  }
  w_outer_rec.dispose();
  pauser2.resume();
  pauser2.dispose();

  WatchHarness::start_exclusive(&fs, &outer_url, WatchOptions { debounce_ms: Some(5), recursive: false, ..Default::default() }).await.dispose();
  let wd_after_downgrade = count_inotify_watches();
  assert!(wd_after_downgrade <= wd_after_unwatch + 5, "pending queue was not pruned on downgrade (before={wd_after_unwatch}, after={wd_after_downgrade})");

  dir.write_file("outer/top_after_downgrade.txt", "top");
  w_outer_nr.expect(WatchEventKind::Create, "/outer/top_after_downgrade.txt").await;
  dir.write_file("outer/keep_nested/sub/k0/still_ok.txt", "nested");
  w_nested.expect(WatchEventKind::Create, "/outer/keep_nested/sub/k0/still_ok.txt").await;

  w_outer_nr.dispose();
  w_nested.dispose();
  w_sibling.dispose();
  wait_for_watcher_threads(0).await;
}

#[cfg(unix)]
#[tokio::test]
async fn unconfined_follow_symlinks_seeds_sibling_alias_and_blocks_cycles() {
  let _test_guard = watch_hub_lock().write().await;

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new_canonical("fs-hub-sibling-alias-cycles");
  dir.create_dir("root/real/leaf");
  dir.create_dir("root/cyc_a/inner");
  dir.create_dir("root/cyc_b/inner");
  std::os::unix::fs::symlink(dir.join("root/real"), dir.join("root/alias")).unwrap();
  std::os::unix::fs::symlink(dir.join("root/real"), dir.join("root/real/self_loop")).unwrap();
  std::os::unix::fs::symlink(dir.join("root/cyc_b"), dir.join("root/cyc_a/to_b")).unwrap();
  std::os::unix::fs::symlink(dir.join("root/cyc_a"), dir.join("root/cyc_b/to_a")).unwrap();

  let opts = WatchOptions { debounce_ms: Some(0), recursive: true, follow_symlinks: true, ..Default::default() };
  let mut wh = WatchHarness::start_exclusive(&fs, &dir_url(&dir, "root/"), opts).await;

  // Removing real/leaf must be classified as RemoveDir on both real/leaf and alias/leaf
  // (verifying both sibling paths were seeded in known_dirs rather than dropping the second).
  std::fs::remove_dir(dir.join("root/real/leaf")).unwrap();
  std::fs::remove_dir(dir.join("root/cyc_a/inner")).unwrap();

  let (mut saw_real_rm, mut saw_alias_rm, mut saw_cyc_rm) = (false, false, false);
  let mut misclassified = Vec::new();
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while !(saw_real_rm && saw_alias_rm && saw_cyc_rm) {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let Ok(Some(ev)) = tokio::time::timeout(rem, wh.rx.recv()).await else { break };
    let s = ev.url.as_str();
    if ev.kind == WatchEventKind::Remove && (s.ends_with("/root/real/leaf") || s.ends_with("/root/alias/leaf") || s.ends_with("/root/cyc_a/inner")) {
      misclassified.push((ev.kind, s.to_owned()));
    }
    if ev.kind == WatchEventKind::RemoveDir {
      if s.ends_with("/root/real/leaf/") {
        saw_real_rm = true;
      } else if s.ends_with("/root/alias/leaf/") {
        saw_alias_rm = true;
      } else if s.ends_with("/root/cyc_a/inner/") {
        saw_cyc_rm = true;
      }
    }
  }
  assert!(misclassified.is_empty(), "expected RemoveDir (not Remove) for seeded sibling alias dirs: {misclassified:?}");
  assert!(saw_real_rm && saw_alias_rm && saw_cyc_rm, "expected RemoveDir for real/leaf, alias/leaf, and cyc_a/inner (real={saw_real_rm}, alias={saw_alias_rm}, cyc={saw_cyc_rm})");

  wh.dispose();
  #[cfg(target_os = "linux")]
  wait_for_watcher_threads(0).await;
}
