#![cfg(all(not(target_arch = "wasm32"), feature = "local"))]

use cordis_fs::{Fs, LocalFs, WatchEvent, WatchEventKind, WatchFilter, WatchOptions, Watcher};
use std::{
  path::PathBuf,
  sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
  },
  time::Duration,
};
use tokio::sync::{mpsc, oneshot};
use url::Url;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
  fn new(prefix: &str) -> Self {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("cordis-fs-hub-{prefix}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    Self(std::fs::canonicalize(&path).unwrap_or(path))
  }
  fn join(&self, rel: &str) -> PathBuf {
    self.0.join(rel)
  }
  fn mkdir(&self, rel: &str) {
    std::fs::create_dir_all(self.join(rel)).unwrap();
  }
  fn write(&self, rel: &str, data: &str) {
    let p = self.join(rel);
    if let Some(par) = p.parent() {
      std::fs::create_dir_all(par).unwrap();
    }
    std::fs::write(p, data).unwrap();
  }
  fn url(&self, rel: &str) -> Url {
    let p = if rel.is_empty() { self.0.clone() } else { self.join(rel) };
    if rel.is_empty() || rel.ends_with('/') { Url::from_directory_path(p).unwrap() } else { Url::from_file_path(p).unwrap() }
  }
}
impl Drop for TempDir {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

struct WatchHarness {
  watcher: Arc<Watcher>,
  rx: mpsc::UnboundedReceiver<WatchEvent>,
  _unsub: Box<dyn FnOnce() + Send>,
}
impl WatchHarness {
  async fn start(fs: &Fs, root: &Url, opts: WatchOptions) -> Self {
    let watcher = fs.watch_with(root, opts).unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let unsub = watcher.on_event(move |ev| {
      let _ = tx.send(ev);
    });
    if !watcher.is_ready() {
      let (rtx, rrx) = oneshot::channel();
      let rtx = std::sync::Mutex::new(Some(rtx));
      let _runsub = watcher.on_ready(move || {
        if let Some(tx) = rtx.lock().unwrap().take() {
          let _ = tx.send(());
        }
      });
      if !watcher.is_ready() {
        tokio::time::timeout(Duration::from_secs(5), rrx).await.expect("watcher did not become ready").unwrap();
      }
    }
    Self { watcher, rx, _unsub: unsub }
  }
  async fn expect(&mut self, kind: WatchEventKind, suffix: &str) -> WatchEvent {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
      let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
      let ev = tokio::time::timeout(rem, self.rx.recv()).await.unwrap_or_else(|_| panic!("timed out waiting for {kind:?} ending with {suffix}")).expect("watcher channel closed");
      if ev.kind == kind && ev.url.as_str().ends_with(suffix) {
        return ev;
      }
    }
  }
  fn dispose(self) {
    self.watcher.dispose();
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
  struct DropNotify(Option<oneshot::Sender<()>>);
  impl Drop for DropNotify {
    fn drop(&mut self) {
      if let Some(tx) = self.0.take() {
        let _ = tx.send(());
      }
    }
  }

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let dir = TempDir::new("200-watches");
  let opts = WatchOptions { debounce_ms: Some(10), filter: None, recursive: true };

  let mut harnesses = Vec::with_capacity(200);
  for i in 0..200 {
    let name = format!("d{i:03}");
    dir.mkdir(&name);
    harnesses.push(WatchHarness::start(&fs, &dir.url(&format!("{name}/")), opts.clone()).await);
  }

  #[cfg(target_os = "linux")]
  assert_eq!(count_watcher_threads(), 1, "expected exactly 1 shared cordis-fs-watcher thread for 200 watches");

  // Verify ancestor-walk dispatch to first and last directories without cross-delivery.
  dir.write("d000/first.txt", "hello");
  dir.write("d199/last.txt", "world");
  let ev0 = harnesses[0].expect(WatchEventKind::Create, "/d000/first.txt").await;
  let ev199 = harnesses[199].expect(WatchEventKind::Create, "/d199/last.txt").await;
  assert!(ev0.is_file() && ev199.is_file());

  // Verify OS watch deduplication + NonRecursive -> Recursive upgrade on the same canonical root.
  dir.mkdir("shared/nested");
  let mut non_rec = WatchHarness::start(&fs, &dir.url("shared/"), WatchOptions { debounce_ms: Some(10), filter: None, recursive: false }).await;
  let mut rec = WatchHarness::start(&fs, &dir.url("shared/"), WatchOptions { debounce_ms: Some(10), filter: None, recursive: true }).await;
  dir.write("shared/nested/deep.txt", "v1");
  rec.expect(WatchEventKind::Create, "/shared/nested/deep.txt").await;
  rec.dispose();
  dir.write("shared/top.txt", "v2");
  non_rec.expect(WatchEventKind::Create, "/shared/top.txt").await;
  non_rec.dispose();

  // Dispose all watches and verify the hub drops the last subscriber and shuts down promptly.
  let (exit_tx, exit_rx) = oneshot::channel();
  let guard = Arc::new(DropNotify(Some(exit_tx)));
  let sentinel = WatchHarness::start(
    &fs,
    &dir.url("d000/"),
    WatchOptions {
      debounce_ms: Some(10),
      filter: Some(WatchFilter::Predicate(Arc::new(move |_, _| {
        let _keep = &guard;
        true
      }))),
      recursive: false,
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
    let odir = TempDir::new(&format!("overflow-wakeup-{cycle}"));
    let (paused_tx, paused_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let paused_tx = std::sync::Mutex::new(Some(paused_tx));
    let resume_rx = std::sync::Mutex::new(Some(resume_rx));
    let mut wh = WatchHarness::start(
      &fs,
      &odir.url(""),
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
      },
    )
    .await;
    odir.write("trigger.txt", "go");
    tokio::time::timeout(Duration::from_secs(3), paused_rx).await.expect("worker did not pause on trigger").unwrap();
    let (fa, fb) = (odir.join("a.txt"), odir.join("b.txt"));
    for i in 0..5_000u32 {
      std::fs::write(if i % 2 == 0 { &fa } else { &fb }, i.to_le_bytes()).unwrap();
    }
    let _ = resume_tx.send(());
    let root_url = odir.url("");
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
