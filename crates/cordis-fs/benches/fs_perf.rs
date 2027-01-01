#![cfg(all(not(target_arch = "wasm32"), feature = "local"))]

use cordis_fs::{Fs, FsIntercept, FsPermissionSet, FsProvider, LocalFs, OpContext, ReadOptions, StatOptions, collect_stream};
use futures_util::TryStreamExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use url::Url;

fn setup_tree(base: &std::path::Path) {
  let _ = std::fs::remove_dir_all(base);
  std::fs::create_dir_all(base).expect("create bench dir");
  let mut count = 0usize;
  for i in 0..5 {
    let d1 = base.join(format!("pkg_{i:02}"));
    std::fs::create_dir_all(&d1).expect("mkdir d1");
    for j in 0..10 {
      let d2 = d1.join(format!("mod_{j:02}"));
      std::fs::create_dir_all(&d2).expect("mkdir d2");
      for k in 0..20 {
        let ext = if k % 3 == 0 { "rs" } else { "txt" };
        let f = d2.join(format!("file_{k:02}.{ext}"));
        std::fs::write(&f, b"fn main() {}\n").expect("write file");
        count += 1;
      }
    }
  }
  assert_eq!(count, 1000);
}

fn bench_ms(iters: usize, mut f: impl FnMut()) -> f64 {
  for _ in 0..3 {
    f();
  }
  let mut samples = Vec::with_capacity(iters);
  for _ in 0..iters {
    let t0 = Instant::now();
    f();
    samples.push(t0.elapsed().as_secs_f64() * 1000.0);
  }
  samples.sort_by(f64::total_cmp);
  samples[samples.len() / 2]
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-fs --bench fs_perf -- --ignored --nocapture"]
fn bench_fs_perf() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
  let base = PathBuf::from(format!("/tmp/cordis-fs-bench-{}", std::process::id()));
  setup_tree(&base);

  let fs = Fs::new();
  let local = Arc::new(LocalFs::new());
  let _guard = fs.mount("file:", Arc::clone(&local) as Arc<dyn FsProvider>).expect("mount");
  let root_url = Url::from_directory_path(&base).expect("root url");
  let confined = fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::READ)).expect("confined");

  let walk_unconf = bench_ms(25, || {
    let entries = rt.block_on(async { fs.walk(&root_url).try_collect::<Vec<_>>().await.expect("walk") });
    assert_eq!(entries.len(), 1055);
  });
  let walk_conf = bench_ms(25, || {
    let entries = rt.block_on(async { confined.walk(&root_url).try_collect::<Vec<_>>().await.expect("walk conf") });
    assert_eq!(entries.len(), 1055);
  });
  let glob_conf = bench_ms(25, || {
    let entries = rt.block_on(async { confined.glob(&root_url, ["**/*.rs"]).try_collect::<Vec<_>>().await.expect("glob conf") });
    assert_eq!(entries.len(), 350);
  });

  let small_file = base.join("pkg_00/mod_00/file_00.rs");
  let small_url = Url::from_file_path(&small_file).expect("small url");
  let ctx_conf = OpContext::confined(base.clone());
  let read_small_500 = bench_ms(20, || {
    rt.block_on(async {
      for _ in 0..500 {
        let rd = local.read(small_url.clone(), ReadOptions::default(), &ctx_conf).await.expect("read");
        let bytes = collect_stream(rd.stream).await.expect("collect");
        assert_eq!(bytes.len(), 13);
      }
    });
  });

  let missing_url = Url::from_file_path(base.join("pkg_00/mod_00/file_00.rs.br")).expect("missing url");
  let batch_urls = [missing_url, small_url.clone()];
  let two_hop_500 = bench_ms(20, || {
    rt.block_on(async {
      for _ in 0..500 {
        let res = confined.resolve_and_stat_batch(&batch_urls, StatOptions::default()).await.expect("batch");
        let ok = res[1].as_ref().expect("stat ok");
        let bytes = confined.read_bytes(&ok.url).await.expect("read_bytes");
        assert_eq!(bytes.len(), 13);
      }
    });
  });

  let fused_open_500 = bench_ms(20, || {
    rt.block_on(async {
      for _ in 0..500 {
        let res = confined.resolve_and_open_batch(&batch_urls, StatOptions::default(), 64 * 1024).await.expect("open batch");
        let ok = res[1].as_ref().expect("open ok");
        match &ok.body {
          cordis_fs::OpenedBody::Inline(bytes) => assert_eq!(bytes.len(), 13),
          _ => panic!("expected inline body"),
        }
      }
    });
  });

  println!("walk_unconfined_1000f_55d: {walk_unconf:.3} ms");
  println!("walk_confined_1000f_55d:   {walk_conf:.3} ms");
  println!("glob_confined_rs:          {glob_conf:.3} ms");
  println!("local_read_small_x500:     {read_small_500:.3} ms");
  println!("stat_batch_plus_read_x500: {two_hop_500:.3} ms");
  println!("resolve_and_open_x500:     {fused_open_500:.3} ms");

  let _ = std::fs::remove_dir_all(&base);
}

#[test]
#[ignore]
fn bench_confined_vs_unconfined() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
  let base = PathBuf::from(format!("/tmp/cordis-fs-conf-bench-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&base);
  std::fs::create_dir_all(&base).expect("mkdir");
  let file_path = base.join("payload_4k.bin");
  std::fs::write(&file_path, vec![b'a'; 4096]).expect("write 4k");
  let file_url = Url::from_file_path(&file_path).expect("file url");
  let root_url = Url::from_directory_path(&base).expect("root url");

  let fs = Arc::new(Fs::new());
  let local = Arc::new(LocalFs::new());
  let _guard = fs.mount("file:", Arc::clone(&local) as Arc<dyn FsProvider>).expect("mount");
  let confined = Arc::new(fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).expect("confined"));

  // Warm up root cache.
  rt.block_on(async {
    let _ = confined.stat(&file_url).await.expect("warm");
    let _ = fs.stat(&file_url).await.expect("warm u");
  });

  let stat_unconf = bench_ms(5, || {
    rt.block_on(async {
      for _ in 0..10_000 {
        let st = fs.stat(&file_url).await.expect("stat u");
        assert_eq!(st.size, 4096);
      }
    });
  });
  let stat_conf = bench_ms(5, || {
    rt.block_on(async {
      for _ in 0..10_000 {
        let st = confined.stat(&file_url).await.expect("stat c");
        assert_eq!(st.size, 4096);
      }
    });
  });

  let read_unconf = bench_ms(5, || {
    rt.block_on(async {
      for _ in 0..10_000 {
        let b = fs.read_bytes(&file_url).await.expect("read u");
        assert_eq!(b.len(), 4096);
      }
    });
  });
  let read_conf = bench_ms(5, || {
    rt.block_on(async {
      for _ in 0..10_000 {
        let b = confined.read_bytes(&file_url).await.expect("read c");
        assert_eq!(b.len(), 4096);
      }
    });
  });

  let conc_stat_unconf = bench_ms(5, || {
    rt.block_on(async {
      let mut tasks = Vec::with_capacity(8);
      for _ in 0..8 {
        let fs_c = Arc::clone(&fs);
        let u = file_url.clone();
        tasks.push(tokio::spawn(async move {
          for _ in 0..5_000 {
            let st = fs_c.stat(&u).await.expect("cstat u");
            assert_eq!(st.size, 4096);
          }
        }));
      }
      for t in tasks {
        t.await.expect("join");
      }
    });
  });
  let conc_stat_conf = bench_ms(5, || {
    rt.block_on(async {
      let mut tasks = Vec::with_capacity(8);
      for _ in 0..8 {
        let fs_c = Arc::clone(&confined);
        let u = file_url.clone();
        tasks.push(tokio::spawn(async move {
          for _ in 0..5_000 {
            let st = fs_c.stat(&u).await.expect("cstat c");
            assert_eq!(st.size, 4096);
          }
        }));
      }
      for t in tasks {
        t.await.expect("join");
      }
    });
  });

  println!("seq_stat_10k_unconfined:     {stat_unconf:.3} ms");
  println!("seq_stat_10k_confined:       {stat_conf:.3} ms");
  println!("seq_read_4k_10k_unconfined:  {read_unconf:.3} ms");
  println!("seq_read_4k_10k_confined:    {read_conf:.3} ms");
  println!("conc8_stat_40k_unconfined:   {conc_stat_unconf:.3} ms");
  println!("conc8_stat_40k_confined:     {conc_stat_conf:.3} ms");

  let _ = std::fs::remove_dir_all(&base);
}

#[test]
#[ignore]
fn strace_confined_read_1k() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
  let base = PathBuf::from(format!("/tmp/cordis-fs-strace-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&base);
  std::fs::create_dir_all(&base).expect("mkdir");
  let file_path = base.join("payload_4k.bin");
  std::fs::write(&file_path, vec![b'a'; 4096]).expect("write 4k");
  let file_url = Url::from_file_path(&file_path).expect("file url");
  let root_url = Url::from_directory_path(&base).expect("root url");
  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).expect("mount");
  let confined = fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).expect("confined");
  rt.block_on(async {
    for _ in 0..1_000 {
      let b = confined.read_bytes(&file_url).await.expect("read c");
      assert_eq!(b.len(), 4096);
    }
  });
  let _ = std::fs::remove_dir_all(&base);
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-fs --bench fs_perf bench_confined_root_depth_and_small_read -- --ignored --nocapture --test-threads=1"]
fn bench_confined_root_depth_and_small_read() {
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
  let base = PathBuf::from(format!("/tmp/cordis-fs-depth-bench-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&base);
  let d3 = base.join("a/b/c");
  let d10 = base.join("d1/d2/d3/d4/d5/d6/d7/d8/d9/d10");
  std::fs::create_dir_all(&d3).expect("mkdir d3");
  std::fs::create_dir_all(&d10).expect("mkdir d10");
  let f3 = d3.join("target.txt");
  let f10 = d10.join("target.txt");
  std::fs::write(&f3, b"small-payload-1234").expect("write f3");
  std::fs::write(&f10, b"small-payload-1234").expect("write f10");
  let u3 = Url::from_file_path(&f3).expect("u3");
  let u10 = Url::from_file_path(&f10).expect("u10");

  let unconf = LocalFs::new();
  let conf3 = LocalFs::confined(&d3);
  let conf10 = LocalFs::confined(&d10);
  let ctx = OpContext::unconfined();

  rt.block_on(async {
    let _ = unconf.stat(u3.clone(), true, &ctx).await.expect("warm u3");
    let _ = conf3.stat(u3.clone(), true, &ctx).await.expect("warm c3");
    let _ = unconf.stat(u10.clone(), true, &ctx).await.expect("warm u10");
    let _ = conf10.stat(u10.clone(), true, &ctx).await.expect("warm c10");
  });

  let iters = 5_000usize;
  let stat_d3_unconf = bench_ms(7, || {
    rt.block_on(async {
      for _ in 0..iters {
        assert_eq!(unconf.stat(u3.clone(), true, &ctx).await.expect("u3").size, 18);
      }
    });
  });
  let stat_d3_conf = bench_ms(7, || {
    rt.block_on(async {
      for _ in 0..iters {
        assert_eq!(conf3.stat(u3.clone(), true, &ctx).await.expect("c3").size, 18);
      }
    });
  });
  let stat_d10_unconf = bench_ms(7, || {
    rt.block_on(async {
      for _ in 0..iters {
        assert_eq!(unconf.stat(u10.clone(), true, &ctx).await.expect("u10").size, 18);
      }
    });
  });
  let stat_d10_conf = bench_ms(7, || {
    rt.block_on(async {
      for _ in 0..iters {
        assert_eq!(conf10.stat(u10.clone(), true, &ctx).await.expect("c10").size, 18);
      }
    });
  });
  let read_small_unconf = bench_ms(7, || {
    rt.block_on(async {
      for _ in 0..iters {
        let rd = unconf.read(u3.clone(), ReadOptions::default(), &ctx).await.expect("ru3");
        assert_eq!(collect_stream(rd.stream).await.expect("col").len(), 18);
      }
    });
  });
  let read_small_conf = bench_ms(7, || {
    rt.block_on(async {
      for _ in 0..iters {
        let rd = conf3.read(u3.clone(), ReadOptions::default(), &ctx).await.expect("rc3");
        assert_eq!(collect_stream(rd.stream).await.expect("col").len(), 18);
      }
    });
  });

  println!("stat_depth3_unconfined_us:  {:.3}", stat_d3_unconf * 1000.0 / iters as f64);
  println!("stat_depth3_confined_us:    {:.3}", stat_d3_conf * 1000.0 / iters as f64);
  println!("stat_depth10_unconfined_us: {:.3}", stat_d10_unconf * 1000.0 / iters as f64);
  println!("stat_depth10_confined_us:   {:.3}", stat_d10_conf * 1000.0 / iters as f64);
  println!("read_small_unconfined_us:   {:.3}", read_small_unconf * 1000.0 / iters as f64);
  println!("read_small_confined_us:     {:.3}", read_small_conf * 1000.0 / iters as f64);

  let _ = std::fs::remove_dir_all(&base);
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-fs --bench fs_perf bench_watch_hub_recursive_downgrade_and_unwatch -- --ignored --nocapture --test-threads=1"]
fn bench_watch_hub_recursive_downgrade_and_unwatch() {
  use cordis_fs::WatchOptions;
  use std::time::Duration;

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
  let base = PathBuf::from(format!("/tmp/cordis-fs-watch-bench-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&base);
  let target = base.join("target");
  for i in 0..8 {
    for j in 0..4 {
      std::fs::create_dir_all(target.join(format!("a{i:02}/b{j:02}/c"))).expect("mkdir target");
    }
  }
  let mut unrelated = Vec::with_capacity(200);
  for i in 0..200 {
    let d = base.join(format!("unrelated_{i:03}"));
    std::fs::create_dir_all(&d).expect("mkdir unrelated");
    unrelated.push(d);
  }

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).expect("mount");

  let start_ready = |url: &Url, recursive: bool| {
    let w = fs.watch_with(url, WatchOptions { debounce_ms: Some(10), filter: None, recursive, ..Default::default() }).expect("watch");
    rt.block_on(async {
      tokio::time::timeout(Duration::from_secs(5), w.wait_ready()).await.expect("ready timeout").unwrap();
    });
    w
  };

  let unrelated_watchers: Vec<_> = unrelated.iter().map(|d| start_ready(&Url::from_directory_path(d).unwrap(), false)).collect();
  let target_url = Url::from_directory_path(&target).unwrap();
  let desc_url = Url::from_directory_path(target.join("a00/b00/c")).unwrap();
  let desc_watcher = start_ready(&desc_url, false);
  let non_rec = start_ready(&target_url, false);

  let downgrade_ms = bench_ms(15, || {
    let rec = start_ready(&target_url, true);
    rec.dispose();
    // Synchronize on worker draining the downgrade removal by starting+awaiting a lightweight watch.
    let sync_w = start_ready(&desc_url, false);
    sync_w.dispose();
  });

  non_rec.dispose();
  desc_watcher.dispose();
  for w in unrelated_watchers {
    w.dispose();
  }

  println!("watch_recursive_downgrade_with_200_unrelated: {downgrade_ms:.3} ms");
  let _ = std::fs::remove_dir_all(&base);
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-fs --bench fs_perf bench_watch_hub_prune_and_unconfined_policy -- --ignored --nocapture --test-threads=1"]
fn bench_watch_hub_prune_and_unconfined_policy() {
  use cordis_fs::{WatchEventKind, WatchOptions};
  use std::time::Duration;
  use tokio::sync::mpsc;

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
  let base = PathBuf::from(format!("/tmp/cordis-fs-prune-bench-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&base);
  let unrelated_dir = base.join("unrelated");
  let policy_dir = base.join("policy_events");
  std::fs::create_dir_all(&unrelated_dir).expect("mkdir unrelated");
  std::fs::create_dir_all(&policy_dir).expect("mkdir policy_events");
  for s in 0..4 {
    std::fs::create_dir_all(policy_dir.join(format!("sub_{s}"))).expect("mkdir policy sub");
  }

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).expect("mount");

  let start_ready = |fs_ref: &Fs, url: &Url, recursive: bool, debounce_ms: u64| {
    let w = fs_ref.watch_with(url, WatchOptions { debounce_ms: Some(debounce_ms), filter: None, recursive, ..Default::default() }).expect("watch");
    rt.block_on(async {
      tokio::time::timeout(Duration::from_secs(30), w.wait_ready()).await.expect("ready timeout").unwrap();
    });
    w
  };

  let unrelated_url = Url::from_directory_path(&unrelated_dir).unwrap();
  #[cfg(target_os = "linux")]
  let count_inotify = || -> usize {
    std::fs::read_dir("/proc/self/fdinfo")
      .ok()
      .map(|rd| rd.flatten().filter_map(|e| std::fs::read_to_string(e.path()).ok()).map(|c| c.lines().filter(|l| l.starts_with("inotify wd:")).count()).sum())
      .unwrap_or(0)
  };

  for &dir_count in &[1_000usize, 4_000usize] {
    let tree = base.join(format!("tree_{dir_count}"));
    std::fs::create_dir_all(&tree).expect("mkdir tree");
    for i in 0..dir_count {
      std::fs::create_dir(tree.join(format!("d{i:04}"))).expect("mkdir subdir");
    }
    let tree_url = Url::from_directory_path(&tree).unwrap();
    let desc_url = Url::from_directory_path(tree.join("d0000")).unwrap();

    // 1. Recursive -> NonRecursive downgrade stall + total drain measurement
    let non_rec = start_ready(&fs, &tree_url, false, 10);
    #[cfg(target_os = "linux")]
    let base_wd = count_inotify();
    let mut downgrade_stall = Vec::with_capacity(3);
    let mut downgrade_drain = Vec::with_capacity(3);
    for _ in 0..3 {
      let rec = start_ready(&fs, &tree_url, true, 10);
      let t0 = Instant::now();
      rec.dispose();
      // First sync ensures pending_removals has started; second sync measures hub responsiveness right after.
      let s1 = start_ready(&fs, &unrelated_url, false, 10);
      let s2 = start_ready(&fs, &unrelated_url, false, 10);
      downgrade_stall.push(t0.elapsed().as_secs_f64() * 1000.0);
      s1.dispose();
      s2.dispose();
      #[cfg(target_os = "linux")]
      {
        while count_inotify() > base_wd + 4 {
          std::thread::yield_now();
        }
        downgrade_drain.push(t0.elapsed().as_secs_f64() * 1000.0);
      }
    }
    non_rec.dispose();
    downgrade_stall.sort_by(f64::total_cmp);
    downgrade_drain.sort_by(f64::total_cmp);
    println!("downgrade_{dir_count}d_hub_stall_ms:   median={:.3} min={:.3}", downgrade_stall[downgrade_stall.len() / 2], downgrade_stall[0]);
    if !downgrade_drain.is_empty() {
      println!("downgrade_{dir_count}d_total_drain_ms: median={:.3} min={:.3}", downgrade_drain[downgrade_drain.len() / 2], downgrade_drain[0]);
    }

    // 2. Recursive ancestor unwatch with kept descendant stall + total drain measurement
    let desc_w = start_ready(&fs, &desc_url, false, 10);
    #[cfg(target_os = "linux")]
    let base_wd = count_inotify();
    let mut unwatch_stall = Vec::with_capacity(3);
    let mut unwatch_drain = Vec::with_capacity(3);
    for _ in 0..3 {
      let rec = start_ready(&fs, &tree_url, true, 10);
      let t0 = Instant::now();
      rec.dispose();
      let s1 = start_ready(&fs, &unrelated_url, false, 10);
      let s2 = start_ready(&fs, &unrelated_url, false, 10);
      unwatch_stall.push(t0.elapsed().as_secs_f64() * 1000.0);
      s1.dispose();
      s2.dispose();
      #[cfg(target_os = "linux")]
      {
        while count_inotify() > base_wd + 4 {
          std::thread::yield_now();
        }
        unwatch_drain.push(t0.elapsed().as_secs_f64() * 1000.0);
      }
    }
    desc_w.dispose();
    unwatch_stall.sort_by(f64::total_cmp);
    unwatch_drain.sort_by(f64::total_cmp);
    println!("unwatch_desc_{dir_count}d_hub_stall_ms:   median={:.3} min={:.3}", unwatch_stall[unwatch_stall.len() / 2], unwatch_stall[0]);
    if !unwatch_drain.is_empty() {
      println!("unwatch_desc_{dir_count}d_total_drain_ms: median={:.3} min={:.3}", unwatch_drain[unwatch_drain.len() / 2], unwatch_drain[0]);
    }

    let _ = std::fs::remove_dir_all(&tree);
  }

  // 3. Per-event hub processing for unconfined policy-checked watcher (2,000 file events)
  let pol_fs = fs.with_intercept(FsIntercept::deny_all().with_scheme("file", FsPermissionSet::ALL)).expect("pol_fs");
  let policy_url = Url::from_directory_path(&policy_dir).unwrap();
  let mut ev_samples = Vec::with_capacity(5);
  for iter in 0..5usize {
    let w = start_ready(&pol_fs, &policy_url, true, 0);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let _unsub = w.on_event(move |ev| {
      if ev.kind == WatchEventKind::Create && ev.is_file() {
        let _ = tx.send(());
      }
    });
    let t0 = Instant::now();
    for i in 0..2_000usize {
      let p = policy_dir.join(format!("sub_{}/ev_{iter}_{i:04}.txt", i % 4));
      std::fs::write(&p, b"x").expect("write ev");
    }
    rt.block_on(async {
      for _ in 0..2_000usize {
        tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.expect("ev timeout").expect("ev closed");
      }
    });
    ev_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    w.dispose();
  }
  ev_samples.sort_by(f64::total_cmp);
  println!("unconfined_policy_2000_events_ms: median={:.3} min={:.3}", ev_samples[ev_samples.len() / 2], ev_samples[0]);

  let _ = std::fs::remove_dir_all(&base);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-fs --bench fs_perf bench_linux_inotify_reader_burst_10k -- --ignored --nocapture --test-threads=1"]
fn bench_linux_inotify_reader_burst_10k() {
  use cordis_fs::{WatchEventKind, WatchFilter, WatchOptions};
  use std::io::Write;
  use std::time::Duration;
  use tokio::sync::mpsc;

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
  let base = PathBuf::from(format!("/tmp/cordis-fs-burst10k-bench-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&base);
  let watch_dir = base.join("watched");
  let mut files = Vec::with_capacity(8);
  for s in 0..8 {
    let dir = watch_dir.join(format!("s{s}"));
    std::fs::create_dir_all(&dir).expect("mkdir sub");
    let p = dir.join("hot.txt");
    std::fs::write(&p, b"0").expect("init hot file");
    files.push(std::fs::OpenOptions::new().write(true).open(&p).expect("open hot file"));
  }
  let sentinel = watch_dir.join("s0/sentinel.txt");
  std::fs::write(&sentinel, b"0").expect("init sentinel");
  let mut sentinel_file = std::fs::OpenOptions::new().write(true).open(&sentinel).expect("open sentinel");

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).expect("mount");
  let root_url = Url::from_directory_path(&watch_dir).unwrap();

  let w = fs.watch_with(&root_url, WatchOptions { debounce_ms: Some(0), filter: Some(WatchFilter::Patterns(vec!["s0/sentinel.txt".into()])), recursive: true, ..Default::default() }).expect("watch");
  rt.block_on(async {
    tokio::time::timeout(Duration::from_secs(10), w.wait_ready()).await.expect("ready timeout").unwrap();
  });

  // Separate directory tree for concurrent watch-table updates (exercises reader vs watch-table contention).
  let churn_dir = base.join("churn");
  std::fs::create_dir_all(&churn_dir).expect("mkdir churn");
  let churn_url = Url::from_directory_path(&churn_dir).unwrap();
  let churn_w = fs.watch_with(&churn_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).expect("churn watch");
  rt.block_on(async {
    tokio::time::timeout(Duration::from_secs(10), churn_w.wait_ready()).await.expect("churn ready timeout").unwrap();
  });
  let churn_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let churn_stop_bg = Arc::clone(&churn_stop);
  let churn_dir_bg = churn_dir.clone();
  let churn_thread = std::thread::spawn(move || {
    let mut seq = 0usize;
    while !churn_stop_bg.load(std::sync::atomic::Ordering::Acquire) {
      let d = churn_dir_bg.join(format!("c_{}", seq % 32));
      let _ = std::fs::create_dir(&d);
      let _ = std::fs::remove_dir(&d);
      seq = seq.wrapping_add(1);
    }
  });

  let (tx, mut rx) = mpsc::unbounded_channel();
  let _unsub = w.on_event(move |ev| {
    if ev.kind == WatchEventKind::Modify && ev.url.as_str().ends_with("/sentinel.txt") {
      let _ = tx.send(true);
    } else if ev.kind == WatchEventKind::Any {
      let _ = tx.send(false);
    }
  });

  let mut samples_ms = Vec::with_capacity(9);
  let mut overflows = 0usize;
  for iter in 0..10usize {
    let t0 = Instant::now();
    // 10 chunks of 1,000 IN_MODIFY writes + 1 sentinel sync = 10,000+ kernel events read and dispatched in FIFO order.
    for _chunk in 0..10usize {
      for i in 0..1_000usize {
        files[i % 8].write_all(b"x").expect("write burst");
      }
      sentinel_file.write_all(b"s").expect("write sentinel");
      rt.block_on(async {
        loop {
          let is_sentinel = tokio::time::timeout(Duration::from_secs(15), rx.recv()).await.expect("burst timeout").expect("burst closed");
          if is_sentinel {
            break;
          }
          overflows += 1;
        }
      });
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if iter > 0 {
      samples_ms.push(elapsed_ms);
    }
  }
  churn_stop.store(true, std::sync::atomic::Ordering::Release);
  churn_thread.join().expect("churn join");
  churn_w.dispose();
  w.dispose();
  samples_ms.sort_by(f64::total_cmp);
  let median_ms = samples_ms[samples_ms.len() / 2];
  let min_ms = samples_ms[0];
  let ev_per_sec = 10_000.0 / (median_ms / 1000.0);
  println!("linux_reader_burst_10k_ms: median={median_ms:.3} min={min_ms:.3} events_per_sec={ev_per_sec:.0} overflows={overflows}");

  let _ = std::fs::remove_dir_all(&base);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-fs --bench fs_perf bench_linux_sibling_latency_under_500_dir_subtree -- --ignored --nocapture --test-threads=1"]
fn bench_linux_sibling_latency_under_500_dir_subtree() {
  use cordis_fs::{WatchEventKind, WatchOptions};
  use std::time::Duration;
  use tokio::sync::mpsc;

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
  let base = PathBuf::from(format!("/tmp/cordis-fs-siblat-bench-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&base);
  let tree_dir = base.join("tree");
  let sibling_dir = base.join("sibling");
  let staging_dir = base.join("staging");
  std::fs::create_dir_all(&tree_dir).expect("mkdir tree");
  std::fs::create_dir_all(&sibling_dir).expect("mkdir sibling");
  std::fs::create_dir_all(&staging_dir).expect("mkdir staging");

  // Pre-build 6 nested 505-dir subtrees (5 x 10 x 9 + 55) in staging to inject cleanly without cleanup noise.
  for iter in 0..6usize {
    let sub_root = staging_dir.join(format!("run_{iter}"));
    std::fs::create_dir_all(&sub_root).expect("mkdir sub_root");
    for a in 0..5 {
      let da = sub_root.join(format!("a{a}"));
      std::fs::create_dir(&da).expect("mkdir da");
      for b in 0..10 {
        let db = da.join(format!("b{b}"));
        std::fs::create_dir(&db).expect("mkdir db");
        for c in 0..9 {
          std::fs::create_dir(db.join(format!("c{c}"))).expect("mkdir dc");
        }
      }
    }
  }

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).expect("mount");
  let tree_url = Url::from_directory_path(&tree_dir).unwrap();
  let sibling_url = Url::from_directory_path(&sibling_dir).unwrap();

  let start_ready = |url: &Url, recursive: bool| {
    let w = fs.watch_with(url, WatchOptions { debounce_ms: Some(0), filter: None, recursive, ..Default::default() }).expect("watch");
    rt.block_on(async {
      tokio::time::timeout(Duration::from_secs(10), w.wait_ready()).await.expect("ready timeout").unwrap();
    });
    w
  };

  let tree_w = start_ready(&tree_url, true);
  let sib_w = start_ready(&sibling_url, false);

  let overflows = Arc::new(std::sync::atomic::AtomicUsize::new(0));
  let ov_tree = Arc::clone(&overflows);
  let _ut = tree_w.on_event(move |ev| {
    if ev.kind == WatchEventKind::Any {
      ov_tree.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
  });
  let (sib_tx, mut sib_rx) = mpsc::unbounded_channel();
  let ov_sib = Arc::clone(&overflows);
  let _us = sib_w.on_event(move |ev| {
    if ev.kind == WatchEventKind::Any {
      ov_sib.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    } else if ev.kind == WatchEventKind::Create && ev.is_file() {
      let _ = sib_tx.send(ev.url);
    }
  });

  let mut all_lat_us = Vec::new();
  for iter in 0..6usize {
    // Inject a 505-directory nested subtree into the recursive watch and immediately probe the sibling watcher.
    std::fs::rename(staging_dir.join(format!("run_{iter}")), tree_dir.join(format!("run_{iter}"))).expect("rename subtree");
    for probe_idx in 0..40usize {
      let name = format!("p_{iter}_{probe_idx:04}.txt");
      let probe_path = sibling_dir.join(&name);
      let t0 = Instant::now();
      std::fs::write(&probe_path, b"p").expect("write probe");
      rt.block_on(async {
        loop {
          let url = tokio::time::timeout(Duration::from_secs(10), sib_rx.recv()).await.expect("probe timeout").expect("probe closed");
          if url.as_str().ends_with(&name) {
            break;
          }
        }
      });
      let lat_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
      if iter > 0 {
        all_lat_us.push(lat_us);
      }
    }
  }

  all_lat_us.sort_by(f64::total_cmp);
  let n = all_lat_us.len();
  let median_us = all_lat_us[n / 2];
  let p99_us = all_lat_us[(n * 99) / 100];
  let max_us = all_lat_us[n - 1];
  let ov = overflows.load(std::sync::atomic::Ordering::Relaxed);
  println!("linux_sibling_latency_500dir_us: samples={n} median={median_us:.1} p99={p99_us:.1} max={max_us:.1} overflows={ov}");

  sib_w.dispose();
  tree_w.dispose();
  let _ = std::fs::remove_dir_all(&base);
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-fs --bench fs_perf bench_copy_tree -- --ignored --nocapture --test-threads=1"]
fn bench_copy_tree() {
  use cordis_fs::CopyOptions;

  let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("rt");
  let base = PathBuf::from(format!("/tmp/cordis-fs-copy-bench-{}", std::process::id()));
  let src = base.join("src");
  setup_tree(&src);

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).expect("mount");
  let src_url = Url::from_directory_path(&src).expect("src url");

  let mut samples = Vec::with_capacity(7);
  for iter in 0..9usize {
    let dst = base.join(format!("dst_{iter}"));
    let _ = std::fs::remove_dir_all(&dst);
    let dst_url = Url::from_directory_path(&dst).expect("dst url");
    let t0 = Instant::now();
    let bytes = rt.block_on(fs.copy_with(&src_url, &dst_url, CopyOptions { recursive: true, ..CopyOptions::default() })).expect("copy_tree");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(bytes, 13_000);
    if iter >= 2 {
      samples.push(elapsed_ms);
    }
    let _ = std::fs::remove_dir_all(&dst);
  }
  samples.sort_by(f64::total_cmp);
  println!("copy_tree_1000f_55d_ms: median={:.3} min={:.3}", samples[samples.len() / 2], samples[0]);
  let _ = std::fs::remove_dir_all(&base);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-fs --bench fs_perf bench_linux_watch_registration_and_burst -- --ignored --nocapture --test-threads=1"]
fn bench_linux_watch_registration_and_burst() {
  use cordis_fs::{WatchFilter, WatchOptions};
  use std::io::Write;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::Duration;
  use tokio::sync::oneshot;

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
  let base = PathBuf::from(format!("/tmp/cordis-fs-watch-reg-bench-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&base);
  std::fs::create_dir_all(&base).expect("mkdir base");

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).expect("mount");

  let start_ready = |url: &Url, recursive: bool| {
    let w = fs.watch_with(url, WatchOptions { debounce_ms: Some(0), filter: None, recursive, ..Default::default() }).expect("watch");
    rt.block_on(async {
      tokio::time::timeout(Duration::from_secs(30), w.wait_ready()).await.expect("ready timeout").unwrap();
    });
    w
  };

  // 1. Recursive tree registration (500 dirs) under concurrent inotify reader activity.
  let reg_tree = base.join("reg_tree");
  let hot_dir = base.join("hot_reader");
  std::fs::create_dir_all(&reg_tree).expect("mkdir reg_tree");
  std::fs::create_dir_all(&hot_dir).expect("mkdir hot_dir");
  for a in 0..10usize {
    for b in 0..10usize {
      for c in 0..5usize {
        std::fs::create_dir_all(reg_tree.join(format!("a{a:02}/b{b:02}/c{c:02}"))).expect("mkdir reg sub");
      }
    }
  }
  let hot_file_path = hot_dir.join("hot.txt");
  std::fs::write(&hot_file_path, b"0").expect("init hot");
  let hot_w = start_ready(&Url::from_directory_path(&hot_dir).unwrap(), false);
  let stop_hot = Arc::new(AtomicBool::new(false));
  let stop_hot_bg = Arc::clone(&stop_hot);
  let hot_thread = std::thread::spawn(move || {
    let mut f = std::fs::OpenOptions::new().write(true).open(&hot_file_path).expect("open hot");
    while !stop_hot_bg.load(Ordering::Acquire) {
      let _ = f.write_all(b"x");
    }
  });

  let reg_url = Url::from_directory_path(&reg_tree).unwrap();
  let sync_url = Url::from_directory_path(&hot_dir).unwrap();
  let mut reg_samples = Vec::with_capacity(9);
  for iter in 0..11usize {
    let t0 = Instant::now();
    let w = start_ready(&reg_url, true);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if iter >= 2 {
      reg_samples.push(elapsed_ms);
    }
    w.dispose();
    // Synchronize so the dispose/prune completes before the next iteration.
    let s = start_ready(&sync_url, false);
    s.dispose();
  }
  stop_hot.store(true, Ordering::Release);
  hot_thread.join().expect("hot join");
  hot_w.dispose();
  reg_samples.sort_by(f64::total_cmp);
  println!("linux_watch_tree_reg_500d_with_reader_ms: median={:.3} min={:.3}", reg_samples[reg_samples.len() / 2], reg_samples[0]);

  // 2. Directory creation burst (400 nested dirs) under an active recursive watch with concurrent reader activity.
  let burst_staging = base.join("burst_staging");
  let burst_hot_dir = base.join("burst_hot");
  std::fs::create_dir_all(&burst_staging).expect("mkdir burst_staging");
  std::fs::create_dir_all(&burst_hot_dir).expect("mkdir burst_hot");
  let burst_hot_file = burst_hot_dir.join("hot.txt");
  std::fs::write(&burst_hot_file, b"0").expect("init burst hot");
  let burst_iters = 7usize;
  for iter in 0..burst_iters {
    let run = burst_staging.join(format!("run_{iter}"));
    for a in 0..8usize {
      for b in 0..10usize {
        for c in 0..5usize {
          std::fs::create_dir_all(run.join(format!("a{a:02}/b{b:02}/c{c:02}"))).expect("mkdir burst");
        }
      }
    }
  }
  let count_inotify = || -> usize {
    std::fs::read_dir("/proc/self/fdinfo")
      .ok()
      .map(|rd| rd.flatten().filter_map(|e| std::fs::read_to_string(e.path()).ok()).map(|c| c.lines().filter(|l| l.starts_with("inotify wd:")).count()).sum())
      .unwrap_or(0)
  };
  let burst_hot_w = start_ready(&Url::from_directory_path(&burst_hot_dir).unwrap(), false);
  let stop_burst_hot = Arc::new(AtomicBool::new(false));
  let stop_burst_hot_bg = Arc::clone(&stop_burst_hot);
  let burst_hot_thread = std::thread::spawn(move || {
    let mut f = std::fs::OpenOptions::new().write(true).open(&burst_hot_file).expect("open burst hot");
    while !stop_burst_hot_bg.load(Ordering::Acquire) {
      let _ = f.write_all(b"x");
    }
  });
  // Each run has 1 + 8 + 80 + 400 = 489 directories.
  let mut burst_samples = Vec::with_capacity(burst_iters - 2);
  for iter in 0..burst_iters {
    let burst_root = base.join(format!("burst_root_{iter}"));
    std::fs::create_dir_all(&burst_root).expect("mkdir burst_root");
    let burst_w = start_ready(&Url::from_directory_path(&burst_root).unwrap(), true);
    let dst = burst_root.join(format!("run_{iter}"));
    let before_wd = count_inotify();
    let t0 = Instant::now();
    std::fs::rename(burst_staging.join(format!("run_{iter}")), &dst).expect("rename burst");
    while count_inotify() < before_wd + 489 {
      std::thread::yield_now();
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if iter >= 2 {
      burst_samples.push(elapsed_ms);
    }
    burst_w.dispose();
    while count_inotify() > before_wd {
      std::thread::yield_now();
    }
    let _ = std::fs::remove_dir_all(&burst_root);
  }
  stop_burst_hot.store(true, Ordering::Release);
  burst_hot_thread.join().expect("burst hot join");
  burst_hot_w.dispose();
  burst_samples.sort_by(f64::total_cmp);
  println!("linux_watch_dir_burst_400d_ms:            median={:.3} min={:.3}", burst_samples[burst_samples.len() / 2], burst_samples[0]);

  // 3. Overlapping recursive watch registration while a nested watch has a large pending_watch queue.
  let overlap_iters = 7usize;
  let mut overlap_samples = Vec::with_capacity(overlap_iters - 2);
  for iter in 0..overlap_iters {
    let case = base.join(format!("overlap_{iter}"));
    let root = case.join("root");
    let staging = case.join("staging/burst");
    std::fs::create_dir_all(&root).expect("mkdir overlap root");
    for s in 0..40usize {
      std::fs::create_dir_all(root.join(format!("nested_{s:02}"))).expect("mkdir nested");
    }
    for a in 0..20usize {
      for b in 0..20usize {
        std::fs::create_dir_all(staging.join(format!("a{a:02}/b{b:02}"))).expect("mkdir overlap burst");
      }
    }
    let (pause_tx, pause_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let pause_tx = std::sync::Mutex::new(Some(pause_tx));
    let resume_rx = std::sync::Mutex::new(Some(resume_rx));

    let nested0_url = Url::from_directory_path(root.join("nested_00")).unwrap();
    let nested0 = fs
      .watch_with(
        &nested0_url,
        WatchOptions {
          debounce_ms: Some(0),
          filter: Some(WatchFilter::Predicate(Arc::new(move |rel, _| {
            if rel == "burst"
              && let Some(tx) = pause_tx.lock().unwrap().take()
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
      .expect("watch nested0");
    rt.block_on(async {
      tokio::time::timeout(Duration::from_secs(10), nested0.wait_ready()).await.expect("nested0 ready").unwrap();
    });
    let mut other_nested = Vec::with_capacity(39);
    for s in 1..40usize {
      other_nested.push(start_ready(&Url::from_directory_path(root.join(format!("nested_{s:02}"))).unwrap(), true));
    }

    // Rename 420-dir burst into nested_00; worker pauses with ~400 dirs queued in pending_watch.
    std::fs::rename(&staging, root.join("nested_00/burst")).expect("rename overlap burst");
    rt.block_on(async {
      tokio::time::timeout(Duration::from_secs(10), pause_rx).await.expect("pause timeout").unwrap();
    });

    // Queue overlapping ancestor recursive watch on root/ while pending_watch is populated.
    let root_url = Url::from_directory_path(&root).unwrap();
    let ancestor = fs.watch_with(&root_url, WatchOptions { debounce_ms: Some(0), filter: None, recursive: true, ..Default::default() }).expect("watch ancestor");
    let t0 = Instant::now();
    let _ = resume_tx.send(());
    rt.block_on(async {
      tokio::time::timeout(Duration::from_secs(30), ancestor.wait_ready()).await.expect("ancestor ready").unwrap();
    });
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if iter >= 2 {
      overlap_samples.push(elapsed_ms);
    }

    ancestor.dispose();
    nested0.dispose();
    for w in other_nested {
      w.dispose();
    }
    let _ = std::fs::remove_dir_all(&case);
  }
  overlap_samples.sort_by(f64::total_cmp);
  println!("linux_watch_overlapping_pending_queue_ms: median={:.3} min={:.3}", overlap_samples[overlap_samples.len() / 2], overlap_samples[0]);

  let _ = std::fs::remove_dir_all(&base);
}
