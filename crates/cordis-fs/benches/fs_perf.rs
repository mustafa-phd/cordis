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
  use tokio::sync::oneshot;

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
    let w = fs.watch_with(url, WatchOptions { debounce_ms: Some(10), filter: None, recursive }).expect("watch");
    rt.block_on(async {
      if !w.is_ready() {
        let (tx, rx) = oneshot::channel();
        let tx = std::sync::Mutex::new(Some(tx));
        let _u = w.on_ready(move || {
          if let Some(t) = tx.lock().unwrap().take() {
            let _ = t.send(());
          }
        });
        if !w.is_ready() {
          tokio::time::timeout(Duration::from_secs(5), rx).await.expect("ready timeout").unwrap();
        }
      }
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
