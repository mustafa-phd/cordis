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
