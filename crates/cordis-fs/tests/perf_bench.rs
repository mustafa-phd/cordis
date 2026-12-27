#![forbid(unsafe_code)]

#[path = "../../../tests/common_bench.rs"]
mod common_bench;
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
#[path = "../../../tests/common_temp_dir.rs"]
mod common_temp_dir;

#[cfg(feature = "memory")]
use std::collections::BTreeMap;
use std::hint::black_box;
#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
use std::sync::Arc;

use cordis_fs::{CompiledWatchFilter, FsIntercept, FsPermissionSet, FsPolicy, GlobMatcher, WatchFilter, assert_location, decode_percent_strict, is_url, resolve_path};
#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
use cordis_fs::{Fs, OpenOptions, StatOptions};
#[cfg(feature = "memory")]
use cordis_fs::{MemoryFs, MemoryTree, WalkOptions};
#[cfg(feature = "memory")]
use futures_util::StreamExt;
use url::Url;

fn bench(name: &str, iters: u32, f: impl FnMut()) -> f64 {
  common_bench::bench_width(name, 42, iters, f)
}

#[cfg(feature = "memory")]
fn build_memory_tree(pkgs: usize, files_per_pkg: usize) -> BTreeMap<String, MemoryTree> {
  let mut root = BTreeMap::new();
  for p in 0..pkgs {
    let mut pkg = BTreeMap::new();
    let mut src = BTreeMap::new();
    for f in 0..files_per_pkg {
      let ext = if f % 2 == 0 { "rs" } else { "md" };
      src.insert(format!("mod_{f:02}.{ext}"), MemoryTree::bytes(vec![b'x'; 256]));
    }
    pkg.insert("src".to_owned(), MemoryTree::Dir(src));
    root.insert(format!("pkg_{p:02}"), MemoryTree::Dir(pkg));
  }
  root
}

#[test]
#[ignore]
fn perf_bench_round3() {
  let base = Url::parse("memory:///workspace/project/").expect("base url");
  let clean_url = Url::parse("memory:///workspace/project/src/components/button/index.tsx").expect("clean url");

  // 1-5: Path normalization & validation
  bench("path_resolve_simple_rel", 200_000, || {
    black_box(resolve_path(black_box("src/components/button/index.tsx"), Some(&base))).expect("ok");
  });
  bench("path_resolve_segments", 200_000, || {
    black_box(resolve_path(black_box(["src", "components", "button", "index.tsx"]), Some(&base))).expect("ok");
  });
  bench("path_assert_location_clean", 500_000, || {
    assert_location(black_box(&clean_url)).expect("ok");
  });
  bench("path_decode_percent_clean", 500_000, || {
    black_box(decode_percent_strict(black_box("src/components/button/index.tsx"))).expect("ok");
  });
  bench("path_is_url_relative", 1_000_000, || {
    black_box(is_url(black_box("src/components/button/index.tsx")));
  });

  // 6-8: Policy evaluation
  let pol_single = FsPolicy::compile(FsIntercept::allow("file:///workspace/project", FsPermissionSet::ALL)).expect("pol");
  let file_target = Url::parse("file:///workspace/project/src/components/button/index.tsx").expect("file target");
  bench("policy_permits_single", 1_000_000, || {
    black_box(pol_single.permits(black_box(&file_target), FsPermissionSet::READ));
  });

  let mut flat_ic = FsIntercept::deny_all();
  for i in 0..6 {
    flat_ic = flat_ic.with_rule(format!("file:///workspace/pkg_{i:02}"), FsPermissionSet::ALL);
  }
  let pol_flat = FsPolicy::compile(flat_ic).expect("pol_flat");
  let flat_target = Url::parse("file:///workspace/pkg_05/src/lib.rs").expect("flat target");
  bench("policy_permits_flat_6", 1_000_000, || {
    black_box(pol_flat.permits(black_box(&flat_target), FsPermissionSet::READ));
  });

  let mut disj_ic = FsIntercept::deny_all();
  for i in 0..32 {
    disj_ic = disj_ic.with_rule(format!("file:///workspace/pkg_{i:02}/"), FsPermissionSet::ALL);
  }
  let pol_disj = FsPolicy::compile(disj_ic).expect("pol_disj");
  let disj_target = Url::parse("file:///workspace/pkg_27/src/lib.rs").expect("disj target");
  bench("policy_permits_disjoint_32", 500_000, || {
    black_box(pol_disj.permits(black_box(&disj_target), FsPermissionSet::READ));
  });

  // 9-11: Glob & WatchFilter matching
  let glob_ext = GlobMatcher::try_new(["**/*.rs", "**/*.ts", "**/*.tsx", "**/*.toml", "**/*.json", "**/*.md", "**/*.css", "**/*.html"]).expect("glob_ext");
  bench("glob_match_ext_miss", 500_000, || {
    black_box(glob_ext.is_match(black_box("crates/cordis-fs/src/local/confinement.txt")));
  });

  let glob_excl = GlobMatcher::try_new(["**/node_modules/**", "**/.git/**", "**/target/**", "**/dist/**", "**/build/**", "**/.cache/**", "**/vendor/**", "**/coverage/**"]).expect("glob_excl");
  bench("glob_match_exclude_dirs", 500_000, || {
    black_box(glob_excl.is_match(black_box("crates/cordis-fs/src/local/confinement.rs")));
  });

  let wf = CompiledWatchFilter::compile(&WatchFilter::Patterns(vec!["**/*.rs".into(), "**/*.ts".into(), "!**/target/**".into(), "!**/node_modules/**".into()])).expect("wf");
  bench("filter_watch_patterns", 500_000, || {
    black_box(wf.matches(black_box("crates/cordis-fs/src/local/confinement.txt"), false));
  });

  #[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");

  // 12-18: MemoryFs async operations
  #[cfg(feature = "memory")]
  {
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &build_memory_tree(10, 20)).expect("populate");
    let fs = Fs::new();
    let _guard = fs.mount("memory:", mem).expect("mount");

    let mem_file = Url::parse("memory:///pkg_05/src/mod_10.rs").expect("mem_file");
    let mem_read_ns = bench("memory_read_bytes", 100_000, || {
      let b = rt.block_on(fs.read_bytes(&mem_file)).expect("read");
      black_box(b);
    });

    let payload = vec![b'a'; 256];
    let mem_write_ns = bench("memory_write_bytes_overwrite", 50_000, || {
      let r = rt.block_on(fs.write_file(&mem_file, payload.clone())).expect("write");
      black_box(r);
    });

    let mem_handle = rt.block_on(fs.open(&mem_file, OpenOptions::new().read(true).write(true))).expect("open mem handle");
    let mem_handle_read_ns = bench("memory_handle_read_at_256", 100_000, || {
      let b = rt.block_on(mem_handle.read_at(0, 256)).expect("read_at");
      black_box(b);
    });
    let mem_handle_write_ns = bench("memory_handle_write_at_256", 50_000, || {
      let n = rt.block_on(mem_handle.write_at(0, &payload)).expect("write_at");
      black_box(n);
    });
    rt.block_on(mem_handle.close()).expect("close mem handle");
    assert!(mem_handle_read_ns < mem_read_ns, "expected memory handle read_at ({mem_handle_read_ns:.1} ns) < read_bytes ({mem_read_ns:.1} ns)");
    assert!(mem_handle_write_ns < mem_write_ns, "expected memory handle write_at ({mem_handle_write_ns:.1} ns) < write_file ({mem_write_ns:.1} ns)");

    bench("memory_stat", 100_000, || {
      let s = rt.block_on(fs.stat(&mem_file)).expect("stat");
      black_box(s);
    });

    let tmp_dir = Url::parse("memory:///pkg_05/src/tmp_bench_dir").expect("tmp_dir");
    bench("memory_mkdir_remove_cycle", 50_000, || {
      rt.block_on(fs.mkdir(&tmp_dir)).expect("mkdir");
      rt.block_on(fs.remove(&tmp_dir)).expect("remove");
    });

    let batch_urls: Vec<Url> = (0..64).map(|i| Url::parse(&format!("memory:///pkg_{:02}/src/mod_{:02}.{}", i / 20, i % 20, if (i % 20) % 2 == 0 { "rs" } else { "md" })).expect("u")).collect();
    bench("memory_resolve_and_stat_batch_64", 2_000, || {
      let res = rt.block_on(fs.resolve_and_stat_batch(&batch_urls, StatOptions::default())).expect("batch");
      black_box(res);
    });

    let mem_root = Url::parse("memory:///").expect("mem_root");
    bench("memory_walk_tree_200", 500, || {
      let count = rt.block_on(async {
        let mut st = fs.walk(&mem_root);
        let mut n = 0usize;
        while let Some(item) = st.next().await {
          black_box(item.expect("entry"));
          n += 1;
        }
        n
      });
      assert!(count >= 200);
    });

    bench("memory_glob_subtree_pruned", 1_000, || {
      let count = rt.block_on(async {
        let mut st = fs.glob_with(&mem_root, ["pkg_00/**/*.rs"], WalkOptions::default());
        let mut n = 0usize;
        while let Some(item) = st.next().await {
          black_box(item.expect("entry"));
          n += 1;
        }
        n
      });
      assert_eq!(count, 10);
    });
  }

  // 19-24: LocalFs confined operations
  #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
  {
    let tmp = common_temp_dir::TempDir::new("fs-r3-bench");
    let data_4k = vec![b'z'; 4096];
    let mut local_urls = Vec::with_capacity(32);
    for i in 0..32 {
      let fp = tmp.write_file(format!("file_{i:02}.bin"), &data_4k);
      local_urls.push(Url::from_file_path(&fp).expect("file url"));
    }
    let root_url = Url::from_directory_path(tmp.path()).expect("root url");
    let base_fs = Fs::new();
    let _lg = base_fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).expect("mount local");
    let confined = base_fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).expect("intercept");
    let f0 = &local_urls[0];

    bench("local_confined_stat", 5_000, || {
      let s = rt.block_on(confined.stat(f0)).expect("stat");
      black_box(s);
    });
    let local_unconf_read_ns = bench("local_unconfined_read_bytes_4k", 5_000, || {
      let b = rt.block_on(base_fs.read_bytes(f0)).expect("unconf read");
      black_box(b);
    });
    let local_read_ns = bench("local_confined_read_bytes_4k", 5_000, || {
      let b = rt.block_on(confined.read_bytes(f0)).expect("read");
      black_box(b);
    });
    let _ = local_unconf_read_ns;
    let local_write_ns = bench("local_confined_write_bytes_4k", 2_000, || {
      let r = rt.block_on(confined.write_file(f0, data_4k.clone())).expect("write");
      black_box(r);
    });
    let local_handle = rt.block_on(confined.open(f0, OpenOptions::new().read(true).write(true))).expect("open local handle");
    let local_handle_read_ns = bench("local_confined_handle_read_at_4k", 5_000, || {
      let b = rt.block_on(local_handle.read_at(0, 4096)).expect("read_at");
      black_box(b);
    });
    let local_handle_write_ns = bench("local_confined_handle_write_at_4k", 2_000, || {
      let n = rt.block_on(local_handle.write_at(0, &data_4k)).expect("write_at");
      black_box(n);
    });
    rt.block_on(local_handle.close()).expect("close local handle");
    assert!(local_handle_read_ns < local_read_ns, "expected local handle read_at ({local_handle_read_ns:.1} ns) < read_bytes ({local_read_ns:.1} ns)");
    assert!(local_handle_write_ns < local_write_ns, "expected local handle write_at ({local_handle_write_ns:.1} ns) < write_file ({local_write_ns:.1} ns)");
    bench("local_confined_resolve_and_stat_batch_32", 1_000, || {
      let res = rt.block_on(confined.resolve_and_stat_batch(&local_urls, StatOptions::default())).expect("batch");
      black_box(res);
    });

    // Multi-threaded concurrent confined root lookups across 8 roots.
    let mut root_cases = Vec::with_capacity(8);
    for i in 0..8 {
      let sub = format!("r{i}");
      let fp = tmp.write_file(format!("{sub}/file.bin"), &data_4k);
      let r_url = Url::from_directory_path(tmp.path().join(&sub)).expect("sub root url");
      let f_url = Url::from_file_path(&fp).expect("sub file url");
      let cfs = base_fs.with_intercept(FsIntercept::allow(r_url.as_str(), FsPermissionSet::READ)).expect("sub intercept");
      // Warm cache.
      let _ = rt.block_on(cfs.read_bytes(&f_url)).expect("warm");
      root_cases.push((cfs, f_url));
    }
    bench("local_confined_mt_8roots_x200", 20, || {
      std::thread::scope(|s| {
        for (cfs, f_url) in &root_cases {
          s.spawn(move || {
            let trt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("trt");
            trt.block_on(async {
              for _ in 0..200 {
                let b = cfs.read_bytes(f_url).await.expect("mt read");
                black_box(b);
              }
            });
          });
        }
      });
    });
  }
}

#[cfg(feature = "memory")]
#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-fs --test perf_bench bench_memory_watch_hub -- --ignored --nocapture --test-threads=1"]
fn bench_memory_watch_hub() {
  use cordis_fs::{FsProvider, WatchOptions, Watcher};
  use std::sync::atomic::{AtomicUsize, Ordering};

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");

  for &n in &[8usize, 64, 512] {
    let mem = Arc::new(MemoryFs::new());
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).expect("mount");
    rt.block_on(async {
      fs.mkdir_all("memory:///target/sub").await.expect("mkdir");
      fs.write_file("memory:///target/sub/file.txt", "init").await.expect("init");
    });

    let mut watchers = Vec::with_capacity(n + 1);
    let mut unsubs = Vec::with_capacity(n + 1);
    let hits = Arc::new(AtomicUsize::new(0));
    let w_target = fs.watch("memory:///target/").expect("watch target");
    let h_clone = Arc::clone(&hits);
    unsubs.push(w_target.on_event(move |_| {
      h_clone.fetch_add(1, Ordering::Relaxed);
    }));
    watchers.push(w_target);
    for i in 0..n {
      let w = fs.watch(format!("memory:///sib_{i}/")).expect("watch sib");
      watchers.push(w);
    }

    let target_url = Url::parse("memory:///target/sub/file.txt").expect("target url");
    let payload = b"update".to_vec();
    let iters = if n >= 512 { 10_000 } else { 20_000 };
    bench(&format!("memory_watch_hub_dispatch_{n}"), iters, || {
      let r = rt.block_on(fs.write_file(&target_url, payload.clone())).expect("write");
      black_box(r);
    });
    assert!(hits.load(Ordering::Relaxed) >= iters as usize);
    drop(unsubs);
    for w in watchers {
      w.dispose();
    }

    // Dead-watcher pruning benchmark: register `n` watchers directly on MemoryFs, drop their
    // disposers without calling them, close/drop the watchers, then trigger a single write to
    // prune all `n` dead entries.
    let target_dir = Url::parse("memory:///target/").expect("target dir");
    let prune_iters = if n >= 512 { 100 } else { 500 };
    bench(&format!("memory_watch_hub_dead_prune_{n}"), prune_iters, || {
      for _ in 0..n {
        let w = Arc::new(Watcher::new(target_dir.clone(), WatchOptions::default()));
        let disp = mem.watch(Arc::clone(&w)).expect("direct watch");
        drop(disp);
        w.dispose();
      }
      let r = rt.block_on(fs.write_file(&target_url, payload.clone())).expect("prune write");
      black_box(r);
    });
  }
}
