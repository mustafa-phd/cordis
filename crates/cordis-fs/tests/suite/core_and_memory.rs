mod core_and_fs {
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};

  use cordis_core::lock::lock;
  use cordis_fs::*;

  use crate::common::u;

  fn roundtrip_postcard<T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(val: &T) {
    let encoded = postcard::to_allocvec(val).unwrap();
    assert_eq!(postcard::from_bytes::<T>(&encoded).unwrap(), *val);
  }

  #[test]
  fn path_normalization_percent_decoding_and_watch_filter() {
    let base = u("file:///workspace/app/");
    for (input, exp) in [
      ("foo/bar.txt", "file:///workspace/app/foo/bar.txt"),
      ("../baz/", "file:///workspace/baz/"),
      ("/etc/hosts", "file:///etc/hosts"),
      (r"C:\Users\app\a.txt", "file:///C:/Users/app/a.txt"),
      (r"\\server\share\dir\file.txt", "file://server/share/dir/file.txt"),
    ] {
      assert_eq!(resolve_path(input, Some(&base)).unwrap().as_str(), exp);
    }
    assert_eq!(resolve_path(["a#b?c%d.txt", r"x\y"], Some(&base)).unwrap().as_str(), "file:///workspace/app/a%23b%3Fc%25d.txt/x%5Cy");
    assert!(!is_url(r"C:\foo") && is_url("memory:///a.txt") && is_url("s3://bucket/key"));
    for seg in ["a/b", ".."] {
      assert_eq!(resolve_path([seg], Some(&base)).unwrap_err().code, FsErrorCode::InvalidPath);
    }
    for bad in ["memory:///a.txt?x=1", "memory:///a.txt#frag", "memory:///a%2Fb.txt"] {
      assert_eq!(assert_location(&u(bad)).unwrap_err().code, FsErrorCode::InvalidPath);
    }

    let pred = create_filter(&WatchFilter::Patterns(vec!["src/**/*.ts".into(), "!src/**/*.spec.ts".into()])).unwrap();
    assert!(pred("src", true) && pred("src/a.ts", false) && pred("src/nested/b.ts", false) && !pred("src/a.spec.ts", false) && !pred("lib/b.ts", false));
    assert_eq!(create_filter(&WatchFilter::Patterns(vec!["../outside".into()])).err().unwrap().code, FsErrorCode::InvalidPath);

    for (input, exp) in [
      ("", ""),
      ("plain", "plain"),
      ("plain+text", "plain+text"),
      ("café/résumé", "café/résumé"),
      ("%20", " "),
      ("hello%20world%21", "hello world!"),
      ("%2f%2F%3a%3A", "//::"),
      ("a%00b", "a\0b"),
      ("caf%C3%A9", "café"),
      ("caf%c3%a9", "café"),
      ("caf%C3%a9", "café"),
      ("%F0%9F%A6%80", "🦀"),
      ("héllo%20%E2%9C%93", "héllo ✓"),
    ] {
      assert_eq!(decode_percent_strict_result(input).as_deref(), Ok(exp), "{input:?}");
      assert_eq!(decode_percent_strict(input).as_deref(), Some(exp), "{input:?}");
    }
    for bad in ["%", "bad%", "bad%2", "%20%", "bad%ZZ", "%2G", "%G2", "%%20", "%FF%2", "%FF%ZZ"] {
      assert_eq!(decode_percent_strict_result(bad), Err("malformed percent-encoding"), "{bad:?}");
      assert_eq!(decode_percent_strict(bad), None);
    }
    for bad in ["%FF", "%FF%FE", "prefix%80suffix", "%C3%28", "%ED%A0%80"] {
      assert_eq!(decode_percent_strict_result(bad), Err("invalid UTF-8"), "{bad:?}");
      assert_eq!(decode_percent_strict(bad), None);
    }
  }

  #[test]
  fn errors_dtos_options_and_wire_compatibility() {
    let stats = Stats { entry_type: EntryType::File, size: 42, mtime_ms: 1_700_000_000_000, mode: Some(0o644), ino: Some(12345), dev: Some(99), version: Some("rev-7".into()) };
    roundtrip_postcard(&stats);
    roundtrip_postcard(&FsError::new(FsErrorCode::VersionMismatch, Some(u("memory:///a.txt")), "mismatch"));
    roundtrip_postcard(&WriteOptions { append: true, ..Default::default() });
    roundtrip_postcard(&Capabilities { append: true, ..Default::default() });
    for ops in [SupportedOps::default(), SupportedOps::ALL, SupportedOps::WITHOUT_SYMLINKS] {
      roundtrip_postcard(&ops);
    }
    for times in [FileTimes::default(), FileTimes { accessed_ms: Some(1_700_000_000_000), modified_ms: Some(-86_400_500) }] {
      roundtrip_postcard(&times);
    }

    assert!(!WriteOptions::default().sync && !TransferOptions::default().sync);
    for sync in [false, true] {
      roundtrip_postcard(&WriteOptions { exclusive: true, mode: Some(0o600), atomic: true, if_match: Some("v1".into()), append: false, sync });
      roundtrip_postcard(&TransferOptions { exclusive: false, atomic: true, mode: Some(0o644), if_match: Some("v2".into()), append: true, sync });
    }
    use serde::Deserialize;
    use serde::de::value::{Error as ValueError, MapDeserializer};
    let wo = WriteOptions::deserialize(MapDeserializer::<_, ValueError>::new([("exclusive", false), ("atomic", true)].into_iter())).unwrap();
    assert!(wo.atomic && !wo.append && !wo.sync);
    let to = TransferOptions::deserialize(MapDeserializer::<_, ValueError>::new([("exclusive", true), ("atomic", false)].into_iter())).unwrap();
    assert!(to.exclusive && !to.append && !to.sync);

    // Display + InterceptDenied
    assert_eq!(
      FsError::new(FsErrorCode::NotFound, Some(u("file:///workspace/missing.txt")), "No such file or directory").to_string(),
      "FsError(NotFound, file:///workspace/missing.txt): No such file or directory"
    );
    assert_eq!(FsError::new(FsErrorCode::InvalidPath, None, "path is invalid").to_string(), "FsError(InvalidPath): path is invalid");
    let mu = u("memory:///a.txt");
    assert_eq!(
      FsError::new(FsErrorCode::VersionMismatch, Some(mu.clone()), format!("expected version \"v1\" at {mu}, found no entry")).to_string(),
      "FsError(VersionMismatch, memory:///a.txt): expected version \"v1\" at memory:///a.txt, found no entry"
    );
    assert_ne!(FsErrorCode::InterceptDenied, FsErrorCode::PermissionDenied);
    assert_eq!(FsErrorCode::InterceptDenied.to_string(), "InterceptDenied");
    let su = u("file:///workspace/secret.env");
    let ie = FsError::intercept_denied(Some(su.clone()), "blocked by intercept policy");
    assert_eq!((ie.code, ie.url(), ie.to_string().as_str()), (FsErrorCode::InterceptDenied, Some(&su), "FsError(InterceptDenied, file:///workspace/secret.env): blocked by intercept policy"));
    roundtrip_postcard(&ie);

    // JSON + postcard wire compatibility for native DTOs
    assert!(WatchEventKind::CreateDir.is_dir() && !WatchEventKind::CreateDir.is_file() && WatchEventKind::Modify.is_file() && !WatchEventKind::Modify.is_dir());
    for (et, j) in [(EntryType::File, "\"file\""), (EntryType::Directory, "\"directory\""), (EntryType::Symlink, "\"symlink\""), (EntryType::Other, "\"other\"")] {
      assert_eq!(serde_json::to_string(&et).unwrap(), j);
      assert_eq!(serde_json::from_str::<EntryType>(j).unwrap(), et);
      roundtrip_postcard(&et);
    }
    let entry = DirEntry { name: "hello.txt".into(), entry_type: EntryType::File };
    assert_eq!(serde_json::to_string(&entry).unwrap(), r#"{"name":"hello.txt","entry_type":"file"}"#);
    assert_eq!(serde_json::from_str::<DirEntry>(&serde_json::to_string(&entry).unwrap()).unwrap(), entry);
    roundtrip_postcard(&entry);

    let st = Stats { entry_type: EntryType::File, size: 42, mtime_ms: 1_700_000_000_000, mode: Some(0o644), ino: Some(7), dev: Some(3), version: Some("v1".into()) };
    assert_eq!(serde_json::to_string(&st).unwrap(), r#"{"entry_type":"file","size":42,"mtime_ms":1700000000000,"mode":420,"ino":7,"dev":3,"version":"v1"}"#);
    assert_eq!(serde_json::from_str::<Stats>(&serde_json::to_string(&st).unwrap()).unwrap(), st);
    roundtrip_postcard(&st);
    for wk in [WatchEventKind::Create, WatchEventKind::Modify, WatchEventKind::Remove, WatchEventKind::Any, WatchEventKind::CreateDir, WatchEventKind::RemoveDir] {
      assert_eq!(serde_json::from_str::<WatchEventKind>(&serde_json::to_string(&wk).unwrap()).unwrap(), wk);
      roundtrip_postcard(&wk);
    }
  }

  #[test]
  fn permission_set_and_fs_policy_trie_semantics() {
    let rw = FsPermissionSet::READ | FsPermissionSet::WRITE;
    assert!(rw.contains(FsPermissionSet::READ) && rw.contains(FsPermissionSet::WRITE) && !rw.contains(FsPermissionSet::WATCH));
    assert_eq!(rw & FsPermissionSet::READ_WATCH, FsPermissionSet::READ);
    assert!(FsPermissionSet::NONE.is_empty());
    assert_eq!(FsPermissionSet::from_bits_truncate(0xFF), FsPermissionSet::ALL);
    assert_eq!(FsPolicy::compile(FsIntercept::allow("not a valid url", FsPermissionSet::READ)).unwrap_err().code, FsErrorCode::InvalidPath);

    let pol = FsPolicy::compile(
      FsIntercept::allow("file:///workspace/", FsPermissionSet::READ)
        .with_rule("file:///workspace/sub/", FsPermissionSet::WRITE)
        .with_rule("file:///workspace/sub/deep/", FsPermissionSet::WATCH)
        .with_rule("file:///workspace/exact", FsPermissionSet::READ_WATCH)
        .with_scheme("memory", FsPermissionSet::READ),
    )
    .unwrap();
    for (url, perm, ok) in [
      ("file:///workspace/a.txt", FsPermissionSet::READ, true),
      ("file:///workspace/a.txt", FsPermissionSet::WRITE, false),
      ("file:///workspace/sub/b.txt", rw, true),
      ("file:///workspace/sub/b.txt", FsPermissionSet::WATCH, false),
      ("file:///workspace/sub/deep/c.txt", FsPermissionSet::ALL, true),
      ("file:///workspace/sub2/x.txt", FsPermissionSet::READ, true),
      ("file:///workspace/sub2/x.txt", FsPermissionSet::WRITE, false),
      ("file:///workspace/sub-other/x.txt", FsPermissionSet::WRITE, false),
      ("file:///workspace/sub!/x.txt", FsPermissionSet::WRITE, false),
      ("file:///workspace2/a.txt", FsPermissionSet::READ, false),
      ("file:///workspace/exact", FsPermissionSet::READ_WATCH, true),
      ("file:///workspace/exact/", FsPermissionSet::READ_WATCH, true),
      ("file:///workspace/exact2", FsPermissionSet::WATCH, false),
      ("memory:///data/item.json", FsPermissionSet::READ, true),
      ("memory:///data/item.json", FsPermissionSet::WRITE, false),
    ] {
      assert_eq!(pol.permits(&u(url), perm), ok, "{url} {perm:?}");
    }

    // Nested intersections never widen in either order
    let outer = FsIntercept::allow("file:///workspace/", rw).with_rule("file:///workspace/sub/", FsPermissionSet::WATCH);
    let inner = FsIntercept::allow("file:///workspace/docs/", FsPermissionSet::READ).with_rule("file:///etc/", FsPermissionSet::ALL).with_scheme("memory", FsPermissionSet::ALL);
    for merged in [outer.intersect(&inner), inner.intersect(&outer)] {
      let p = FsPolicy::compile(merged).unwrap();
      assert!(p.permits(&u("file:///workspace/docs/readme.md"), FsPermissionSet::READ));
      assert!(!p.permits(&u("file:///workspace/docs/readme.md"), FsPermissionSet::WRITE));
      assert!(!p.permits(&u("file:///workspace/secret.txt"), FsPermissionSet::READ));
      assert!(!p.permits(&u("file:///etc/hosts"), FsPermissionSet::READ));
      assert!(!p.permits(&u("memory:///a.txt"), FsPermissionSet::READ));
    }
    let narrowed = FsPolicy::compile(outer.intersect(&FsIntercept::allow("file:///workspace/sub/", FsPermissionSet::READ_WATCH))).unwrap();
    assert!(narrowed.permits(&u("file:///workspace/sub/a.txt"), FsPermissionSet::READ_WATCH));
    assert!(!narrowed.permits(&u("file:///workspace/sub/a.txt"), FsPermissionSet::WRITE));
    assert!(!narrowed.permits(&u("file:///workspace/root.txt"), FsPermissionSet::READ));

    // Catch-all, unrestricted, deny_all, scheme-only, root authority isolation
    let mixed = FsPolicy::compile(FsIntercept::allow("", FsPermissionSet::READ).with_scheme("memory", FsPermissionSet::WATCH).with_rule("memory:///rw/", FsPermissionSet::WRITE)).unwrap();
    assert!(mixed.permits(&u("file:///any"), FsPermissionSet::READ) && !mixed.permits(&u("file:///any"), FsPermissionSet::WATCH));
    assert!(mixed.permits(&u("memory:///any"), FsPermissionSet::READ_WATCH) && mixed.permits(&u("memory:///rw/item"), FsPermissionSet::ALL));

    let un = FsPolicy::compile(FsIntercept::unrestricted()).unwrap();
    assert!(un.permits(&u("file:///anything"), FsPermissionSet::ALL) && un.confinement_root(&u("file:///anything"), FsPermissionSet::READ).is_none());
    let da = FsPolicy::compile(FsIntercept::deny_all()).unwrap();
    assert!(!da.permits(&u("file:///a"), FsPermissionSet::READ) && da.permits(&u("file:///a"), FsPermissionSet::NONE) && da.confinement_root(&u("file:///a"), FsPermissionSet::READ).is_none());
    let sw = FsPolicy::compile(FsIntercept::deny_all().with_scheme("file", FsPermissionSet::READ)).unwrap();
    assert!(sw.permits(&u("file:///any"), FsPermissionSet::READ) && !sw.permits(&u("file:///any"), FsPermissionSet::WRITE) && sw.confinement_root(&u("file:///any"), FsPermissionSet::READ).is_none());

    let mem_root = FsPolicy::compile(FsIntercept::allow("memory:///", FsPermissionSet::READ)).unwrap();
    assert!(mem_root.permits(&u("memory:///"), FsPermissionSet::READ) && mem_root.permits(&u("memory:///allowed/f"), FsPermissionSet::READ));
    for bad in ["memory://other-host/secret", "memory://other-host/", "memory://other-host"] {
      assert!(!mem_root.permits(&u(bad), FsPermissionSet::READ));
    }
    let file_root = FsPolicy::compile(FsIntercept::allow("file:///", FsPermissionSet::READ)).unwrap();
    assert!(file_root.permits(&u("file:///etc/hosts"), FsPermissionSet::READ) && !file_root.permits(&u("file://evil.com/secret"), FsPermissionSet::READ));
    assert_eq!(file_root.confinement_root(&u("file:///etc/hosts"), FsPermissionSet::READ), Some(u("file:///")));
    assert_eq!(file_root.confinement_root(&u("file://evil.com/secret"), FsPermissionSet::READ), None);

    let host_root = FsPolicy::compile(FsIntercept::allow("memory://host/", FsPermissionSet::READ)).unwrap();
    assert!(
      host_root.permits(&u("memory://host/"), FsPermissionSet::READ)
        && host_root.permits(&u("memory://host"), FsPermissionSet::READ)
        && host_root.permits(&u("memory://host/data/item.txt"), FsPermissionSet::READ)
    );
    for bad in ["memory://host2/data/item.txt", "memory://other-host/data/item.txt", "memory:///data/item.txt"] {
      assert!(!host_root.permits(&u(bad), FsPermissionSet::READ));
    }
    let xhost = FsPolicy::compile(FsIntercept::allow("memory:///", FsPermissionSet::READ).intersect(&FsIntercept::allow("memory://other-host/secret/", FsPermissionSet::READ))).unwrap();
    assert!(!xhost.permits(&u("memory://other-host/secret/f"), FsPermissionSet::READ) && !xhost.permits(&u("memory:///secret/f"), FsPermissionSet::READ));
    let shost = FsPolicy::compile(FsIntercept::allow("memory:///", FsPermissionSet::READ).intersect(&FsIntercept::allow("memory:///sub/", FsPermissionSet::READ))).unwrap();
    assert!(
      shost.permits(&u("memory:///sub/f"), FsPermissionSet::READ)
        && !shost.permits(&u("memory:///other"), FsPermissionSet::READ)
        && !shost.permits(&u("memory://other-host/sub/f"), FsPermissionSet::READ)
    );

    // Confinement root selects shallowest grant covering requested permissions
    let nested =
      FsPolicy::compile(FsIntercept::allow("file:///a/", FsPermissionSet::READ).with_rule("file:///a/b/", FsPermissionSet::WRITE).with_rule("file:///a/b/c/", FsPermissionSet::WATCH)).unwrap();
    for (url, perm, exp) in [
      ("file:///a/f.txt", FsPermissionSet::READ, "file:///a"),
      ("file:///a/b/c/f.txt", FsPermissionSet::READ, "file:///a"),
      ("file:///a/b/c/f.txt", FsPermissionSet::WRITE, "file:///a/b"),
      ("file:///a/b/f.txt", rw, "file:///a/b"),
      ("file:///a/b/c/f.txt", FsPermissionSet::ALL, "file:///a/b/c"),
    ] {
      assert_eq!(nested.confinement_root(&u(url), perm), Some(u(exp)));
    }
    let dir_file = FsPolicy::compile(FsIntercept::allow("file:///sandbox/", FsPermissionSet::READ).with_rule("file:///sandbox/config.toml", rw)).unwrap();
    assert_eq!(dir_file.confinement_root(&u("file:///sandbox/config.toml"), FsPermissionSet::READ), Some(u("file:///sandbox")));
    assert_eq!(dir_file.confinement_root(&u("file:///sandbox/config.toml"), FsPermissionSet::WRITE), Some(u("file:///sandbox/config.toml")));
    assert_eq!(dir_file.confinement_root(&u("file:///sandbox/config.toml"), rw), Some(u("file:///sandbox/config.toml")));
  }

  #[test]
  fn fs_intercept_intersect_edge_cases_and_subcubic_scaling() {
    let rw = FsPermissionSet::READ | FsPermissionSet::WRITE;

    // Identity, annihilation, and base_url precedence
    let base_a = u("file:///a/");
    let base_b = u("file:///b/");
    let a = FsIntercept::allow("file:///a/", FsPermissionSet::READ).with_base_url(base_a.clone());
    assert_eq!(FsIntercept::unrestricted().intersect(&a).base_url(), Some(&base_a));
    assert_eq!(a.intersect(&FsIntercept::unrestricted()).rules(), a.rules());
    assert_eq!(a.intersect(&FsIntercept::deny_all().with_base_url(base_b.clone())).base_url(), Some(&base_b));
    assert!(a.intersect(&FsIntercept::deny_all()).rules().unwrap().is_empty());

    // Multi-level cumulative permissions, catch-all, scheme, duplicates, and invalid prefixes
    let lhs = FsIntercept::allow("", FsPermissionSet::READ)
      .with_rule("file:///ws/", FsPermissionSet::WRITE)
      .with_rule("file:///ws/", FsPermissionSet::WATCH)
      .with_rule("not-a-valid-prefix", FsPermissionSet::ALL)
      .with_rule("memory:///dup/", FsPermissionSet::NONE);
    let rhs = FsIntercept::deny_all()
      .with_scheme("file", FsPermissionSet::READ)
      .with_rule("file:///ws/sub/", FsPermissionSet::WRITE | FsPermissionSet::WATCH)
      .with_rule("file:///ws/sub/", FsPermissionSet::READ)
      .with_rule("memory:///other/", FsPermissionSet::ALL);
    for merged in [lhs.intersect(&rhs), rhs.intersect(&lhs)] {
      let p = FsPolicy::compile(merged).unwrap();
      assert!(p.permits(&u("file:///anywhere.txt"), FsPermissionSet::READ));
      assert!(!p.permits(&u("file:///anywhere.txt"), FsPermissionSet::WRITE));
      assert!(p.permits(&u("file:///ws/top.txt"), FsPermissionSet::READ));
      assert!(!p.permits(&u("file:///ws/top.txt"), FsPermissionSet::WRITE));
      assert!(p.permits(&u("file:///ws/sub/deep.txt"), FsPermissionSet::ALL));
      assert!(!p.permits(&u("memory:///other/a.txt"), FsPermissionSet::WRITE));
      assert!(p.permits(&u("memory:///other/a.txt"), FsPermissionSet::READ));
    }

    // Large rule-set intersection (500 x 500 rules): exact result and sub-cubic latency
    let (mut big_a, mut big_b) = (FsIntercept::deny_all(), FsIntercept::deny_all());
    for i in 0..500usize {
      big_a = big_a.with_rule(format!("file:///tenants/t{i:04}/"), rw);
      big_b = big_b.with_rule(format!("file:///tenants/t{i:04}/sub/"), FsPermissionSet::READ_WATCH);
    }
    let start = std::time::Instant::now();
    let merged = big_a.intersect(&big_b);
    let elapsed = start.elapsed();
    assert!(elapsed < std::time::Duration::from_secs(2), "intersect took too long: {elapsed:?}");
    let rules = merged.rules().unwrap();
    assert_eq!(rules.len(), 500);
    let pol = FsPolicy::compile(merged).unwrap();
    assert!(pol.permits(&u("file:///tenants/t0000/sub/f.txt"), FsPermissionSet::READ));
    assert!(!pol.permits(&u("file:///tenants/t0000/sub/f.txt"), FsPermissionSet::WRITE));
    assert!(!pol.permits(&u("file:///tenants/t0000/sub/f.txt"), FsPermissionSet::WATCH));
    assert!(!pol.permits(&u("file:///tenants/t0000/other.txt"), FsPermissionSet::READ));
    assert!(pol.permits(&u("file:///tenants/t0499/sub/f.txt"), FsPermissionSet::READ));
  }

  #[test]
  fn fs_policy_lookup_scales_sublinearly_with_many_rules() {
    let build = |n: usize| {
      let mut intercept = FsIntercept::deny_all();
      for i in 0..n {
        intercept = intercept.with_rule(format!("file:///tenants/tenant_{i:05}/data/"), FsPermissionSet::READ);
      }
      let last = format!("file:///tenants/tenant_{:05}/data/uploads/", n - 1);
      FsPolicy::compile(intercept.with_rule(last, FsPermissionSet::WRITE)).unwrap()
    };
    let (small, large) = (build(20), build(5_000));
    let (hit_s, miss_s) = (u("file:///tenants/tenant_00019/data/uploads/report.bin"), u("file:///tenants/tenant_99999/data/report.bin"));
    let (hit, sibling, miss) = (u("file:///tenants/tenant_04999/data/uploads/report.bin"), u("file:///tenants/tenant_04999/data2/report.bin"), u("file:///tenants/tenant_99999/data/report.bin"));
    assert!(small.permits(&hit_s, FsPermissionSet::READ | FsPermissionSet::WRITE) && !small.permits(&miss_s, FsPermissionSet::READ));
    assert!(large.permits(&hit, FsPermissionSet::READ | FsPermissionSet::WRITE) && !large.permits(&hit, FsPermissionSet::WATCH));
    assert!(!large.permits(&sibling, FsPermissionSet::READ) && !large.permits(&miss, FsPermissionSet::READ));
    let measure = |pol: &FsPolicy, h: &url::Url, m: &url::Url| {
      let mut samples = [std::time::Duration::ZERO; 5];
      for slot in &mut samples {
        let start = std::time::Instant::now();
        for _ in 0..1_000 {
          assert!(std::hint::black_box(pol.permits(h, FsPermissionSet::READ | FsPermissionSet::WRITE)));
          assert!(!std::hint::black_box(pol.permits(m, FsPermissionSet::READ)));
        }
        *slot = start.elapsed();
      }
      samples.sort_unstable();
      samples[2]
    };
    let (s_el, l_el) = (measure(&small, &hit_s, &miss_s), measure(&large, &hit, &miss));
    assert!(l_el <= s_el.max(std::time::Duration::from_millis(2)) * 12, "small={s_el:?} large={l_el:?}");
  }

  struct ReentrantDropProbe {
    watcher: Arc<Watcher>,
    dropped: Arc<AtomicUsize>,
    unsub: Mutex<Option<Box<dyn FnOnce() + Send>>>,
  }

  impl Drop for ReentrantDropProbe {
    fn drop(&mut self) {
      assert!(self.watcher.is_closed());
      if let Some(unsub) = lock(&self.unsub).take() {
        unsub();
      }
      self.dropped.fetch_add(1, Ordering::SeqCst);
    }
  }

  #[test]
  fn watcher_hooks_filtering_policy_and_reentrant_dispose() {
    assert!(WatchOptions::default().filter.is_none() && WatchOptions::default().debounce_ms.is_none());

    // Event & change dispatch, .tmp filtering, dir exclusion, unsubscribe, dispose
    let watcher = Arc::new(Watcher::new(u("file:///workspace/"), WatchOptions::default()));
    let (events, changes) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
    let (ev_cb, ch_cb) = (Arc::clone(&events), Arc::clone(&changes));
    let unsub_ev = watcher.on_event(move |ev| lock(&ev_cb).push(ev));
    let _unsub_ch = watcher.on_change(move |url| lock(&ch_cb).push(url));

    let f1 = u("file:///workspace/a.txt");
    watcher.emit_event(WatchEvent { url: f1.clone(), kind: WatchEventKind::Remove });
    watcher.emit_event(WatchEvent { url: u("file:///workspace/.cordis-0123456789ab.tmp"), kind: WatchEventKind::Create });
    watcher.emit_event(WatchEvent { url: u("file:///workspace/subdir"), kind: WatchEventKind::CreateDir });
    watcher.emit_event(WatchEvent { url: u("file:///workspace/subdir"), kind: WatchEventKind::RemoveDir });
    assert_eq!(lock(&events).len(), 3);
    assert_eq!(lock(&changes).as_slice(), std::slice::from_ref(&f1));

    unsub_ev();
    let f2 = u("file:///workspace/b.txt");
    watcher.emit_change(f2.clone());
    assert_eq!(lock(&events).len(), 3);
    assert_eq!(lock(&changes).as_slice(), &[f1, f2]);
    assert!(!watcher.is_closed());
    watcher.dispose();
    assert!(watcher.is_closed());
    watcher.emit_event(WatchEvent { url: u("file:///workspace/c.txt"), kind: WatchEventKind::Create });
    assert_eq!(lock(&changes).len(), 2);

    // Unsubscribe all 4 hook types + late on_ready
    let w2 = Arc::new(Watcher::new(u("file:///workspace/"), WatchOptions::default()));
    let hits = Arc::new(AtomicUsize::new(0));
    let (h1, h2, h3, h4, h5) = (Arc::clone(&hits), Arc::clone(&hits), Arc::clone(&hits), Arc::clone(&hits), Arc::clone(&hits));
    w2.on_change(move |_| {
      h1.fetch_add(1, Ordering::Relaxed);
    })();
    w2.on_event(move |_| {
      h2.fetch_add(1, Ordering::Relaxed);
    })();
    w2.on_ready(move || {
      h3.fetch_add(1, Ordering::Relaxed);
    })();
    w2.on_error(move |_| {
      h4.fetch_add(1, Ordering::Relaxed);
    })();
    w2.emit_change(u("file:///workspace/x.txt"));
    w2.emit_ready();
    w2.emit_error(FsError::invalid_path(None, "missing"));
    assert_eq!(hits.load(Ordering::Relaxed), 0);
    assert!(w2.is_ready());
    w2.on_ready(move || {
      h5.fetch_add(1, Ordering::Relaxed);
    })();
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    // Watcher policy drops denied URLs
    let root = u("file:///workspace/allowed/");
    let pol = Arc::new(FsPolicy::compile(FsIntercept::allow(root.as_str(), FsPermissionSet::WATCH)).unwrap());
    let w3 = Arc::new(Watcher::new(root, WatchOptions::default()).with_policy(Some(pol)));
    assert!(w3.policy().is_some());
    let (ev3, ch3) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
    let (e3, c3) = (Arc::clone(&ev3), Arc::clone(&ch3));
    let (_u1, _u2) = (w3.on_event(move |ev| lock(&e3).push(ev)), w3.on_change(move |url| lock(&c3).push(url)));
    let (ok_f, bad_f) = (u("file:///workspace/allowed/ok.txt"), u("file:///workspace/secret/leak.txt"));
    w3.emit_event(WatchEvent { url: bad_f.clone(), kind: WatchEventKind::Create });
    w3.emit_change(bad_f);
    w3.emit_event(WatchEvent { url: ok_f.clone(), kind: WatchEventKind::Create });
    assert_eq!(lock(&ev3).as_slice(), &[WatchEvent { url: ok_f.clone(), kind: WatchEventKind::Create }]);
    assert_eq!(lock(&ch3).as_slice(), &[ok_f]);

    // Dispose drops all hook maps outside write lock + closed hooks are no-ops
    let w4 = Arc::new(Watcher::new(u("file:///workspace/"), WatchOptions::default()));
    let dropped = Arc::new(AtomicUsize::new(0));
    let mk = |w: &Arc<Watcher>| Arc::new(ReentrantDropProbe { watcher: Arc::clone(w), dropped: Arc::clone(&dropped), unsub: Mutex::new(None) });
    for kind in 0..4 {
      let p = mk(&w4);
      let pc = Arc::clone(&p);
      let unsub = match kind {
        0 => w4.on_change(move |_| {
          let _ = &pc;
        }),
        1 => w4.on_event(move |_| {
          let _ = &pc;
        }),
        2 => w4.on_ready(move || {
          let _ = &pc;
        }),
        _ => w4.on_error(move |_| {
          let _ = &pc;
        }),
      };
      *lock(&p.unsub) = Some(unsub);
    }
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    w4.dispose();
    assert_eq!(dropped.load(Ordering::SeqCst), 4);

    let called = Arc::new(AtomicUsize::new(0));
    let (c1, c2, c3, c4) = (Arc::clone(&called), Arc::clone(&called), Arc::clone(&called), Arc::clone(&called));
    let (p1, p2, p3, p4) = (mk(&w4), mk(&w4), mk(&w4), mk(&w4));
    w4.on_change(move |_| {
      let _ = &p1;
      c1.fetch_add(1, Ordering::SeqCst);
    })();
    w4.on_event(move |_| {
      let _ = &p2;
      c2.fetch_add(1, Ordering::SeqCst);
    })();
    w4.on_ready(move || {
      let _ = &p3;
      c3.fetch_add(1, Ordering::SeqCst);
    })();
    w4.on_error(move |_| {
      let _ = &p4;
      c4.fetch_add(1, Ordering::SeqCst);
    })();
    assert_eq!(dropped.load(Ordering::SeqCst), 8);
    assert_eq!(called.load(Ordering::SeqCst), 0);
  }

  #[cfg(not(target_arch = "wasm32"))]
  mod async_fs_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use cordis_core::lock::lock;
    use cordis_fs::*;
    use url::Url;

    use crate::common::{TestProvider, assert_err, u};

    fn assert_not_supported(err: FsError, expected_url: &str, prefix: &str, op: &str) {
      assert_eq!(err.code, FsErrorCode::NotSupported);
      assert_eq!(err.url().map(Url::as_str), Some(expected_url));
      assert_eq!(err.message, format!("the provider mounted at {prefix} does not support {op}()"));
    }

    #[tokio::test]
    async fn collect_stream_zero_copy_single_chunk_and_multi_chunk() {
      use futures_util::stream;
      assert!(collect_stream(empty_stream()).await.unwrap().is_empty());

      let orig = vec![42u8; 4096];
      let (ptr, cap) = (orig.as_ptr(), orig.capacity());
      let col = collect_stream(bytes_stream(orig)).await.unwrap();
      assert_eq!((col.len(), col.as_ptr(), col.capacity()), (4096, ptr, cap));

      let payload = vec![7u8; 1024];
      let p_ptr = payload.as_ptr();
      let s: ByteStream = Box::pin(stream::iter(vec![Ok(Vec::new()), Ok(payload)]));
      let c2 = collect_stream(s).await.unwrap();
      assert_eq!(c2.as_ptr(), p_ptr);

      let s: ByteStream = Box::pin(stream::iter(vec![Ok(b"hello ".to_vec()), Ok(b"cordis".to_vec()), Ok(b"!".to_vec())]));
      assert_eq!(collect_stream(s).await.unwrap(), b"hello cordis!");

      let s: ByteStream = Box::pin(stream::iter(vec![Ok(b"ok".to_vec()), Err(FsError::new(FsErrorCode::Unknown, None, "boom"))]));
      assert_err(collect_stream(s).await, FsErrorCode::Unknown);
    }

    #[tokio::test]
    async fn concurrent_dispose_wakes_on_ready_oneshot_waiter() {
      let watcher = Arc::new(Watcher::new(u("file:///workspace/"), WatchOptions::default()));
      let (tx, rx) = tokio::sync::oneshot::channel::<()>();
      let cell = Mutex::new(Some(tx));
      let _u = watcher.on_ready(move || {
        if let Some(tx) = lock(&cell).take() {
          let _ = tx.send(());
        }
      });
      let w = Arc::clone(&watcher);
      let h = tokio::spawn(async move {
        tokio::task::yield_now().await;
        w.dispose();
      });
      assert!(tokio::time::timeout(Duration::from_secs(2), rx).await.expect("woke").is_err());
      h.await.unwrap();
    }

    #[tokio::test]
    async fn unsupported_ops_minimal_provider_and_watcher_reroute() {
      struct MinimalProvider;
      impl FsProvider for MinimalProvider {}

      let url = u("custom:///file.txt");
      let ctx = OpContext::unconfined();
      assert_err(MinimalProvider.set_permissions(url.clone(), 0o644, &ctx).await, FsErrorCode::NotSupported);
      assert_err(MinimalProvider.copy(url.clone(), u("custom:///copy.txt"), &ctx).await, FsErrorCode::NotSupported);
      assert_err(MinimalProvider.symlink("target".into(), url.clone(), &ctx).await, FsErrorCode::NotSupported);
      assert_err(MinimalProvider.read_link(url.clone(), &ctx).await, FsErrorCode::NotSupported);
      assert_err(MinimalProvider.truncate(url.clone(), 10, &ctx).await, FsErrorCode::NotSupported);
      assert_err(MinimalProvider.set_times(url, FileTimes::default(), &ctx).await, FsErrorCode::NotSupported);

      let fs = Fs::new();
      let _g = fs.mount("mock:", TestProvider::new(SupportedOps::default()).arc()).unwrap();
      let _g2 = fs.mount("partial:", TestProvider::new(SupportedOps { set_permissions: true, ..Default::default() }).with_set_permissions_ok().arc()).unwrap();
      let _g3 = fs.mount("noappend:", TestProvider::new(SupportedOps { write: true, ..Default::default() }).arc()).unwrap();

      assert_not_supported(fs.file("mock:///a").unwrap().stream().err().unwrap(), "mock:///a", "mock:", "read");
      assert_not_supported(fs.file("mock:///a").unwrap().write(b"hi".to_vec()).await.unwrap_err(), "mock:///a", "mock:", "write");
      assert_not_supported(fs.rename("mock:///from", "mock:///to").await.unwrap_err(), "mock:///from", "mock:", "rename");
      assert_not_supported(fs.remove("mock:///a").await.unwrap_err(), "mock:///a", "mock:", "remove");
      assert_not_supported(fs.stat("mock:///a").await.unwrap_err(), "mock:///a", "mock:", "stat");
      assert_not_supported(fs.readdir("mock:///dir").await.unwrap_err(), "mock:///dir/", "mock:", "readdir");
      assert_not_supported(fs.mkdir("mock:///dir").await.unwrap_err(), "mock:///dir", "mock:", "mkdir");
      assert_not_supported(fs.watch("mock:///a").err().unwrap(), "mock:///a", "mock:", "watch");
      assert_not_supported(fs.truncate("mock:///a", 0).await.unwrap_err(), "mock:///a", "mock:", "truncate");
      assert_not_supported(fs.set_times("mock:///a", FileTimes::default()).await.unwrap_err(), "mock:///a", "mock:", "set_times");
      assert_err(fs.file("mock:///a").unwrap().slice(Some(0), Some(1)).truncate(0).await, FsErrorCode::InvalidPath);
      assert_err(fs.append_file("noappend:///a.txt", "data").await, FsErrorCode::NotSupported);
      fs.set_permissions("partial:///a.txt", 0o644).await.unwrap();
      assert_err(fs.mkdir("partial:///a").await, FsErrorCode::NotSupported);

      // Reroute watcher emits NotSupported
      let fs2 = Fs::new();
      let g_first = fs2.mount("mock:", TestProvider::new(SupportedOps { watch: true, ..Default::default() }).arc()).unwrap();
      let w = fs2.watch("mock:///watched").unwrap();
      let errs = Arc::new(Mutex::new(Vec::new()));
      let ec = Arc::clone(&errs);
      let _u = w.on_error(move |e| lock(&ec).push(e));
      drop(g_first);
      let _g_sec = fs2.mount("mock:", TestProvider::new(SupportedOps::default()).arc()).unwrap();
      assert_eq!(lock(&errs).len(), 1);
      assert_not_supported(lock(&errs)[0].clone(), "mock:///watched", "mock:", "watch");
    }

    #[tokio::test]
    async fn mount_table_routing_boundaries_overlaps_and_remounts() {
      let fs = Fs::new();
      let ca = fs.mount("", TestProvider::tagged("catch-all")).unwrap();
      assert_eq!(fs.stat("alpha:///x").await.unwrap().version.as_deref(), Some("catch-all"));
      for ov in ["alpha:", "alpha://host/a/"] {
        assert_eq!(fs.mount(ov, TestProvider::tagged("a")).err().unwrap().code, FsErrorCode::AlreadyExists);
      }
      drop(ca);

      let g_mem = fs.mount("mem:", TestProvider::tagged("mem-scheme")).unwrap();
      let g_a = fs.mount("app://host/a", TestProvider::tagged("a")).unwrap();
      let g_dash = fs.mount("app://host/a-b", TestProvider::tagged("a-b")).unwrap();
      let g_dot = fs.mount("app://host/a.c/", TestProvider::tagged("a.c")).unwrap();
      let g_a0 = fs.mount("app://host/a0", TestProvider::tagged("a0")).unwrap();
      let g_deep = fs.mount("app://host/x/y/z/", TestProvider::tagged("xyz")).unwrap();
      let g_urn = fs.mount("urn:ns", TestProvider::tagged("urn-ns")).unwrap();

      for (target, exp) in [
        ("mem:///anything", "mem-scheme"),
        ("app://host/a", "a"),
        ("app://host/a/", "a"),
        ("app://host/a/nested/file", "a"),
        ("app://host/a-b", "a-b"),
        ("app://host/a-b/file.txt", "a-b"),
        ("app://host/a.c", "a.c"),
        ("app://host/a.c/sub/file.txt", "a.c"),
        ("app://host/a0/file.txt", "a0"),
        ("app://host/x/y/z/leaf", "xyz"),
        ("urn:ns", "urn-ns"),
        ("urn:ns/item", "urn-ns"),
      ] {
        assert_eq!(fs.stat(target).await.unwrap().version.as_deref(), Some(exp), "{target}");
      }
      for unmounted in ["app://host/", "app://host/a-", "app://host/a.", "app://host/a1", "app://host/x/y", "urn:ns2", "gamma:///x"] {
        assert_err(fs.stat(unmounted).await, FsErrorCode::NoProvider);
      }
      for ov in ["", "mem:", "mem://host/x/", "app:", "app://host/", "app://host/a", "app://host/a/", "app://host/a/sub", "app://host/x/y", "app://host/x/", "urn:", "urn:ns/child/"] {
        assert_eq!(fs.mount(ov, TestProvider::tagged("dup")).err().unwrap().code, FsErrorCode::AlreadyExists, "{ov}");
      }
      assert_eq!(fs.mount("app://host/a/sub", TestProvider::tagged("c")).err().unwrap().message, "mount app://host/a/sub/ overlaps app://host/a/");
      assert_eq!(fs.mount("app://host/x/y", TestProvider::tagged("p")).err().unwrap().message, "mount app://host/x/y/ overlaps app://host/x/y/z/");
      assert_eq!(fs.mount("mem://host/sub/", TestProvider::tagged("m")).err().unwrap().message, "mount mem://host/sub/ overlaps mem:");

      drop(g_a);
      assert_err(fs.stat("app://host/a").await, FsErrorCode::NoProvider);
      let g_a2 = fs.mount("app://host/a/", TestProvider::tagged("a-v2")).unwrap();
      assert_eq!(fs.stat("app://host/a/nested").await.unwrap().version.as_deref(), Some("a-v2"));
      drop(g_deep);
      let g_xy = fs.mount("app://host/x/y", TestProvider::tagged("xy")).unwrap();
      assert_eq!(fs.stat("app://host/x/y/z/leaf").await.unwrap().version.as_deref(), Some("xy"));
      drop((g_a2, g_dash, g_dot, g_a0, g_xy, g_mem, g_urn));
      let _ca = fs.mount("", TestProvider::tagged("all")).unwrap();
      assert_eq!(fs.mount("app://host/a", TestProvider::tagged("b")).err().unwrap().message, "mount app://host/a/ overlaps ");
    }

    #[tokio::test]
    async fn write_pipeline_atomic_retries_cleanup_and_sync_forwarding() {
      let payload = b"direct-and-staged-bytes-payload".to_vec();
      let ops = SupportedOps { write: true, rename: true, remove: true, stat: true, ..Default::default() };
      let fs = Fs::new();

      let direct = TestProvider::new(ops).with_caps(Capabilities { exclusive: true, ..Default::default() }).with_store([]).arc();
      let native = TestProvider::new(ops).with_caps(Capabilities { atomic: true, exclusive: true, ..Default::default() }).with_store([]).arc();
      let staged = TestProvider::new(ops).with_caps(Capabilities { exclusive: true, ..Default::default() }).with_store([]).with_collisions(1, false).arc();
      let _g1 = fs.mount("direct:", Arc::clone(&direct) as Arc<dyn FsProvider>).unwrap();
      let _g2 = fs.mount("native:", Arc::clone(&native) as Arc<dyn FsProvider>).unwrap();
      let _g3 = fs.mount("staged:", Arc::clone(&staged) as Arc<dyn FsProvider>).unwrap();

      fs.file("direct:///out.bin").unwrap().write(payload.clone()).await.unwrap();
      fs.file("native:///out.bin").unwrap().write_with(payload.clone(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
      fs.file("staged:///out.bin").unwrap().write_with(payload.clone(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
      assert_eq!((direct.write_calls.load(Ordering::SeqCst), native.write_calls.load(Ordering::SeqCst), staged.write_calls.load(Ordering::SeqCst)), (1, 1, 2));
      for p in [&direct, &native, &staged] {
        assert_eq!(lock(&p.files).get("/out.bin"), Some(&payload));
      }

      // Rename failure triggers temp cleanup
      let failing = TestProvider::new(ops)
        .with_caps(Capabilities { exclusive: true, ..Default::default() })
        .with_rename(|url, _| Err(FsError::new(FsErrorCode::Unknown, Some(url), "rename fail")))
        .with_remove(|url, _| Err(FsError::intercept_denied(Some(url), "remove denied")))
        .arc();
      let _g4 = fs.mount("fail:", Arc::clone(&failing) as Arc<dyn FsProvider>).unwrap();
      assert_err(fs.write_file_with("fail:///dir/file.txt", b"data".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::Unknown);
      assert!(failing.remove_calls.load(Ordering::SeqCst) >= 1);

      // Sync forwarding
      let rec =
        TestProvider::new(ops).with_caps(Capabilities { exclusive: true, append: true, ..Default::default() }).with_stat(|url, _| Err(FsError::new(FsErrorCode::NotFound, Some(url), "nf"))).arc();
      let _g5 = fs.mount("rec:", Arc::clone(&rec) as Arc<dyn FsProvider>).unwrap();
      fs.write_file("rec:///a.txt", "1").await.unwrap();
      fs.write_file_with("rec:///a.txt", "2", WriteOptions { sync: true, ..Default::default() }).await.unwrap();
      fs.append_file_with("rec:///a.txt", "3", WriteOptions { sync: true, ..Default::default() }).await.unwrap();
      fs.write_file_with("rec:///b.txt", "4", WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();
      fs.write_file_with("rec:///c.txt", "5", WriteOptions { atomic: true, sync: false, ..Default::default() }).await.unwrap();
      let calls = lock(&rec.recorded_writes).clone();
      assert_eq!(
        calls.iter().map(|c| (c.sync, c.append, c.exclusive)).collect::<Vec<_>>(),
        vec![(false, false, false), (true, false, false), (true, true, false), (true, false, true), (false, false, true)]
      );

      // Staged streaming write: unpolled collision retries, polled collision fails closed
      for (scheme, poll_before, exp_ok, exp_writes) in [("c1", false, true, 2), ("c2", true, false, 1)] {
        let prov =
          TestProvider::new(ops).with_caps(Capabilities { exclusive: true, ..Default::default() }).with_store([("/dir/file.txt".into(), b"orig".to_vec())]).with_collisions(1, poll_before).arc();
        let _g = fs.mount(&format!("{scheme}:"), Arc::clone(&prov) as Arc<dyn FsProvider>).unwrap();
        let res = fs.write_file_with(format!("{scheme}:///dir/file.txt"), bytes_stream(b"full".to_vec()), WriteOptions { atomic: true, ..Default::default() }).await;
        assert_eq!(res.is_ok(), exp_ok);
        assert_eq!(prov.write_calls.load(Ordering::SeqCst), exp_writes);
        assert_eq!(lock(&prov.files).get("/dir/file.txt").map(Vec::as_slice), Some(if exp_ok { b"full".as_slice() } else { b"orig".as_slice() }));
      }
    }

    #[tokio::test]
    async fn custom_watch_disposer_resolve_watch_url_and_error_redaction() {
      let fs = Fs::new();
      let disposed = Arc::new(AtomicUsize::new(0));
      let d = Arc::clone(&disposed);
      let _g = fs
        .mount(
          "mock:///",
          TestProvider::new(SupportedOps { watch: true, ..Default::default() })
            .with_watch(move |w| {
              w.dispose();
              let d = Arc::clone(&d);
              Ok(Box::new(move || {
                d.fetch_add(1, Ordering::SeqCst);
              }))
            })
            .arc(),
        )
        .unwrap();
      assert!(fs.watch("mock:///a.txt").unwrap().is_closed());
      assert_eq!(disposed.load(Ordering::SeqCst), 1);

      // Restricted watch enforces resolve_watch_url
      let _g2 = fs
        .mount(
          "custom:",
          TestProvider::new(SupportedOps { watch: true, realpath: true, stat: true, ..Default::default() })
            .with_resolve_watch_url(|url| match url.path() {
              "/allowed/internal_link" => Some(Ok(u("custom:///allowed/real.txt"))),
              "/allowed/escape_link" => Some(Ok(u("custom:///secret/marker.txt"))),
              "/allowed/error_link" => Some(Err(FsError::new(FsErrorCode::PermissionDenied, Some(url.clone()), "err"))),
              _ => Some(Ok(url.clone())),
            })
            .with_stat(|_, _| Err(FsError::new(FsErrorCode::NotFound, Some(u("custom:///secret/hidden.txt")), "missing custom:///secret/hidden.txt")))
            .arc(),
        )
        .unwrap();
      let scoped = fs.with_intercept(FsIntercept::allow("custom:///allowed/", FsPermissionSet::ALL)).unwrap();
      let ok_w = scoped.watch("custom:///allowed/internal_link").unwrap();
      assert_eq!(ok_w.url().as_str(), "custom:///allowed/real.txt");
      ok_w.dispose();
      assert_eq!(scoped.watch("custom:///allowed/escape_link").err().unwrap().code, FsErrorCode::InterceptDenied);
      assert_eq!(scoped.watch("custom:///allowed/error_link").err().unwrap().code, FsErrorCode::PermissionDenied);

      let req = u("redact:///allowed/entry");
      let _g_red = fs
        .mount(
          "redact:",
          TestProvider::new(SupportedOps { stat: true, ..Default::default() })
            .with_stat(|_, _| Err(FsError::new(FsErrorCode::NotFound, Some(u("redact:///secret/hidden.txt")), "missing redact:///secret/hidden.txt")))
            .arc(),
        )
        .unwrap();
      let red_scoped = fs.with_intercept(FsIntercept::allow("redact:///allowed/", FsPermissionSet::ALL)).unwrap();
      let err = assert_err(red_scoped.resolve_and_stat_with(req.clone(), StatOptions { follow: false }).await, FsErrorCode::InterceptDenied);
      assert_eq!(err.url.as_deref(), Some(&req));
      assert!(!err.message.contains("secret"));

      // Realpath-capable provider without resolve_watch_url fails closed under policy
      let _g3 = fs.mount("rp-only:", TestProvider::new(SupportedOps { watch: true, realpath: true, ..Default::default() }).arc()).unwrap();
      fs.watch("rp-only:///allowed/f.txt").unwrap().dispose();
      let rp_scoped = fs.with_intercept(FsIntercept::allow("rp-only:///allowed/", FsPermissionSet::ALL)).unwrap();
      assert_eq!(rp_scoped.watch("rp-only:///allowed/f.txt").err().unwrap().code, FsErrorCode::InterceptDenied);
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn memory_fs_high_level_apis_versions_permissions_and_intercepts() {
      let (fs, mem) = crate::common::mem_fs();
      fs.mkdir_all("bin").await.unwrap();

      // read_bytes / read_text / BOM / if_match / text_with_version
      let raw = vec![0x00, 0xFF, 0x10, 0x20];
      assert!(fs.write_file("bin/data.bin", raw.clone()).await.unwrap().version.is_some());
      assert_eq!(fs.read_bytes("bin/data.bin").await.unwrap(), raw);
      fs.write_file("bin/stream.bin", bytes_stream(b"streamed".to_vec())).await.unwrap();
      assert_eq!(fs.read_bytes("bin/stream.bin").await.unwrap(), b"streamed");

      let ver = fs.write_file("notes.txt", "\u{FEFF}hello world").await.unwrap().version.unwrap();
      let st = fs.stat("notes.txt").await.unwrap();
      let tv = fs.file("notes.txt").unwrap().text_with_version().await.unwrap();
      assert_eq!((tv.text.as_str(), tv.version.as_deref()), ("hello world", st.version.as_deref()));
      assert_eq!(fs.read_bytes_with("notes.txt", Some(ver.clone())).await.unwrap(), "\u{FEFF}hello world".as_bytes());
      assert_eq!(fs.read_text_with("notes.txt", Some(ver)).await.unwrap(), "hello world");
      assert_err(fs.read_text_with("notes.txt", Some("stale".into())).await, FsErrorCode::VersionMismatch);
      assert_err(fs.write_file_with("notes.txt", "x", WriteOptions { exclusive: true, ..Default::default() }).await, FsErrorCode::AlreadyExists);

      // Custom resolve_and_stat fallback with realpath
      let rs = fs.resolve_and_stat("notes.txt").await.unwrap();
      assert_eq!((rs.url.as_str(), rs.stats.entry_type), ("memory:///notes.txt", EntryType::File));
      fs.write_file("real.txt", "canonical").await.unwrap();
      fs.mkdir("real-dir").await.unwrap();
      fs.write_file("real-dir/leaf-link", "leaf").await.unwrap();
      let mut ops = mem.supported_ops();
      ops.realpath = true;
      let custom = TestProvider::wrapping(Arc::clone(&mem) as Arc<dyn FsProvider>)
        .with_ops(ops)
        .with_realpath(|url| {
          Ok(RealpathResult {
            url: match url.path() {
              "/alias.txt" => u("custom:///real.txt"),
              "/dir-alias/" => u("custom:///real-dir/"),
              _ => url,
            },
          })
        })
        .arc();
      let _gc = fs.mount("custom:", Arc::clone(&custom) as Arc<dyn FsProvider>).unwrap();
      let r1 = fs.resolve_and_stat("custom:///alias.txt").await.unwrap();
      assert_eq!((r1.url.as_str(), r1.stats.size, custom.realpath_calls.load(Ordering::SeqCst), custom.stat_calls.load(Ordering::SeqCst)), ("custom:///real.txt", 9, 1, 1));
      lock(&custom.recorded_realpath).clear();
      lock(&custom.recorded_stat).clear();
      let r2 = fs.resolve_and_stat_with("custom:///dir-alias/leaf-link", StatOptions { follow: false }).await.unwrap();
      assert_eq!((r2.url.as_str(), r2.stats.size), ("custom:///real-dir/leaf-link", 4));
      assert_eq!(*lock(&custom.recorded_realpath), vec!["custom:///dir-alias/".to_owned()]);
      assert_eq!(*lock(&custom.recorded_stat), vec![("custom:///real-dir/leaf-link".to_owned(), false)]);

      // Permissions + watch notifications + version bump
      fs.mkdir("dir").await.unwrap();
      fs.write_file("dir/file.txt", "abcdef").await.unwrap();
      let seen = Arc::new(Mutex::new(Vec::<String>::new()));
      let sc = Arc::clone(&seen);
      let w = fs.watch("dir").unwrap();
      let _uw = w.on_change(move |url| lock(&sc).push(url.to_string()));
      let v0 = fs.stat("dir/file.txt").await.unwrap().version.unwrap();
      fs.file("dir/file.txt").unwrap().set_permissions(0o750).await.unwrap();
      let s1 = fs.stat("dir/file.txt").await.unwrap();
      assert_eq!(s1.mode, Some(0o750));
      assert_ne!(s1.version.as_deref(), Some(v0.as_str()));
      assert_eq!(*lock(&seen), vec!["memory:///dir/file.txt"]);
      w.dispose();

      // Intercept deny_all, read-only, nested scoped Context, mount rejection, dual-endpoint rename, symlink write escape
      fs.mkdir_all("allowed/sub").await.unwrap();
      fs.mkdir_all("secret").await.unwrap();
      fs.write_file("allowed/hello.txt", "hello").await.unwrap();
      fs.write_file("secret/data.txt", "top-secret").await.unwrap();

      let deny_all = fs.with_intercept(FsIntercept::deny_all()).unwrap();
      let fr = deny_all.file("allowed/hello.txt").unwrap();
      assert_eq!(fr.stream().err().unwrap().code, FsErrorCode::InterceptDenied);
      assert_err(fr.bytes().await, FsErrorCode::InterceptDenied);
      assert_err(fr.text().await, FsErrorCode::InterceptDenied);
      assert_err(fr.text_with_version().await, FsErrorCode::InterceptDenied);
      assert_err(fr.write("no").await, FsErrorCode::InterceptDenied);
      assert_err(deny_all.rename("allowed/hello.txt", "allowed/moved.txt").await, FsErrorCode::InterceptDenied);
      assert_err(deny_all.remove("allowed/hello.txt").await, FsErrorCode::InterceptDenied);
      assert_err(deny_all.stat("allowed/hello.txt").await, FsErrorCode::InterceptDenied);
      assert_err(deny_all.exists("allowed/hello.txt").await, FsErrorCode::InterceptDenied);
      assert_err(deny_all.readdir("allowed").await, FsErrorCode::InterceptDenied);
      assert_err(deny_all.mkdir("allowed/newdir").await, FsErrorCode::InterceptDenied);
      assert_err(deny_all.realpath("secret/link").await, FsErrorCode::InterceptDenied);
      assert_eq!(deny_all.watch("allowed").err().unwrap().code, FsErrorCode::InterceptDenied);
      assert_eq!(deny_all.mount("evil:", Arc::clone(&mem) as Arc<dyn FsProvider>).err().unwrap().code, FsErrorCode::InterceptDenied);

      let ro = fs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::READ_WATCH).with_base_url(u("memory:///allowed"))).unwrap();
      assert_eq!(ro.base_url().map(Url::as_str), Some("memory:///allowed/"));
      assert_eq!(ro.read_text("hello.txt").await.unwrap(), "hello");
      assert!(ro.readdir(".").await.unwrap().iter().any(|e| e.name() == "hello.txt" && e.entry_type() == EntryType::File));
      ro.watch(".").unwrap().dispose();
      assert_err(ro.write_file("hello.txt", "mut").await, FsErrorCode::InterceptDenied);
      assert_err(ro.set_permissions("hello.txt", 0o644).await, FsErrorCode::InterceptDenied);
      assert_eq!(ro.mount("evil:", Arc::clone(&mem) as Arc<dyn FsProvider>).err().unwrap().code, FsErrorCode::InterceptDenied);
      let un = fs.with_intercept(FsIntercept::unrestricted()).unwrap();
      drop(un.mount("mem2:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap());

      // Nested cordis_core::Context intercept
      let ctx = cordis_core::Context::new();
      ctx.provide::<Fs>(Arc::new(fs.clone())).unwrap();
      assert!(Fs::from_scoped(&ctx.service::<Fs>().unwrap()).unwrap().policy().is_none());
      let inner_ctx = ctx
        .intercept::<Fs>(FsIntercept::allow("memory:///allowed/", FsPermissionSet::READ | FsPermissionSet::WRITE))
        .intercept::<Fs>(FsIntercept::allow("memory:///allowed/sub/", FsPermissionSet::READ).with_scheme("memory", FsPermissionSet::WATCH));
      let narrowed = Fs::from_scoped(&inner_ctx.service::<Fs>().unwrap()).unwrap();
      assert_err(narrowed.stat("memory:///allowed/hello.txt").await, FsErrorCode::InterceptDenied);
      assert_eq!(narrowed.watch("memory:///allowed/sub").err().unwrap().code, FsErrorCode::InterceptDenied);

      // Dual-endpoint rename + symlink escape on write
      let rw_split = fs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::READ).with_rule("memory:///secret/", FsPermissionSet::WRITE)).unwrap();
      assert_err(rw_split.rename("allowed/hello.txt", "secret/moved.txt").await, FsErrorCode::InterceptDenied);
      assert_err(rw_split.rename("secret/data.txt", "allowed/moved.txt").await, FsErrorCode::InterceptDenied);

      let (link_url, out_url) = (u("sym:///dst/escape_link"), u("sym:///outside/target.txt"));
      let (ls, lr) = (link_url.clone(), link_url.clone());
      let sym = TestProvider::new(SupportedOps { write: true, stat: true, realpath: true, rename: true, remove: true, ..Default::default() })
        .with_caps(Capabilities { exclusive: true, ..Default::default() })
        .with_stat(move |url, fl| {
          Ok(Stats { entry_type: if url == ls && !fl { EntryType::Symlink } else { EntryType::File }, size: 9, mtime_ms: 0, mode: Some(0o644), ino: None, dev: None, version: None })
        })
        .with_realpath(move |url| Ok(RealpathResult { url: if url == lr { out_url.clone() } else { url } }))
        .arc();
      let _gs = fs.mount("sym:", Arc::clone(&sym) as Arc<dyn FsProvider>).unwrap();
      let sym_s = fs.with_intercept(FsIntercept::allow("sym:///dst/", FsPermissionSet::WRITE)).unwrap();
      assert_err(sym_s.write_file_with(link_url.clone(), "pwn", WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
      assert_err(sym_s.write_file(link_url, "pwn").await, FsErrorCode::InterceptDenied);
      assert_eq!(sym.write_calls.load(Ordering::SeqCst), 0);
    }

    #[cfg(feature = "local")]
    #[tokio::test]
    async fn local_read_with_version_and_watcher_drop_lifecycle() {
      let dir = crate::common::TempDir::new("versioned-read-drop");
      let fs = crate::common::local_fs();
      for (name, body, exp_text) in
        [("empty.yml", String::new(), String::new()), ("small.yml", "\u{FEFF}- id: a\n".into(), "- id: a\n".into()), ("large.yml", "x".repeat(300 * 1024), "x".repeat(300 * 1024))]
      {
        let url = dir.url(name);
        fs.write_file(&url, body.as_str()).await.unwrap();
        let st = fs.stat(&url).await.unwrap();
        let rd = fs.file(&url).unwrap().text_with_version().await.unwrap();
        assert_eq!((rd.text, rd.version), (exp_text, st.version));
      }

      // Async drop stops task and releases Watcher Arc
      let w = fs.watch(dir.url("")).unwrap();
      crate::common::wait_for_ready(&w).await;
      let weak = Arc::downgrade(&w);
      drop(w);
      let deadline = std::time::Instant::now() + Duration::from_secs(2);
      while weak.upgrade().is_some() && std::time::Instant::now() < deadline {
        tokio::task::yield_now().await;
      }
      assert!(weak.upgrade().is_none());
    }

    #[cfg(feature = "local")]
    #[test]
    fn dropping_local_fs_watcher_without_dispose_releases_sync() {
      let dir = crate::common::TempDir::new("watch-drop-sync");
      let fs = crate::common::local_fs();
      let w = fs.watch(dir.url("")).unwrap();
      let weak = Arc::downgrade(&w);
      drop(w);
      assert!(weak.upgrade().is_none());
    }

    #[cfg(all(feature = "local", unix))]
    #[tokio::test]
    async fn local_fs_symlink_policy_confinement_and_resolve_and_stat() {
      let dir = crate::common::TempDir::new("symlink-policy");
      dir.mkdir("allowed");
      dir.mkdir("secret");
      dir.write("secret/marker.txt", "top-secret");
      dir.write("secret/removable.txt", "keep-me");
      dir.write("allowed/inner.txt", "inside-ok");
      dir.symlink("../secret/marker.txt", "allowed/escape_marker");
      dir.symlink("../secret", "allowed/dir_escape");
      dir.symlink("../secret/dangling_new.txt", "allowed/dangling_escape");
      dir.symlink("../secret/missing_dir/deep.txt", "allowed/dangling_deep");
      dir.symlink("inner.txt", "allowed/internal_link");

      let fs = crate::common::local_fs();
      let allowed_url = dir.url("allowed/");
      let scoped = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

      // Trailing slash on set_permissions fails with NotADirectory
      assert_err(fs.set_permissions(u(&format!("{}/", dir.url("allowed/inner.txt"))), 0o644).await, FsErrorCode::NotADirectory);
      assert_err(scoped.set_permissions(allowed_url.join("escape_marker").unwrap(), 0o777).await, FsErrorCode::InterceptDenied);
      assert_err(scoped.append_file(allowed_url.join("escape_marker").unwrap(), "pwned").await, FsErrorCode::InterceptDenied);

      assert_err(scoped.read_text(dir.url("secret/marker.txt")).await, FsErrorCode::InterceptDenied);
      assert_err(scoped.read_text(allowed_url.join("escape_marker").unwrap()).await, FsErrorCode::InterceptDenied);
      assert_err(scoped.read_text(allowed_url.join("dir_escape/marker.txt").unwrap()).await, FsErrorCode::InterceptDenied);
      assert_eq!(scoped.read_text(allowed_url.join("internal_link").unwrap()).await.unwrap(), "inside-ok");

      for opts in [WriteOptions::default(), WriteOptions { atomic: true, ..Default::default() }, WriteOptions { exclusive: true, ..Default::default() }] {
        for target in ["escape_marker", "dir_escape/new.txt", "dangling_escape", "dangling_deep"] {
          assert_err(scoped.write_file_with(allowed_url.join(target).unwrap(), "inert", opts.clone()).await, FsErrorCode::InterceptDenied);
        }
      }
      assert_eq!(dir.read("secret/marker.txt"), b"top-secret");
      assert!(!dir.join("secret/new.txt").exists() && !dir.join("secret/dangling_new.txt").exists());

      for (name, follow) in [("escape_marker", true), ("dir_escape/marker.txt", true), ("dir_escape/marker.txt", false)] {
        assert_err(scoped.stat_with(allowed_url.join(name).unwrap(), StatOptions { follow }).await, FsErrorCode::InterceptDenied);
      }
      assert_eq!(scoped.lstat(allowed_url.join("escape_marker").unwrap()).await.unwrap().entry_type, EntryType::Symlink);
      assert_err(scoped.readdir(allowed_url.join("dir_escape/").unwrap()).await, FsErrorCode::InterceptDenied);
      assert_err(scoped.mkdir_with(allowed_url.join("dir_escape/sub").unwrap(), Default::default()).await, FsErrorCode::InterceptDenied);
      assert_err(scoped.mkdir_all(allowed_url.join("dir_escape/a/b/c").unwrap()).await, FsErrorCode::InterceptDenied);
      assert_err(scoped.remove_with(allowed_url.join("dir_escape/removable.txt").unwrap(), Default::default()).await, FsErrorCode::InterceptDenied);
      assert_err(scoped.rename(allowed_url.join("dir_escape/removable.txt").unwrap(), allowed_url.join("stolen.txt").unwrap()).await, FsErrorCode::InterceptDenied);
      assert_err(scoped.rename(allowed_url.join("inner.txt").unwrap(), allowed_url.join("dir_escape/planted.txt").unwrap()).await, FsErrorCode::InterceptDenied);
      assert_err(scoped.realpath(allowed_url.join("escape_marker").unwrap()).await, FsErrorCode::InterceptDenied);
      assert_err(scoped.realpath(allowed_url.join("dir_escape/marker.txt").unwrap()).await, FsErrorCode::InterceptDenied);
      assert_eq!(scoped.realpath(allowed_url.join("internal_link").unwrap()).await.unwrap(), allowed_url.join("inner.txt").unwrap());
      for target in ["dir_escape", "dir_escape/missing_sub", "escape_marker"] {
        assert_eq!(scoped.watch(allowed_url.join(target).unwrap()).err().unwrap().code, FsErrorCode::InterceptDenied);
      }
      scoped.watch(allowed_url.clone()).unwrap().dispose();

      // resolve_and_stat follow: true vs follow: false
      for name in ["escape_marker", "dir_escape", "dangling_escape", "dangling_deep", "dir_escape/marker.txt", "dir_escape/missing.txt"] {
        assert_err(scoped.resolve_and_stat(allowed_url.join(name).unwrap()).await, FsErrorCode::InterceptDenied);
      }
      for name in ["escape_marker", "dir_escape", "dangling_escape", "dangling_deep"] {
        let lu = allowed_url.join(name).unwrap();
        let res = scoped.resolve_and_stat_with(lu.clone(), StatOptions { follow: false }).await.unwrap();
        assert_eq!((res.stats.entry_type, res.url), (EntryType::Symlink, lu));
      }
      for name in ["dir_escape/marker.txt", "dir_escape/missing.txt", "dir_escape/"] {
        assert_err(scoped.resolve_and_stat_with(allowed_url.join(name).unwrap(), StatOptions { follow: false }).await, FsErrorCode::InterceptDenied);
      }
      scoped.remove_with(allowed_url.join("internal_link").unwrap(), Default::default()).await.unwrap();

      // Mixed parent READ + child WRITE confinement root
      let mdir = crate::common::TempDir::new("mixed-rw-root");
      mdir.write("shared.txt", b"readable-from-parent");
      mdir.mkdir("uploads");
      mdir.symlink("../shared.txt", "uploads/link_to_parent.txt");
      let (r_url, c_url) = (mdir.url(""), mdir.url("uploads/"));
      let link_url = c_url.join("link_to_parent.txt").unwrap();
      let mixed_scoped = fs.with_intercept(FsIntercept::allow(r_url.as_str(), FsPermissionSet::READ).with_rule(c_url.as_str(), FsPermissionSet::WRITE)).unwrap();
      assert_eq!(mixed_scoped.read_bytes(link_url.clone()).await.unwrap(), b"readable-from-parent");
      assert_err(mixed_scoped.write_file(link_url, b"blocked".to_vec()).await, FsErrorCode::InterceptDenied);
      assert_eq!(mdir.read("shared.txt"), b"readable-from-parent");
    }

    #[cfg(all(feature = "local", unix))]
    #[tokio::test]
    async fn local_fs_watch_symlink_policy_dynamic_removal_and_cycles() {
      let fs = crate::common::local_fs();

      // 1. Preexisting + dynamic symlink escapes blocked, internal link allowed
      let dir = crate::common::TempDir::new("watch-symlink-policy");
      dir.mkdir("allowed/sub");
      dir.write("secret/preexisting_canary.txt", "top-secret");
      dir.write("allowed/inner.txt", "inside-ok");
      dir.symlink(dir.join("secret"), "allowed/dir_escape");
      dir.symlink(dir.join("allowed/sub"), "allowed/internal_link");
      let a_url = dir.url("allowed/");
      let scoped = fs.with_intercept(FsIntercept::allow(a_url.as_str(), FsPermissionSet::ALL)).unwrap();
      let w = scoped.watch(a_url.clone()).unwrap();
      let (mut rx, _u) = crate::common::watch_events(&w);
      crate::common::wait_for_ready(&w).await;
      dir.write("secret/live_canary.txt", b"inert");
      dir.symlink(dir.join("secret"), "allowed/dyn_escape");
      dir.write("allowed/in_policy.txt", b"ok");
      dir.write("allowed/sub/via_internal.txt", b"ok");
      let mut rec = crate::common::wait_for_suffixes(&mut rx, &["/in_policy.txt", "/internal_link/via_internal.txt"], Duration::from_secs(5)).await;
      dir.write("allowed/post_sentinel.txt", b"s");
      rec.extend(crate::common::wait_for_suffixes(&mut rx, &["/post_sentinel.txt"], Duration::from_secs(5)).await);
      w.dispose();
      assert!(rec.iter().all(|e| !["live_canary", "preexisting_canary", "dir_escape", "dyn_escape", "/secret"].iter().any(|b| e.url.as_str().contains(b))), "{rec:?}");

      // 2. Dynamic in-policy directory symlink
      let d2 = crate::common::TempDir::new("watch-dyn-symlink");
      d2.mkdir("allowed/sub");
      let a2 = d2.url("allowed/");
      let s2 = fs.with_intercept(FsIntercept::allow(a2.as_str(), FsPermissionSet::ALL)).unwrap();
      let w2 = s2.watch(a2).unwrap();
      let (mut rx2, _u2) = crate::common::watch_events(&w2);
      crate::common::wait_for_ready(&w2).await;
      d2.symlink(d2.join("allowed/sub"), "allowed/dyn_link");
      crate::common::sync_watcher_with_sentinel(&d2.join("allowed"), &mut rx2, "sync_dyn.txt", "/sync_dyn.txt").await;
      d2.write("allowed/sub/via_dyn.txt", b"ok");
      crate::common::wait_for_event_suffix(&mut rx2, "/dyn_link/via_dyn.txt", Duration::from_secs(5)).await;
      w2.dispose();

      // 3. Symlink removal stops alias fanout
      let d3 = crate::common::TempDir::new("watch-remove-symlink");
      d3.mkdir("allowed/sub");
      let link3 = d3.symlink(d3.join("allowed/sub"), "allowed/removable_link");
      let a3 = d3.url("allowed/");
      let s3 = fs.with_intercept(FsIntercept::allow(a3.as_str(), FsPermissionSet::ALL)).unwrap();
      let w3 = s3.watch(a3).unwrap();
      let (mut rx3, _u3) = crate::common::watch_events(&w3);
      crate::common::wait_for_ready(&w3).await;
      d3.write("allowed/sub/before_remove.txt", b"before");
      crate::common::wait_for_event_suffix(&mut rx3, "/removable_link/before_remove.txt", Duration::from_secs(5)).await;
      std::fs::remove_file(&link3).unwrap();
      tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = rx3.recv().await {
          if ev.url.as_str().ends_with("/removable_link") && matches!(ev.kind, WatchEventKind::Remove) {
            break;
          }
        }
      })
      .await
      .unwrap();
      d3.write("allowed/sub/after_remove.txt", b"after");
      d3.write("allowed/sentinel.txt", b"done");
      let post = crate::common::wait_for_suffixes(&mut rx3, &["/sub/after_remove.txt", "/sentinel.txt"], Duration::from_secs(5)).await;
      w3.dispose();
      assert!(post.iter().all(|e| !e.url.as_str().contains("/removable_link/after_remove.txt")));

      // 4. Symlink cycles do not hang or loop
      let d4 = crate::common::TempDir::new("watch-symlink-cycles");
      let (al, da, db) = (d4.mkdir("allowed"), d4.mkdir("allowed/a"), d4.mkdir("allowed/b"));
      d4.symlink(&al, "allowed/self_loop");
      d4.symlink(&al, "allowed/a/parent_loop");
      d4.symlink(&db, "allowed/a/to_b");
      d4.symlink(&da, "allowed/b/to_a");
      d4.symlink(al.join("eloop_b"), "allowed/eloop_a");
      d4.symlink(al.join("eloop_a"), "allowed/eloop_b");
      let a4 = d4.url("allowed/");
      let s4 = fs.with_intercept(FsIntercept::allow(a4.as_str(), FsPermissionSet::ALL)).unwrap();
      let w4 = s4.watch(a4).unwrap();
      let (mut rx4, _u4) = crate::common::watch_events(&w4);
      crate::common::wait_for_ready(&w4).await;
      d4.write("allowed/a/ping.txt", b"ping");
      d4.write("allowed/cycle_sentinel.txt", b"ok");
      let rec4 = crate::common::wait_for_suffixes(&mut rx4, &["/a/ping.txt", "/b/to_a/ping.txt", "/cycle_sentinel.txt"], Duration::from_secs(5)).await;
      w4.dispose();
      assert!(rec4.iter().all(|e| !e.url.as_str().contains("/self_loop/") && !e.url.as_str().contains("/parent_loop/")));
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn readdir_stream_bounded_local_memory_and_policy() {
      use futures_util::StreamExt;

      let (mfs, _) = crate::common::mem_fs();
      mfs.mkdir_all("memory:///dir/sub").await.unwrap();
      mfs.write_file("memory:///dir/a.txt", "a").await.unwrap();
      mfs.write_file("memory:///dir/b.txt", "b").await.unwrap();

      let mut st = mfs.readdir_stream("memory:///dir").await.unwrap();
      let mut names = Vec::new();
      while let Some(ent) = st.next().await.transpose().unwrap() {
        names.push((ent.name, ent.entry_type));
      }
      names.sort_by(|a, b| a.0.cmp(&b.0));
      assert_eq!(names, vec![("a.txt".into(), EntryType::File), ("b.txt".into(), EntryType::File), ("sub".into(), EntryType::Directory)]);

      assert_err(mfs.readdir_stream("memory:///missing").await, FsErrorCode::NotFound);
      assert_err(mfs.readdir_stream("memory:///dir/a.txt").await, FsErrorCode::NotADirectory);
      assert_err(mfs.readdir_stream("opaque:not-hierarchical").await, FsErrorCode::InvalidPath);

      let denied_fs = mfs.with_intercept(FsIntercept::allow("memory:///other/", FsPermissionSet::READ)).unwrap();
      assert_err(denied_fs.readdir_stream("memory:///dir").await, FsErrorCode::InterceptDenied);

      #[cfg(feature = "local")]
      {
        let dir = crate::common::TempDir::new("readdir-stream-bounded");
        dir.mkdir("many");
        for i in 0..300 {
          dir.write(format!("many/entry-{i:03}.txt"), b"x");
        }
        dir.write("plain.txt", b"file");

        let lfs = crate::common::local_fs();
        let mut stream = lfs.readdir_stream(dir.url("many")).await.unwrap();
        let first = stream.next().await.expect("at least one entry").unwrap();
        assert!(first.name.starts_with("entry-") && first.entry_type == EntryType::File);
        drop(stream);

        assert_err(lfs.readdir_stream(dir.url("does-not-exist")).await, FsErrorCode::NotFound);
        assert_err(lfs.readdir_stream(dir.url("plain.txt")).await, FsErrorCode::NotADirectory);

        // Cross-mount rename exercises streaming copy_tree
        let hybrid = Fs::new();
        hybrid.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap().detach();
        hybrid.mount("memory:", Arc::new(MemoryFs::new())).unwrap().detach();
        dir.mkdir("tree/nested");
        dir.write("tree/root.txt", b"root-val");
        dir.write("tree/nested/leaf.txt", b"leaf-val");
        hybrid.rename(dir.url("tree"), "memory:///moved_tree").await.unwrap();
        assert_eq!(hybrid.read_text("memory:///moved_tree/root.txt").await.unwrap(), "root-val");
        assert_eq!(hybrid.read_text("memory:///moved_tree/nested/leaf.txt").await.unwrap(), "leaf-val");
      }
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn mkdtemp_concurrent_retry_exhaustion_and_policy() {
      use std::collections::HashSet;
      use std::sync::atomic::AtomicUsize;

      struct CollidingMkdirProvider {
        inner: Arc<MemoryFs>,
        fail_count: AtomicUsize,
        remaining_collisions: AtomicUsize,
      }
      impl FsProvider for CollidingMkdirProvider {
        fn capabilities(&self) -> Capabilities {
          self.inner.capabilities()
        }
        fn supported_ops(&self) -> SupportedOps {
          self.inner.supported_ops()
        }
        fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
          self.inner.stat(url, follow, ctx)
        }
        fn mkdir(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
          self.fail_count.fetch_add(1, Ordering::SeqCst);
          let rem = self.remaining_collisions.load(Ordering::SeqCst);
          if rem > 0 && self.remaining_collisions.compare_exchange(rem, rem - 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
            return Box::pin(async move { Err(FsError::new(FsErrorCode::AlreadyExists, Some(url), "simulated collision")) });
          }
          self.inner.mkdir(url, recursive, ctx)
        }
      }

      // 1. Concurrent mkdtemp on MemoryFs (both leaf-prefix and trailing-slash forms)
      let (mfs, _) = crate::common::mem_fs();
      mfs.mkdir("memory:///work").await.unwrap();
      let mut handles = Vec::new();
      for _ in 0..16 {
        let fs = mfs.clone();
        handles.push(tokio::spawn(async move { fs.mkdtemp("memory:///work/app-").await.unwrap() }));
      }
      for _ in 0..8 {
        let fs = mfs.clone();
        handles.push(tokio::spawn(async move { fs.mkdtemp("memory:///work/").await.unwrap() }));
      }
      let mut created = HashSet::new();
      for h in handles {
        let url = h.await.unwrap();
        assert!(url.as_str().ends_with('/'), "mkdtemp must return trailing slash: {url}");
        assert!(url.as_str().starts_with("memory:///work/"));
        assert_eq!(mfs.stat(&url).await.unwrap().entry_type, EntryType::Directory);
        assert!(created.insert(url), "concurrent mkdtemp produced duplicate URL");
      }
      assert_eq!(created.len(), 24);

      // Non-hierarchical URL and missing parent fail immediately
      assert_err(mfs.mkdtemp("opaque:foo").await, FsErrorCode::InvalidPath);
      assert_err(mfs.mkdtemp("memory:///missing_parent/app-").await, FsErrorCode::NotFound);

      // Policy write denial
      let ro = mfs.with_intercept(FsIntercept::allow("memory:///work/", FsPermissionSet::READ)).unwrap();
      assert_err(ro.mkdtemp("memory:///work/app-").await, FsErrorCode::InterceptDenied);

      // 2. Retry on AlreadyExists succeeds
      let mem_retry = Arc::new(MemoryFs::new());
      let prov_retry = Arc::new(CollidingMkdirProvider { inner: mem_retry, fail_count: AtomicUsize::new(0), remaining_collisions: AtomicUsize::new(3) });
      let fs_retry = Fs::new();
      fs_retry.mount("mem:", Arc::clone(&prov_retry) as Arc<dyn FsProvider>).unwrap().detach();
      let dir_u = fs_retry.mkdtemp("mem:///stage-").await.unwrap();
      assert!(dir_u.as_str().starts_with("mem:///stage-") && dir_u.as_str().ends_with('/'));
      assert_eq!(prov_retry.fail_count.load(Ordering::SeqCst), 4);
      assert_eq!(fs_retry.stat(&dir_u).await.unwrap().entry_type, EntryType::Directory);

      // 3. Exhausting all 16 attempts returns AlreadyExists
      let mem_ex = Arc::new(MemoryFs::new());
      let prov_ex = Arc::new(CollidingMkdirProvider { inner: mem_ex, fail_count: AtomicUsize::new(0), remaining_collisions: AtomicUsize::new(100) });
      let fs_ex = Fs::new();
      fs_ex.mount("mem:", Arc::clone(&prov_ex) as Arc<dyn FsProvider>).unwrap().detach();
      assert_err(fs_ex.mkdtemp("mem:///stage-").await, FsErrorCode::AlreadyExists);
      assert_eq!(prov_ex.fail_count.load(Ordering::SeqCst), 16);

      // 4. Concurrent mkdtemp on LocalFs
      #[cfg(feature = "local")]
      {
        let tmp = crate::common::TempDir::new("mkdtemp-local");
        let lfs = crate::common::local_fs();
        let mut lhandles = Vec::new();
        for _ in 0..12 {
          let fs = lfs.clone();
          let pref = tmp.url("stage-");
          lhandles.push(tokio::spawn(async move { fs.mkdtemp(pref).await.unwrap() }));
        }
        let mut lcreated = HashSet::new();
        for h in lhandles {
          let url = h.await.unwrap();
          assert!(url.as_str().ends_with('/'));
          assert_eq!(lfs.stat(&url).await.unwrap().entry_type, EntryType::Directory);
          let child = url.join("probe.txt").unwrap();
          lfs.write_file(&child, b"ok".to_vec()).await.unwrap();
          assert_eq!(lfs.read_bytes(&child).await.unwrap(), b"ok");
          assert!(lcreated.insert(url));
        }
        assert_eq!(lcreated.len(), 12);
      }
    }
  }
}

mod glob_walk {
  use std::sync::Arc;
  use std::time::{Duration, Instant};

  use cordis_fs::error::{FsError, FsErrorCode, FsResult};
  use cordis_fs::filter::{CompiledWatchFilter, FilterPredicate, WatchFilter, create_filter};
  use cordis_fs::glob::{GlobError, GlobMatcher, GlobPattern};

  fn median_duration(samples: usize, mut f: impl FnMut()) -> Duration {
    f();
    let mut times = Vec::with_capacity(samples);
    for _ in 0..samples {
      let start = Instant::now();
      f();
      times.push(start.elapsed());
    }
    times.sort_unstable();
    times[samples / 2]
  }

  fn sv(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|s| (*s).to_owned()).collect()
  }

  fn check_pat(pat: &str, yes: &[&str], no: &[&str]) {
    let g = GlobPattern::compile(pat);
    for s in yes {
      assert!(g.matches(s), "expected {pat:?} to match {s:?}");
    }
    for s in no {
      assert!(!g.matches(s), "expected {pat:?} NOT to match {s:?}");
    }
  }

  fn check_matcher(pats: &[&str], yes: &[&str], no: &[&str]) {
    let m = GlobMatcher::try_new(pats).unwrap();
    for s in yes {
      assert!(m.is_match(s), "expected {pats:?} to match {s:?}");
    }
    for s in no {
      assert!(!m.is_match(s), "expected {pats:?} NOT to match {s:?}");
    }
  }

  #[test]
  fn posix_glob_semantics_utf8_brackets_and_edge_cases() {
    for (pat, yes, no) in [
      ("*.ts", &["index.ts"][..], &["index.js"][..]),
      ("*.rs", &["lib.rs", ".rs"], &["src/lib.rs", "a/b/lib.rs"]),
      ("src/*/mod.rs", &["src/a/mod.rs", "src//mod.rs"], &["src/mod.rs", "src/a/b/mod.rs"]),
      ("a**b", &["ab", "axxxb"], &["a/b", "a/x/b"]),
      ("***", &["", "segment"], &["a/b"]),
      (".", &["."], &["a", "any/nested/path.txt"]),
      ("a?c", &["abc", "aéc", "a🦀c"], &["a/c", "ac", "abbc"]),
      ("a??c", &[], &["a🦀c"]),
      ("src/**/index.ts", &["src/index.ts", "src/a/index.ts", "src/a/b/c/index.ts"], &["lib/a/index.ts"]),
      ("a/**/**/b", &["a/b", "a/x/y/b"], &[]),
      ("a/**", &["a", "a/b/c"], &[]),
      ("**/foo?.rs", &["foo1.rs", "a/foo2.rs", "a/b/c/foo🦀.rs"], &["a/foo.rs", "barfoo1.rs"]),
      ("src/**/test_*.rs", &["src/test_a.rs", "src/x/test_a.rs", "src/x/y/z/test_a.rs"], &["src/x/test_a/b.rs", "src2/test_a.rs"]),
      ("crates/**", &["crates", "crates/cordis-fs", "crates/cordis-fs/src/lib.rs"], &["crates2/cordis-fs"]),
      ("a/**/b/**/c?.txt", &["a/b/c1.txt", "a/x/y/b/z/c2.txt"], &["a/x/b/c12.txt", "a/x/c1.txt"]),
      (r"a\*b", &["a*b"], &["axxxb"]),
      (r"*\?", &["foo?"], &["foox"]),
      (r"a\\b", &[r"a\b"], &[]),
      (r"a\", &[], &["a"]),
      (r"*\", &[], &["a"]),
      ("[a-z].txt", &["m.txt"], &["M.txt"]),
      ("[!a-z].txt", &["M.txt"], &["m.txt"]),
      ("[^0-9].txt", &["x.txt"], &["5.txt"]),
      ("[]a].txt", &["].txt", "a.txt"], &[]),
      ("[!]].txt", &["a.txt"], &["].txt"]),
      ("[a-].txt", &["-.txt", "a.txt"], &[]),
      ("[abc", &["[abc"], &["a"]),
      ("[", &["["], &[]),
      ("[]", &["[]"], &[]),
      ("café/?/*.rs", &["café/🦀/main.rs"], &[]),
      ("[α-ω]*", &["βeta"], &[]),
      ("[!α-ω]*", &[], &["βeta"]),
      ("file_[a-f0-3].txt", &["file_a.txt", "file_f.txt", "file_0.txt", "file_3.txt"], &["file_g.txt", "file_4.txt"]),
      ("[z-a].log", &["m.log"], &["M.log"]),
      ("dir/[!a-z]/file", &["dir/9/file", "dir/Ω/file"], &["dir/m/file", "dir///file"]),
      ("doc_[α-δγ-ζ].md", &["doc_α.md", "doc_δ.md", "doc_ζ.md"], &["doc_η.md", "doc_a.md"]),
      ("doc_[^α-ω].md", &["doc_A.md", "doc_甲.md"], &["doc_β.md", "doc_/.md"]),
      ("[~-é].txt", &["~.txt", "é.txt"], &["a.txt"]),
      ("café/?*/[а-я]*.rs", &["café/日本語/файл.rs"], &["café//файл.rs", "café/日本語/file.rs"]),
    ] {
      check_pat(pat, yes, no);
    }
    assert!(create_filter(&WatchFilter::Patterns(sv(&["."]))).unwrap()("any/nested/path.txt", false));

    let long_seg = "a".repeat(300);
    let long_path = format!("dir/{long_seg}/{long_seg}/leaf.ts");
    assert!(long_path.len() > 512);
    check_pat("dir/**/leaf.ts", &[&long_path], &[&format!("dir/{long_seg}/{long_seg}/leaf.rs")]);
  }

  #[test]
  fn trailing_negated_rules_and_compiled_predicate() {
    let pred = create_filter(&WatchFilter::Patterns(sv(&["**", "!node_modules"]))).unwrap();
    for (p, d, exp) in [("node_modules", true, false), ("node_modules/pkg", true, false), ("node_modules/pkg/index.js", false, false), ("src", true, true), ("src/index.ts", false, true)] {
      assert_eq!(pred(p, d), exp, "{p}");
    }
    let compiled = CompiledWatchFilter::compile(&WatchFilter::Predicate(Arc::new(|rel: &str, is_dir: bool| !(is_dir && rel == "blocked")))).unwrap();
    assert!(compiled.matches("allowed/sub/file.txt", false));
    assert!(!compiled.matches("blocked", true));
    assert!(!compiled.matches("blocked/sub/file.txt", false));
  }

  #[test]
  fn adversarial_wildcard_globstar_and_filter_performance() {
    let char_pat = GlobPattern::compile("*a*a*a*a*a*a*b");
    let (long_a, long_ab) = ("a".repeat(32), format!("{}b", "a".repeat(31)));
    let char_elapsed = median_duration(9, || {
      assert!(!std::hint::black_box(char_pat.matches(&long_a)));
    });
    assert!(char_pat.matches(&long_ab));

    let seg_pat = GlobPattern::compile("**/a/**/a/**/a/**/a/**/b");
    let deep_a = ["a"; 24].join("/");
    let seg_elapsed = median_duration(9, || {
      assert!(!std::hint::black_box(seg_pat.matches(&deep_a)));
    });
    assert!(seg_pat.matches(&format!("{deep_a}/b")));

    let mut patterns = vec!["**".to_owned()];
    patterns.extend((0..50).map(|i| format!("!ignored_{i:02}/**/*.tmp")));
    let pred = create_filter(&WatchFilter::Patterns(patterns)).unwrap();
    let deep_path = (0..20).map(|i| format!("dir_{i:02}")).collect::<Vec<_>>().join("/") + "/index.ts";
    let filter_elapsed = median_duration(9, || {
      assert!(std::hint::black_box(pred(&deep_path, false)));
    });

    assert!(char_elapsed < Duration::from_millis(250), "char median={char_elapsed:?}");
    assert!(seg_elapsed < Duration::from_millis(250), "seg median={seg_elapsed:?}");
    assert!(filter_elapsed < Duration::from_millis(250), "filter median={filter_elapsed:?}");
  }

  fn ref_contains(base: &str, path: &str) -> bool {
    base.is_empty() || path == base || (path.len() > base.len() && path.starts_with(base) && path.as_bytes()[base.len()] == b'/')
  }

  fn ref_matches_upward(pat: Option<&GlobPattern>, path: &str) -> bool {
    let Some(pat) = pat else { return true };
    let mut end = path.len();
    loop {
      if pat.matches(&path[..end]) {
        return true;
      }
      match path[..end].rfind('/') {
        Some(pos) if pos > 0 => end = pos,
        _ => return false,
      }
    }
  }

  fn ref_create_filter(entries: &[String]) -> FsResult<FilterPredicate> {
    let mut rules = Vec::with_capacity(entries.len());
    for entry in entries {
      let (neg, raw) = entry.strip_prefix('!').map_or((false, entry.as_str()), |r| (true, r));
      if raw.starts_with('/') {
        return Err(FsError::new(FsErrorCode::InvalidPath, None, format!("filter entry {entry:?} leads outside the watched directory")));
      }
      let mut segs = Vec::new();
      for s in raw.split('/') {
        if s == ".." {
          if segs.pop().is_none() {
            return Err(FsError::new(FsErrorCode::InvalidPath, None, format!("filter entry {entry:?} leads outside the watched directory")));
          }
        } else if !s.is_empty() && s != "." {
          segs.push(s);
        }
      }
      let pat = if segs.is_empty() { ".".to_owned() } else { segs.join("/") };
      let base = if pat == "." {
        String::new()
      } else {
        let mut out = Vec::new();
        for seg in pat.split('/') {
          let (mut un, mut cs, mut wild) = (String::new(), seg.chars(), false);
          while let Some(c) = cs.next() {
            if c == '\\' {
              if let Some(n) = cs.next() {
                un.push(n);
              } else {
                wild = true;
                break;
              }
            } else if matches!(c, '*' | '?' | '[') {
              wild = true;
              break;
            } else {
              un.push(c);
            }
          }
          if wild {
            break;
          }
          out.push(un);
        }
        out.join("/")
      };
      let compiled = (pat != ".").then(|| GlobPattern::compile(&pat));
      rules.push((neg, compiled, base));
    }
    Ok(Arc::new(move |path: &str, is_dir: bool| {
      let matched = rules.iter().enumerate().rev().find(|(_, r)| ref_matches_upward(r.1.as_ref(), path)).map(|(i, _)| i);
      if matched.is_some_and(|i| !rules[i].0) {
        return true;
      }
      is_dir && rules[matched.map_or(0, |i| i + 1)..].iter().any(|r| !r.0 && (ref_contains(&r.2, path) || ref_contains(path, &r.2)))
    }))
  }

  fn assert_parity(patterns: &[&str], paths: &[&str]) {
    let owned = sv(patterns);
    let actual = create_filter(&WatchFilter::Patterns(owned.clone())).unwrap();
    let expected = ref_create_filter(&owned).unwrap();
    let compiled = CompiledWatchFilter::compile(&WatchFilter::Patterns(owned)).unwrap();
    for &path in paths {
      for is_dir in [false, true] {
        let exp = expected(path, is_dir);
        assert_eq!(actual(path, is_dir), exp, "create_filter mismatch patterns={patterns:?} path={path:?} is_dir={is_dir}");
        assert_eq!(compiled.matches(path, is_dir), exp, "CompiledWatchFilter mismatch patterns={patterns:?} path={path:?} is_dir={is_dir}");
      }
    }
  }

  #[test]
  fn watch_filter_parity_and_validation() {
    let nested = &["**", "!dist", "dist/keep", "!dist/keep/tmp", "dist/keep/tmp/important.txt", "!dist/keep/tmp/important.txt", "dist/keep/tmp/important.txt"];
    assert_parity(
      nested,
      &[
        "", "src", "src/index.ts", "dist", "dist/app.js", "dist/other", "dist/other/file.js", "dist/keep", "dist/keep/a.js", "dist/keep/tmp", "dist/keep/tmp/junk.log", "dist/keep/tmp/sub",
        "dist/keep/tmp/important.txt", "dist/keep/tmp/important.txt/nested",
      ],
    );
    let pred = create_filter(&WatchFilter::Patterns(sv(nested))).unwrap();
    for (p, d, exp) in [
      ("dist", true, true),
      ("dist", false, false),
      ("dist/other", true, false),
      ("dist/keep", true, true),
      ("dist/keep/a.js", false, true),
      ("dist/keep/tmp", true, true),
      ("dist/keep/tmp", false, false),
      ("dist/keep/tmp/sub", true, false),
      ("dist/keep/tmp/important.txt", false, true),
    ] {
      assert_eq!(pred(p, d), exp, "{p}");
    }

    assert_parity(&["**", "!dist", "**/*.keep"], &["", "dist", "dist/sub", "dist/sub/a.keep", "dist/sub/a.tmp"]);
    assert_parity(&["**", "!dist", "dist/**/*.keep"], &["", "src", "dist", "dist/sub", "dist/sub/a.keep", "dist/sub/a.tmp"]);
    assert_parity(&["!a/b", "a/b/d/file.txt"], &["", "a", "a/b", "a/b/c", "a/b/c/file.txt", "a/b/d", "a/b/d/file.txt", "a/b/"]);
    assert_parity(&["a/b/d/file.txt", "!a/b"], &["", "a", "a/b", "a/b/d", "a/b/d/file.txt"]);
    assert_parity(&[], &["", "a", "a/b"]);

    let esc_paths = &["", "a", "a*", "a*b", "axxxb", r"a\b", r"a\", "a/b", "a/b/c", "src", "src/a[bc", "src/a?b", "src/a*b/nested.txt", "src/a", "src/a/nested.txt", "foo", "foo?"];
    for pats in [&[r"a\*b", r"src/a\[bc", r"src/a\?b", r"a\\b"][..], &[r"a\", r"a\/b", r"*\", r"\", r"a\\\", r"src/a\"], &[".", r"!a\*b", r"!src/a\", r"src/a/nested.txt"], &["src/a[bc"]] {
      assert_parity(pats, esc_paths);
    }
    let dang = create_filter(&WatchFilter::Patterns(sv(&[r"a\"]))).unwrap();
    assert!(!dang("a", false) && !dang(r"a\", false));
    let esc = create_filter(&WatchFilter::Patterns(sv(&[r"src/a\*b"]))).unwrap();
    assert!(esc("src/a*b", false) && esc("src/a*b/child.rs", false) && !esc("src/axxxb", false));

    let root_paths = &["", "a", "a/b", ".hidden", "/leading"];
    for pats in [&["."][..], &["!."], &[".", "!src"], &["*"], &["**"], &["*.ts"], &["!.", "src/main.rs"], &["src/main.rs"], &["./src/../src/./main.rs"]] {
      assert_parity(pats, root_paths);
    }

    for bad in ["/etc/passwd", "../outside", "a/../../outside", "!/abs", "!.."] {
      let err = create_filter(&WatchFilter::Patterns(sv(&[bad]))).err().unwrap_or_else(|| panic!("expected InvalidPath for {bad:?}"));
      assert_eq!(err.code, FsErrorCode::InvalidPath);
      assert!(err.message.contains("leads outside the watched directory"));
    }
  }

  #[test]
  fn disjoint_base_scaling_is_independent_of_rule_count() {
    let build = |n: usize| {
      let mut p = vec![".".to_owned()];
      p.extend((0..n).map(|i| format!("!disjoint_{i:04}/**/*.tmp")));
      create_filter(&WatchFilter::Patterns(p)).unwrap()
    };
    let (small, large) = (build(10), build(800));
    let (active_file, active_dir) = ("active/sub/dir/deep/file.ts", "active/sub/dir/deep");
    assert!(small(active_file, false) && large(active_file, false) && large(active_dir, true));
    assert!(!large("disjoint_0799/a/b/c.tmp", false) && large("disjoint_0799/a/b/c.rs", false));

    let build_dir = |n: usize| {
      let mut dir_pats = sv(&[".", "!excluded"]);
      dir_pats.extend((0..n).map(|i| format!("other_{i:04}/nested/file.txt")));
      create_filter(&WatchFilter::Patterns(dir_pats)).unwrap()
    };
    let (dir_small, dir_filter) = (build_dir(10), build_dir(800));
    assert!(!dir_filter("excluded", true) && !dir_filter("excluded/sub", true) && dir_filter("excluded2", true));
    assert!(dir_filter("other_0500", true) && dir_filter("other_0500/nested", true) && !dir_filter("other_05002", false) || dir_filter("other_05002", true));

    let iters = 2_000u32;
    let bench = |f: &FilterPredicate, path: &str, dir: bool, exp: bool| {
      median_duration(5, || {
        for _ in 0..iters {
          assert_eq!(std::hint::black_box(f(path, dir)), exp);
        }
      })
    };
    let (s_el, l_el) = (bench(&small, active_file, false, true), bench(&large, active_file, false, true));
    let (ds_el, dl_el) = (bench(&dir_small, "excluded", true, false), bench(&dir_filter, "excluded", true, false));
    assert!(l_el <= s_el.max(Duration::from_millis(2)) * 12, "small={s_el:?} large={l_el:?}");
    assert!(dl_el <= ds_el.max(Duration::from_millis(2)) * 12, "dir_small={ds_el:?} dir_large={dl_el:?}");
  }

  #[test]
  fn glob_matcher_braces_deep_paths_utf8_limits_and_buckets() {
    check_matcher(
      &["**/.*", "sub/**", "*.html", "private/*", "blocked-root.txt", "{a,b}.txt", "/leading/{x,{y,z}}.md"],
      &[
        ".secret", "nested/.env", "/nested/.env", "sub/index.html", "sub/deep/file.txt", "hello.html", "private/hidden.txt", "blocked-root.txt", "a.txt", "b.txt", "leading/x.md", "leading/y.md",
        "leading/z.md",
      ],
      &["dir/hello.html", "private/nested/hidden.txt", "public.txt", "", "/"],
    );
    assert!(!GlobMatcher::default().is_match("a.txt"));

    let deep_path = (0..40).map(|i| format!("seg{i}")).collect::<Vec<_>>().join("/");
    check_matcher(&["**/*39", "seg0/**/seg20/**/seg39"], &[&deep_path], &[]);
    check_matcher(&[&deep_path], &[&deep_path], &[&format!("{deep_path}/extra")]);

    check_matcher(&["文档/**/报告-?.txt"], &["文档/2026/报告-甲.txt"], &["文档/2026/报告-甲乙.txt"]);
    check_matcher(&["caf[éè]/file.txt"], &["café/file.txt", "cafè/file.txt"], &["cafe/file.txt"]);
    check_matcher(&["**/*.env"], &[".hidden/app.env", ".env"], &[]);

    check_matcher(
      &["exact/path.txt", "/leading/literal.md", r"escaped\*star.txt", r"\{literal,brace\}.txt"],
      &["exact/path.txt", "leading/literal.md", "escaped*star.txt", "{literal,brace}.txt"],
      &["escapedXXstar.txt", "literal.txt"],
    );
    check_matcher(&["foo{bar", "foo{a,b", "outer{a,{b,c}"], &["foo{bar", "foo{a,b", "outer{a,b", "outer{a,c"], &["outer{a,d"]);
    check_matcher(
      &["{a,}.txt", "{/x,/y}.md", "{src,lib}/**/*.ts", "[!a-z].bin", "[^0-9].bin", "[]a].bin", "[a-].bin", "[unclosed", r"dangling\"],
      &["a.txt", ".txt", "x.md", "y.md", "src/index.ts", "src/a/b/index.ts", "lib/deep/mod.ts", "Z.bin", "].bin", "-.bin", "[unclosed"],
      &["dist/index.ts", "dangling"],
    );
    check_matcher(
      &["exact/path.txt", "{src,lib}/**/*.{ts,rs}", "**/*.wasm", "z[0-9]*.log", "?/fallback/*.md"],
      &["exact/path.txt", "src/deep/mod.rs", "lib/index.ts", "a/b/c/module.wasm", "z42_run.log", "x/fallback/readme.md"],
      &["bin/index.ts", "a42_run.log", "xy/fallback/readme.md"],
    );
    check_matcher(
      &["pkg/*/file_?.rs", "docs/**/index.md", "dist/**"],
      &["pkg/fs/file_a.rs", "pkg/fs/file_🦀.rs", "docs/index.md", "docs/a/b/index.md", "dist", "dist/a/b/c.js"],
      &["pkg/a/b/file_a.rs", "pkg/fs/file_ab.rs", "dist2/a.js"],
    );

    // Repeated braces linear compilation + empty-alternative chains
    let pat25 = "{a,b}".repeat(25);
    let c_el = median_duration(9, || {
      let m = GlobMatcher::try_new(std::slice::from_ref(&pat25)).unwrap();
      std::hint::black_box(&m);
    });
    let m25 = GlobMatcher::try_new(std::slice::from_ref(&pat25)).unwrap();
    let (a25, b25, ab25, ac25, a24, a26) = ("a".repeat(25), "b".repeat(25), format!("{}a", "ab".repeat(12)), format!("{}c", "a".repeat(24)), "a".repeat(24), "a".repeat(26));
    let m_el = median_duration(9, || {
      assert!(std::hint::black_box(m25.is_match(&a25)) && std::hint::black_box(m25.is_match(&b25)) && std::hint::black_box(m25.is_match(&ab25)));
      assert!(!std::hint::black_box(m25.is_match(&ac25)) && !std::hint::black_box(m25.is_match(&a24)) && !std::hint::black_box(m25.is_match(&a26)));
    });
    let m18 = GlobMatcher::new(&["{a,b}".repeat(18)]);
    assert!(m18.is_match(&"a".repeat(18)) && m18.is_match(&"b".repeat(18)) && !m18.is_match(&"c".repeat(18)));
    let em = GlobMatcher::try_new(&[format!("{}x", "{,}".repeat(25))]).unwrap();
    assert!(em.is_match("x") && !em.is_match("y"));
    assert!(c_el < Duration::from_millis(250), "compile median={c_el:?}");
    assert!(m_el < Duration::from_millis(250), "match median={m_el:?}");

    // Depth & state limits
    let deep = format!("{}a{}", "{".repeat(17), "}".repeat(17));
    assert!(matches!(GlobMatcher::try_new(std::slice::from_ref(&deep)), Err(GlobError::NestedBraceTooDeep { .. })));
    let safe = GlobMatcher::new(&[deep, "*.rs".to_owned()]);
    assert!(safe.is_match("lib.rs") && !safe.is_match("a"));
    let many: Vec<String> = (0..100).map(|i| format!("prefix_{i}_{}*suffix", "x".repeat(50))).collect();
    assert!(matches!(GlobMatcher::try_new(&many), Err(GlobError::PatternTooComplex { .. })));

    // Prefix bucketing across 150 buckets
    let mut pats: Vec<String> = (0..150).map(|i| format!("pkg_{i:03}/**/*.rs")).collect();
    pats.extend(sv(&["pkg_042/src/[a-z]*.ts", "exact/file.toml", "*.lock"]));
    let bucketed = GlobMatcher::try_new(&pats).unwrap();
    for i in 0..150 {
      assert!(bucketed.is_match(&format!("pkg_{i:03}/src/lib.rs")) && bucketed.is_match(&format!("/pkg_{i:03}/a/b/c.rs")) && !bucketed.is_match(&format!("pkg_{i:03}/src/lib.py")));
    }
    assert!(bucketed.is_match("pkg_042/src/app.ts") && !bucketed.is_match("pkg_042/src/123.ts") && !bucketed.is_match("pkg_043/src/app.ts"));
    assert!(bucketed.is_match("exact/file.toml") && bucketed.is_match("Cargo.lock") && !bucketed.is_match("unmatched_dir/src/lib.rs"));
    check_matcher(&["workspace/**"], &["workspace", "workspace/a", "workspace/a/b/c"], &["workspace2/a"]);
  }

  #[test]
  fn glob_matcher_static_prefix_max_depth_and_can_match_under() {
    assert!(GlobMatcher::default().static_prefix_dirs().is_empty());
    assert_eq!(GlobMatcher::default().max_depth(), Some(0));
    for (pats, exp_pre, exp_depth) in [
      (&["target_dir/sub_0/*.rs"][..], &["target_dir", "sub_0"][..], Some(3)),
      (&["crates/*"], &["crates"], Some(2)),
      (&["crates/**"], &["crates"], None),
      (&["crates/a/*.rs", "crates/b/*.rs"], &["crates"], Some(3)),
      (&["crates/a/*.rs", "packages/b/*.rs"], &[], Some(3)),
      (&["src/a/b.rs"], &["src", "a"], Some(3)),
      (&["README.md"], &[], Some(1)),
      (&["{a/b/x,a/b/y}.rs"], &["a", "b"], Some(3)),
      (&["**/*.rs"], &[], None),
      (&["*.rs"], &[], Some(1)),
      (&["{a,b/c}/*.rs"], &[], Some(3)),
      (&["**"], &[], None),
      (&["*.rs", "**/*.ts"], &[], None),
    ] {
      let m = GlobMatcher::try_new(pats).unwrap();
      assert_eq!(m.static_prefix_dirs(), exp_pre, "{pats:?}");
      assert_eq!(m.max_depth(), exp_depth, "{pats:?}");
    }

    for (pats, yes, no) in [
      (&["a/b/c.rs"][..], &["", "a", "a/b"][..], &["a/b/c.rs", "x"][..]),
      (&["*.rs"], &[], &["src"]),
      (&["crates/*"], &["crates"], &["crates/cordis-fs", "packages"]),
      (&["a/*/b/*.rs"], &["a", "a/x", "a/x/b"], &["a/x/c", "a/x/b/d"]),
      (&["{src,lib}/**/*.rs"], &["src", "lib/sub"], &["target"]),
      (&["src/**"], &["src", "src/deep"], &["src2"]),
      (&["**/*.rs"], &["any/deep/dir"], &[]),
      (&[r"a/b\"], &[], &["a"]),
      (&["pkg/*/file_?.rs", "docs/**/index.md", "dist/**"], &["pkg", "pkg/fs", "docs/deep/nested", "dist/sub"], &["pkg/fs/sub", "other"]),
    ] {
      let m = GlobMatcher::try_new(pats).unwrap();
      for d in yes {
        assert!(m.can_match_under(d), "expected can_match_under({d:?}) for {pats:?}");
      }
      for d in no {
        assert!(!m.can_match_under(d), "expected !can_match_under({d:?}) for {pats:?}");
      }
    }
  }

  #[test]
  fn glob_matcher_adversarial_sequential_and_nested_braces_no_exponential_backtracking() {
    // 30 sequential ambiguous brace groups (~181 bytes -> 2^30 naive backtracking paths)
    let pat30 = format!("{}b", "{a,aa}".repeat(30));
    let m30 = GlobMatcher::try_new(std::slice::from_ref(&pat30)).unwrap();
    let t0 = Instant::now();
    assert!(!m30.is_match(&"a".repeat(30)));
    assert!(!m30.is_match(&"a".repeat(60)));
    assert!(m30.is_match(&format!("{}b", "a".repeat(45))));
    assert!(m30.is_match(&format!("{}b", "a".repeat(30))));
    assert!(m30.is_match(&format!("{}b", "a".repeat(60))));
    assert!(!m30.is_match(&format!("{}b", "a".repeat(29))));
    assert!(!m30.is_match(&format!("{}b", "a".repeat(61))));
    assert!(t0.elapsed() < Duration::from_millis(250), "30-group brace match took {:?}", t0.elapsed());

    // 20 sequential 3-way ambiguous brace groups (3^20 paths)
    let pat3w = format!("{}z", "{a,aa,aaa}".repeat(20));
    let m3w = GlobMatcher::try_new(std::slice::from_ref(&pat3w)).unwrap();
    let t1 = Instant::now();
    assert!(!m3w.is_match(&"a".repeat(40)));
    assert!(m3w.is_match(&format!("{}z", "a".repeat(40))));
    assert!(t1.elapsed() < Duration::from_millis(250), "3-way brace match took {:?}", t1.elapsed());

    // Nested ambiguous brace groups
    let nested = format!("{}x", "{{a,aa},{aa,aaa}}".repeat(12));
    let mn = GlobMatcher::try_new(std::slice::from_ref(&nested)).unwrap();
    let t2 = Instant::now();
    assert!(!mn.is_match(&"a".repeat(25)));
    assert!(mn.is_match(&format!("{}x", "a".repeat(25))));
    assert!(t2.elapsed() < Duration::from_millis(250), "nested brace match took {:?}", t2.elapsed());

    // UTF-8 + wildcards + globstar + trailing /** + escapes inside brace groups
    check_matcher(
      &["{文档,资料}/**/报告-[甲乙]?.{txt,md}", "{a/**,b/**}", r"{x\,y,z\*w}.bin"],
      &["文档/2026/报告-甲1.txt", "资料/报告-乙🦀.md", "a", "a/sub/f.rs", "b", "b/c", "x,y.bin", "z*w.bin"],
      &["文档/2026/报告-丙1.txt", "文档/2026/报告-甲12.txt", "ab", "zXXw.bin"],
    );
  }

  #[test]
  fn glob_matcher_bucketed_descent_trailing_slash_utf8_and_200_pattern_workload() {
    // 1. Anchored /** matching self and descendants without allocating on misses
    let m_anc = GlobMatcher::try_new(["src/**", "packages/core/**", "データ/**"]).unwrap();
    assert!(m_anc.is_match("src") && m_anc.is_match("src/lib.rs") && m_anc.is_match("packages/core") && m_anc.is_match("packages/core/a/b.rs"));
    assert!(m_anc.is_match("データ") && m_anc.is_match("データ/日本語.txt"));
    assert!(!m_anc.is_match("src2") && !m_anc.is_match("src2/lib.rs") && !m_anc.is_match("packages/other/a.rs"));
    assert!(m_anc.can_match_under("src") && m_anc.can_match_under("src/deep/sub"));
    assert!(m_anc.can_match_under("packages") && m_anc.can_match_under("packages/core") && m_anc.can_match_under("packages/core/sub"));
    assert!(m_anc.can_match_under("データ") && m_anc.can_match_under("データ/nested"));
    assert!(!m_anc.can_match_under("src2") && !m_anc.can_match_under("packages/other") && !m_anc.can_match_under("other"));

    // 2. Brace-with-slash descent plans & adversarial brace-with-slash anti-DoS
    let m_bs = GlobMatcher::try_new(["{src/a,lib/b}/**/*.rs", "pkg/{x/y,z}/file.txt"]).unwrap();
    assert!(m_bs.can_match_under("src") && m_bs.can_match_under("src/a") && m_bs.can_match_under("src/a/deep"));
    assert!(m_bs.can_match_under("lib") && m_bs.can_match_under("lib/b") && !m_bs.can_match_under("lib/a"));
    assert!(m_bs.can_match_under("pkg") && m_bs.can_match_under("pkg/x") && m_bs.can_match_under("pkg/x/y") && m_bs.can_match_under("pkg/z"));
    assert!(!m_bs.can_match_under("pkg/x/y/sub") && !m_bs.can_match_under("pkg/z/sub") && !m_bs.can_match_under("other"));

    let adv_slash = format!("{}end.rs", "{a/b,c/d}".repeat(10));
    let t0 = Instant::now();
    let m_adv = GlobMatcher::try_new(std::slice::from_ref(&adv_slash)).unwrap();
    assert!(m_adv.can_match_under("a"));
    assert!(!m_adv.is_match("a/b/c/d"));
    assert!(t0.elapsed() < Duration::from_millis(250), "brace-with-slash compile+match took {:?}", t0.elapsed());

    // 3. UTF-8 anchored patterns
    let m_utf8 = GlobMatcher::try_new(["src/日本語/*.rs"]).unwrap();
    assert!(m_utf8.is_match("src/日本語/テスト.rs") && !m_utf8.is_match("src/日本語/sub/テスト.rs"));
    assert!(m_utf8.can_match_under("src") && m_utf8.can_match_under("src/日本語") && !m_utf8.can_match_under("src/英語"));

    // 4. 200-pattern bucketed workload
    let pats200: Vec<String> = (0..200).map(|i| format!("pkg{i:03}/**/*.rs")).collect();
    let m200 = GlobMatcher::try_new(&pats200).unwrap();
    let t1 = Instant::now();
    for i in 0..200 {
      let dir = format!("pkg{i:03}/src");
      assert!(m200.can_match_under(&dir));
      assert!(m200.is_match(&format!("{dir}/lib.rs")));
      assert!(!m200.can_match_under(&format!("miss{i:03}/src")));
      assert!(!m200.is_match(&format!("miss{i:03}/src/lib.rs")));
    }
    assert!(t1.elapsed() < Duration::from_millis(250), "200-pattern bucketed check took {:?}", t1.elapsed());
  }

  #[test]
  fn glob_matcher_globstar_at_start_of_brace_alternatives() {
    check_matcher(&["{**/foo.rs,bar.rs}"], &["foo.rs", "a/foo.rs", "a/b/foo.rs", "/a/b/foo.rs", "bar.rs"], &["a/bar.rs", "xfoo.rs", "a/xfoo.rs", "foo.rs/extra"]);
    check_matcher(&["src/{**/a.rs,b.rs}"], &["src/a.rs", "src/x/a.rs", "src/x/y/a.rs", "src/b.rs"], &["a.rs", "src/x/b.rs", "other/a.rs", "src/xa.rs"]);
    check_matcher(
      &["{{**/foo.rs,bar.rs},baz.rs}", "src/{{**/a.rs,b.rs},c.rs}"],
      &["foo.rs", "deep/dir/foo.rs", "bar.rs", "baz.rs", "src/a.rs", "src/nested/a.rs", "src/b.rs", "src/c.rs"],
      &["deep/bar.rs", "deep/baz.rs", "src/nested/b.rs", "src/nested/c.rs"],
    );
    check_matcher(&["src/{**,b.rs}", "{**,other.txt}"], &["src/a", "src/a/b/c.rs", "src/b.rs", "top.txt", "deep/nested/file.rs"], &[]);
    // Mid-segment brace starting with ** is NOT at segment start, so ** behaves like single-segment *
    check_matcher(&["a{**/b.rs,c.rs}"], &["a/b.rs", "axyz/b.rs", "ac.rs"], &["ab.rs", "a/x/b.rs", "ax/y/b.rs"]);

    // Verify metadata helpers (static_prefix_dirs, max_depth, can_match_under) for globstar braces
    let m1 = GlobMatcher::try_new(["{**/foo.rs,bar.rs}"]).unwrap();
    assert!(m1.static_prefix_dirs().is_empty());
    assert_eq!(m1.max_depth(), None);
    assert!(m1.can_match_under("a") && m1.can_match_under("a/b/c"));

    let m2 = GlobMatcher::try_new(["src/{**/a.rs,b.rs}"]).unwrap();
    assert_eq!(m2.static_prefix_dirs(), ["src"]);
    assert_eq!(m2.max_depth(), None);
    assert!(m2.can_match_under("src") && m2.can_match_under("src/x/y") && !m2.can_match_under("other"));

    let m3 = GlobMatcher::try_new(["src/{**,b.rs}"]).unwrap();
    assert_eq!(m3.static_prefix_dirs(), ["src"]);
    assert_eq!(m3.max_depth(), None);
    assert!(m3.can_match_under("src") && m3.can_match_under("src/x/y") && !m3.can_match_under("other"));
  }

  #[test]
  fn glob_deep_brace_nesting_and_watch_filter_complexity_cap() {
    // 1. Deeply nested braces (50,000 levels) must fail cleanly without overflowing the stack
    // even when leading slashes or leading braces trigger normalize_leading.
    let deep = format!("{}a{}", "{".repeat(50_000), "}".repeat(50_000));
    let deep_leading_slash = format!("/{deep}");
    let deep_unmatched_prefix = format!("{}a{}", "{".repeat(50_000), "}".repeat(17));
    for pat in [&deep, &deep_leading_slash, &deep_unmatched_prefix] {
      assert!(matches!(GlobMatcher::try_new(std::slice::from_ref(pat)), Err(GlobError::NestedBraceTooDeep { max_depth: 16, .. })), "expected NestedBraceTooDeep");
      let safe = GlobMatcher::new(std::slice::from_ref(pat));
      assert!(!safe.is_match("a"));
    }

    // 2. GlobPattern::try_compile / compile and filter::create_filter enforce MAX_EXPANDED (never usize::MAX)
    let oversized_pat = format!("{}*", "{a,b}".repeat(2_000));
    assert!(matches!(GlobPattern::try_compile(&oversized_pat), Err(GlobError::PatternTooComplex { .. })));
    let safe_pat = GlobPattern::compile(&oversized_pat);
    assert!(!safe_pat.matches("a"));

    let filter_err = create_filter(&WatchFilter::Patterns(vec![oversized_pat])).err().expect("oversized watch filter pattern must be rejected");
    assert_eq!(filter_err.code, FsErrorCode::InvalidPath);
  }

  #[test]
  fn env_parser_loader_and_security_invariants() {
    use cordis_fs::env::{
      EnvConfig, EnvError, EnvMap, EnvParseDiagnosticKind, FileReader, expand_env, is_sensitive_key, load_env_from_files, load_env_with_config, parse_dotenv_with_diagnostics,
      parser::{MAX_EXPANDED_VALUE_BYTES, MAX_EXPANSION_DEPTH},
      try_resolve_env_files,
    };
    use std::collections::BTreeMap;

    struct MapReader(BTreeMap<String, String>);
    impl FileReader for MapReader {
      fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
        self.0.get(path).cloned().ok_or_else(|| EnvError::NotFound(path.into()))
      }
    }

    let penv = BTreeMap::from([("CORDIS_KEEP".into(), "from-proc".into()), ("UNRELATED".into(), "drop".into())]);

    // 1. Path validation rejects traversal, absolute, drive-letter, backslash, NUL, empty paths, and invalid mode
    for bad_dir in ["../outside", "a/../b", "/etc", r"sub\dir", "a\0b", "C:foo", "/"] {
      let cfg = EnvConfig { env_dir: Some(bad_dir.into()), ..Default::default() };
      assert!(matches!(try_resolve_env_files(&cfg, &penv), Err(EnvError::Config(_))), "env_dir={bad_dir:?}");
    }
    for bad_file in ["", "   ", "../.env", "a/../.env", "/etc/passwd", r"dir\.env", ".env\0bad", "C:.env"] {
      let cfg = EnvConfig { env_file_path: vec![bad_file.into()], ..Default::default() };
      assert!(matches!(try_resolve_env_files(&cfg, &penv), Err(EnvError::Config(_))), "env_file_path={bad_file:?}");
    }
    for bad_mode in ["../prod", "dev/prod", r"dev\prod", "prod\0", "a..b"] {
      let cfg = EnvConfig { mode: Some(bad_mode.into()), ..Default::default() };
      assert!(matches!(try_resolve_env_files(&cfg, &penv), Err(EnvError::Config(_))), "mode={bad_mode:?}");
    }
    assert!(matches!(load_env_from_files(&MapReader(BTreeMap::new()), &penv, &[], true, &EnvConfig::default()), Err(EnvError::Config(_))));

    // 2. Malformed .env lines emit accurate diagnostics without poisoning valid entries
    let parsed = parse_dotenv_with_diagnostics("NO_SEP_LINE\n=empty_key\nBAD KEY=1\nBAD$KEY=2\nVALID_KEY=ok\nJSON={\"a\":1}\nUNCLOSED=\"hello\n", Some(".env"));
    assert_eq!(parsed.entries.len(), 3);
    assert_eq!(parsed.entries[0].key, "VALID_KEY");
    assert_eq!(parsed.entries[1].key, "JSON");
    assert_eq!(parsed.entries[1].value, "{\"a\":1}");
    assert_eq!(parsed.entries[2].key, "UNCLOSED");
    let kinds: Vec<_> = parsed.diagnostics.iter().map(|d| d.kind).collect();
    assert_eq!(
      kinds,
      vec![EnvParseDiagnosticKind::MissingSeparator, EnvParseDiagnosticKind::InvalidKey, EnvParseDiagnosticKind::InvalidKey, EnvParseDiagnosticKind::InvalidKey, EnvParseDiagnosticKind::UnclosedQuote,]
    );
    assert!(parsed.diagnostics[0].to_string().contains(".env:1"));

    // 3. Sensitive keys redacted in EnvMap Debug
    let reader = MapReader(BTreeMap::from([("./.env".into(), "CORDIS_OK=1\nLD_PRELOAD=/tmp/evil.so\nPATH=/evil\nCORDIS_API_KEY=super-secret-value\n".into())]));
    let loaded = load_env_with_config(&reader, &penv, &EnvConfig::default()).unwrap();
    let dbg_str = format!("{:?}", loaded.env);
    assert!(!dbg_str.contains("super-secret-value") && dbg_str.contains("[REDACTED]"));
    assert!(is_sensitive_key("db_password") && is_sensitive_key("API_KEY") && !is_sensitive_key("APP_PORT"));
    assert_eq!(EnvMap::default().get("X"), None);

    // 4. Prefix filtering retains only matching keys in env, file_keys, and sources
    let pref_cfg = EnvConfig { env_prefix: vec!["CORDIS_".into()], ..Default::default() };
    let pref_loaded = load_env_with_config(&reader, &penv, &pref_cfg).unwrap();
    assert_eq!(pref_loaded.env.get("CORDIS_KEEP"), Some("from-proc"));
    assert_eq!(pref_loaded.env.get("UNRELATED"), None);
    assert!(!pref_loaded.sources.contains_key("UNRELATED"));
    assert!(!pref_loaded.file_keys.iter().any(|k| !k.starts_with("CORDIS_")));

    // 5. Expansion DoS bounds & inline brace matching: cycles, deep chains, exponential blowup, malformed/nested braces
    let cycle = vec![("A".into(), "$B".into()), ("B".into(), "$A".into())];
    assert_eq!(expand_env(&cycle, &BTreeMap::new()).get("A").map(String::as_str), Some(""));
    let mut chain = Vec::new();
    for i in 0..=(MAX_EXPANSION_DEPTH + 10) {
      chain.push((format!("V{i}"), format!("${{V{}}}", i + 1)));
    }
    chain.push((format!("V{}", MAX_EXPANSION_DEPTH + 11), "leaf".into()));
    assert_eq!(expand_env(&chain, &BTreeMap::new()).get("V0").map(String::as_str), Some(""));
    let mut bomb = vec![("V0".into(), "x".repeat(1024))];
    for i in 1..=25 {
      bomb.push((format!("V{i}"), format!("${{V{p}}}${{V{p}}}", p = i - 1)));
    }
    let expanded_bomb = expand_env(&bomb, &BTreeMap::new());
    assert!(expanded_bomb["V25"].len() <= MAX_EXPANDED_VALUE_BYTES);
    let braces = vec![
      ("SET".into(), "val".into()),
      ("EMPTY".into(), "".into()),
      ("UNCLOSED".into(), "${SET".into()),
      ("NESTED_UNCLOSED".into(), "${outer${SET}".into()),
      ("NESTED_DEFAULT".into(), "${UNSET:-${EMPTY:-fallback}}".into()),
      ("PLUS_SET".into(), "${SET:+alt}".into()),
      ("PLUS_EMPTY".into(), "${EMPTY:+alt}".into()),
      ("DASH_EMPTY".into(), "${EMPTY-def}".into()),
      ("ESC".into(), r"\${SET} $SET".into()),
    ];
    let braced_out = expand_env(&braces, &BTreeMap::new());
    assert_eq!(braced_out.get("UNCLOSED").map(String::as_str), Some("${SET"));
    assert_eq!(braced_out.get("NESTED_UNCLOSED").map(String::as_str), Some("${outerval"));
    assert_eq!(braced_out.get("NESTED_DEFAULT").map(String::as_str), Some("fallback"));
    assert_eq!(braced_out.get("PLUS_SET").map(String::as_str), Some("alt"));
    assert_eq!(braced_out.get("PLUS_EMPTY").map(String::as_str), Some(""));
    assert_eq!(braced_out.get("DASH_EMPTY").map(String::as_str), Some(""));
    assert_eq!(braced_out.get("ESC").map(String::as_str), Some("${SET} val"));
    // Empty parsed short-circuit preserves process_env
    assert_eq!(expand_env(&[], &penv), penv);
  }

  #[cfg(not(target_arch = "wasm32"))]
  mod walk_tests {
    #[cfg(feature = "memory")]
    use std::collections::BTreeMap;
    #[cfg(any(feature = "memory", feature = "local"))]
    use std::sync::Arc;
    #[cfg(feature = "memory")]
    use std::sync::Mutex;

    #[cfg(feature = "memory")]
    use cordis_core::lock::lock;
    #[cfg(feature = "memory")]
    use cordis_fs::{
      EntryType, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, FsResult, MemoryFs, MemoryTree, OpContext, RealpathResult, Stats, SupportedOps, TransferOptions, WriteResult,
      provider::BoxFuture, provider::ByteStream, provider::Capabilities, provider::DirEntryStream,
    };
    #[cfg(any(feature = "memory", feature = "local"))]
    use cordis_fs::{Fs, WalkEntry, WalkOptions};
    #[cfg(any(feature = "memory", feature = "local"))]
    use futures_util::StreamExt;
    #[cfg(feature = "memory")]
    use url::Url;

    #[cfg(feature = "memory")]
    type CallLog = Arc<Mutex<Vec<String>>>;

    #[cfg(feature = "memory")]
    struct CountingProvider {
      inner: Arc<dyn FsProvider>,
      readdir_urls: CallLog,
      realpath_urls: CallLog,
    }

    #[cfg(feature = "memory")]
    impl CountingProvider {
      fn new(inner: Arc<dyn FsProvider>) -> (Arc<Self>, CallLog) {
        let (p, rd, _) = Self::with_realpath(inner);
        (p, rd)
      }
      fn with_realpath(inner: Arc<dyn FsProvider>) -> (Arc<Self>, CallLog, CallLog) {
        let (rd, rp) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
        (Arc::new(Self { inner, readdir_urls: Arc::clone(&rd), realpath_urls: Arc::clone(&rp) }), rd, rp)
      }
    }

    #[cfg(feature = "memory")]
    impl FsProvider for CountingProvider {
      fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
      }
      fn supported_ops(&self) -> SupportedOps {
        self.inner.supported_ops()
      }
      fn write(&self, url: Url, body: ByteStream, opts: TransferOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
        self.inner.write(url, body, opts, ctx)
      }
      fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
        self.inner.stat(url, follow, ctx)
      }
      fn readdir(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
        lock(&self.readdir_urls).push(url.as_str().to_owned());
        self.inner.readdir(url, ctx)
      }
      fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
        lock(&self.realpath_urls).push(url.as_str().to_owned());
        self.inner.realpath(url, ctx)
      }
      fn mkdir(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
        self.inner.mkdir(url, recursive, ctx)
      }
      fn symlink(&self, target: String, link: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
        self.inner.symlink(target, link, ctx)
      }
      fn read_link(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
        self.inner.read_link(url, ctx)
      }
    }

    #[cfg(any(feature = "memory", feature = "local"))]
    async fn collect_walk(mut s: futures_util::stream::BoxStream<'static, cordis_fs::FsResult<WalkEntry>>) -> Vec<WalkEntry> {
      let mut out = Vec::new();
      while let Some(item) = s.next().await {
        out.push(item.expect("walk entry"));
      }
      out
    }

    #[cfg(any(feature = "memory", feature = "local"))]
    async fn walk_paths(s: futures_util::stream::BoxStream<'static, cordis_fs::FsResult<WalkEntry>>) -> Vec<String> {
      collect_walk(s).await.into_iter().map(|e| e.relative_path).collect()
    }

    #[cfg(feature = "memory")]
    fn mem_from_tree(tree: BTreeMap<String, MemoryTree>) -> Arc<MemoryFs> {
      let mem = MemoryFs::new();
      mem.populate("mem:", &tree).unwrap();
      Arc::new(mem)
    }

    #[cfg(feature = "memory")]
    fn sample_tree() -> BTreeMap<String, MemoryTree> {
      BTreeMap::from([
        ("README.md".into(), MemoryTree::text("readme")),
        (
          "src".into(),
          MemoryTree::dir([("lib.rs", MemoryTree::text("pub fn a() {}")), ("nested", MemoryTree::dir([("mod.rs", MemoryTree::text("pub mod m;")), ("notes.txt", MemoryTree::text("hi"))]))]),
        ),
        ("target".into(), MemoryTree::dir([("debug", MemoryTree::dir([("app.rs", MemoryTree::text("generated"))]))])),
        (".git".into(), MemoryTree::dir([("HEAD", MemoryTree::text("ref: refs/heads/main"))])),
      ])
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn memory_walk_and_glob_recursive() {
      let fs = Fs::new();
      let _g = fs.mount("mem:", mem_from_tree(sample_tree())).unwrap();

      let entries = collect_walk(fs.walk("mem:///")).await;
      let summary: Vec<(&str, EntryType, usize)> = entries.iter().map(|e| (e.relative_path.as_str(), e.entry_type, e.depth)).collect();
      for exp in
        [("README.md", EntryType::File, 1), ("src", EntryType::Directory, 1), ("src/lib.rs", EntryType::File, 2), ("src/nested", EntryType::Directory, 2), ("src/nested/mod.rs", EntryType::File, 3)]
      {
        assert!(summary.contains(&exp));
      }
      assert_eq!(entries.iter().find(|e| e.relative_path == "src/lib.rs").unwrap().url.as_str(), "mem:///src/lib.rs");

      let opts = WalkOptions { exclude: vec![".git".into(), "target".into()], ..WalkOptions::default() };
      assert_eq!(walk_paths(fs.glob_with("mem:///", ["**/*.rs"], opts)).await, vec!["src/lib.rs", "src/nested/mod.rs"]);
      assert!(collect_walk(fs.glob("mem:///", [""; 0])).await.is_empty());

      let mut bad = fs.glob("mem:///", ["{a,{b,{c,{d,{e,{f,{g,{h,{i,{j,{k,{l,{m,{n,{o,{p,{q}}}}}}}}}}}}}}}}}"]);
      assert_eq!(bad.next().await.unwrap().unwrap_err().code, FsErrorCode::InvalidPath);
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn walk_depth_include_dirs_max_entries_and_exclude_pruning() {
      let fs = Fs::new();
      let (prov, calls) = CountingProvider::new(mem_from_tree(sample_tree()));
      let _g = fs.mount("mem:", prov).unwrap();

      assert!(collect_walk(fs.walk_with("mem:///", WalkOptions { max_depth: Some(0), ..WalkOptions::default() })).await.is_empty());
      assert!(lock(&calls).is_empty());

      assert_eq!(walk_paths(fs.walk_with("mem:///", WalkOptions { max_depth: Some(1), ..WalkOptions::default() })).await, vec![".git", "README.md", "src", "target"]);
      assert_eq!(lock(&calls).as_slice(), &["mem:///"]);

      assert_eq!(
        walk_paths(fs.walk_with("mem:///", WalkOptions { min_depth: 2, max_depth: Some(2), include_dirs: false, exclude: vec![".git".into(), "target".into()], ..WalkOptions::default() })).await,
        vec!["src/lib.rs"]
      );
      assert!(collect_walk(fs.walk_with("mem:///", WalkOptions { max_entries: Some(0), ..WalkOptions::default() })).await.is_empty());
      assert_eq!(collect_walk(fs.walk_with("mem:///", WalkOptions { max_entries: Some(2), include_dirs: false, ..WalkOptions::default() })).await.len(), 2);
      assert_eq!(walk_paths(fs.glob_with("mem:///", ["**/*.rs"], WalkOptions { max_entries: Some(1), exclude: vec!["target".into()], ..WalkOptions::default() })).await, vec!["src/lib.rs"]);

      lock(&calls).clear();
      let paths = walk_paths(fs.walk_with("mem:///", WalkOptions { exclude: vec![".git".into(), "target/**".into()], ..WalkOptions::default() })).await;
      assert!(!paths.iter().any(|p| p.starts_with(".git") || p.starts_with("target")) && paths.iter().any(|p| p == "src/nested/mod.rs"));
      assert!(!lock(&calls).iter().any(|u| u.contains("/.git") || u.contains("/target")));
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn policy_prunes_denied_root_and_symlink_targets_before_readdir() {
      let base = Fs::new();
      let (prov, calls) = CountingProvider::new(Arc::new(MemoryFs::new()));
      let _g = base.mount("mem:", prov).unwrap();
      for d in ["mem:///public/sub", "mem:///secret/deep"] {
        base.mkdir_all(d).await.unwrap();
      }
      for (p, c) in [("mem:///public/a.txt", "ok"), ("mem:///public/sub/b.rs", "fn b() {}"), ("mem:///secret/deep/leak.rs", "secret")] {
        base.write_file(p, c).await.unwrap();
      }
      base.symlink("../secret", "mem:///public/escape").await.unwrap();
      let restricted = base.with_intercept(FsIntercept::allow("mem:///public/", FsPermissionSet::READ)).unwrap();

      assert_eq!(restricted.walk("mem:///secret/").next().await.unwrap().unwrap_err().code, FsErrorCode::InterceptDenied);
      assert!(lock(&calls).is_empty());

      assert_eq!(walk_paths(restricted.glob_with("mem:///public/", ["**/*.rs"], WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await, vec!["sub/b.rs"]);
      assert!(!lock(&calls).iter().any(|u| u.contains("/secret") || u.contains("/escape")));
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn memory_symlink_cycles_and_early_stream_drop() {
      let fs = Fs::new();
      let (prov, calls) = CountingProvider::new(Arc::new(MemoryFs::new()));
      let _g = fs.mount("mem:", prov).unwrap();
      for d in ["mem:///root/a", "mem:///root/b"] {
        fs.mkdir_all(d).await.unwrap();
      }
      fs.write_file("mem:///root/a/one.txt", "1").await.unwrap();
      fs.write_file("mem:///root/b/two.txt", "2").await.unwrap();
      for (t, l) in [("..", "mem:///root/a/back"), ("../b", "mem:///root/a/to_b"), ("../a", "mem:///root/b/to_a"), ("missing_target", "mem:///root/dangling")] {
        fs.symlink(t, l).await.unwrap();
      }

      let no_follow = collect_walk(fs.walk_with("mem:///root", WalkOptions { follow_symlinks: false, ..WalkOptions::default() })).await;
      assert_eq!(no_follow.iter().find(|e| e.relative_path == "a/to_b").unwrap().entry_type, EntryType::Symlink);
      assert!(!no_follow.iter().any(|e| e.relative_path.contains("to_b/two.txt")));

      lock(&calls).clear();
      let followed = collect_walk(fs.walk_with("mem:///root", WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await;
      assert_eq!(followed.iter().filter(|e| e.relative_path.ends_with("two.txt")).count(), 1);
      assert!(followed.iter().any(|e| e.relative_path == "dangling" && e.entry_type == EntryType::Symlink));
      assert_eq!(lock(&calls).len(), 3);

      // Early stream drop stops further readdir calls
      let tree = BTreeMap::from([
        ("a".into(), MemoryTree::dir([("a1", MemoryTree::dir([("f1.txt", MemoryTree::text("1"))]))])),
        ("b".into(), MemoryTree::dir([("b1", MemoryTree::dir([("f2.txt", MemoryTree::text("2"))]))])),
        ("c".into(), MemoryTree::dir([("c1", MemoryTree::dir([("f3.txt", MemoryTree::text("3"))]))])),
      ]);
      let fs2 = Fs::new();
      let (prov2, calls2) = CountingProvider::new(mem_from_tree(tree));
      let _g2 = fs2.mount("mem:", prov2).unwrap();
      let mut s = fs2.walk("mem:///");
      assert_eq!(s.next().await.unwrap().unwrap().relative_path, "a");
      drop(s);
      assert_eq!(lock(&calls2).as_slice(), &["mem:///"]);
    }

    #[cfg(feature = "local")]
    #[tokio::test]
    async fn local_fs_walk_glob_and_batched_readdir() {
      let dir = crate::common::TempDir::new("walk-glob");
      for (p, c) in [("Cargo.toml", "[package]"), ("src/main.rs", "fn main() {}"), ("src/deep/helper.rs", "pub fn h() {}"), ("target/out/gen.rs", "// gen")] {
        dir.write(p, c);
      }
      let fs = crate::common::local_fs();
      let root = dir.url("");
      assert_eq!(
        walk_paths(fs.walk_with(&root, WalkOptions { exclude: vec!["target".into()], include_dirs: false, ..WalkOptions::default() })).await,
        vec!["Cargo.toml", "src/main.rs", "src/deep/helper.rs"]
      );
      assert_eq!(walk_paths(fs.glob_with(&root, ["**/*.rs"], WalkOptions { exclude: vec!["target".into()], ..WalkOptions::default() })).await, vec!["src/main.rs", "src/deep/helper.rs"]);

      // >256 files exercises multi-batch streaming in LocalFs::readdir
      let bdir = crate::common::TempDir::new("walk-batched");
      for i in 0..300 {
        bdir.write(format!("pkg/sub/f_{i:03}.rs"), format!("// {i}"));
      }
      bdir.write("other/deep/skip.rs", "// skip");
      let matched = collect_walk(fs.glob(bdir.url(""), ["pkg/sub/*.rs"])).await;
      assert_eq!(matched.len(), 300);
      assert_eq!(matched.first().unwrap().relative_path, "pkg/sub/f_000.rs");
      assert_eq!(matched.last().unwrap().relative_path, "pkg/sub/f_299.rs");
      assert!(matched.windows(2).all(|w| w[0].relative_path < w[1].relative_path));
    }

    #[cfg(all(feature = "local", unix))]
    #[tokio::test]
    async fn local_fs_symlink_cycle_and_policy_pruning() {
      let allowed = crate::common::TempDir::new("walk-allowed");
      let outside = crate::common::TempDir::new("walk-outside");
      allowed.write("sub/ok.txt", "ok");
      outside.write("secret.txt", "secret");
      allowed.symlink(allowed.path(), "sub/loop_root");
      allowed.symlink(outside.path(), "escape");
      let (confined, _g) = crate::common::make_confined_fs(allowed.path());
      assert_eq!(walk_paths(confined.walk_with(allowed.url(""), WalkOptions { follow_symlinks: true, include_dirs: false, ..WalkOptions::default() })).await, vec!["sub/ok.txt"]);
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn glob_static_prefix_and_subtree_pruning() {
      let tree = BTreeMap::from([
        ("README.md".into(), MemoryTree::text("readme")),
        (
          "target_dir".into(),
          MemoryTree::dir([
            (
              "sub_0",
              MemoryTree::dir([("a.rs", MemoryTree::text("a")), ("b.rs", MemoryTree::text("b")), ("note.txt", MemoryTree::text("n")), ("deep", MemoryTree::dir([("c.rs", MemoryTree::text("c"))]))]),
            ),
            ("sub_1", MemoryTree::dir([("other.rs", MemoryTree::text("o"))])),
          ]),
        ),
        (
          "crates".into(),
          MemoryTree::dir([
            ("alpha", MemoryTree::dir([("src", MemoryTree::dir([("lib.rs", MemoryTree::text("a"))]))])),
            ("beta", MemoryTree::dir([("src", MemoryTree::dir([("lib.rs", MemoryTree::text("b"))]))])),
          ]),
        ),
        ("src".into(), MemoryTree::dir([("main.rs", MemoryTree::text("m"))])),
        ("lib".into(), MemoryTree::dir([("mod.rs", MemoryTree::text("m"))])),
        ("docs".into(), MemoryTree::dir([("guide.md", MemoryTree::text("g"))])),
        (
          "a".into(),
          MemoryTree::dir([(
            "x",
            MemoryTree::dir([
              ("keep", MemoryTree::dir([("ok.rs", MemoryTree::text("ok")), ("deep", MemoryTree::dir([("no.rs", MemoryTree::text("no"))]))])),
              ("skip", MemoryTree::dir([("no.rs", MemoryTree::text("no"))])),
            ]),
          )]),
        ),
      ]);
      let fs = Fs::new();
      let (prov, calls) = CountingProvider::new(mem_from_tree(tree));
      let _g = fs.mount("mem:", prov).unwrap();

      let matched = collect_walk(fs.glob("mem:///", ["target_dir/sub_0/*.rs"])).await;
      assert_eq!(matched.iter().map(|e| (e.relative_path.as_str(), e.depth)).collect::<Vec<_>>(), vec![("target_dir/sub_0/a.rs", 3), ("target_dir/sub_0/b.rs", 3)]);
      assert_eq!(lock(&calls).as_slice(), &["mem:///target_dir/sub_0/"]);

      for pat in ["missing/sub/*.rs", "README.md/*.rs"] {
        lock(&calls).clear();
        assert!(collect_walk(fs.glob("mem:///", [pat])).await.is_empty() && lock(&calls).is_empty());
      }
      for ex in ["target_dir", "target_dir/", "target_dir/sub_0/"] {
        lock(&calls).clear();
        assert!(collect_walk(fs.glob_with("mem:///", ["target_dir/sub_0/*.rs"], WalkOptions { exclude: vec![ex.into()], ..WalkOptions::default() })).await.is_empty() && lock(&calls).is_empty());
      }

      lock(&calls).clear();
      let wd = collect_walk(fs.glob_with("mem:///", ["target_dir/sub_0/**"], WalkOptions { include_dirs: true, max_depth: Some(2), ..WalkOptions::default() })).await;
      assert_eq!(wd.iter().map(|e| (e.relative_path.as_str(), e.entry_type, e.depth)).collect::<Vec<_>>(), vec![("target_dir/sub_0", EntryType::Directory, 2)]);
      assert!(lock(&calls).is_empty());
      assert_eq!(
        walk_paths(fs.glob_with("mem:///", ["target_dir/sub_0/**"], WalkOptions { include_dirs: false, ..WalkOptions::default() })).await,
        vec!["target_dir/sub_0/a.rs", "target_dir/sub_0/b.rs", "target_dir/sub_0/note.txt", "target_dir/sub_0/deep/c.rs"]
      );

      lock(&calls).clear();
      assert_eq!(walk_paths(fs.glob("mem:///", ["crates/*"])).await, vec!["crates/alpha", "crates/beta"]);
      assert_eq!(lock(&calls).as_slice(), &["mem:///crates/"]);

      lock(&calls).clear();
      assert_eq!(walk_paths(fs.glob("mem:///", ["{src,lib}/**/*.rs"])).await, vec!["lib/mod.rs", "src/main.rs"]);
      assert_eq!(lock(&calls).as_slice(), &["mem:///", "mem:///lib/", "mem:///src/"]);

      lock(&calls).clear();
      assert_eq!(walk_paths(fs.glob("mem:///", ["a/*/keep/*.rs"])).await, vec!["a/x/keep/ok.rs"]);
      assert_eq!(lock(&calls).as_slice(), &["mem:///a/", "mem:///a/x/", "mem:///a/x/keep/"]);
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn follow_symlinks_realpath_pruning_and_static_prefix_policy() {
      let fs = Fs::new();
      let (prov, rdc, rpc) = CountingProvider::with_realpath(Arc::new(MemoryFs::new()));
      let _g = fs.mount("mem:", prov).unwrap();
      for d in ["mem:///tree/a/b/c", "mem:///tree/d/e", "mem:///public/ok", "mem:///public/denied", "mem:///real_target"] {
        fs.mkdir_all(d).await.unwrap();
      }
      for (p, c) in [("mem:///tree/a/b/c/one.rs", "1"), ("mem:///tree/d/e/two.rs", "2"), ("mem:///public/ok/a.rs", "a"), ("mem:///public/denied/secret.rs", "s"), ("mem:///real_target/link.rs", "l")] {
        fs.write_file(p, c).await.unwrap();
      }

      assert_eq!(walk_paths(fs.glob_with("mem:///tree", ["**/*.rs"], WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await, vec!["a/b/c/one.rs", "d/e/two.rs"]);
      assert_eq!(lock(&rpc).as_slice(), &["mem:///tree/"]);

      lock(&rdc).clear();
      lock(&rpc).clear();
      assert_eq!(walk_paths(fs.glob_with("mem:///tree", ["a/b/**/*.rs"], WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await, vec!["a/b/c/one.rs"]);
      assert_eq!(lock(&rpc).as_slice(), &["mem:///tree/a/b/"]);
      assert_eq!(lock(&rdc).as_slice(), &["mem:///tree/a/b/", "mem:///tree/a/b/c/"]);

      fs.symlink("..", "mem:///tree/a/b/back").await.unwrap();
      fs.symlink(".", "mem:///tree/a/b/c/self_loop").await.unwrap();
      lock(&rpc).clear();
      assert_eq!(walk_paths(fs.glob_with("mem:///tree", ["a/b/**/*.rs"], WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await, vec!["a/b/c/one.rs"]);
      assert!(!lock(&rpc).iter().any(|u| u == "mem:///tree/a/b/c"));

      // Static prefix respects policy confinement and nofollow symlinks
      fs.symlink("../real_target", "mem:///public/sym_dir").await.unwrap();
      let restricted = fs.with_intercept(FsIntercept::allow("mem:///public/", FsPermissionSet::READ)).unwrap();
      lock(&rdc).clear();
      assert_eq!(restricted.glob("mem:///real_target/", ["sub/*.rs"]).next().await.unwrap().unwrap_err().code, FsErrorCode::InterceptDenied);
      assert!(lock(&rdc).is_empty());

      assert_eq!(walk_paths(restricted.glob("mem:///public/", ["ok/*.rs"])).await, vec!["ok/a.rs"]);
      assert_eq!(lock(&rdc).as_slice(), &["mem:///public/ok/"]);

      for (target_fs, follow) in [(&fs, false), (&restricted, true)] {
        lock(&rdc).clear();
        assert!(collect_walk(target_fs.glob_with("mem:///public/", ["sym_dir/*.rs"], WalkOptions { follow_symlinks: follow, ..WalkOptions::default() })).await.is_empty());
        assert!(lock(&rdc).is_empty());
      }
    }
  }
}

#[cfg(all(feature = "memory", not(target_arch = "wasm32")))]
mod memory {
  use std::collections::BTreeMap;
  use std::sync::{Arc, Mutex};

  use cordis_core::lock::lock;
  use cordis_fs::memory::{MemoryFs, MemoryTree};
  use cordis_fs::{
    BoxFuture, ByteStream, EntryType, FileTimes, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, MkdirOptions, OpContext, ReadOptions, RemoveOptions, StatOptions, TransferOptions,
    WatchEvent, WatchEventKind, WatchFilter, WatchOptions, WriteOptions, bytes_stream, collect_stream,
  };
  use futures_util::{TryStreamExt, stream};
  use url::Url;

  use crate::common::conformance::{ConformanceCapabilities, ConformanceConditional, ConformanceFixture, ConformanceHarness};
  use crate::common::{assert_err, mem_fs, u};

  struct MemoryFullHarness;

  impl ConformanceHarness for MemoryFullHarness {
    fn setup(&self) -> BoxFuture<'_, ConformanceFixture> {
      Box::pin(async {
        let (fs, _) = mem_fs();
        ConformanceFixture::new(
          fs,
          u("memory://conformance/"),
          ConformanceCapabilities { symlink: false, exclusive: true, atomic: true, conditional: ConformanceConditional { stat: true, read: true, write: true, atomic_write: true }, windows: false },
        )
      })
    }
  }

  define_conformance_tests!(memory_fs_full, MemoryFullHarness);

  fn mu(path: &str) -> Url {
    u(&format!("memory://test{path}"))
  }

  type WatchHandle<T> = (Arc<cordis_fs::Watcher>, Box<dyn FnOnce() + Send>, Arc<Mutex<Vec<T>>>);

  fn attach_changes(fs: &Fs, path: &str, opts: WatchOptions) -> WatchHandle<String> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let cb = Arc::clone(&seen);
    let w = fs.watch_with(path, opts).unwrap();
    let un = w.on_change(move |url| lock(&cb).push(url.to_string()));
    (w, un, seen)
  }

  fn attach_evs(fs: &Fs, path: &str, opts: WatchOptions) -> WatchHandle<(String, WatchEventKind)> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let cb = Arc::clone(&seen);
    let w = fs.watch_with(path, opts).unwrap();
    let un = w.on_event(move |ev| lock(&cb).push((ev.url.to_string(), ev.kind)));
    (w, un, seen)
  }

  #[tokio::test]
  async fn memory_root_opaque_missing_root_and_if_match() {
    let ctx = OpContext::unconfined();
    let (fs, mem) = mem_fs();
    mem.populate("memory:", &BTreeMap::from([("dir/a.txt".into(), MemoryTree::text("hello")), ("top.txt".into(), MemoryTree::text("world"))])).unwrap();

    let fs_one = Fs::with_base_url("memory:///").unwrap();
    fs_one.mount("memory://one/", Arc::new(MemoryFs::new())).unwrap().detach();
    assert_err(fs_one.file("memory:opaque").unwrap().text().await, FsErrorCode::NoProvider);

    let root = u("memory:///");
    let st = mem.stat(root.clone(), false, &ctx).await.unwrap();
    assert_eq!((st.entry_type, st.size, st.version), (EntryType::Directory, 0, None));
    let entries: Vec<_> = mem.readdir(root.clone(), &ctx).await.unwrap().try_collect().await.unwrap();
    assert_eq!(entries.iter().map(|e| (e.name.as_str(), e.entry_type)).collect::<Vec<_>>(), vec![("dir", EntryType::Directory), ("top.txt", EntryType::File)]);

    assert_err(mem.remove(root.clone(), true, &ctx).await, FsErrorCode::PermissionDenied);
    assert_err(mem.rename(root.clone(), u("memory:///moved"), &ctx).await, FsErrorCode::PermissionDenied);
    assert_err(mem.rename(u("memory:///dir"), root, &ctx).await, FsErrorCode::PermissionDenied);

    let host_root = u("memory://host");
    assert_err(mem.write(host_root.clone(), bytes_stream(b"x".to_vec()), TransferOptions { if_match: Some("1".into()), ..Default::default() }, &ctx).await, FsErrorCode::VersionMismatch);
    assert_err(mem.write(host_root, bytes_stream(b"x".to_vec()), TransferOptions::default(), &ctx).await, FsErrorCode::IsADirectory);
    assert_err(mem.read(u("memory:///dir"), ReadOptions { if_match: Some("1".into()), ..Default::default() }, &ctx).await, FsErrorCode::VersionMismatch);
    assert_err(mem.read(u("memory:///dir"), ReadOptions::default(), &ctx).await, FsErrorCode::IsADirectory);

    // Missing root materializes on write
    let fresh = u("memory://fresh/");
    assert_eq!(mem.stat(fresh.clone(), false, &ctx).await.unwrap().entry_type, EntryType::Directory);
    assert_eq!(mem.stat(u("memory://fresh"), false, &ctx).await.unwrap().entry_type, EntryType::Directory);
    assert!(mem.readdir(fresh, &ctx).await.unwrap().try_collect::<Vec<_>>().await.unwrap().is_empty());
    assert_err(mem.read(u("memory://fresh"), ReadOptions::default(), &ctx).await, FsErrorCode::IsADirectory);
    for missing in ["memory://fresh/file.txt", "memory://fresh/sub/deep.txt"] {
      let url = u(missing);
      assert_err(mem.stat(url.clone(), false, &ctx).await, FsErrorCode::NotFound);
      assert_err(mem.readdir(url.clone(), &ctx).await, FsErrorCode::NotFound);
      assert_err(mem.read(url, ReadOptions::default(), &ctx).await, FsErrorCode::NotFound);
    }
    mem.write(u("memory://fresh/hello.txt"), bytes_stream(b"hi".to_vec()), TransferOptions::default(), &ctx).await.unwrap();
    assert_eq!(mem.stat(u("memory://fresh/hello.txt"), false, &ctx).await.unwrap().size, 2);

    // Sync option is accepted as no-op
    mem.write(u("memory:///sync.txt"), bytes_stream(b"hello".to_vec()), TransferOptions { sync: true, ..Default::default() }, &ctx).await.unwrap();
    fs.append_file_with("sync.txt", "-world", WriteOptions { sync: true, ..Default::default() }).await.unwrap();
    assert_eq!(fs.read_text("sync.txt").await.unwrap(), "hello-world");
    fs.write_file_with("atomic-sync.txt", "snapshot", WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();
    assert_eq!(fs.read_text("atomic-sync.txt").await.unwrap(), "snapshot");
  }

  #[tokio::test]
  async fn memory_readdir_remove_rename_prefix_boundaries_and_large_trees() {
    let ctx = OpContext::unconfined();
    let (fs, mem) = mem_fs();
    mem
      .populate(
        "memory:",
        &BTreeMap::from([
          ("src/a/1.txt".into(), MemoryTree::text("one")),
          ("src/a/2.txt".into(), MemoryTree::text("two")),
          ("src/b/3.txt".into(), MemoryTree::text("three")),
          ("dst/".into(), MemoryTree::Dir(BTreeMap::new())),
          ("occupied/keep.txt".into(), MemoryTree::text("keep")),
        ]),
      )
      .unwrap();
    let orig = fs.stat("src/a/1.txt").await.unwrap();
    let (w, _uw, seen) = attach_changes(&fs, "memory:///", WatchOptions::default());
    fs.rename("src", "dst").await.unwrap();
    assert_err(fs.stat("src").await, FsErrorCode::NotFound);
    for (p, t) in [("dst/a/1.txt", "one"), ("dst/a/2.txt", "two"), ("dst/b/3.txt", "three")] {
      assert_eq!(fs.read_text(p).await.unwrap(), t);
    }
    let moved = fs.stat("dst/a/1.txt").await.unwrap();
    assert_eq!((moved.version, moved.mtime_ms), (orig.version, orig.mtime_ms));
    assert_eq!(*lock(&seen), vec!["memory:///src/a/1.txt", "memory:///src/a/2.txt", "memory:///src/b/3.txt", "memory:///dst/a/1.txt", "memory:///dst/a/2.txt", "memory:///dst/b/3.txt"]);
    w.dispose();

    assert_err(fs.rename("dst", "occupied").await, FsErrorCode::DirectoryNotEmpty);
    assert_eq!(fs.read_text("occupied/keep.txt").await.unwrap(), "keep");
    assert_err(fs.remove("dst").await, FsErrorCode::DirectoryNotEmpty);
    fs.remove_all("dst").await.unwrap();
    assert_err(fs.stat("dst").await, FsErrorCode::NotFound);

    // Sibling prefix boundaries on readdir and remove
    let mem2 = MemoryFs::new();
    mem2
      .populate(
        "memory:",
        &BTreeMap::from([
          ("a/nested/deep/file.txt".into(), MemoryTree::text("a")),
          ("a0/child.txt".into(), MemoryTree::text("a0")),
          ("a0.txt".into(), MemoryTree::text("a0-file")),
          ("dir/sub1/sub2/x.txt".into(), MemoryTree::text("x")),
          ("dir/direct.txt".into(), MemoryTree::text("direct")),
          ("dir/empty".into(), MemoryTree::Dir(BTreeMap::new())),
          ("dir2/other.txt".into(), MemoryTree::text("other")),
          ("dir2.txt".into(), MemoryTree::text("dir2-file")),
          ("z.txt".into(), MemoryTree::text("z")),
        ]),
      )
      .unwrap();
    let list = |s: &str| {
      let mem2 = &mem2;
      let url = u(s);
      async move {
        let es: Vec<_> = mem2.readdir(url, &OpContext::unconfined()).await.unwrap().try_collect().await.unwrap();
        es.into_iter().map(|e| (e.name, e.entry_type)).collect::<Vec<_>>()
      }
    };
    assert_eq!(
      list("memory:///").await,
      vec![
        ("a".into(), EntryType::Directory),
        ("a0".into(), EntryType::Directory),
        ("a0.txt".into(), EntryType::File),
        ("dir".into(), EntryType::Directory),
        ("dir2".into(), EntryType::Directory),
        ("dir2.txt".into(), EntryType::File),
        ("z.txt".into(), EntryType::File),
      ]
    );
    let exp_dir = vec![("direct.txt".into(), EntryType::File), ("empty".into(), EntryType::Directory), ("sub1".into(), EntryType::Directory)];
    assert_eq!(list("memory:///dir").await, exp_dir);
    assert_eq!(list("memory:///dir/").await, exp_dir);
    assert_eq!(list("memory:///a").await, vec![("nested".into(), EntryType::Directory)]);
    assert_eq!(list("memory:///a0/").await, vec![("child.txt".into(), EntryType::File)]);
    assert!(list("memory:///dir/empty").await.is_empty());

    assert_err(mem2.remove(u("memory:///dir"), false, &ctx).await, FsErrorCode::DirectoryNotEmpty);
    mem2.remove(u("memory:///dir/empty"), false, &ctx).await.unwrap();
    mem2.remove(u("memory:///z.txt"), false, &ctx).await.unwrap();
    mem2.remove(u("memory:///dir"), true, &ctx).await.unwrap();
    mem2.remove(u("memory:///a/"), true, &ctx).await.unwrap();
    assert_err(mem2.stat(u("memory:///dir"), false, &ctx).await, FsErrorCode::NotFound);
    assert_eq!(collect_stream(mem2.read(u("memory:///dir2/other.txt"), ReadOptions::default(), &ctx).await.unwrap().stream).await.unwrap(), b"other");
    assert_eq!(collect_stream(mem2.read(u("memory:///a0/child.txt"), ReadOptions::default(), &ctx).await.unwrap().stream).await.unwrap(), b"a0");

    // Large tree: 200 dirs x 25 files = 5,000 nested files
    let big = MemoryFs::new();
    let big_tree: BTreeMap<_, _> = (0..200usize).map(|d| (format!("dir_{d:03}"), MemoryTree::dir((0..25usize).map(|f| (format!("f_{f:02}.bin"), MemoryTree::bytes(vec![d as u8; 64])))))).collect();
    big.populate("memory:", &big_tree).unwrap();
    let root_e: Vec<_> = big.readdir(u("memory:///"), &ctx).await.unwrap().try_collect().await.unwrap();
    assert_eq!((root_e.len(), root_e[0].name.as_str(), root_e[199].name.as_str()), (200, "dir_000", "dir_199"));
    assert_eq!(big.readdir(u("memory:///dir_100"), &ctx).await.unwrap().try_collect::<Vec<_>>().await.unwrap().len(), 25);
    big.rename(u("memory:///dir_100/f_00.bin"), u("memory:///dir_100/f_renamed.bin"), &ctx).await.unwrap();
    assert_eq!(collect_stream(big.read(u("memory:///dir_100/f_renamed.bin"), ReadOptions::default(), &ctx).await.unwrap().stream).await.unwrap(), vec![100u8; 64]);
    big.remove(u("memory:///dir_100/f_01.bin"), false, &ctx).await.unwrap();
    big.rename(u("memory:///dir_050"), u("memory:///moved_050"), &ctx).await.unwrap();
    assert_eq!(big.readdir(u("memory:///moved_050"), &ctx).await.unwrap().try_collect::<Vec<_>>().await.unwrap().len(), 25);
    big.remove(u("memory:///moved_050"), true, &ctx).await.unwrap();
    assert_eq!(big.readdir(u("memory:///"), &ctx).await.unwrap().try_collect::<Vec<_>>().await.unwrap().len(), 199);
  }

  #[tokio::test]
  async fn memory_quotas_populate_atomicity_and_budget_guard_rollback() {
    let ctx = OpContext::unconfined();
    let mem = MemoryFs::new().with_max_entries(4);
    mem.mkdir(mu("/d1"), false, &ctx).await.unwrap();
    mem.write(mu("/d1/a.txt"), bytes_stream(b"alpha".to_vec()), TransferOptions::default(), &ctx).await.unwrap();
    mem.write(mu("/d1/b.txt"), bytes_stream(b"beta".to_vec()), TransferOptions::default(), &ctx).await.unwrap();
    assert_err(mem.mkdir(mu("/p1/p2"), true, &ctx).await, FsErrorCode::Unknown);
    assert_err(mem.stat(mu("/p1"), false, &ctx).await, FsErrorCode::NotFound);
    mem.write(mu("/d1/c.txt"), bytes_stream(b"gamma".to_vec()), TransferOptions::default(), &ctx).await.unwrap();
    assert_err(mem.mkdir(mu("/d2"), false, &ctx).await, FsErrorCode::Unknown);
    assert_err(mem.write(mu("/d1/d.txt"), bytes_stream(b"delta".to_vec()), TransferOptions::default(), &ctx).await, FsErrorCode::Unknown);
    mem.write(mu("/d1/a.txt"), bytes_stream(b"updated".to_vec()), TransferOptions::default(), &ctx).await.unwrap();
    assert_err(mem.populate("memory://test/pop", &BTreeMap::from([("f1.txt".into(), MemoryTree::text("1")), ("f2.txt".into(), MemoryTree::text("2"))])), FsErrorCode::Unknown);
    mem.remove(mu("/d1/c.txt"), false, &ctx).await.unwrap();
    mem.populate("memory://test/", &BTreeMap::from([("ok.txt".into(), MemoryTree::text("ok"))])).unwrap();

    // Large nested subtree O(1) entry accounting (1 + 10 + 100 + 2000 = 2111 entries)
    let m_big = MemoryFs::new().with_max_entries(2_111);
    let root_map = BTreeMap::from([(
      "tree".to_string(),
      MemoryTree::dir((0..10usize).map(|b| {
        (format!("b-{b:02}"), MemoryTree::dir((0..10usize).map(|s| (format!("s-{s:02}"), MemoryTree::dir((0..20usize).map(|f| (format!("f-{f:02}.bin"), MemoryTree::bytes(vec![0x5a; 128]))))))))
      })),
    )]);
    m_big.populate("memory://test/", &root_map).unwrap();
    assert_err(m_big.mkdir(mu("/overflow"), false, &ctx).await, FsErrorCode::Unknown);
    m_big.rename(mu("/tree"), mu("/moved"), &ctx).await.unwrap();
    assert_eq!(m_big.stat(mu("/moved/b-00/s-00/f-00.bin"), false, &ctx).await.unwrap().size, 128);
    assert_err(m_big.mkdir(mu("/overflow"), false, &ctx).await, FsErrorCode::Unknown);
    m_big.rename(mu("/moved/b-00"), mu("/detached"), &ctx).await.unwrap();
    m_big.remove(mu("/detached"), true, &ctx).await.unwrap();
    let probe = |n: usize| BTreeMap::from([("probe".into(), MemoryTree::dir((0..n - 1).map(|i| (format!("p-{i:03}.bin"), MemoryTree::text("p")))))]);
    assert_err(m_big.populate("memory://test/", &probe(212)), FsErrorCode::Unknown);
    m_big.populate("memory://test/", &probe(211)).unwrap();
    m_big.remove(mu("/probe"), true, &ctx).await.unwrap();
    m_big.rename(mu("/moved/b-01/s-00/f-00.bin"), mu("/moved/b-01/s-00/f-01.bin"), &ctx).await.unwrap();
    assert_err(m_big.populate("memory://test/", &probe(213)), FsErrorCode::Unknown);
    m_big.populate("memory://test/", &probe(212)).unwrap();
    m_big.remove(mu("/probe"), true, &ctx).await.unwrap();
    m_big.remove(mu("/moved"), true, &ctx).await.unwrap();
    m_big.populate("memory://test/", &root_map).unwrap();

    // Populate atomic conflict & rollback tests
    let mp = MemoryFs::new().with_max_entries(5).with_max_file_bytes(1024);
    let orig_ver = mp.write(mu("/untouched.bin"), bytes_stream(vec![0xAB; 512]), TransferOptions::default(), &ctx).await.unwrap().version.unwrap();
    for (tree, code) in [
      (BTreeMap::from([("00_sib.txt".into(), MemoryTree::text("no")), ("untouched.bin/sub.txt".into(), MemoryTree::text("bad"))]), FsErrorCode::NotADirectory),
      (BTreeMap::from([("00_sib.txt".into(), MemoryTree::text("no")), ("untouched.bin".into(), MemoryTree::Dir(BTreeMap::new()))]), FsErrorCode::NotADirectory),
      (BTreeMap::from([("00_sib.txt".into(), MemoryTree::text("no")), ("n".into(), MemoryTree::text("f")), ("n/c.txt".into(), MemoryTree::text("c"))]), FsErrorCode::NotADirectory),
      (BTreeMap::from([("00_sib.txt".into(), MemoryTree::text("no")), ("n".into(), MemoryTree::text("f")), ("n/".into(), MemoryTree::Dir(BTreeMap::new()))]), FsErrorCode::NotADirectory),
      (
        BTreeMap::from([("00_sib.txt".into(), MemoryTree::text("no")), ("d".into(), MemoryTree::dir([("sub", MemoryTree::Dir(BTreeMap::new()))])), ("d/sub".into(), MemoryTree::text("x"))]),
        FsErrorCode::IsADirectory,
      ),
      ((0..6).map(|i| (format!("f{i}.txt"), MemoryTree::text("data"))).collect(), FsErrorCode::Unknown),
    ] {
      assert_err(mp.populate("memory://test/", &tree), code);
      assert_err(mp.stat(mu("/00_sib.txt"), false, &ctx).await, FsErrorCode::NotFound);
    }
    let st = mp.stat(mu("/untouched.bin"), false, &ctx).await.unwrap();
    assert_eq!((st.version.as_deref(), st.size), (Some(orig_ver.as_str()), 512));
    mp.populate("memory://test/", &BTreeMap::from([("a.txt".into(), MemoryTree::text("v1"))])).unwrap();
    mp.populate("memory://test/", &BTreeMap::from([("a.txt".into(), MemoryTree::text("v2"))])).unwrap();
    assert_eq!(collect_stream(mp.read(mu("/a.txt"), ReadOptions::default(), &ctx).await.unwrap().stream).await.unwrap(), b"v2");

    // Overwrite + append in place + max_file_bytes
    let mf = MemoryFs::new().with_max_file_bytes(16);
    let v1 = mf.write(mu("/doc.txt"), bytes_stream(b"hello".to_vec()), TransferOptions { mode: Some(0o600), ..Default::default() }, &ctx).await.unwrap().version.unwrap();
    let v2 = mf.write(mu("/doc.txt"), bytes_stream(b"world!".to_vec()), TransferOptions { if_match: Some(v1), ..Default::default() }, &ctx).await.unwrap().version.unwrap();
    assert_eq!(mf.stat(mu("/doc.txt"), false, &ctx).await.unwrap().mode, Some(0o600));
    let v3 = mf.write(mu("/doc.txt"), bytes_stream(b"_appended".to_vec()), TransferOptions { append: true, if_match: Some(v2.clone()), ..Default::default() }, &ctx).await.unwrap().version.unwrap();
    assert_ne!(v3, v2);
    assert_err(mf.write(mu("/doc.txt"), bytes_stream(b"1234".to_vec()), TransferOptions { append: true, ..Default::default() }, &ctx).await, FsErrorCode::Unknown);
    assert_eq!(collect_stream(mf.read(mu("/doc.txt"), ReadOptions::default(), &ctx).await.unwrap().stream).await.unwrap(), b"world!_appended");
    let over_chunks: ByteStream = Box::pin(stream::iter(vec![Ok(vec![1u8; 10]), Ok(vec![2u8; 7])]));
    assert_err(mf.write(mu("/big.bin"), over_chunks, TransferOptions::default(), &ctx).await, FsErrorCode::Unknown);
    assert_err(mf.populate("memory:", &BTreeMap::from([("big.bin".into(), MemoryTree::bytes(vec![0u8; 17]))])), FsErrorCode::Unknown);

    // Rename max_depth atomicity
    let dm = MemoryFs::new();
    let mut segs = vec!["src".to_owned()];
    segs.extend((1..MemoryFs::DEFAULT_MAX_PATH_DEPTH - 1).map(|i| format!("d{i}")));
    segs.push("leaf.txt".to_owned());
    let deep_rel = segs.join("/");
    dm.populate("memory:", &BTreeMap::from([(deep_rel.clone(), MemoryTree::text("deep")), ("a/b/dst".into(), MemoryTree::Dir(BTreeMap::new()))])).unwrap();
    assert_err(dm.rename(u("memory:///src"), u("memory:///a/b/dst"), &ctx).await, FsErrorCode::InvalidPath);
    assert_eq!(collect_stream(dm.read(u(&format!("memory:///{deep_rel}")), ReadOptions::default(), &ctx).await.unwrap().stream).await.unwrap(), b"deep");

    // max_total_bytes + BudgetGuard rollback on stream error, multi-chunk overflow, and dropped future
    let mt = MemoryFs::new().with_max_total_bytes(64);
    assert_err(mt.write(mu("/big"), bytes_stream(vec![1; 65]), TransferOptions::default(), &ctx).await, FsErrorCode::Unknown);
    mt.write(mu("/a"), bytes_stream(vec![0xAA; 40]), TransferOptions::default(), &ctx).await.unwrap();
    assert_err(mt.write(mu("/b"), bytes_stream(vec![0xBB; 25]), TransferOptions::default(), &ctx).await, FsErrorCode::Unknown);
    mt.write(mu("/b"), bytes_stream(vec![0xBB; 24]), TransferOptions::default(), &ctx).await.unwrap();
    mt.remove(mu("/a"), false, &ctx).await.unwrap();
    mt.remove(mu("/b"), false, &ctx).await.unwrap();

    let fail_s: ByteStream = Box::pin(stream::iter(vec![Ok(vec![0x11; 48]), Err(FsError::new(FsErrorCode::Unknown, None, "err"))]));
    assert_err(mt.write(mu("/e"), fail_s, TransferOptions::default(), &ctx).await, FsErrorCode::Unknown);
    let over_s: ByteStream = Box::pin(stream::iter(vec![Ok(vec![0x33; 40]), Ok(vec![0x44; 30])]));
    assert_err(mt.write(mu("/o"), over_s, TransferOptions::default(), &ctx).await, FsErrorCode::Unknown);

    let (r_tx, r_rx) = tokio::sync::oneshot::channel::<()>();
    let (_h_tx, h_rx) = tokio::sync::oneshot::channel::<()>();
    let pend: ByteStream = Box::pin(stream::unfold((0u8, Some(r_tx), Some(h_rx)), |(step, mut rtx, mut hrx)| async move {
      match step {
        0 => Some((Ok(vec![0x66; 48]), (1, rtx, hrx))),
        1 => {
          if let Some(tx) = rtx.take() {
            let _ = tx.send(());
          }
          if let Some(rx) = hrx.take() {
            let _ = rx.await;
          }
          None
        }
        _ => None,
      }
    }));
    let mut pinned = Box::pin(mt.write(mu("/drop"), pend, TransferOptions::default(), &ctx));
    tokio::select! {
      _ = &mut pinned => panic!("should not finish"),
      res = r_rx => res.unwrap(),
    }
    drop(pinned);
    mt.write(mu("/full"), bytes_stream(vec![0x77; 64]), TransferOptions::default(), &ctx).await.unwrap();
    assert_eq!(mt.stat(mu("/full"), false, &ctx).await.unwrap().size, 64);
  }

  #[test]
  fn concurrent_memory_fs_reads() {
    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<_, _> = (0..16).map(|i| (format!("dir/file_{i}.txt"), MemoryTree::text(format!("payload-{i}")))).collect();
    mem.populate("memory:", &tree).unwrap();
    std::thread::scope(|s| {
      for t in 0..4 {
        let mem = Arc::clone(&mem);
        s.spawn(move || {
          tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async move {
            let ctx = OpContext::unconfined();
            for iter in 0..32 {
              let idx = (t + iter) % 16;
              let url = u(&format!("memory:///dir/file_{idx}.txt"));
              assert_eq!(mem.stat(url.clone(), false, &ctx).await.unwrap().entry_type, EntryType::File);
              let bytes = collect_stream(mem.read(url, ReadOptions::default(), &ctx).await.unwrap().stream).await.unwrap();
              assert_eq!(bytes, format!("payload-{idx}").into_bytes());
            }
            assert_eq!(mem.readdir(u("memory:///dir"), &ctx).await.unwrap().try_collect::<Vec<_>>().await.unwrap().len(), 16);
          });
        });
      }
    });
  }

  #[tokio::test]
  async fn memory_watchers_filters_typed_events_rename_and_weak_pruning() {
    let (fs, mem) = mem_fs();
    mem
      .populate(
        "memory:",
        &BTreeMap::from([
          ("dir/src/".into(), MemoryTree::Dir(BTreeMap::new())),
          ("dir/lib/".into(), MemoryTree::Dir(BTreeMap::new())),
          ("dir/node_modules/pkg/".into(), MemoryTree::Dir(BTreeMap::new())),
          ("dir/ignored/sub/".into(), MemoryTree::Dir(BTreeMap::new())),
          ("dir/kept/sub/".into(), MemoryTree::Dir(BTreeMap::new())),
        ]),
      )
      .unwrap();

    let (w1, _u1, s1) = attach_changes(&fs, "dir", WatchOptions { filter: Some(WatchFilter::Patterns(vec!["src/**/*.ts".into(), "!src/**/*.spec.ts".into()])), ..Default::default() });
    assert!(w1.is_ready());
    let (w2, _u2, s2) = attach_changes(&fs, "dir", WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".into(), "!node_modules".into()])), ..Default::default() });
    let (w3, _u3, s3) = attach_changes(&fs, "dir", WatchOptions { filter: Some(WatchFilter::Predicate(Arc::new(|rel, d| !(d && rel == "ignored")))), ..Default::default() });

    for name in ["src/a.ts", "src/a.spec.ts", "lib/b.ts", "node_modules/pkg/index.js", "ignored/sub/skip.txt", "kept/sub/ok.txt"] {
      fs.write_file(format!("dir/{name}"), "x").await.unwrap();
    }
    assert_eq!(*lock(&s1), vec!["memory:///dir/src/a.ts"]);
    assert!(!lock(&s2).iter().any(|p| p.contains("node_modules")) && lock(&s2).iter().any(|p| p.ends_with("kept/sub/ok.txt")));
    assert!(!lock(&s3).iter().any(|p| p.contains("ignored")) && lock(&s3).iter().any(|p| p.contains("node_modules")));
    w1.dispose();
    fs.write_file("dir/src/c.ts", "").await.unwrap();
    assert_eq!(*lock(&s1), vec!["memory:///dir/src/a.ts"]);
    w2.dispose();
    w3.dispose();

    // Typed events, directory filter, rename fanout, ancestor index, and weak pruning
    let (fs2, mem2) = mem_fs();
    let (wc, _uc, chs) = attach_changes(&fs2, "memory:///", WatchOptions::default());
    let (wf, _uf, f_evs) = attach_evs(&fs2, "memory:///", WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".into(), "!build/".into()])), ..Default::default() });

    fs2.mkdir("build").await.unwrap();
    fs2.mkdir("d").await.unwrap();
    fs2.set_permissions("d", 0o700).await.unwrap();
    fs2.write_file("d/a.txt", "v1").await.unwrap();
    fs2.write_file("d/a.txt", "v2").await.unwrap();
    fs2.set_permissions("d/a.txt", 0o600).await.unwrap();
    fs2.remove("d/a.txt").await.unwrap();
    fs2.remove("d").await.unwrap();
    fs2.remove("build").await.unwrap();

    assert_eq!(
      *lock(&f_evs),
      vec![
        ("memory:///d".into(), WatchEventKind::CreateDir),
        ("memory:///d/a.txt".into(), WatchEventKind::Create),
        ("memory:///d/a.txt".into(), WatchEventKind::Modify),
        ("memory:///d/a.txt".into(), WatchEventKind::Modify),
        ("memory:///d/a.txt".into(), WatchEventKind::Remove),
        ("memory:///d".into(), WatchEventKind::RemoveDir),
      ]
    );
    assert_eq!(*lock(&chs), vec!["memory:///d/a.txt"; 4]);
    wc.dispose();
    wf.dispose();

    // Rename notifications (file new, file overwrite, dir subtree) + prefix-trie routing
    mem2
      .populate(
        "memory:",
        &BTreeMap::from([
          ("from/file.txt".into(), MemoryTree::text("hi")),
          ("from/existing.txt".into(), MemoryTree::text("new")),
          ("to/existing.txt".into(), MemoryTree::text("old")),
          ("dir_src/sub/item.txt".into(), MemoryTree::text("item")),
          ("unrelated/".into(), MemoryTree::Dir(BTreeMap::new())),
        ]),
      )
      .unwrap();
    let (w_from, _a, s_from) = attach_evs(&fs2, "memory:///from", WatchOptions::default());
    let (w_to, _b, s_to) = attach_evs(&fs2, "memory:///to", WatchOptions::default());
    let (w_ds, _c, s_ds) = attach_evs(&fs2, "memory:///dir_src", WatchOptions::default());
    let (w_dd, _d, s_dd) = attach_evs(&fs2, "memory:///dir_dst", WatchOptions::default());
    let (w_unrel, _e, s_unrel) = attach_evs(&fs2, "memory:///unrelated", WatchOptions::default());
    let (w_closed, _f, s_closed) = attach_evs(&fs2, "memory:///to", WatchOptions::default());
    w_closed.dispose();

    fs2.rename("from/file.txt", "to/file.txt").await.unwrap();
    fs2.rename("from/existing.txt", "to/existing.txt").await.unwrap();
    fs2.rename("dir_src", "dir_dst").await.unwrap();

    assert_eq!(*lock(&s_from), vec![("memory:///from/file.txt".into(), WatchEventKind::Remove), ("memory:///from/existing.txt".into(), WatchEventKind::Remove)]);
    assert_eq!(*lock(&s_to), vec![("memory:///to/file.txt".into(), WatchEventKind::Create), ("memory:///to/existing.txt".into(), WatchEventKind::Modify)]);
    assert_eq!(
      *lock(&s_ds),
      vec![("memory:///dir_src".into(), WatchEventKind::RemoveDir), ("memory:///dir_src/sub/".into(), WatchEventKind::RemoveDir), ("memory:///dir_src/sub/item.txt".into(), WatchEventKind::Remove)]
    );
    assert_eq!(
      *lock(&s_dd),
      vec![("memory:///dir_dst".into(), WatchEventKind::CreateDir), ("memory:///dir_dst/sub/".into(), WatchEventKind::CreateDir), ("memory:///dir_dst/sub/item.txt".into(), WatchEventKind::Create)]
    );
    assert!(lock(&s_unrel).is_empty() && lock(&s_closed).is_empty());
    for w in [w_from, w_to, w_ds, w_dd, w_unrel] {
      w.dispose();
    }

    // Dropping watcher without dispose breaks Arc cycle and prunes weak refs
    let w_drop = fs2.watch("memory:///to").unwrap();
    let weak = Arc::downgrade(&w_drop);
    drop(w_drop);
    assert!(weak.upgrade().is_none());
    let raw = Arc::new(cordis_fs::Watcher::new(u("memory:///to/"), WatchOptions::default()));
    let _orphan = mem2.watch(Arc::clone(&raw)).unwrap();
    drop(raw);
    fs2.write_file("to/file.txt", "upd").await.unwrap();
    let live = fs2.watch("memory:///to/").unwrap();
    drop(mem2);
    drop(fs2);
    live.dispose();
  }

  #[tokio::test]
  async fn memory_copy_symlink_cross_mount_and_mkdir_symlink_parity() {
    let mem = Arc::new(MemoryFs::new().with_max_entries(6).with_max_file_bytes(32));
    let fs = Fs::with_base_url("memory:///").unwrap();
    let _g = fs.mount("memory:", mem).unwrap();
    fs.mkdir("dir").await.unwrap();
    fs.write_file("dir/orig.txt", "hello world").await.unwrap();
    assert_eq!(fs.copy("dir/orig.txt", "dir/copy.txt").await.unwrap(), 11);
    assert_eq!(fs.read_text("dir/copy.txt").await.unwrap(), "hello world");

    fs.symlink("orig.txt", "dir/link.txt").await.unwrap();
    assert_eq!(fs.read_link("dir/link.txt").await.unwrap(), "orig.txt");
    assert_eq!(fs.lstat("dir/link.txt").await.unwrap().entry_type, EntryType::Symlink);
    assert_eq!(fs.stat("dir/link.txt").await.unwrap().entry_type, EntryType::File);
    assert_eq!(fs.realpath("dir/link.txt").await.unwrap().as_str(), "memory:///dir/orig.txt");
    fs.symlink("loop_b", "dir/loop_a").await.unwrap();
    fs.symlink("loop_a", "dir/loop_b").await.unwrap();
    assert_err(fs.read_text("dir/loop_a").await, FsErrorCode::InvalidPath);
    assert_err(fs.copy("dir/orig.txt", "dir/over.txt").await, FsErrorCode::Unknown);
    assert_err(fs.symlink("orig.txt", "dir/over_l").await, FsErrorCode::Unknown);

    // Cross-mount rename & copy_stream cleanup / preservation
    let xfs = Fs::new();
    let _ga = xfs.mount("mema:", Arc::new(MemoryFs::new())).unwrap();
    let _gb = xfs.mount("memb:", Arc::new(MemoryFs::new().with_max_file_bytes(16))).unwrap();
    xfs.write_file("mema:///a.txt", "cross-mount").await.unwrap();
    xfs.rename("mema:///a.txt", "memb:///b.txt").await.unwrap();
    assert!(!xfs.exists("mema:///a.txt").await.unwrap() && xfs.read_text("memb:///b.txt").await.unwrap() == "cross-mount");

    xfs.mkdir_all("mema:///tree/sub").await.unwrap();
    xfs.write_file("mema:///tree/sub/item.txt", "nested").await.unwrap();
    xfs.symlink("sub/item.txt", "mema:///tree/lnk").await.unwrap();
    xfs.rename("mema:///tree", "memb:///moved").await.unwrap();
    assert_eq!((xfs.read_text("memb:///moved/sub/item.txt").await.unwrap().as_str(), xfs.read_link("memb:///moved/lnk").await.unwrap().as_str()), ("nested", "sub/item.txt"));

    xfs.mkdir("mema:///big").await.unwrap();
    xfs.write_file("mema:///big/ok.txt", "ok").await.unwrap();
    xfs.write_file("mema:///big/too_big.txt", "exceeds 16 bytes limit!").await.unwrap();
    assert!(xfs.rename("mema:///big", "memb:///partial").await.is_err());
    assert!(!xfs.exists("memb:///partial").await.unwrap() && xfs.exists("mema:///big/too_big.txt").await.unwrap());

    xfs.mkdir("memb:///existing_dir").await.unwrap();
    xfs.write_file("memb:///existing_dir/keep.txt", "precious").await.unwrap();
    assert_err(xfs.rename("mema:///big", "memb:///existing_dir").await, FsErrorCode::AlreadyExists);
    assert_eq!(xfs.read_text("memb:///existing_dir/keep.txt").await.unwrap(), "precious");
    assert_err(xfs.copy("mema:///big/too_big.txt", "memb:///b.txt").await, FsErrorCode::Unknown);
    assert_eq!(xfs.read_text("memb:///b.txt").await.unwrap(), "cross-mount");
    assert_err(xfs.copy("mema:///big/ok.txt", "memb:///existing_dir").await, FsErrorCode::IsADirectory);
    assert_eq!(xfs.read_text("memb:///existing_dir/keep.txt").await.unwrap(), "precious");

    // Exclusive write under policy rejects dangling/existing leaf symlinks and escaping parent
    let (pfs, _) = mem_fs();
    pfs.mkdir("allowed").await.unwrap();
    pfs.mkdir("outside").await.unwrap();
    pfs.write_file("allowed/existing.txt", "keep").await.unwrap();
    pfs.symlink("missing.txt", "allowed/dangling.txt").await.unwrap();
    pfs.symlink("existing.txt", "allowed/live.txt").await.unwrap();
    pfs.symlink("/outside", "allowed/escape_dir").await.unwrap();
    let confined = pfs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::ALL)).unwrap();
    let excl = WriteOptions { exclusive: true, ..Default::default() };
    assert_err(confined.write_file_with("allowed/dangling.txt", "no", excl.clone()).await, FsErrorCode::AlreadyExists);
    assert_err(confined.write_file_with("allowed/live.txt", "no", excl.clone()).await, FsErrorCode::AlreadyExists);
    assert_err(confined.write_file_with("allowed/escape_dir/new.txt", "no", excl).await, FsErrorCode::InterceptDenied);
    assert_eq!(pfs.read_text("allowed/existing.txt").await.unwrap(), "keep");

    // mkdir symlink resolution parity with LocalFs
    let (mfs, _) = mem_fs();
    mfs.mkdir("dir").await.unwrap();
    mfs.write_file("file.txt", "hello").await.unwrap();
    for (t, l) in [("dir", "link"), ("file.txt", "file_link"), ("missing", "dangling"), ("loop_b", "loop_a"), ("loop_a", "loop_b")] {
      mfs.symlink(t, l).await.unwrap();
    }
    let (wm, _um, evm) = attach_evs(&mfs, "memory:///dir", WatchOptions::default());
    mfs.mkdir("link/sub").await.unwrap();
    mfs.mkdir_all("link/a/b").await.unwrap();
    assert_eq!(*lock(&evm), vec![("memory:///link/sub".into(), WatchEventKind::CreateDir), ("memory:///link/a/b".into(), WatchEventKind::CreateDir)]);
    wm.dispose();
    mfs.mkdir_all("link").await.unwrap();
    let cases = [
      ("link", false, FsErrorCode::AlreadyExists),
      ("file_link/sub", false, FsErrorCode::NotADirectory),
      ("file_link/sub", true, FsErrorCode::NotADirectory),
      ("file_link", false, FsErrorCode::AlreadyExists),
      ("file_link", true, FsErrorCode::AlreadyExists),
      ("dangling", false, FsErrorCode::AlreadyExists),
      ("dangling", true, FsErrorCode::AlreadyExists),
      ("dangling/sub", false, FsErrorCode::NotFound),
      ("dangling/sub", true, FsErrorCode::AlreadyExists),
      ("loop_a/sub", false, FsErrorCode::InvalidPath),
      ("loop_a/sub", true, FsErrorCode::InvalidPath),
      ("loop_a", false, FsErrorCode::AlreadyExists),
      ("loop_a", true, FsErrorCode::InvalidPath),
    ];
    for (p, rec, code) in cases {
      assert_err(mfs.mkdir_with(p, MkdirOptions { recursive: rec }).await, code);
    }
    assert!(!mfs.exists("missing").await.unwrap());

    #[cfg(all(feature = "local", unix))]
    {
      let tmp = crate::common::TempDir::new("mem-mkdir-parity");
      tmp.mkdir("dir");
      tmp.write("file.txt", "hello");
      for (t, l) in [("dir", "link"), ("file.txt", "file_link"), ("missing", "dangling"), ("loop_b", "loop_a"), ("loop_a", "loop_b")] {
        tmp.symlink(t, l);
      }
      let lfs = crate::common::local_fs();
      lfs.mkdir(tmp.url("link/sub")).await.unwrap();
      lfs.mkdir_all(tmp.url("link/a/b")).await.unwrap();
      lfs.mkdir_all(tmp.url("link")).await.unwrap();
      for (p, rec, code) in &cases[..cases.len() - 1] {
        assert_err(lfs.mkdir_with(tmp.url(p), MkdirOptions { recursive: *rec }).await, *code);
      }
      assert!(!tmp.join("missing").exists());
    }
  }

  #[tokio::test]
  async fn memory_truncate_and_set_times_quotas_watch_and_policy() {
    let mem = Arc::new(MemoryFs::new().with_max_file_bytes(16).with_max_total_bytes(24));
    let fs = Fs::new();
    fs.mount("memory:", mem).unwrap().detach();
    fs.mkdir("memory:///dir").await.unwrap();
    fs.write_file("memory:///dir/a.txt", "hello world").await.unwrap();
    fs.write_file("memory:///dir/b.txt", "12345678").await.unwrap();

    let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let ec = Arc::clone(&events);
    let w = fs.watch("memory:///dir").unwrap();
    let _u = w.on_event(move |ev| lock(&ec).push(ev));

    let s0 = fs.stat("memory:///dir/a.txt").await.unwrap();
    fs.truncate("memory:///dir/a.txt", 5).await.unwrap();
    assert_eq!(fs.read_bytes("memory:///dir/a.txt").await.unwrap(), b"hello");
    let s1 = fs.stat("memory:///dir/a.txt").await.unwrap();
    assert_ne!(s1.version, s0.version);

    fs.file("memory:///dir/a.txt").unwrap().truncate(8).await.unwrap();
    assert_eq!(fs.read_bytes("memory:///dir/a.txt").await.unwrap(), b"hello\0\0\0");
    assert_err(fs.truncate("memory:///dir/a.txt", 17).await, FsErrorCode::Unknown);
    fs.truncate("memory:///dir/a.txt", 16).await.unwrap();
    assert_err(fs.truncate("memory:///dir/b.txt", 9).await, FsErrorCode::Unknown);
    fs.truncate("memory:///dir/a.txt", 0).await.unwrap();
    fs.truncate("memory:///dir/b.txt", 16).await.unwrap();
    assert_err(fs.truncate("memory:///dir", 0).await, FsErrorCode::IsADirectory);
    assert_err(fs.truncate("memory:///dir/", 0).await, FsErrorCode::IsADirectory);
    assert_err(fs.truncate("memory:///dir/missing.txt", 0).await, FsErrorCode::NotFound);

    let bt = fs.stat("memory:///dir/a.txt").await.unwrap();
    fs.set_times("memory:///dir/a.txt", FileTimes { accessed_ms: Some(1_700_000_000_000), modified_ms: Some(1_700_000_123_456) }).await.unwrap();
    let ap = fs.stat("memory:///dir/a.txt").await.unwrap();
    assert_eq!(ap.mtime_ms, 1_700_000_123_456);
    assert_ne!(ap.version, bt.version);
    fs.file("memory:///dir/a.txt").unwrap().set_times(FileTimes { accessed_ms: Some(-5_000), modified_ms: Some(-86_400_500) }).await.unwrap();
    assert_eq!(fs.stat("memory:///dir/a.txt").await.unwrap().mtime_ms, -86_400_500);
    fs.set_times("memory:///dir/a.txt", FileTimes { accessed_ms: Some(1234), modified_ms: None }).await.unwrap();
    assert_eq!(fs.stat("memory:///dir/a.txt").await.unwrap().mtime_ms, -86_400_500);
    assert_err(fs.set_times("memory:///dir/missing.txt", FileTimes::default()).await, FsErrorCode::NotFound);
    assert!(lock(&events).len() >= 7 && lock(&events).iter().all(|e| e.kind == WatchEventKind::Modify));

    let ro = fs.with_intercept(FsIntercept::allow("memory:///dir/", FsPermissionSet::READ)).unwrap();
    assert_err(ro.truncate("memory:///dir/a.txt", 0).await, FsErrorCode::InterceptDenied);
    assert_err(ro.set_times("memory:///dir/a.txt", FileTimes { accessed_ms: None, modified_ms: Some(1000) }).await, FsErrorCode::InterceptDenied);
  }

  #[tokio::test]
  async fn copy_stream_same_file_short_circuits_non_native_provider() {
    use cordis_fs::{Capabilities, FsResult, ReadResult, RealpathResult, SupportedOps, WriteResult};

    struct NoCopyMem(Arc<MemoryFs>);
    impl FsProvider for NoCopyMem {
      fn capabilities(&self) -> Capabilities {
        self.0.capabilities()
      }
      fn supported_ops(&self) -> SupportedOps {
        SupportedOps { copy: false, ..self.0.supported_ops() }
      }
      fn read(&self, u: Url, opts: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
        self.0.read(u, opts, ctx)
      }
      fn write(&self, u: Url, body: ByteStream, opts: TransferOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
        self.0.write(u, body, opts, ctx)
      }
      fn stat(&self, u: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<cordis_fs::Stats>> {
        self.0.stat(u, follow, ctx)
      }
      fn realpath(&self, u: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
        self.0.realpath(u, ctx)
      }
      fn symlink(&self, target: String, link: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
        self.0.symlink(target, link, ctx)
      }
      fn remove(&self, u: Url, rec: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
        self.0.remove(u, rec, ctx)
      }
    }

    let fs = Fs::new();
    fs.mount("mem:", Arc::new(NoCopyMem(Arc::new(MemoryFs::new())))).unwrap().detach();

    let payload = b"non-native copy_stream payload";
    fs.write_file("mem:///a.txt", payload.as_slice()).await.unwrap();
    fs.symlink("a.txt", "mem:///alias.txt").await.unwrap();
    let len = payload.len() as u64;

    assert_eq!(fs.copy("mem:///a.txt", "mem:///a.txt").await.unwrap(), len);
    assert_eq!(fs.copy("mem:///a.txt", "mem:///alias.txt").await.unwrap(), len);
    assert_eq!(fs.copy("mem:///alias.txt", "mem:///a.txt").await.unwrap(), len);
    assert_eq!(fs.read_bytes("mem:///a.txt").await.unwrap(), payload);
  }

  #[tokio::test]
  async fn staged_atomic_write_enforces_policy_on_non_file_provider() {
    use std::sync::atomic::Ordering;

    use crate::common::TestProvider;
    use cordis_fs::{Capabilities, RealpathResult, SupportedOps, is_temporary_file};

    let ops = SupportedOps { write: true, stat: true, rename: true, remove: true, realpath: true, ..SupportedOps::default() };
    let caps = Capabilities { atomic: false, exclusive: true, ..Capabilities::default() };
    let prov = Arc::new(TestProvider::new(ops).with_caps(caps).with_store([("/dir/target.txt".to_owned(), b"initial".to_vec())]).with_realpath(|url| {
      let resolved = if url.path() == "/dir/alias.txt" { u("mem:///dir/target.txt") } else { url };
      Ok(RealpathResult { url: resolved })
    }));
    let fs = Fs::new();
    fs.mount("mem:", Arc::clone(&prov) as Arc<dyn FsProvider>).unwrap().detach();

    let reset_counts = || {
      prov.write_calls.store(0, Ordering::SeqCst);
      prov.rename_calls.store(0, Ordering::SeqCst);
      prov.remove_calls.store(0, Ordering::SeqCst);
    };
    let assert_no_mutations = || {
      assert_eq!(prov.write_calls.load(Ordering::SeqCst), 0);
      assert_eq!(prov.rename_calls.load(Ordering::SeqCst), 0);
      assert_eq!(prov.remove_calls.load(Ordering::SeqCst), 0);
    };
    let atomic_opts = || WriteOptions { atomic: true, ..Default::default() };

    // 1. Single-file WRITE policy denies staged atomic bytes and stream writes with caller URL and zero mutations
    let single = fs.with_intercept(FsIntercept::allow("mem:///dir/target.txt", FsPermissionSet::WRITE)).unwrap();
    reset_counts();
    let err_bytes = single.write_file_with("mem:///dir/target.txt", b"blocked".as_slice(), atomic_opts()).await.unwrap_err();
    assert_eq!(err_bytes.code, FsErrorCode::InterceptDenied);
    assert_eq!(err_bytes.url.as_deref(), Some(&u("mem:///dir/target.txt")));
    assert!(!err_bytes.message.contains(".cordis-"));
    let err_stream = single.write_file_with("mem:///dir/target.txt", bytes_stream(b"blocked".to_vec()), atomic_opts()).await.unwrap_err();
    assert_eq!(err_stream.code, FsErrorCode::InterceptDenied);
    assert_eq!(err_stream.url.as_deref(), Some(&u("mem:///dir/target.txt")));
    assert!(!err_stream.message.contains(".cordis-"));
    assert_no_mutations();
    assert_eq!(lock(&prov.files).get("/dir/target.txt").map(Vec::as_slice), Some(b"initial".as_slice()));

    // 2. Directory READ + single-file WRITE policy still denies staged atomic writes with zero mutations
    let dir_read_file_write = fs.with_intercept(FsIntercept::deny_all().with_rule("mem:///dir/", FsPermissionSet::READ).with_rule("mem:///dir/target.txt", FsPermissionSet::WRITE)).unwrap();
    reset_counts();
    let err = dir_read_file_write.write_file_with("mem:///dir/target.txt", b"blocked".as_slice(), atomic_opts()).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert_eq!(err.url.as_deref(), Some(&u("mem:///dir/target.txt")));
    assert!(!err.message.contains(".cordis-"));
    assert_no_mutations();

    // 3. Symlink caller URL is preserved on denial (does not leak canonical target or .cordis-*.tmp)
    let sym_single = fs.with_intercept(FsIntercept::deny_all().with_rule("mem:///dir/alias.txt", FsPermissionSet::WRITE).with_rule("mem:///dir/target.txt", FsPermissionSet::WRITE)).unwrap();
    reset_counts();
    let err_sym = sym_single.write_file_with("mem:///dir/alias.txt", b"blocked".as_slice(), atomic_opts()).await.unwrap_err();
    assert_eq!(err_sym.code, FsErrorCode::InterceptDenied);
    assert_eq!(err_sym.url.as_deref(), Some(&u("mem:///dir/alias.txt")));
    assert!(!err_sym.message.contains("target.txt") && !err_sym.message.contains(".cordis-"));
    assert_no_mutations();

    // 4. Directory WRITE policy succeeds with zero leftover temporary files
    let dir_write = fs.with_intercept(FsIntercept::allow("mem:///dir/", FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
    dir_write.write_file_with("mem:///dir/target.txt", b"updated-bytes".as_slice(), atomic_opts()).await.unwrap();
    assert_eq!(lock(&prov.files).get("/dir/target.txt").map(Vec::as_slice), Some(b"updated-bytes".as_slice()));
    dir_write.write_file_with("mem:///dir/target.txt", bytes_stream(b"updated-stream".to_vec()), atomic_opts()).await.unwrap();
    assert_eq!(lock(&prov.files).get("/dir/target.txt").map(Vec::as_slice), Some(b"updated-stream".as_slice()));
    assert!(lock(&prov.files).keys().all(|k| !is_temporary_file(k.rsplit('/').next().unwrap_or(k))));
  }

  #[tokio::test]
  async fn memory_fs_concurrent_overwrite_enforces_max_total_bytes_and_reconciles_quota() {
    use cordis_fs::{FsError, FsResult};
    use futures_util::stream;
    use tokio::sync::{mpsc, oneshot};

    fn gated_stream(first: Vec<u8>, started: oneshot::Sender<()>, release: oneshot::Receiver<FsResult<Vec<u8>>>) -> ByteStream {
      Box::pin(stream::unfold((Some(first), Some(started), Some(release)), |(first, started, release)| async move {
        if let Some(chunk) = first {
          return Some((Ok(chunk), (None, started, release)));
        }
        if let Some(tx) = started {
          let _ = tx.send(());
        }
        let rx = release?;
        match rx.await {
          Ok(item) => Some((item, (None, None, None))),
          Err(_) => None,
        }
      }))
    }

    fn channel_stream(rx: mpsc::Receiver<FsResult<Vec<u8>>>) -> ByteStream {
      Box::pin(stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) }))
    }

    // 1. Strict max_total_bytes == S (+ symlink target): concurrent overwrites cannot double-claim existing file credit
    let s = 1024usize;
    let fs = Fs::with_base_url("memory:///").unwrap();
    let mem = Arc::new(MemoryFs::new().with_max_total_bytes(s + 5));
    fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap().detach();
    fs.write_file("a.txt", vec![b'0'; s]).await.unwrap();
    fs.symlink("a.txt", "alias").await.unwrap(); // 5 bytes -> total_bytes == s + 5 == max_total

    let (started_tx, started_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let writer0 = {
      let fs = fs.clone();
      tokio::spawn(async move { fs.write_file("a.txt", gated_stream(vec![b'1'; s / 2], started_tx, release_rx)).await })
    };
    started_rx.await.unwrap();

    // Concurrent overwrites (direct and via symlink alias) must not double-claim credit
    let mut concurrent = Vec::new();
    for target in ["a.txt", "a.txt", "a.txt", "alias"] {
      let fs = fs.clone();
      concurrent.push(tokio::spawn(async move {
        let (tx, rx) = mpsc::channel::<FsResult<Vec<u8>>>(2);
        tx.send(Ok(vec![b'2'; s / 2])).await.unwrap();
        tx.send(Ok(vec![b'2'; s / 2])).await.unwrap();
        drop(tx);
        fs.write_file(target, channel_stream(rx)).await
      }));
    }
    for task in concurrent {
      let err = assert_err(task.await.unwrap(), FsErrorCode::Unknown);
      assert!(err.message.contains("max_total_bytes"), "unexpected error: {err}");
    }

    // Complete writer0 -> succeeds and reconciles quota
    release_tx.send(Ok(vec![b'1'; s / 2])).unwrap();
    writer0.await.unwrap().unwrap();
    assert_eq!(fs.read_bytes("a.txt").await.unwrap(), vec![b'1'; s]);
    fs.write_file("a.txt", vec![b'3'; s]).await.unwrap();
    assert_eq!(fs.read_bytes("a.txt").await.unwrap(), vec![b'3'; s]);

    // 2. max_total_bytes == 2 * S: 2 concurrent overwrites succeed (1 via credit, 1 via budget), 3rd fails, and quota reconciles
    let fs2 = Fs::with_base_url("memory:///").unwrap();
    fs2.mount("memory:", Arc::new(MemoryFs::new().with_max_total_bytes(2 * s)) as Arc<dyn FsProvider>).unwrap().detach();
    fs2.write_file("a.txt", vec![b'0'; s]).await.unwrap();

    let (s1_tx, s1_rx) = oneshot::channel();
    let (r1_tx, r1_rx) = oneshot::channel();
    let w1 = {
      let fs = fs2.clone();
      tokio::spawn(async move { fs.write_file("a.txt", gated_stream(vec![b'A'; s], s1_tx, r1_rx)).await })
    };
    s1_rx.await.unwrap();

    let (s2_tx, s2_rx) = oneshot::channel();
    let (r2_tx, r2_rx) = oneshot::channel();
    let w2 = {
      let fs = fs2.clone();
      tokio::spawn(async move { fs.write_file("a.txt", gated_stream(vec![b'B'; s], s2_tx, r2_rx)).await })
    };
    s2_rx.await.unwrap();

    // Budget is now 2 * S (stored S + w2 reserved S); a 3rd overwrite must fail
    let err3 = assert_err(fs2.write_file("a.txt", vec![b'C'; 1]).await, FsErrorCode::Unknown);
    assert!(err3.message.contains("max_total_bytes"), "unexpected error: {err3}");

    // Commit w2 first, then w1; both succeed and total_bytes + budget reconcile to S
    drop(r2_tx);
    w2.await.unwrap().unwrap();
    drop(r1_tx);
    w1.await.unwrap().unwrap();
    assert_eq!(fs2.read_bytes("a.txt").await.unwrap(), vec![b'A'; s]);
    fs2.write_file("b.txt", vec![b'D'; s]).await.unwrap();
    let err_full = assert_err(fs2.write_file("c.txt", vec![b'E'; 1]).await, FsErrorCode::Unknown);
    assert!(err_full.message.contains("max_total_bytes"), "unexpected error: {err_full}");

    // 3. Stream error and future cancellation release claimed overwrite credit
    let fs3 = Fs::with_base_url("memory:///").unwrap();
    fs3.mount("memory:", Arc::new(MemoryFs::new().with_max_total_bytes(s)) as Arc<dyn FsProvider>).unwrap().detach();
    fs3.write_file("a.txt", vec![b'0'; s]).await.unwrap();

    let (se_tx, se_rx) = oneshot::channel();
    let (re_tx, re_rx) = oneshot::channel();
    let w_err = {
      let fs = fs3.clone();
      tokio::spawn(async move { fs.write_file("a.txt", gated_stream(vec![b'X'; s / 2], se_tx, re_rx)).await })
    };
    se_rx.await.unwrap();
    re_tx.send(Err(FsError::new(FsErrorCode::Unknown, None, "stream fail"))).unwrap();
    assert_err(w_err.await.unwrap(), FsErrorCode::Unknown);
    fs3.write_file("a.txt", vec![b'Y'; s]).await.unwrap();
    assert_eq!(fs3.read_bytes("a.txt").await.unwrap(), vec![b'Y'; s]);

    let (sc_tx, sc_rx) = oneshot::channel();
    let (_rc_tx, rc_rx) = oneshot::channel();
    let w_cancel = {
      let fs = fs3.clone();
      tokio::spawn(async move { fs.write_file("a.txt", gated_stream(vec![b'Z'; s / 2], sc_tx, rc_rx)).await })
    };
    sc_rx.await.unwrap();
    w_cancel.abort();
    let _ = w_cancel.await;
    fs3.write_file("a.txt", vec![b'W'; s]).await.unwrap();
    assert_eq!(fs3.read_bytes("a.txt").await.unwrap(), vec![b'W'; s]);
  }

  #[tokio::test]
  async fn memory_fs_populate_symlink_truncate_respect_atomic_budget_cap() {
    use cordis_fs::FsResult;
    use futures_util::stream;
    use tokio::sync::oneshot;

    fn gated_stream(first: Vec<u8>, started: oneshot::Sender<()>, release: oneshot::Receiver<FsResult<Vec<u8>>>) -> ByteStream {
      Box::pin(stream::unfold((Some(first), Some(started), Some(release)), |(first, started, release)| async move {
        if let Some(chunk) = first {
          return Some((Ok(chunk), (None, started, release)));
        }
        if let Some(tx) = started {
          let _ = tx.send(());
        }
        let rx = release?;
        rx.await.ok().map(|item| (item, (None, None, None)))
      }))
    }

    let cap = 100usize;
    let fs = Fs::with_base_url("memory:///").unwrap();
    let mem = Arc::new(MemoryFs::new().with_max_total_bytes(cap));
    fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap().detach();
    fs.write_file("base.txt", vec![b'a'; 10]).await.unwrap();

    // Hold 80 bytes reserved in an in-flight streaming write (committed=10, reserved=80, remaining=10)
    let (started_tx, started_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let inflight = {
      let fs = fs.clone();
      tokio::spawn(async move { fs.write_file("stream.bin", gated_stream(vec![b's'; 80], started_tx, release_rx)).await })
    };
    started_rx.await.unwrap();

    // 1. populate exceeding remaining budget (11 > 10) must fail without mutating state or leaking budget
    let pop_over = BTreeMap::from([("pop.bin".into(), MemoryTree::bytes(vec![b'p'; 11]))]);
    let err = assert_err(mem.populate("memory:", &pop_over), FsErrorCode::Unknown);
    assert!(err.message.contains("max_total_bytes"), "unexpected error: {err}");
    assert!(!fs.exists("pop.bin").await.unwrap());

    // 2. symlink exceeding remaining budget (11 > 10) must fail without mutating state or leaking budget
    let err = assert_err(fs.symlink("target_11ch", "bad_link").await, FsErrorCode::Unknown);
    assert!(err.message.contains("max_total_bytes"), "unexpected error: {err}");
    assert!(!fs.exists("bad_link").await.unwrap());

    // 3. truncate growth exceeding remaining budget (+11 -> 21 total > 10 remaining) must fail without mutating file
    let err = assert_err(fs.truncate("base.txt", 21).await, FsErrorCode::Unknown);
    assert!(err.message.contains("max_total_bytes"), "unexpected error: {err}");
    assert_eq!(fs.read_bytes("base.txt").await.unwrap().len(), 10);

    // 4. Operations within remaining 10-byte budget succeed (populate +4, symlink +3, truncate +3 => 100/100)
    mem.populate("memory:", &BTreeMap::from([("ok.bin".into(), MemoryTree::bytes(vec![b'o'; 4]))])).unwrap();
    fs.symlink("abc", "ok_link").await.unwrap();
    fs.truncate("base.txt", 13).await.unwrap();

    // Budget is now 100/100 (committed=20, reserved=80); even +1 byte must fail for all three ops
    assert_err(mem.populate("memory:", &BTreeMap::from([("x".into(), MemoryTree::bytes(vec![1]))])), FsErrorCode::Unknown);
    assert_err(fs.symlink("z", "z_link").await, FsErrorCode::Unknown);
    assert_err(fs.truncate("base.txt", 14).await, FsErrorCode::Unknown);

    // 5. Shrinking truncate releases budget so in-flight writer can finish with +5 more bytes
    fs.truncate("base.txt", 8).await.unwrap(); // releases 5 bytes
    release_tx.send(Ok(vec![b't'; 5])).unwrap();
    inflight.await.unwrap().unwrap();
    assert_eq!(fs.read_bytes("stream.bin").await.unwrap().len(), 85);
    // Total committed is now 8 (base) + 4 (ok.bin) + 3 (ok_link) + 85 (stream.bin) = 100
    assert_err(fs.write_file("extra.txt", vec![b'x'; 1]).await, FsErrorCode::Unknown);
  }

  #[tokio::test]
  async fn memory_fs_walk_and_glob_bucketed_exclusions_long_paths_and_200_patterns() {
    use cordis_fs::WalkOptions;
    use futures_util::StreamExt as _;
    let (fs, mem) = mem_fs();
    let long_seg = "d".repeat(140);
    let long_dir = format!("{long_seg}/{long_seg}"); // 281 bytes (> 255-byte stack buffer)
    let mut root = BTreeMap::new();
    root.insert("dist/bundle.js".to_owned(), MemoryTree::text("js"));
    root.insert("build/rel/app.bin".to_owned(), MemoryTree::text("bin"));
    root.insert("out/gen.txt".to_owned(), MemoryTree::text("gen"));
    root.insert("tmp/cache.txt".to_owned(), MemoryTree::text("tmp"));
    root.insert("src/a/keep.rs".to_owned(), MemoryTree::text("rs"));
    root.insert("lib/b/mod.rs".to_owned(), MemoryTree::text("rs"));
    root.insert("src/日本語/テスト.rs".to_owned(), MemoryTree::text("utf8"));
    root.insert(format!("{long_dir}/skip.txt"), MemoryTree::text("skip"));
    for i in 0..200 {
      root.insert(format!("pkg{i:03}/src/lib.rs"), MemoryTree::text("ok"));
    }
    mem.populate("memory:///", &root).unwrap();

    // 1. Walk with trailing-slash literal, wildcard, brace, and >255-byte trailing-slash exclusions
    let mut excludes: Vec<String> = (10..200).map(|i| format!("pkg{i:03}/")).collect();
    excludes.extend(["dist/".to_owned(), "build/*/".to_owned(), "{out/,tmp/}".to_owned(), format!("{long_seg}/*/")]);
    let walked: Vec<String> = fs.walk_with("memory:///", WalkOptions { include_dirs: false, exclude: excludes, ..Default::default() }).map(|r| r.unwrap().relative_path).collect().await;
    assert!(!walked.iter().any(|p| p.starts_with("dist/") || p.starts_with("build/") || p.starts_with("out/") || p.starts_with("tmp/") || p.starts_with(&long_dir)));
    assert!(walked.contains(&"src/a/keep.rs".to_owned()) && walked.contains(&"lib/b/mod.rs".to_owned()) && walked.contains(&"src/日本語/テスト.rs".to_owned()));
    assert_eq!(walked.iter().filter(|p| p.starts_with("pkg")).count(), 10);

    // 2. Glob with brace-with-slash, UTF-8, and 200-pattern anchored /** list
    let mut pats: Vec<String> = (0..5).map(|i| format!("pkg{i:03}/**")).collect();
    pats.extend(["{src/a,lib/b}/**/*.rs".to_owned(), "src/日本語/*.rs".to_owned()]);
    let globbed: Vec<String> = fs.glob_with("memory:///", &pats, WalkOptions { include_dirs: false, ..Default::default() }).map(|r| r.unwrap().relative_path).collect().await;
    assert_eq!(globbed.len(), 8);
    assert!(globbed.contains(&"src/a/keep.rs".to_owned()) && globbed.contains(&"lib/b/mod.rs".to_owned()) && globbed.contains(&"src/日本語/テスト.rs".to_owned()));
    assert_eq!(globbed.iter().filter(|p| p.starts_with("pkg")).count(), 5);
  }

  #[tokio::test]
  async fn memory_fs_symlink_target_length_and_segment_queue_expansion_caps() {
    let fs = Fs::with_base_url("memory:///").unwrap();
    let mem = Arc::new(MemoryFs::new().with_max_total_bytes(64 * 1024));
    fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap().detach();
    fs.mkdir_all("sub/nested").await.unwrap();
    fs.write_file("target.txt", "ok").await.unwrap();

    // 1. Oversized symlink targets (> MAX_SYMLINK_TARGET_BYTES) are rejected without mutating state
    let just_over = "a".repeat(MemoryFs::MAX_SYMLINK_TARGET_BYTES + 1);
    let err = assert_err(fs.symlink(just_over, "too_long").await, FsErrorCode::InvalidPath);
    assert!(err.message.contains("symlink target too long"), "unexpected error: {err}");
    assert!(!fs.exists("too_long").await.unwrap());

    let huge_target = "a/".repeat(512 * 1024); // 1 MiB
    let err = assert_err(fs.symlink(huge_target, "huge_link").await, FsErrorCode::InvalidPath);
    assert!(err.message.contains("symlink target too long"), "unexpected error: {err}");
    assert!(!fs.exists("huge_link").await.unwrap());

    // 2. Exact boundary target length (MAX_SYMLINK_TARGET_BYTES) is accepted by symlink/read_link
    let exact_boundary = "b/".repeat(MemoryFs::MAX_SYMLINK_TARGET_BYTES / 2);
    assert_eq!(exact_boundary.len(), MemoryFs::MAX_SYMLINK_TARGET_BYTES);
    fs.symlink(exact_boundary.clone(), "exact_link").await.unwrap();
    assert_eq!(fs.read_link("exact_link").await.unwrap(), exact_boundary);
    // Resolving a separator-flooded 2048-segment symlink fails cleanly before unbounded queue expansion
    let err = assert_err(fs.stat("exact_link").await, FsErrorCode::InvalidPath);
    assert!(err.message.contains("path too deep"), "unexpected error: {err}");
    assert_err(fs.realpath("exact_link").await, FsErrorCode::InvalidPath);

    // 3. Parent-traversal flood ("../" * 1300) never increases cur.len() but is bounded before queue push
    let parent_flood = "../".repeat(1300);
    assert!(parent_flood.len() <= MemoryFs::MAX_SYMLINK_TARGET_BYTES);
    fs.symlink(parent_flood, "parent_flood").await.unwrap();
    let err = assert_err(fs.stat("parent_flood").await, FsErrorCode::InvalidPath);
    assert!(err.message.contains("path too deep"), "unexpected error: {err}");

    // 4. Oversized single segment inside a short symlink target is rejected before queue push
    let long_seg = "x".repeat(MemoryFs::DEFAULT_MAX_SEGMENT_BYTES + 1);
    fs.symlink(long_seg, "long_seg_link").await.unwrap();
    let err = assert_err(fs.stat("long_seg_link").await, FsErrorCode::InvalidPath);
    assert!(err.message.contains("segment too long"), "unexpected error: {err}");

    // 5. Chained symlinks whose cumulative expanded queue exceeds max_queue (4 * max_depth = 256) fail cleanly
    let tail_100 = "/a".repeat(100);
    fs.symlink(format!("l2{tail_100}"), "l1").await.unwrap();
    fs.symlink(format!("l3{tail_100}"), "l2").await.unwrap();
    fs.symlink(format!("target.txt{tail_100}"), "l3").await.unwrap();
    let err = assert_err(fs.stat("l1").await, FsErrorCode::InvalidPath);
    assert!(err.message.contains("path too deep"), "unexpected error: {err}");

    // 6. Valid relative symlink resolution remains unaffected
    fs.symlink("../../target.txt", "sub/nested/valid_link").await.unwrap();
    assert_eq!(fs.read_text("sub/nested/valid_link").await.unwrap(), "ok");
  }

  #[tokio::test]
  async fn memory_zero_options_helpers_and_with_variants_round_trip() {
    use cordis_fs::WalkOptions;

    let (fs, _mem) = mem_fs();

    // mkdir, mkdir_all, mkdir_with
    fs.mkdir("single").await.unwrap();
    fs.mkdir_all("deep/a/b").await.unwrap();
    fs.mkdir_with("with_dir/nested", MkdirOptions { recursive: true }).await.unwrap();
    assert_eq!(fs.stat("deep/a/b").await.unwrap().entry_type, EntryType::Directory);
    assert_eq!(fs.stat("with_dir/nested").await.unwrap().entry_type, EntryType::Directory);

    // write_file, append_file, read_bytes, read_text (zero-option primaries)
    let w1 = fs.write_file("deep/a/b/hello.txt", "hello").await.unwrap();
    assert!(w1.version.is_some());
    fs.append_file("deep/a/b/hello.txt", " world").await.unwrap();
    assert_eq!(fs.read_bytes("deep/a/b/hello.txt").await.unwrap(), b"hello world");
    assert_eq!(fs.read_text("deep/a/b/hello.txt").await.unwrap(), "hello world");

    // write_file_with, append_file_with, read_bytes_with, read_text_with
    let w2 = fs.write_file_with("deep/a/b/cond.txt", "v1", WriteOptions { exclusive: true, ..Default::default() }).await.unwrap();
    let ver = w2.version.clone().expect("version");
    assert_eq!(fs.read_bytes_with("deep/a/b/cond.txt", Some(ver.clone())).await.unwrap(), b"v1");
    assert_eq!(fs.read_text_with("deep/a/b/cond.txt", Some(ver.clone())).await.unwrap(), "v1");
    assert_err(fs.read_text_with("deep/a/b/cond.txt", Some("stale-ver".into())).await, FsErrorCode::VersionMismatch);
    fs.append_file_with("deep/a/b/cond.txt", "+v2", WriteOptions { if_match: Some(ver), ..Default::default() }).await.unwrap();
    assert_eq!(fs.read_text("deep/a/b/cond.txt").await.unwrap(), "v1+v2");

    // stat, lstat, stat_with, resolve_and_stat, resolve_and_stat_with on symlink
    fs.symlink("deep/a/b/hello.txt", "link_to_hello").await.unwrap();
    let st_follow = fs.stat("link_to_hello").await.unwrap();
    assert_eq!(st_follow.entry_type, EntryType::File);
    let st_link = fs.lstat("link_to_hello").await.unwrap();
    assert_eq!(st_link.entry_type, EntryType::Symlink);
    let st_with_nof = fs.stat_with("link_to_hello", StatOptions { follow: false }).await.unwrap();
    assert_eq!(st_with_nof.entry_type, EntryType::Symlink);
    let ras = fs.resolve_and_stat("link_to_hello").await.unwrap();
    assert_eq!(ras.stats.entry_type, EntryType::File);
    assert!(ras.url.as_str().ends_with("/deep/a/b/hello.txt"));
    let ras_nof = fs.resolve_and_stat_with("link_to_hello", StatOptions { follow: false }).await.unwrap();
    assert_eq!(ras_nof.stats.entry_type, EntryType::Symlink);

    // walk, walk_with, glob, glob_with
    let walked: Vec<String> = fs.walk("deep").try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
    assert!(walked.contains(&"a/b/hello.txt".to_owned()));
    assert!(walked.contains(&"a/b/cond.txt".to_owned()));
    let walked_limited: Vec<_> = fs.walk_with("deep", WalkOptions { max_depth: Some(1), include_dirs: true, ..Default::default() }).try_collect().await.unwrap();
    assert_eq!(walked_limited.len(), 1);
    let glob_pats = vec!["**/*.txt".to_owned()];
    let globbed: Vec<String> = fs.glob("deep", &glob_pats).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
    assert_eq!(globbed.len(), 2);
    let globbed_excl: Vec<String> = fs
      .glob_with("deep", &glob_pats, WalkOptions { exclude: vec!["**/cond.txt".to_owned()], ..Default::default() })
      .try_collect::<Vec<_>>()
      .await
      .unwrap()
      .into_iter()
      .map(|e| e.relative_path)
      .collect();
    assert_eq!(globbed_excl, vec!["a/b/hello.txt".to_owned()]);

    // watch, watch_with, watch_async, watch_async_with
    let w_sync = fs.watch("deep").unwrap();
    w_sync.dispose();
    let w_sync_with = fs.watch_with("deep", WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**/*.txt".into()])), debounce_ms: None }).unwrap();
    w_sync_with.dispose();
    let w_async = fs.watch_async("deep").await.unwrap();
    w_async.dispose();
    let w_async_with = fs.watch_async_with("deep", WatchOptions { filter: None, debounce_ms: Some(10) }).await.unwrap();
    w_async_with.dispose();

    // FileRef zero-option primaries and *_with variants
    let fref = fs.file("deep/a/b/fref.txt").unwrap();
    let fw1 = fref.write("alpha").await.unwrap();
    fref.append("-beta").await.unwrap();
    assert_eq!(collect_stream(fref.stream().unwrap()).await.unwrap(), b"alpha-beta");
    assert_eq!(fref.bytes().await.unwrap(), b"alpha-beta");
    assert_eq!(fref.text().await.unwrap(), "alpha-beta");
    let vt = fref.text_with_version().await.unwrap();
    assert_eq!(vt.text, "alpha-beta");
    let cur_ver = vt.version.expect("version");
    assert_ne!(fw1.version.as_deref(), Some(cur_ver.as_str()));
    assert_eq!(collect_stream(fref.stream_with(Some(cur_ver.clone())).unwrap()).await.unwrap(), b"alpha-beta");
    assert_eq!(fref.bytes_with(Some(cur_ver.clone())).await.unwrap(), b"alpha-beta");
    assert_eq!(fref.text_with(Some(cur_ver.clone())).await.unwrap(), "alpha-beta");
    assert_eq!(fref.text_with_version_with(Some(cur_ver.clone())).await.unwrap().text, "alpha-beta");
    assert_err(fref.text_with(Some("bad-ver".into())).await, FsErrorCode::VersionMismatch);
    let fw2 = fref.write_with("gamma", WriteOptions { if_match: Some(cur_ver), ..Default::default() }).await.unwrap();
    fref.append_with("-delta", WriteOptions { if_match: fw2.version, ..Default::default() }).await.unwrap();
    assert_eq!(fref.text().await.unwrap(), "gamma-delta");

    // remove, remove_all, remove_with
    fs.remove("link_to_hello").await.unwrap();
    assert!(!fs.exists("link_to_hello").await.unwrap());
    fs.remove_all("deep").await.unwrap();
    assert!(!fs.exists("deep").await.unwrap());
    fs.remove_with("nonexistent", RemoveOptions { recursive: false, force: true }).await.unwrap();
    assert_err(fs.remove("nonexistent").await, FsErrorCode::NotFound);
  }

  #[tokio::test]
  async fn watch_stream_ready_overflow_dispose_and_ownership() {
    use cordis_fs::{WatchEvent, WatchEventKind, WatchOptions, Watcher};
    use futures_util::StreamExt;
    use std::sync::Arc;
    use std::time::Duration;

    // 1. ready() resolves when emit_ready() fires, and immediately once already ready
    let w = Arc::new(Watcher::new(u("memory:///watch/"), WatchOptions::default()));
    let w_bg = Arc::clone(&w);
    let ready_task = tokio::spawn(async move {
      w_bg.ready().await;
    });
    tokio::task::yield_now().await;
    assert!(!ready_task.is_finished());
    w.emit_ready();
    tokio::time::timeout(Duration::from_secs(2), ready_task).await.unwrap().unwrap();
    // Already-ready future resolves immediately
    tokio::time::timeout(Duration::from_secs(1), w.ready()).await.unwrap();

    // 2. ready() also resolves cleanly if dispose() is called before emit_ready()
    let w_closed = Arc::new(Watcher::new(u("memory:///closed/"), WatchOptions::default()));
    let w_closed_bg = Arc::clone(&w_closed);
    let closed_ready = tokio::spawn(async move {
      w_closed_bg.ready().await;
    });
    tokio::task::yield_now().await;
    w_closed.dispose();
    tokio::time::timeout(Duration::from_secs(2), closed_ready).await.unwrap().unwrap();

    // 3. Bounded WatchStream: ring-buffer overflow drops oldest and sets take_overflow()
    let mut s = w.stream(2);
    assert!(!s.take_overflow());
    w.emit_event(WatchEvent { url: u("memory:///watch/a.txt"), kind: WatchEventKind::Create });
    w.emit_event(WatchEvent { url: u("memory:///watch/b.txt"), kind: WatchEventKind::Modify });
    w.emit_event(WatchEvent { url: u("memory:///watch/c.txt"), kind: WatchEventKind::Remove });
    assert!(s.take_overflow());
    assert!(!s.take_overflow());
    let first = s.next().await.unwrap();
    assert_eq!(first.url.as_str(), "memory:///watch/b.txt");
    assert_eq!(first.kind, WatchEventKind::Modify);

    // 4. dispose() drains buffered events before yielding None
    w.dispose();
    let second = s.next().await.unwrap();
    assert_eq!(second.url.as_str(), "memory:///watch/c.txt");
    assert_eq!(s.next().await, None);

    // 5. Borrowed stream drop unsubscribes without disposing watcher; owned into_stream disposes on drop
    let w2 = Arc::new(Watcher::new(u("memory:///own/"), WatchOptions::default()));
    let borrowed = w2.stream(4);
    drop(borrowed);
    assert!(!w2.is_closed());
    let owned = Arc::clone(&w2).into_stream(4);
    assert!(!w2.is_closed());
    drop(owned);
    assert!(w2.is_closed());
  }

  #[tokio::test]
  async fn path_input_from_path_and_pathbuf() {
    use std::path::{Path, PathBuf};
    let (fs, _) = mem_fs();
    let rel = Path::new("dir/file.txt");
    let rel_buf = PathBuf::from("dir/file2.txt");
    fs.mkdir_all(Path::new("dir")).await.unwrap();
    fs.write_file(rel, "via-path").await.unwrap();
    fs.write_file(&rel_buf, "via-pathbuf-ref").await.unwrap();
    assert_eq!(fs.read_text(rel).await.unwrap(), "via-path");
    assert_eq!(fs.read_text(rel_buf).await.unwrap(), "via-pathbuf-ref");
  }

  #[tokio::test]
  async fn generic_glob_inputs_slices_arrays_and_empty() {
    use cordis_fs::{GlobMatcher, WalkEntry, WalkOptions};
    use futures_util::TryStreamExt;
    let (fs, _) = mem_fs();
    fs.mkdir_all("src/sub").await.unwrap();
    fs.write_file("src/a.rs", "a").await.unwrap();
    fs.write_file("src/sub/b.rs", "b").await.unwrap();
    fs.write_file("src/c.txt", "c").await.unwrap();

    let m1 = GlobMatcher::new(["**/*.rs", "*.txt"]);
    assert!(m1.is_match("src/a.rs"));
    let slice_pat: &[&str] = &["**/*.rs"];
    let m2 = GlobMatcher::try_new(slice_pat).unwrap();
    assert!(m2.is_match("src/sub/b.rs"));

    let from_array: Vec<String> = fs.glob("src", ["**/*.rs"]).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
    assert_eq!(from_array, vec!["a.rs", "sub/b.rs"]);

    let slice: &[&str] = &["*.txt"];
    let from_slice: Vec<String> = fs.glob_with("src", slice, WalkOptions::default()).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
    assert_eq!(from_slice, vec!["c.txt"]);

    let empty: Vec<WalkEntry> = fs.glob("src", [""; 0]).try_collect::<Vec<_>>().await.unwrap();
    assert!(empty.is_empty());
  }

  #[tokio::test]
  async fn recursive_copy_with_same_mount_cross_mount_symlinks_and_self_rejection() {
    use cordis_fs::CopyOptions;

    let fs = Fs::with_base_url("mem1:///").unwrap();
    let m1 = Arc::new(MemoryFs::new());
    let m2 = Arc::new(MemoryFs::new());
    fs.mount("mem1:", Arc::clone(&m1) as Arc<dyn FsProvider>).unwrap().detach();
    fs.mount("mem2:", Arc::clone(&m2) as Arc<dyn FsProvider>).unwrap().detach();

    fs.mkdir_all("src/nested").await.unwrap();
    fs.write_file("src/root.txt", "hello").await.unwrap();
    fs.write_file("src/nested/deep.txt", "world!").await.unwrap();
    fs.symlink("root.txt", "src/link.txt").await.unwrap();

    // Non-recursive copy of a directory still returns IsADirectory
    assert_err(fs.copy("src", "dst_nonrec").await, FsErrorCode::IsADirectory);
    assert_err(fs.copy_with("src", "dst_nonrec", CopyOptions { recursive: false }).await, FsErrorCode::IsADirectory);

    // Same-mount recursive copy returns total bytes copied and preserves symlinks
    let same_bytes = fs.copy_with("src", "dst_same", CopyOptions { recursive: true }).await.unwrap();
    assert_eq!(same_bytes, 11);
    assert_eq!(fs.read_text("dst_same/root.txt").await.unwrap(), "hello");
    assert_eq!(fs.read_text("dst_same/nested/deep.txt").await.unwrap(), "world!");
    assert_eq!(fs.read_link("dst_same/link.txt").await.unwrap(), "root.txt");

    // Cross-mount recursive copy returns total bytes copied and preserves symlinks
    let cross_bytes = fs.copy_with("mem1:///src", "mem2:///copied", CopyOptions { recursive: true }).await.unwrap();
    assert_eq!(cross_bytes, 11);
    assert_eq!(fs.read_text("mem2:///copied/root.txt").await.unwrap(), "hello");
    assert_eq!(fs.read_text("mem2:///copied/nested/deep.txt").await.unwrap(), "world!");
    assert_eq!(fs.read_link("mem2:///copied/link.txt").await.unwrap(), "root.txt");

    // Reject copying a directory into itself or a descendant (including via symlink alias)
    assert_err(fs.copy_with("src", "src", CopyOptions { recursive: true }).await, FsErrorCode::InvalidPath);
    assert_err(fs.copy_with("src", "src/nested/sub", CopyOptions { recursive: true }).await, FsErrorCode::InvalidPath);
    fs.symlink("src", "alias_to_src").await.unwrap();
    assert_err(fs.copy_with("src", "alias_to_src/child", CopyOptions { recursive: true }).await, FsErrorCode::InvalidPath);
  }

  #[tokio::test]
  async fn memory_symlink_fast_path_invalidation_and_batched_stat_routing() {
    // 1. Symlink fast-path invalidation on create, delete, overwrite via populate, and rename overwrite
    let (fs, mem) = mem_fs();
    fs.mkdir_all("dir/sub").await.unwrap();
    fs.write_file("dir/sub/real.txt", "v1").await.unwrap();
    assert_eq!(fs.read_text("dir/sub/real.txt").await.unwrap(), "v1");

    // Creating a symlink invalidates fast path so traversal through symlink resolves target
    fs.symlink("dir/sub", "link_dir").await.unwrap();
    assert_eq!(fs.read_text("link_dir/real.txt").await.unwrap(), "v1");
    assert_eq!(fs.realpath("link_dir/real.txt").await.unwrap(), u("memory:///dir/sub/real.txt"));

    // Removing the symlink restores fast path while preserving error codes
    fs.remove("link_dir").await.unwrap();
    assert_err(fs.stat("link_dir/real.txt").await, FsErrorCode::NotFound);
    assert_err(fs.stat("dir/sub/real.txt/child").await, FsErrorCode::NotADirectory);

    // Overwriting a symlink via populate decrements symlink_count cleanly
    fs.symlink("dir/sub/real.txt", "pop_link").await.unwrap();
    assert_eq!(fs.read_text("pop_link").await.unwrap(), "v1");
    mem.populate("memory:", &BTreeMap::from([("pop_link".into(), MemoryTree::text("replaced"))])).unwrap();
    assert_eq!(fs.read_text("pop_link").await.unwrap(), "replaced");
    assert_eq!(fs.stat("pop_link").await.unwrap().entry_type, EntryType::File);

    // Overwriting a symlink via rename decrements symlink_count cleanly
    fs.symlink("dir/sub/real.txt", "ren_dst").await.unwrap();
    fs.write_file("ren_src", "moved").await.unwrap();
    fs.rename("ren_src", "ren_dst").await.unwrap();
    assert_eq!(fs.read_text("ren_dst").await.unwrap(), "moved");
    assert_eq!(fs.stat("ren_dst").await.unwrap().entry_type, EntryType::File);

    // 2. Batched stat routing across mixed mounts and confined policies
    let mfs = Fs::new();
    let m1 = Arc::new(MemoryFs::new());
    let m2 = Arc::new(MemoryFs::new());
    m1.populate("mem1:", &BTreeMap::from([("a/one.txt".into(), MemoryTree::text("1")), ("a/two.txt".into(), MemoryTree::text("22"))])).unwrap();
    m2.populate("mem2:", &BTreeMap::from([("b/three.txt".into(), MemoryTree::text("333")), ("secret/x.txt".into(), MemoryTree::text("no"))])).unwrap();
    mfs.mount("mem1:", m1).unwrap().detach();
    mfs.mount("mem2:", m2).unwrap().detach();

    let urls = vec![u("mem1:///a/one.txt"), u("mem1:///a/two.txt"), u("mem2:///b/three.txt"), u("mem1:///a/%6fne.txt"), u("mem1:///a/missing.txt")];
    let res = mfs.resolve_and_stat_batch(&urls, StatOptions::default()).await.unwrap();
    assert_eq!(res.len(), 5);
    assert_eq!(res[0].as_ref().unwrap().stats.size, 1);
    assert_eq!(res[1].as_ref().unwrap().stats.size, 2);
    assert_eq!(res[2].as_ref().unwrap().stats.size, 3);
    assert_eq!(res[3].as_ref().unwrap().url, u("mem1:///a/one.txt"));
    assert_eq!(res[4].as_ref().unwrap_err().code, FsErrorCode::NotFound);

    // Policy-restricted batch across mixed mounts
    let restricted = mfs.with_intercept(FsIntercept::deny_all().with_rule("mem1:///a/", FsPermissionSet::READ).with_rule("mem2:///b/", FsPermissionSet::READ)).unwrap();
    let pol_res = restricted.resolve_and_stat_batch(&[u("mem1:///a/one.txt"), u("mem2:///b/three.txt")], StatOptions::default()).await.unwrap();
    assert_eq!(pol_res[0].as_ref().unwrap().stats.size, 1);
    assert_eq!(pol_res[1].as_ref().unwrap().stats.size, 3);
    assert_err(restricted.resolve_and_stat_batch(&[u("mem1:///a/one.txt"), u("mem2:///secret/x.txt")], StatOptions::default()).await, FsErrorCode::InterceptDenied);
  }

  #[tokio::test]
  async fn walk_excluded_pruning_and_glob_extension_indexes() {
    use cordis_fs::{GlobMatcher, WalkOptions};
    use futures_util::TryStreamExt;

    let (fs, _) = mem_fs();
    fs.mkdir_all("keep/sub").await.unwrap();
    fs.mkdir_all("ignored/deep/nested").await.unwrap();
    fs.write_file("keep/a.rs", "a").await.unwrap();
    fs.write_file("keep/sub/b.ts", "b").await.unwrap();
    fs.write_file("keep/sub/c.tmp", "c").await.unwrap();
    fs.write_file("ignored/deep/nested/d.rs", "d").await.unwrap();

    let walked: Vec<String> = fs
      .walk_with("memory:///", WalkOptions { exclude: vec!["ignored".into(), "**/*.tmp".into()], ..Default::default() })
      .try_collect::<Vec<_>>()
      .await
      .unwrap()
      .into_iter()
      .map(|e| e.relative_path)
      .collect();
    assert_eq!(walked, vec!["keep", "keep/a.rs", "keep/sub", "keep/sub/b.ts"]);

    // Verify O(1) extension indexes and metadata parity
    let m_ext = GlobMatcher::try_new(["**/*.rs", "**/*.{ts,tsx}", "*.lock", "*.tar.gz"]).unwrap();
    assert!(m_ext.is_match("a/b/lib.rs") && m_ext.is_match(".rs") && m_ext.is_match("src/app.tsx"));
    assert!(m_ext.is_match("Cargo.lock") && !m_ext.is_match("sub/Cargo.lock"));
    assert!(m_ext.is_match("archive.tar.gz") && !m_ext.is_match("archive.gz"));
    assert!(!m_ext.is_match("a.rs/not_rs"));
    assert!(m_ext.static_prefix_dirs().is_empty());
    assert_eq!(m_ext.max_depth(), None);
    assert!(m_ext.can_match_under("any/dir"));

    let m_root_ext = GlobMatcher::try_new(["*.{js,mjs}"]).unwrap();
    assert!(m_root_ext.is_match("index.js") && m_root_ext.is_match("mod.mjs") && !m_root_ext.is_match("src/index.js"));
    assert_eq!(m_root_ext.max_depth(), Some(1));
    assert!(!m_root_ext.can_match_under("src"));
    assert!(m_root_ext.can_match_under(""));
  }

  #[tokio::test]
  async fn memory_notify_subtree_encodes_percent_segments_and_dir_slashes() {
    let (fs, mem) = mem_fs();
    mem
      .populate(
        "memory:",
        &BTreeMap::from([
          ("src/sub/100%25.txt".into(), MemoryTree::text("pct")),
          ("src/sub/foo%ZZ.txt".into(), MemoryTree::text("bad")),
          ("src/sub/nested dir/file#1.txt".into(), MemoryTree::text("hash")),
        ]),
      )
      .unwrap();
    let (w, _unsub, evs) = attach_evs(&fs, "memory:///", WatchOptions::default());

    fs.rename("src", "dst").await.unwrap();
    let rename_evs = std::mem::take(&mut *lock(&evs));
    for (url_s, kind) in &rename_evs {
      let parsed = Url::parse(url_s).unwrap_or_else(|e| panic!("invalid event URL {url_s:?}: {e}"));
      assert_eq!(parsed.as_str(), url_s);
      if matches!(kind, WatchEventKind::CreateDir) && url_s != "memory:///dst" {
        assert!(url_s.ends_with('/'), "expected trailing slash on dir event: {url_s}");
      }
      if matches!(kind, WatchEventKind::Create) {
        assert!(!url_s.ends_with('/'), "unexpected trailing slash on file event: {url_s}");
        assert!(fs.stat(&parsed).await.is_ok(), "event URL must round-trip through stat(): {url_s}");
      }
    }
    assert!(rename_evs.iter().any(|(u, k)| u == "memory:///dst/sub/100%2525.txt" && *k == WatchEventKind::Create), "{rename_evs:?}");
    assert!(rename_evs.iter().any(|(u, k)| u == "memory:///dst/sub/foo%25ZZ.txt" && *k == WatchEventKind::Create), "{rename_evs:?}");
    assert!(rename_evs.iter().any(|(u, k)| u == "memory:///dst/sub/nested%20dir/" && *k == WatchEventKind::CreateDir), "{rename_evs:?}");
    assert!(rename_evs.iter().any(|(u, k)| u == "memory:///dst/sub/nested%20dir/file%231.txt" && *k == WatchEventKind::Create), "{rename_evs:?}");

    fs.remove_with("dst", RemoveOptions { recursive: true, force: false }).await.unwrap();
    let rem_evs = std::mem::take(&mut *lock(&evs));
    assert!(rem_evs.iter().any(|(u, k)| u == "memory:///dst/sub/100%2525.txt" && *k == WatchEventKind::Remove), "{rem_evs:?}");
    assert!(rem_evs.iter().any(|(u, k)| u == "memory:///dst/sub/foo%25ZZ.txt" && *k == WatchEventKind::Remove), "{rem_evs:?}");
    assert!(rem_evs.iter().any(|(u, k)| u == "memory:///dst/sub/nested%20dir/" && *k == WatchEventKind::RemoveDir), "{rem_evs:?}");
    assert!(rem_evs.iter().any(|(u, k)| u == "memory:///dst/sub/" && *k == WatchEventKind::RemoveDir), "{rem_evs:?}");
    w.dispose();
  }
}
