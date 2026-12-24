use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_fs::*;
use url::Url;

fn u(s: &str) -> Url {
  Url::parse(s).unwrap()
}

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
fn fs_policy_lookup_scales_sublinearly_with_many_rules() {
  let mut intercept = FsIntercept::deny_all();
  for i in 0..5_000usize {
    intercept = intercept.with_rule(format!("file:///tenants/tenant_{i:05}/data/"), FsPermissionSet::READ);
  }
  let policy = FsPolicy::compile(intercept.with_rule("file:///tenants/tenant_04999/data/uploads/", FsPermissionSet::WRITE)).unwrap();
  let (hit, sibling, miss) = (u("file:///tenants/tenant_04999/data/uploads/report.bin"), u("file:///tenants/tenant_04999/data2/report.bin"), u("file:///tenants/tenant_99999/data/report.bin"));
  assert!(policy.permits(&hit, FsPermissionSet::READ | FsPermissionSet::WRITE) && !policy.permits(&hit, FsPermissionSet::WATCH));
  assert!(!policy.permits(&sibling, FsPermissionSet::READ) && !policy.permits(&miss, FsPermissionSet::READ));
  let start = std::time::Instant::now();
  for _ in 0..2_000 {
    assert!(policy.permits(&hit, FsPermissionSet::READ | FsPermissionSet::WRITE) && !policy.permits(&miss, FsPermissionSet::READ));
  }
  let elapsed = start.elapsed();
  #[cfg(not(debug_assertions))]
  assert!(elapsed.as_millis() < 100, "{elapsed:?}");
  #[cfg(debug_assertions)]
  let _ = elapsed;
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

    assert_not_supported(fs.file("mock:///a").unwrap().stream(None).err().unwrap(), "mock:///a", "mock:", "read");
    assert_not_supported(fs.file("mock:///a").unwrap().write(b"hi".to_vec(), WriteOptions::default()).await.unwrap_err(), "mock:///a", "mock:", "write");
    assert_not_supported(fs.rename("mock:///from", "mock:///to").await.unwrap_err(), "mock:///from", "mock:", "rename");
    assert_not_supported(fs.remove("mock:///a", RemoveOptions::default()).await.unwrap_err(), "mock:///a", "mock:", "remove");
    assert_not_supported(fs.stat("mock:///a", StatOptions::default()).await.unwrap_err(), "mock:///a", "mock:", "stat");
    assert_not_supported(fs.readdir("mock:///dir").await.unwrap_err(), "mock:///dir/", "mock:", "readdir");
    assert_not_supported(fs.mkdir("mock:///dir", MkdirOptions::default()).await.unwrap_err(), "mock:///dir", "mock:", "mkdir");
    assert_not_supported(fs.watch("mock:///a", WatchOptions::default()).err().unwrap(), "mock:///a", "mock:", "watch");
    assert_not_supported(fs.truncate("mock:///a", 0).await.unwrap_err(), "mock:///a", "mock:", "truncate");
    assert_not_supported(fs.set_times("mock:///a", FileTimes::default()).await.unwrap_err(), "mock:///a", "mock:", "set_times");
    assert_err(fs.file("mock:///a").unwrap().slice(Some(0), Some(1)).truncate(0).await, FsErrorCode::InvalidPath);
    assert_err(fs.append_file("noappend:///a.txt", "data", WriteOptions::default()).await, FsErrorCode::NotSupported);
    fs.set_permissions("partial:///a.txt", 0o644).await.unwrap();
    assert_err(fs.mkdir("partial:///a", Default::default()).await, FsErrorCode::NotSupported);

    // Reroute watcher emits NotSupported
    let fs2 = Fs::new();
    let g_first = fs2.mount("mock:", TestProvider::new(SupportedOps { watch: true, ..Default::default() }).arc()).unwrap();
    let w = fs2.watch("mock:///watched", WatchOptions::default()).unwrap();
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
    assert_eq!(fs.stat("alpha:///x", StatOptions::default()).await.unwrap().version.as_deref(), Some("catch-all"));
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
      assert_eq!(fs.stat(target, StatOptions::default()).await.unwrap().version.as_deref(), Some(exp), "{target}");
    }
    for unmounted in ["app://host/", "app://host/a-", "app://host/a.", "app://host/a1", "app://host/x/y", "urn:ns2", "gamma:///x"] {
      assert_err(fs.stat(unmounted, StatOptions::default()).await, FsErrorCode::NoProvider);
    }
    for ov in ["", "mem:", "mem://host/x/", "app:", "app://host/", "app://host/a", "app://host/a/", "app://host/a/sub", "app://host/x/y", "app://host/x/", "urn:", "urn:ns/child/"] {
      assert_eq!(fs.mount(ov, TestProvider::tagged("dup")).err().unwrap().code, FsErrorCode::AlreadyExists, "{ov}");
    }
    assert_eq!(fs.mount("app://host/a/sub", TestProvider::tagged("c")).err().unwrap().message, "mount app://host/a/sub/ overlaps app://host/a/");
    assert_eq!(fs.mount("app://host/x/y", TestProvider::tagged("p")).err().unwrap().message, "mount app://host/x/y/ overlaps app://host/x/y/z/");
    assert_eq!(fs.mount("mem://host/sub/", TestProvider::tagged("m")).err().unwrap().message, "mount mem://host/sub/ overlaps mem:");

    drop(g_a);
    assert_err(fs.stat("app://host/a", StatOptions::default()).await, FsErrorCode::NoProvider);
    let g_a2 = fs.mount("app://host/a/", TestProvider::tagged("a-v2")).unwrap();
    assert_eq!(fs.stat("app://host/a/nested", StatOptions::default()).await.unwrap().version.as_deref(), Some("a-v2"));
    drop(g_deep);
    let g_xy = fs.mount("app://host/x/y", TestProvider::tagged("xy")).unwrap();
    assert_eq!(fs.stat("app://host/x/y/z/leaf", StatOptions::default()).await.unwrap().version.as_deref(), Some("xy"));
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

    fs.file("direct:///out.bin").unwrap().write(payload.clone(), WriteOptions::default()).await.unwrap();
    fs.file("native:///out.bin").unwrap().write(payload.clone(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
    fs.file("staged:///out.bin").unwrap().write(payload.clone(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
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
    assert_err(fs.write_file("fail:///dir/file.txt", b"data".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::Unknown);
    assert!(failing.remove_calls.load(Ordering::SeqCst) >= 1);

    // Sync forwarding
    let rec =
      TestProvider::new(ops).with_caps(Capabilities { exclusive: true, append: true, ..Default::default() }).with_stat(|url, _| Err(FsError::new(FsErrorCode::NotFound, Some(url), "nf"))).arc();
    let _g5 = fs.mount("rec:", Arc::clone(&rec) as Arc<dyn FsProvider>).unwrap();
    fs.write_file("rec:///a.txt", "1", WriteOptions::default()).await.unwrap();
    fs.write_file("rec:///a.txt", "2", WriteOptions { sync: true, ..Default::default() }).await.unwrap();
    fs.append_file("rec:///a.txt", "3", WriteOptions { sync: true, ..Default::default() }).await.unwrap();
    fs.write_file("rec:///b.txt", "4", WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();
    fs.write_file("rec:///c.txt", "5", WriteOptions { atomic: true, sync: false, ..Default::default() }).await.unwrap();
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
      let res = fs.write_file(format!("{scheme}:///dir/file.txt"), bytes_stream(b"full".to_vec()), WriteOptions { atomic: true, ..Default::default() }).await;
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
    assert!(fs.watch("mock:///a.txt", WatchOptions::default()).unwrap().is_closed());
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
    let ok_w = scoped.watch("custom:///allowed/internal_link", WatchOptions::default()).unwrap();
    assert_eq!(ok_w.url().as_str(), "custom:///allowed/real.txt");
    ok_w.dispose();
    assert_eq!(scoped.watch("custom:///allowed/escape_link", WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);
    assert_eq!(scoped.watch("custom:///allowed/error_link", WatchOptions::default()).err().unwrap().code, FsErrorCode::PermissionDenied);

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
    let err = assert_err(red_scoped.resolve_and_stat(req.clone(), StatOptions { follow: false }).await, FsErrorCode::InterceptDenied);
    assert_eq!(err.url.as_deref(), Some(&req));
    assert!(!err.message.contains("secret"));

    // Realpath-capable provider without resolve_watch_url fails closed under policy
    let _g3 = fs.mount("rp-only:", TestProvider::new(SupportedOps { watch: true, realpath: true, ..Default::default() }).arc()).unwrap();
    fs.watch("rp-only:///allowed/f.txt", WatchOptions::default()).unwrap().dispose();
    let rp_scoped = fs.with_intercept(FsIntercept::allow("rp-only:///allowed/", FsPermissionSet::ALL)).unwrap();
    assert_eq!(rp_scoped.watch("rp-only:///allowed/f.txt", WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);
  }

  #[cfg(feature = "memory")]
  #[tokio::test]
  async fn memory_fs_high_level_apis_versions_permissions_and_intercepts() {
    let (fs, mem) = crate::common::mem_fs();
    fs.mkdir("bin", MkdirOptions { recursive: true }).await.unwrap();

    // read_bytes / read_text / BOM / if_match / text_with_version
    let raw = vec![0x00, 0xFF, 0x10, 0x20];
    assert!(fs.write_file("bin/data.bin", raw.clone(), WriteOptions::default()).await.unwrap().version.is_some());
    assert_eq!(fs.read_bytes("bin/data.bin", None).await.unwrap(), raw);
    fs.write_file("bin/stream.bin", bytes_stream(b"streamed".to_vec()), WriteOptions::default()).await.unwrap();
    assert_eq!(fs.read_bytes("bin/stream.bin", None).await.unwrap(), b"streamed");

    let ver = fs.write_file("notes.txt", "\u{FEFF}hello world", WriteOptions::default()).await.unwrap().version.unwrap();
    let st = fs.stat("notes.txt", StatOptions::default()).await.unwrap();
    let tv = fs.file("notes.txt").unwrap().text_with_version(None).await.unwrap();
    assert_eq!((tv.text.as_str(), tv.version.as_deref()), ("hello world", st.version.as_deref()));
    assert_eq!(fs.read_bytes("notes.txt", Some(ver.clone())).await.unwrap(), "\u{FEFF}hello world".as_bytes());
    assert_eq!(fs.read_text("notes.txt", Some(ver)).await.unwrap(), "hello world");
    assert_err(fs.read_text("notes.txt", Some("stale".into())).await, FsErrorCode::VersionMismatch);
    assert_err(fs.write_file("notes.txt", "x", WriteOptions { exclusive: true, ..Default::default() }).await, FsErrorCode::AlreadyExists);

    // Custom resolve_and_stat fallback with realpath
    let rs = fs.resolve_and_stat("notes.txt", StatOptions::default()).await.unwrap();
    assert_eq!((rs.url.as_str(), rs.stats.entry_type), ("memory:///notes.txt", EntryType::File));
    fs.write_file("real.txt", "canonical", WriteOptions::default()).await.unwrap();
    fs.mkdir("real-dir", Default::default()).await.unwrap();
    fs.write_file("real-dir/leaf-link", "leaf", WriteOptions::default()).await.unwrap();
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
    let r1 = fs.resolve_and_stat("custom:///alias.txt", StatOptions::default()).await.unwrap();
    assert_eq!((r1.url.as_str(), r1.stats.size, custom.realpath_calls.load(Ordering::SeqCst), custom.stat_calls.load(Ordering::SeqCst)), ("custom:///real.txt", 9, 1, 1));
    lock(&custom.recorded_realpath).clear();
    lock(&custom.recorded_stat).clear();
    let r2 = fs.resolve_and_stat("custom:///dir-alias/leaf-link", StatOptions { follow: false }).await.unwrap();
    assert_eq!((r2.url.as_str(), r2.stats.size), ("custom:///real-dir/leaf-link", 4));
    assert_eq!(*lock(&custom.recorded_realpath), vec!["custom:///dir-alias/".to_owned()]);
    assert_eq!(*lock(&custom.recorded_stat), vec![("custom:///real-dir/leaf-link".to_owned(), false)]);

    // Permissions + watch notifications + version bump
    fs.mkdir("dir", Default::default()).await.unwrap();
    fs.write_file("dir/file.txt", "abcdef", WriteOptions::default()).await.unwrap();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let sc = Arc::clone(&seen);
    let w = fs.watch("dir", WatchOptions::default()).unwrap();
    let _uw = w.on_change(move |url| lock(&sc).push(url.to_string()));
    let v0 = fs.stat("dir/file.txt", StatOptions::default()).await.unwrap().version.unwrap();
    fs.file("dir/file.txt").unwrap().set_permissions(0o750).await.unwrap();
    let s1 = fs.stat("dir/file.txt", StatOptions::default()).await.unwrap();
    assert_eq!(s1.mode, Some(0o750));
    assert_ne!(s1.version.as_deref(), Some(v0.as_str()));
    assert_eq!(*lock(&seen), vec!["memory:///dir/file.txt"]);
    w.dispose();

    // Intercept deny_all, read-only, nested scoped Context, mount rejection, dual-endpoint rename, symlink write escape
    fs.mkdir("allowed/sub", MkdirOptions { recursive: true }).await.unwrap();
    fs.mkdir("secret", MkdirOptions { recursive: true }).await.unwrap();
    fs.write_file("allowed/hello.txt", "hello", WriteOptions::default()).await.unwrap();
    fs.write_file("secret/data.txt", "top-secret", WriteOptions::default()).await.unwrap();

    let deny_all = fs.with_intercept(FsIntercept::deny_all()).unwrap();
    let fr = deny_all.file("allowed/hello.txt").unwrap();
    assert_eq!(fr.stream(None).err().unwrap().code, FsErrorCode::InterceptDenied);
    assert_err(fr.bytes(None).await, FsErrorCode::InterceptDenied);
    assert_err(fr.text(None).await, FsErrorCode::InterceptDenied);
    assert_err(fr.text_with_version(None).await, FsErrorCode::InterceptDenied);
    assert_err(fr.write("no", WriteOptions::default()).await, FsErrorCode::InterceptDenied);
    assert_err(deny_all.rename("allowed/hello.txt", "allowed/moved.txt").await, FsErrorCode::InterceptDenied);
    assert_err(deny_all.remove("allowed/hello.txt", RemoveOptions::default()).await, FsErrorCode::InterceptDenied);
    assert_err(deny_all.stat("allowed/hello.txt", StatOptions::default()).await, FsErrorCode::InterceptDenied);
    assert_err(deny_all.exists("allowed/hello.txt").await, FsErrorCode::InterceptDenied);
    assert_err(deny_all.readdir("allowed").await, FsErrorCode::InterceptDenied);
    assert_err(deny_all.mkdir("allowed/newdir", Default::default()).await, FsErrorCode::InterceptDenied);
    assert_err(deny_all.realpath("secret/link").await, FsErrorCode::InterceptDenied);
    assert_eq!(deny_all.watch("allowed", WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);
    assert_eq!(deny_all.mount("evil:", Arc::clone(&mem) as Arc<dyn FsProvider>).err().unwrap().code, FsErrorCode::InterceptDenied);

    let ro = fs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::READ_WATCH).with_base_url(u("memory:///allowed"))).unwrap();
    assert_eq!(ro.base_url().map(Url::as_str), Some("memory:///allowed/"));
    assert_eq!(ro.read_text("hello.txt", None).await.unwrap(), "hello");
    assert!(ro.readdir(".").await.unwrap().iter().any(|e| e.name() == "hello.txt" && e.entry_type() == EntryType::File));
    ro.watch(".", WatchOptions::default()).unwrap().dispose();
    assert_err(ro.write_file("hello.txt", "mut", WriteOptions::default()).await, FsErrorCode::InterceptDenied);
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
    assert_err(narrowed.stat("memory:///allowed/hello.txt", StatOptions::default()).await, FsErrorCode::InterceptDenied);
    assert_eq!(narrowed.watch("memory:///allowed/sub", WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);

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
    assert_err(sym_s.write_file(link_url.clone(), "pwn", WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
    assert_err(sym_s.write_file(link_url, "pwn", WriteOptions::default()).await, FsErrorCode::InterceptDenied);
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
      fs.write_file(&url, body.as_str(), WriteOptions::default()).await.unwrap();
      let st = fs.stat(&url, StatOptions::default()).await.unwrap();
      let rd = fs.file(&url).unwrap().text_with_version(None).await.unwrap();
      assert_eq!((rd.text, rd.version), (exp_text, st.version));
    }

    // Async drop stops task and releases Watcher Arc
    let w = fs.watch(dir.url(""), WatchOptions::default()).unwrap();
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
    let w = fs.watch(dir.url(""), WatchOptions::default()).unwrap();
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
    assert_err(scoped.append_file(allowed_url.join("escape_marker").unwrap(), "pwned", WriteOptions::default()).await, FsErrorCode::InterceptDenied);

    assert_err(scoped.read_text(dir.url("secret/marker.txt"), None).await, FsErrorCode::InterceptDenied);
    assert_err(scoped.read_text(allowed_url.join("escape_marker").unwrap(), None).await, FsErrorCode::InterceptDenied);
    assert_err(scoped.read_text(allowed_url.join("dir_escape/marker.txt").unwrap(), None).await, FsErrorCode::InterceptDenied);
    assert_eq!(scoped.read_text(allowed_url.join("internal_link").unwrap(), None).await.unwrap(), "inside-ok");

    for opts in [WriteOptions::default(), WriteOptions { atomic: true, ..Default::default() }, WriteOptions { exclusive: true, ..Default::default() }] {
      for target in ["escape_marker", "dir_escape/new.txt", "dangling_escape", "dangling_deep"] {
        assert_err(scoped.write_file(allowed_url.join(target).unwrap(), "inert", opts.clone()).await, FsErrorCode::InterceptDenied);
      }
    }
    assert_eq!(dir.read("secret/marker.txt"), b"top-secret");
    assert!(!dir.join("secret/new.txt").exists() && !dir.join("secret/dangling_new.txt").exists());

    for (name, follow) in [("escape_marker", true), ("dir_escape/marker.txt", true), ("dir_escape/marker.txt", false)] {
      assert_err(scoped.stat(allowed_url.join(name).unwrap(), StatOptions { follow }).await, FsErrorCode::InterceptDenied);
    }
    assert_eq!(scoped.stat(allowed_url.join("escape_marker").unwrap(), StatOptions { follow: false }).await.unwrap().entry_type, EntryType::Symlink);
    assert_err(scoped.readdir(allowed_url.join("dir_escape/").unwrap()).await, FsErrorCode::InterceptDenied);
    assert_err(scoped.mkdir(allowed_url.join("dir_escape/sub").unwrap(), Default::default()).await, FsErrorCode::InterceptDenied);
    assert_err(scoped.mkdir(allowed_url.join("dir_escape/a/b/c").unwrap(), MkdirOptions { recursive: true }).await, FsErrorCode::InterceptDenied);
    assert_err(scoped.remove(allowed_url.join("dir_escape/removable.txt").unwrap(), Default::default()).await, FsErrorCode::InterceptDenied);
    assert_err(scoped.rename(allowed_url.join("dir_escape/removable.txt").unwrap(), allowed_url.join("stolen.txt").unwrap()).await, FsErrorCode::InterceptDenied);
    assert_err(scoped.rename(allowed_url.join("inner.txt").unwrap(), allowed_url.join("dir_escape/planted.txt").unwrap()).await, FsErrorCode::InterceptDenied);
    assert_err(scoped.realpath(allowed_url.join("escape_marker").unwrap()).await, FsErrorCode::InterceptDenied);
    assert_err(scoped.realpath(allowed_url.join("dir_escape/marker.txt").unwrap()).await, FsErrorCode::InterceptDenied);
    assert_eq!(scoped.realpath(allowed_url.join("internal_link").unwrap()).await.unwrap(), allowed_url.join("inner.txt").unwrap());
    for target in ["dir_escape", "dir_escape/missing_sub", "escape_marker"] {
      assert_eq!(scoped.watch(allowed_url.join(target).unwrap(), WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);
    }
    scoped.watch(allowed_url.clone(), WatchOptions::default()).unwrap().dispose();

    // resolve_and_stat follow: true vs follow: false
    for name in ["escape_marker", "dir_escape", "dangling_escape", "dangling_deep", "dir_escape/marker.txt", "dir_escape/missing.txt"] {
      assert_err(scoped.resolve_and_stat(allowed_url.join(name).unwrap(), StatOptions { follow: true }).await, FsErrorCode::InterceptDenied);
    }
    for name in ["escape_marker", "dir_escape", "dangling_escape", "dangling_deep"] {
      let lu = allowed_url.join(name).unwrap();
      let res = scoped.resolve_and_stat(lu.clone(), StatOptions { follow: false }).await.unwrap();
      assert_eq!((res.stats.entry_type, res.url), (EntryType::Symlink, lu));
    }
    for name in ["dir_escape/marker.txt", "dir_escape/missing.txt", "dir_escape/"] {
      assert_err(scoped.resolve_and_stat(allowed_url.join(name).unwrap(), StatOptions { follow: false }).await, FsErrorCode::InterceptDenied);
    }
    scoped.remove(allowed_url.join("internal_link").unwrap(), Default::default()).await.unwrap();

    // Mixed parent READ + child WRITE confinement root
    let mdir = crate::common::TempDir::new("mixed-rw-root");
    mdir.write("shared.txt", b"readable-from-parent");
    mdir.mkdir("uploads");
    mdir.symlink("../shared.txt", "uploads/link_to_parent.txt");
    let (r_url, c_url) = (mdir.url(""), mdir.url("uploads/"));
    let link_url = c_url.join("link_to_parent.txt").unwrap();
    let mixed_scoped = fs.with_intercept(FsIntercept::allow(r_url.as_str(), FsPermissionSet::READ).with_rule(c_url.as_str(), FsPermissionSet::WRITE)).unwrap();
    assert_eq!(mixed_scoped.read_bytes(link_url.clone(), None).await.unwrap(), b"readable-from-parent");
    assert_err(mixed_scoped.write_file(link_url, b"blocked".to_vec(), WriteOptions::default()).await, FsErrorCode::InterceptDenied);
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
    let w = scoped.watch(a_url.clone(), WatchOptions::default()).unwrap();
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
    let w2 = s2.watch(a2, WatchOptions::default()).unwrap();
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
    let w3 = s3.watch(a3, WatchOptions::default()).unwrap();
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
    let w4 = s4.watch(a4, WatchOptions::default()).unwrap();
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
    mfs.mkdir("memory:///dir/sub", MkdirOptions { recursive: true }).await.unwrap();
    mfs.write_file("memory:///dir/a.txt", "a", WriteOptions::default()).await.unwrap();
    mfs.write_file("memory:///dir/b.txt", "b", WriteOptions::default()).await.unwrap();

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
      assert_eq!(hybrid.read_text("memory:///moved_tree/root.txt", None).await.unwrap(), "root-val");
      assert_eq!(hybrid.read_text("memory:///moved_tree/nested/leaf.txt", None).await.unwrap(), "leaf-val");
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
    mfs.mkdir("memory:///work", MkdirOptions::default()).await.unwrap();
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
      assert_eq!(mfs.stat(&url, StatOptions::default()).await.unwrap().entry_type, EntryType::Directory);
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
    assert_eq!(fs_retry.stat(&dir_u, StatOptions::default()).await.unwrap().entry_type, EntryType::Directory);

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
        assert_eq!(lfs.stat(&url, StatOptions::default()).await.unwrap().entry_type, EntryType::Directory);
        let child = url.join("probe.txt").unwrap();
        lfs.write_file(&child, b"ok".to_vec(), WriteOptions::default()).await.unwrap();
        assert_eq!(lfs.read_bytes(&child, None).await.unwrap(), b"ok");
        assert!(lcreated.insert(url));
      }
      assert_eq!(lcreated.len(), 12);
    }
  }
}
