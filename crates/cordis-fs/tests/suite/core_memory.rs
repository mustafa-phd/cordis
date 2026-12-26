use crate::common::{recv_timeout, watch_rx};
use cordis_fs::{
  CompiledWatchFilter, CopyOptions, Fs, FsErrorCode, FsIntercept, FsPermissionSet, FsPolicy, GlobMatcher, WalkOptions, WatchEvent, WatchEventKind, WatchFilter, WatchOptions, Watcher, assert_location,
  is_temporary_file, is_url, resolve_path,
};
#[cfg(feature = "memory")]
use cordis_fs::{EntryType, FileTimes, FsProvider, MemoryFs, MemoryTree, OpContext, RemoveOptions, StatOptions, WriteOptions};
#[cfg(feature = "memory")]
use futures_util::{StreamExt, TryStreamExt};
#[cfg(feature = "memory")]
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use url::Url;

#[cfg(feature = "memory")]
fn mounted_mem() -> Fs {
  let fs = Fs::new();
  std::mem::forget(fs.mount("memory:", Arc::new(MemoryFs::new())).expect("mount memory"));
  fs
}

#[test]
fn path_and_url_resolution() {
  for (raw, expected) in [("file:///tmp/a", true), ("memory:///a/b", true), ("/tmp/a", false)] {
    assert_eq!(is_url(raw), expected);
  }

  let base = Url::parse("memory:///workspace/").unwrap();
  for (input, b, exp) in
    [("src/main.rs", Some(&base), "memory:///workspace/src/main.rs"), ("../other/a.txt", Some(&base), "memory:///other/a.txt"), ("memory:///a/b/../c/./d", None, "memory:///a/c/d")]
  {
    assert_eq!(resolve_path(input, b).unwrap().as_str(), exp);
  }
  for (base_raw, rel, exp) in [
    ("mem:///", "sub", "mem:///sub"),
    ("mem:///", "sub/nested.txt", "mem:///sub/nested.txt"),
    ("file:///", "sub", "file:///sub"),
    ("mem://", "sub", "mem:///sub"),
    ("mem://host", "sub", "mem://host/sub"),
    ("mem://host/", "sub", "mem://host/sub"),
    ("mem:///a/b", "sub", "mem:///a/b/sub"),
    ("mem:///a/b/", "sub", "mem:///a/b/sub"),
    ("mem:/", "sub", "mem:/sub"),
  ] {
    let b = Url::parse(base_raw).unwrap();
    assert_eq!(resolve_path(rel, Some(&b)).unwrap().as_str(), exp, "base={base_raw} rel={rel}");
  }
  assert_eq!(resolve_path(vec!["dir".to_string(), "file name.txt".to_string()], Some(&base)).unwrap().as_str(), "memory:///workspace/dir/file%20name.txt");
  assert_eq!(resolve_path(vec!["sub".to_string()], Some(&Url::parse("mem:///").unwrap())).unwrap().as_str(), "mem:///sub");
  for bad in ["memory:///a?q=1", "memory:///a#frag", "memory:///a%2fb", "memory:///a%ZZb"] {
    assert_eq!(assert_location(&Url::parse(bad).unwrap()).unwrap_err().code, FsErrorCode::InvalidPath, "expected InvalidPath for {bad}");
  }
}

#[test]
fn glob_matcher_indexes_pruning_and_dos_caps() {
  let m = GlobMatcher::try_new(["src/**/*.ts", "README.md", "docs/", "*.json", "pkg/{a,b}/index.js"]).unwrap();
  for (path, matched) in
    [("src/app/main.ts", true), ("README.md", true), ("package.json", true), ("sub/package.json", false), ("pkg/a/index.js", true), ("pkg/b/index.js", true), ("pkg/c/index.js", false)]
  {
    assert_eq!(m.is_match(path), matched, "glob mismatch for {path}");
  }

  let ext = GlobMatcher::try_new(["**/*.{rs,toml}", "*.md"]).unwrap();
  for (path, matched) in [("a/b/c.rs", true), ("Cargo.toml", true), ("README.md", true), ("sub/README.md", false)] {
    assert_eq!(ext.is_match(path), matched);
  }
  assert_eq!(ext.max_depth(), None);

  let bounded = GlobMatcher::try_new(["src/a/*.rs", "src/b/c.rs"]).unwrap();
  assert_eq!(bounded.max_depth(), Some(3));
  assert!(bounded.is_match("src/a/lib.rs") && !bounded.is_match("src/a/sub/lib.rs"));

  for pat in ["src/**.rs", "a**b", "src/***", "{a/**.rs,b/*.ts}"] {
    assert_eq!(GlobMatcher::try_new([pat]).unwrap().max_depth(), None, "expected unbounded depth for {pat}");
  }
  assert_eq!(GlobMatcher::try_new(["src/*.rs"]).unwrap().max_depth(), Some(2));
  assert_eq!(GlobMatcher::try_new(["{a/*.rs,b/c/*.ts}"]).unwrap().max_depth(), Some(3));
  assert_eq!(GlobMatcher::try_new([r"\*\*"]).unwrap().max_depth(), Some(1));
  assert_eq!(GlobMatcher::try_new([r"src/\*\*.rs"]).unwrap().max_depth(), Some(2));
  assert_eq!(GlobMatcher::try_new([r"src/\*\*/foo/*.rs"]).unwrap().max_depth(), Some(4));
  assert_eq!(GlobMatcher::try_new([r"src/\**.rs"]).unwrap().max_depth(), Some(2));

  let deep_brace = format!("{}a{}", "{".repeat(20), "}".repeat(20));
  let huge = format!("{}*", "a".repeat(5000));
  for bad in [&deep_brace, &huge] {
    assert_eq!(GlobMatcher::try_new([bad]).unwrap_err().code, FsErrorCode::InvalidPath);
  }
  assert!(!GlobMatcher::try_new(["foo\\"]).unwrap().is_match("foo\\"));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn glob_non_separated_globstar_finds_nested_files() {
  let fs = mounted_mem();
  fs.mkdir_all("memory:///ws/src/sub/deep").await.unwrap();
  fs.mkdir_all("memory:///ws/a/x").await.unwrap();
  fs.write_file("memory:///ws/src/top.rs", "top").await.unwrap();
  fs.write_file("memory:///ws/src/sub/deep/file.rs", "deep").await.unwrap();
  fs.write_file("memory:///ws/a/x/b", "ab").await.unwrap();

  let collect_urls = |pat: &'static str| {
    let fs = fs.clone();
    async move {
      let mut urls: Vec<String> = fs.glob("memory:///ws/", [pat]).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.url.to_string()).collect();
      urls.sort();
      urls
    }
  };

  assert_eq!(collect_urls("src/**.rs").await, vec!["memory:///ws/src/sub/deep/file.rs", "memory:///ws/src/top.rs"]);
  assert_eq!(collect_urls("a**b").await, vec!["memory:///ws/a/x/b"]);
  assert!(collect_urls("src/***").await.iter().any(|u| u == "memory:///ws/src/top.rs"));
  assert_eq!(collect_urls("src/*.rs").await, vec!["memory:///ws/src/top.rs"]);
}

#[test]
fn watch_filter_and_temp_file_detection() {
  for (name, expected) in [(".cordis-0123456789ab.tmp", true), (".cordis-ABCDEF012345.TMP", true), (".cordis-short.tmp", false), ("main.rs", false)] {
    assert_eq!(is_temporary_file(name), expected);
  }

  let f_pat = CompiledWatchFilter::compile(&WatchFilter::Patterns(vec!["src/*.ts".into()])).unwrap();
  assert!(f_pat.matches("src/index.ts", false) && !f_pat.matches("src/nested/index.ts", false));

  let f_pred = CompiledWatchFilter::compile(&WatchFilter::Predicate(Arc::new(|p, is_dir| is_dir || p.ends_with(".rs")))).unwrap();
  assert!(f_pred.matches("lib.rs", false) && !f_pred.matches("lib.ts", false));
}

#[test]
fn policy_permissions_and_specificity() {
  let rw = FsPermissionSet::READ | FsPermissionSet::WRITE;
  assert!(rw.contains(FsPermissionSet::READ) && rw.contains(FsPermissionSet::WRITE) && !rw.contains(FsPermissionSet::WATCH));

  let policy = FsPolicy::compile(FsIntercept::allow("file:///app/src/", FsPermissionSet::READ).with_rule("file:///app/out/", FsPermissionSet::ALL)).unwrap();
  let src_u = Url::parse("file:///app/src/main.rs").unwrap();
  let out_u = Url::parse("file:///app/out/bundle.js").unwrap();
  let other_u = Url::parse("file:///other/file.txt").unwrap();

  for (u, perm, ok) in [(&src_u, FsPermissionSet::READ, true), (&src_u, FsPermissionSet::WRITE, false), (&out_u, FsPermissionSet::WRITE, true), (&other_u, FsPermissionSet::READ, false)] {
    assert_eq!(policy.permits(u, perm), ok);
  }
  assert_eq!(policy.confinement_root(&src_u, FsPermissionSet::READ).unwrap().as_str(), "file:///app/src");
  assert!(policy.confinement_root(&other_u, FsPermissionSet::READ).is_none());
}

#[tokio::test]
async fn watcher_lifecycle_hooks_and_overflow() {
  let root = Url::parse("memory:///w/").unwrap();
  let w = Arc::new(Watcher::new(root, WatchOptions::default()));
  let ready_hits = Arc::new(AtomicUsize::new(0));
  let rh = Arc::clone(&ready_hits);
  let _unsub_ready = w.on_ready(move || {
    rh.fetch_add(1, Ordering::SeqCst);
  });

  let (mut rx, _unsub_ev) = watch_rx(&w);
  let change_hits = Arc::new(AtomicUsize::new(0));
  let ch = Arc::clone(&change_hits);
  let _unsub_change = w.on_change(move |_| {
    ch.fetch_add(1, Ordering::SeqCst);
  });
  w.emit_ready();
  assert!(w.is_ready());
  assert_eq!(ready_hits.load(Ordering::SeqCst), 1);

  for i in 0..4 {
    w.emit_event(WatchEvent { url: Url::parse(&format!("memory:///w/f{i}.txt")).unwrap(), kind: WatchEventKind::Create });
  }
  assert_eq!(change_hits.load(Ordering::SeqCst), 4);
  for i in 0..4 {
    let ev = recv_timeout(&mut rx).await;
    assert!(ev.url.as_str().ends_with(&format!("f{i}.txt")));
  }

  w.dispose();
  assert!(w.is_closed());
  w.emit_event(WatchEvent { url: Url::parse("memory:///w/after.txt").unwrap(), kind: WatchEventKind::Create });
  assert_eq!(rx.try_recv().unwrap_err(), tokio::sync::mpsc::error::TryRecvError::Disconnected);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_crud_versions_symlinks_quotas_mounts_and_watch() {
  let mem = MemoryFs::new();
  let tree = BTreeMap::from([("src".to_string(), MemoryTree::dir([("a.txt", MemoryTree::text("hello world")), ("b.rs", MemoryTree::text("fn main() {}"))]))]);
  mem.populate("memory:///proj/", &tree).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::new(mem)).unwrap();

  assert_eq!(fs.read_text("memory:///proj/src/a.txt").await.unwrap(), "hello world");

  // Signed range read via FileRef::slice.
  let fref = fs.file("memory:///proj/src/a.txt").unwrap();
  assert_eq!(fref.slice(Some(0), Some(5)).text().await.unwrap(), "hello");
  assert_eq!(fref.slice(Some(-5), None).text().await.unwrap(), "world");

  // Versioned conditional write + mismatch.
  let st = fs.stat("memory:///proj/src/a.txt").await.unwrap();
  let ver = st.version.clone().unwrap();
  let bad = fs.write_file_with("memory:///proj/src/a.txt", "nope", WriteOptions { if_match: Some("wrong".into()), ..Default::default() }).await.unwrap_err();
  assert_eq!(bad.code, FsErrorCode::VersionMismatch);
  fs.write_file_with("memory:///proj/src/a.txt", "updated", WriteOptions { if_match: Some(ver), ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text("memory:///proj/src/a.txt").await.unwrap(), "updated");

  // Exclusive write.
  fs.write_file_with("memory:///proj/new.txt", "abc", WriteOptions { exclusive: true, ..Default::default() }).await.unwrap();
  let dup = fs.write_file_with("memory:///proj/new.txt", "def", WriteOptions { exclusive: true, ..Default::default() }).await.unwrap_err();
  assert_eq!(dup.code, FsErrorCode::AlreadyExists);

  // Append, truncate, permissions, times.
  let new_ref = fs.file("memory:///proj/new.txt").unwrap();
  new_ref.write_with("123", WriteOptions { append: true, ..Default::default() }).await.unwrap();
  assert_eq!(new_ref.text().await.unwrap(), "abc123");
  fs.truncate("memory:///proj/new.txt", 4).await.unwrap();
  assert_eq!(new_ref.text().await.unwrap(), "abc1");
  fs.set_permissions("memory:///proj/new.txt", 0o600).await.unwrap();
  fs.set_times("memory:///proj/new.txt", FileTimes { accessed_ms: None, modified_ms: Some(1_700_000_000_000) }).await.unwrap();
  let st2 = fs.stat("memory:///proj/new.txt").await.unwrap();
  assert_eq!(st2.mode, Some(0o600));
  assert_eq!(st2.mtime_ms, 1_700_000_000_000);

  // Symlink + lstat + realpath + loop protection.
  fs.symlink("a.txt", "memory:///proj/src/link.txt").await.unwrap();
  assert_eq!(fs.lstat("memory:///proj/src/link.txt").await.unwrap().entry_type, EntryType::Symlink);
  assert_eq!(fs.stat("memory:///proj/src/link.txt").await.unwrap().entry_type, EntryType::File);
  assert_eq!(fs.realpath("memory:///proj/src/link.txt").await.unwrap().as_str(), "memory:///proj/src/a.txt");
  fs.symlink("loop_b", "memory:///proj/src/loop_a").await.unwrap();
  fs.symlink("loop_a", "memory:///proj/src/loop_b").await.unwrap();
  assert_eq!(fs.stat("memory:///proj/src/loop_a").await.unwrap_err().code, FsErrorCode::InvalidPath);

  // Glob, walk, readdir, resolve_and_stat_batch.
  let matches: Vec<_> = fs.glob("memory:///proj/", ["**/*.rs"]).filter_map(|r| async { r.ok() }).collect().await;
  assert_eq!(matches.len(), 1);
  assert!(matches[0].url.as_str().ends_with("/src/b.rs"));

  let batch = fs.resolve_and_stat_batch(&[Url::parse("memory:///proj/src/a.txt").unwrap(), Url::parse("memory:///proj/missing.txt").unwrap()], StatOptions::default()).await.unwrap();
  assert!(batch[0].is_ok());
  assert_eq!(batch[1].as_ref().unwrap_err().code, FsErrorCode::NotFound);

  // Watch on MemoryFs.
  let watcher = fs.watch("memory:///proj/src/").unwrap();
  let (mut wrx, _unsub) = watch_rx(&watcher);
  fs.write_file("memory:///proj/src/watched.txt", "hi").await.unwrap();
  let ev = recv_timeout(&mut wrx).await;
  assert_eq!(ev.kind, WatchEventKind::Create);
  assert!(ev.url.as_str().ends_with("/watched.txt"));
  watcher.dispose();

  // Rename, copy, remove, and scoped Fs.
  fs.copy("memory:///proj/src/a.txt", "memory:///proj/src/copy.txt").await.unwrap();
  fs.rename("memory:///proj/src/copy.txt", "memory:///proj/src/moved.txt").await.unwrap();
  assert!(fs.exists("memory:///proj/src/moved.txt").await.unwrap());
  fs.remove("memory:///proj/src/moved.txt").await.unwrap();
  assert!(!fs.exists("memory:///proj/src/moved.txt").await.unwrap());

  let scoped_text = fs.scope(|s| async move { s.read_text("memory:///proj/src/a.txt").await }).await.unwrap();
  assert_eq!(scoped_text, "updated");
  let base_fs = Fs::with_base_url("memory:///proj/src/").unwrap();
  assert_eq!(base_fs.resolve("a.txt").unwrap().as_str(), "memory:///proj/src/a.txt");

  // Multi-mount (non-overlapping scheme) and MountGuard drop unmount.
  {
    let _tmp_mount = fs.mount("mem2:", Arc::new(MemoryFs::new())).unwrap();
    fs.write_file("mem2:///x.txt", "mounted").await.unwrap();
    assert_eq!(fs.read_text("mem2:///x.txt").await.unwrap(), "mounted");
  }
  assert_eq!(fs.read_text("mem2:///x.txt").await.unwrap_err().code, FsErrorCode::NoProvider);

  // Recursive remove.
  fs.mkdir_all("memory:///proj/deep/a/b").await.unwrap();
  fs.remove_with("memory:///proj/deep", RemoveOptions { recursive: true, force: false }).await.unwrap();
  assert!(!fs.exists("memory:///proj/deep").await.unwrap());
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn policy_enforces_and_redacts_on_memory_fs() {
  let fs = mounted_mem();
  fs.mkdir_all("memory:///root/allowed").await.unwrap();
  fs.mkdir_all("memory:///root/secret").await.unwrap();
  fs.write_file("memory:///root/allowed/ok.txt", "ok").await.unwrap();
  fs.write_file("memory:///root/secret/pw.txt", "top-secret").await.unwrap();
  fs.symlink("../secret/pw.txt", "memory:///root/allowed/escape").await.unwrap();

  let restricted = fs.with_intercept(FsIntercept::allow("memory:///root/allowed/", FsPermissionSet::READ)).unwrap();

  assert_eq!(restricted.read_text("memory:///root/allowed/ok.txt").await.unwrap(), "ok");
  let err = restricted.read_text("memory:///root/allowed/escape").await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert!(!err.message.contains("secret/pw.txt"), "error leaked target path: {}", err.message);

  let werr = restricted.write_file("memory:///root/allowed/ok.txt", "mut").await.unwrap_err();
  assert_eq!(werr.code, FsErrorCode::InterceptDenied);

  let rres = restricted.file("memory:///root/allowed/ok.txt").unwrap().stream_with(None);
  assert!(rres.is_ok());
}

#[test]
fn copy_options_defaults_and_serde() {
  let def = CopyOptions::default();
  assert_eq!(def, CopyOptions { recursive: false, force: true, error_on_exist: false, dereference: false, preserve_timestamps: false, exclude: Vec::new() });
  assert_eq!(serde_json::from_str::<CopyOptions>("{}").unwrap(), def);
  assert_eq!(serde_json::from_str::<CopyOptions>(r#"{"recursive":true}"#).unwrap(), CopyOptions { recursive: true, ..def.clone() });
  assert_eq!(serde_json::from_str::<CopyOptions>(r#"{"force":false,"error_on_exist":true}"#).unwrap(), CopyOptions { force: false, error_on_exist: true, ..def.clone() });
  assert_eq!(serde_json::from_str::<CopyOptions>(r#"{"dereference":true,"preserve_timestamps":true}"#).unwrap(), CopyOptions { dereference: true, preserve_timestamps: true, ..def.clone() });
  assert_eq!(
    serde_json::from_str::<CopyOptions>(r#"{"recursive":true,"exclude":["*.log","node_modules/"]}"#).unwrap(),
    CopyOptions { recursive: true, exclude: vec!["*.log".into(), "node_modules/".into()], ..def }
  );
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_and_cross_mount_copy_policies_and_recursive_merge() {
  let fs = mounted_mem();
  let _m2 = fs.mount("mem2:", Arc::new(MemoryFs::new())).unwrap();

  // Single-file copy conflict controls on MemoryFs.
  fs.write_file("memory:///src.txt", "new-data").await.unwrap();
  fs.write_file("memory:///dst.txt", "old").await.unwrap();
  assert_eq!(fs.copy_with("memory:///src.txt", "memory:///dst.txt", CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
  assert_eq!(fs.read_text("memory:///dst.txt").await.unwrap(), "old");
  let err = fs.copy_with("memory:///src.txt", "memory:///dst.txt", CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.read_text("memory:///dst.txt").await.unwrap(), "old");
  assert_eq!(fs.copy_with("memory:///src.txt", "memory:///dst.txt", CopyOptions::default()).await.unwrap(), 8);
  assert_eq!(fs.read_text("memory:///dst.txt").await.unwrap(), "new-data");

  // Cross-mount single-file copy conflict controls.
  fs.write_file("mem2:///dst.txt", "keep").await.unwrap();
  assert_eq!(fs.copy_with("memory:///src.txt", "mem2:///dst.txt", CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
  assert_eq!(fs.read_text("mem2:///dst.txt").await.unwrap(), "keep");
  assert_eq!(fs.copy_with("memory:///src.txt", "mem2:///dst.txt", CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.copy_with("memory:///src.txt", "mem2:///dst.txt", CopyOptions::default()).await.unwrap(), 8);
  assert_eq!(fs.read_text("mem2:///dst.txt").await.unwrap(), "new-data");

  // Recursive directory merge on MemoryFs.
  fs.mkdir_all("memory:///src_dir/sub").await.unwrap();
  fs.write_file("memory:///src_dir/shared.txt", "from-src").await.unwrap();
  fs.write_file("memory:///src_dir/sub/added.txt", "added").await.unwrap();
  fs.symlink("shared.txt", "memory:///src_dir/link.txt").await.unwrap();

  fs.mkdir_all("memory:///dst_dir/sub").await.unwrap();
  fs.write_file("memory:///dst_dir/existing.txt", "untouched").await.unwrap();
  fs.write_file("memory:///dst_dir/shared.txt", "from-dst").await.unwrap();
  fs.symlink("existing.txt", "memory:///dst_dir/link.txt").await.unwrap();

  // Skip conflicts while merging new files and preserving pre-existing ones.
  let copied = fs.copy_with("memory:///src_dir", "memory:///dst_dir", CopyOptions { recursive: true, force: false, ..Default::default() }).await.unwrap();
  assert_eq!(copied, 5);
  assert_eq!(fs.read_text("memory:///dst_dir/existing.txt").await.unwrap(), "untouched");
  assert_eq!(fs.read_text("memory:///dst_dir/shared.txt").await.unwrap(), "from-dst");
  assert_eq!(fs.read_text("memory:///dst_dir/sub/added.txt").await.unwrap(), "added");
  assert_eq!(fs.read_link("memory:///dst_dir/link.txt").await.unwrap(), "existing.txt");

  // error_on_exist fails on conflicting file during merge.
  let merr = fs.copy_with("memory:///src_dir", "memory:///dst_dir", CopyOptions { recursive: true, force: false, error_on_exist: true, ..Default::default() }).await.unwrap_err();
  assert_eq!(merr.code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.read_text("memory:///dst_dir/shared.txt").await.unwrap(), "from-dst");

  // force: true overwrites conflicting files and symlinks while preserving untouched files.
  let overwritten = fs.copy_with("memory:///src_dir", "memory:///dst_dir", CopyOptions { recursive: true, ..Default::default() }).await.unwrap();
  assert_eq!(overwritten, 13);
  assert_eq!(fs.read_text("memory:///dst_dir/existing.txt").await.unwrap(), "untouched");
  assert_eq!(fs.read_text("memory:///dst_dir/shared.txt").await.unwrap(), "from-src");
  assert_eq!(fs.read_link("memory:///dst_dir/link.txt").await.unwrap(), "shared.txt");

  // Cross-mount recursive directory merge.
  fs.mkdir_all("mem2:///merged").await.unwrap();
  fs.write_file("mem2:///merged/shared.txt", "m2-orig").await.unwrap();
  fs.write_file("mem2:///merged/pre.txt", "stay").await.unwrap();
  let xcopied = fs.copy_with("memory:///src_dir", "mem2:///merged", CopyOptions { recursive: true, force: false, ..Default::default() }).await.unwrap();
  assert_eq!(xcopied, 5);
  assert_eq!(fs.read_text("mem2:///merged/pre.txt").await.unwrap(), "stay");
  assert_eq!(fs.read_text("mem2:///merged/shared.txt").await.unwrap(), "m2-orig");
  assert_eq!(fs.read_text("mem2:///merged/sub/added.txt").await.unwrap(), "added");

  // Directory-over-file and file-over-directory collisions fail cleanly.
  fs.write_file("memory:///collide_file", "not-a-dir").await.unwrap();
  assert_eq!(fs.copy_with("memory:///src_dir", "memory:///collide_file", CopyOptions { recursive: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.read_text("memory:///collide_file").await.unwrap(), "not-a-dir");
  assert_eq!(fs.copy_with("memory:///src.txt", "memory:///dst_dir", CopyOptions { force: false, ..Default::default() }).await.unwrap_err().code, FsErrorCode::IsADirectory);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn fileref_lifecycle_and_slice_guards_on_memory_fs() {
  let fs = mounted_mem();
  fs.mkdir_all("memory:///work").await.unwrap();
  fs.write_file("memory:///work/a.txt", "hello world").await.unwrap();

  let a = fs.file("memory:///work/a.txt").unwrap();
  assert_eq!(a.text().await.unwrap(), "hello world");

  // Sliced FileRef supports ranged reads and rejects writes.
  let sl = a.slice(Some(0), Some(5));
  assert_eq!(sl.text().await.unwrap(), "hello");
  assert_eq!(sl.write("nope").await.unwrap_err().code, FsErrorCode::InvalidPath);

  // Whole FileRef supports write and stream.
  a.write("updated").await.unwrap();
  assert_eq!(a.text().await.unwrap(), "updated");

  // Policy enforcement on FileRef methods.
  let ro = fs.with_intercept(FsIntercept::allow("memory:///work/", FsPermissionSet::READ)).unwrap();
  let ro_a = ro.file("memory:///work/a.txt").unwrap();
  assert_eq!(ro_a.text().await.unwrap(), "updated");
  assert_eq!(ro_a.write("denied").await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn mount_prefix_matching_and_memory_dir_rename_watch_and_depth() {
  // Percent-encoding edge cases in assert_location.
  assert!(assert_location(&Url::parse("memory:///ok/file%20name.txt").unwrap()).is_ok());
  assert_eq!(assert_location(&Url::parse("memory:///bad%2Fslash").unwrap()).unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(assert_location(&Url::parse("memory:///bad%FFutf8").unwrap()).unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(assert_location(&Url::parse("memory:///bad%2").unwrap()).unwrap_err().code, FsErrorCode::InvalidPath);

  // MountTable prefix matching with and without trailing slash.
  let fs = Fs::new();
  let _m = fs.mount("memory:///app", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///app/sub").await.unwrap();
  assert!(fs.stat("memory:///app").await.is_ok());
  assert!(fs.stat("memory:///app/").await.is_ok());
  assert_eq!(fs.stat("memory:///app2/x").await.unwrap_err().code, FsErrorCode::NoProvider);

  // WatchFilter bucket vs global precedence.
  let f = CompiledWatchFilter::compile(&WatchFilter::Patterns(vec!["**/*.ts".into(), "!src/gen/**".into(), "src/gen/keep.ts".into()])).unwrap();
  assert!(f.matches("src/index.ts", false));
  assert!(!f.matches("src/gen/skip.ts", false));
  assert!(f.matches("src/gen/keep.ts", false));

  // Nested directory rename with active watcher emits remove + create subtree events.
  fs.write_file("memory:///app/sub/a.txt", "hello").await.unwrap();
  fs.mkdir_all("memory:///app/sub/inner").await.unwrap();
  fs.write_file("memory:///app/sub/inner/b.txt", "world").await.unwrap();
  let watcher = fs.watch("memory:///app/").unwrap();
  let (mut rx, _unsub) = watch_rx(&watcher);
  fs.rename("memory:///app/sub", "memory:///app/moved").await.unwrap();
  assert_eq!(fs.read_text("memory:///app/moved/inner/b.txt").await.unwrap(), "world");
  assert!(!fs.exists("memory:///app/sub").await.unwrap());
  let mut events = Vec::new();
  for _ in 0..8 {
    events.push(recv_timeout(&mut rx).await);
  }
  assert!(events.iter().any(|e| e.kind == WatchEventKind::Remove && e.url.as_str().ends_with("/sub/inner/b.txt")));
  assert!(events.iter().any(|e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/moved/inner/b.txt")));
  watcher.dispose();
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn copy_tree_reroutes_nested_mounts_for_source_and_destination() {
  let fs = Fs::new();
  let root_mem = Arc::new(MemoryFs::new());
  let nested_src = Arc::new(MemoryFs::new());
  let nested_dst = Arc::new(MemoryFs::new());
  let _m_root = fs.mount("memory:", Arc::clone(&root_mem) as _).unwrap();
  // Seed root_mem with a decoy under memory:///src/nested/ before mounting nested_src.
  fs.mkdir_all("memory:///src/nested").await.unwrap();
  fs.write_file("memory:///src/top.txt", "top").await.unwrap();
  fs.write_file("memory:///src/nested/decoy.txt", "decoy").await.unwrap();

  let m_src = fs.mount("memory:///src/nested", Arc::clone(&nested_src) as _).unwrap();
  fs.mkdir_all("memory:///src/nested").await.unwrap();
  fs.write_file("memory:///src/nested/real.txt", "from-nested").await.unwrap();
  let m_dst = fs.mount("memory:///dst/nested", Arc::clone(&nested_dst) as _).unwrap();
  fs.mkdir_all("memory:///dst/nested").await.unwrap();

  let copied = fs.copy_with("memory:///src", "memory:///dst", CopyOptions { recursive: true, ..Default::default() }).await.unwrap();
  assert_eq!(copied, 3 + 11);
  assert_eq!(fs.read_text("memory:///dst/top.txt").await.unwrap(), "top");
  assert_eq!(fs.read_text("memory:///dst/nested/real.txt").await.unwrap(), "from-nested");
  assert!(!fs.exists("memory:///dst/nested/decoy.txt").await.unwrap());

  // Unmount nested mounts to prove real.txt was routed to nested_dst, NOT root_mem.
  drop(m_dst);
  drop(m_src);
  assert!(!fs.exists("memory:///dst/nested/real.txt").await.unwrap());
  assert_eq!(fs.read_text("memory:///src/nested/decoy.txt").await.unwrap(), "decoy");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_hard_link_not_supported_and_policy() {
  let fs = mounted_mem();
  let _m2 = fs.mount("mem2:", Arc::new(MemoryFs::new())).unwrap();
  fs.write_file("memory:///a.txt", "hello").await.unwrap();
  assert_eq!(fs.hard_link("memory:///a.txt", "memory:///b.txt").await.unwrap_err().code, FsErrorCode::NotSupported);
  assert_eq!(fs.hard_link("memory:///a.txt", "mem2:///x.txt").await.unwrap_err().code, FsErrorCode::CrossesDevices);

  // Policy: read-only source cannot be hard-linked into writable destination.
  fs.mkdir_all("memory:///ro").await.unwrap();
  fs.mkdir_all("memory:///rw").await.unwrap();
  fs.write_file("memory:///ro/src.txt", "secret").await.unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow("memory:///ro/", FsPermissionSet::READ).with_rule("memory:///rw/", FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
  assert_eq!(scoped.hard_link("memory:///ro/src.txt", "memory:///rw/esc.txt").await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn encoded_dot_segments_rejected_and_dot_names_allowed() {
  // Opaque `memory:...` URLs bypass WHATWG hierarchical dot-segment collapsing in `url::Url::parse`,
  // preserving `%2e`, `%2e%2e`, `.%2e`, `%2e.`, `%2E%2E`, and raw `.`/`..` verbatim in `url.path()`.
  let bad_encoded =
    ["memory:a/%2e", "memory:a/%2e/b", "memory:a/%2E/b", "memory:a/%2e%2e", "memory:a/%2e%2e/b", "memory:a/.%2e/b", "memory:a/%2e./b", "memory:a/%2E%2E/b", "memory:a/%2e%2E", "memory:%2E"];
  for raw in bad_encoded {
    let url = Url::parse(raw).unwrap();
    assert!(url.path().contains('%'), "expected percent-encoded segment to be preserved in {raw} -> {}", url.path());
  }
  let bad_urls: Vec<&str> = bad_encoded.iter().copied().chain(["memory:a/../b", "memory:a/./b", "memory:.", "memory:.."]).collect();
  for &raw in &bad_urls {
    let url = Url::parse(raw).unwrap();
    assert_eq!(assert_location(&url).unwrap_err().code, FsErrorCode::InvalidPath, "assert_location should reject {raw}");
  }

  let ok_urls = ["memory:///.env", "memory:///..foo", "memory:///dir/file%2etxt", "memory:///dir/%2eenv", "memory:///dir/..bar/file%2etxt", "memory:a/.env", "memory:a/..foo", "memory:a/file%2etxt"];
  for raw in ok_urls {
    let url = Url::parse(raw).unwrap();
    assert!(assert_location(&url).is_ok(), "assert_location should allow {raw}");
  }

  // Direct MemoryFs calls and Fs::mkdir_all must reject encoded/raw dot segments without mutating
  // directory trees.
  let mem = Arc::new(MemoryFs::new());
  let ctx = OpContext::unconfined();
  let fs_quota = Fs::new();
  let _qguard = fs_quota.mount("memory:", Arc::clone(&mem) as _).unwrap();
  for &raw in &bad_urls {
    let url = Url::parse(raw).unwrap();
    assert_eq!(fs_quota.mkdir_all(raw).await.unwrap_err().code, FsErrorCode::InvalidPath, "Fs::mkdir_all should reject {raw}");
    assert_eq!(mem.mkdir(url.clone(), true, &ctx).await.unwrap_err().code, FsErrorCode::InvalidPath, "direct mkdir(recursive=true) should reject {raw}");
    assert_eq!(mem.mkdir(url.clone(), false, &ctx).await.unwrap_err().code, FsErrorCode::InvalidPath, "direct mkdir(recursive=false) should reject {raw}");
    assert_eq!(mem.stat(url.clone(), true, &ctx).await.unwrap_err().code, FsErrorCode::InvalidPath, "direct stat should reject {raw}");
    assert_eq!(mem.realpath(url.clone(), &ctx).await.unwrap_err().code, FsErrorCode::InvalidPath, "direct realpath should reject {raw}");
    assert_eq!(mem.resolve_watch_url(&url).unwrap().unwrap_err().code, FsErrorCode::InvalidPath, "resolve_watch_url should reject {raw}");
    let w = Arc::new(Watcher::new(url.clone(), WatchOptions::default()));
    assert_eq!(mem.watch(w).err().unwrap().code, FsErrorCode::InvalidPath, "direct watch should reject {raw}");

    let mut tree = BTreeMap::new();
    tree.insert(raw.to_string(), MemoryTree::text("bad"));
    assert_eq!(mem.populate("memory:///", &tree).unwrap_err().code, FsErrorCode::InvalidPath, "populate should reject {raw}");
  }
  // Direct MemoryFs calls also reject percent-encoded '/' in segments.
  let slash_url = Url::parse("memory:a/b%2fc").unwrap();
  assert_eq!(mem.mkdir(slash_url, true, &ctx).await.unwrap_err().code, FsErrorCode::InvalidPath);

  // Dot-prefixed valid names still work.
  mem.mkdir(Url::parse("memory:///.env").unwrap(), false, &ctx).await.unwrap();
  mem.mkdir(Url::parse("memory:///..foo").unwrap(), false, &ctx).await.unwrap();

  // State::resolve on missing roots and deep misses + relative symlink targets containing `..`.
  let fs = Fs::new();
  let mem2 = Arc::new(MemoryFs::new());
  let _guard = fs.mount("memory:", Arc::clone(&mem2) as _).unwrap();
  // Missing root deep-miss via resolve_watch_url.
  assert_eq!(mem2.resolve_watch_url(&Url::parse("memory:///uncreated/a/b").unwrap()).unwrap().unwrap().as_str(), "memory:///uncreated/a/b");
  // Existing root with deep-miss and relative symlink using `..`.
  fs.mkdir_all("memory:///base/dir").await.unwrap();
  fs.mkdir_all("memory:///base/target").await.unwrap();
  fs.write_file("memory:///base/target/file%2etxt", "ok").await.unwrap();
  assert_eq!(fs.read_text("memory:///base/target/file.txt").await.unwrap(), "ok");
  fs.symlink("../target", "memory:///base/dir/link").await.unwrap();
  assert_eq!(mem2.resolve_watch_url(&Url::parse("memory:///base/dir/link/missing/deep").unwrap()).unwrap().unwrap().as_str(), "memory:///base/target/missing/deep");
  fs.symlink("../target/sub/..", "memory:///base/dir/rel_dots").await.unwrap();
  assert_eq!(mem2.resolve_watch_url(&Url::parse("memory:///base/dir/rel_dots/child").unwrap()).unwrap().unwrap().as_str(), "memory:///base/target/child");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_mkdir_through_symlink_emits_resolved_watch_url() {
  let fs = mounted_mem();
  fs.mkdir_all("memory:///real/target").await.unwrap();
  fs.mkdir_all("memory:///links/nested").await.unwrap();
  fs.symlink("../real/target", "memory:///links/to_target").await.unwrap();
  fs.symlink("../to_target", "memory:///links/nested/chain").await.unwrap();

  let watcher = fs.watch("memory:///real/target/").unwrap();
  let (mut rx, _unsub) = watch_rx(&watcher);

  // Non-recursive mkdir through a symlink must emit canonical URL inside watched root.
  fs.mkdir("memory:///links/to_target/sub1").await.unwrap();
  let ev1 = recv_timeout(&mut rx).await;
  assert_eq!(ev1.kind, WatchEventKind::CreateDir);
  assert_eq!(ev1.url.as_str(), "memory:///real/target/sub1/");

  // Recursive mkdir through chained relative symlinks must emit final canonical URL.
  fs.mkdir_all("memory:///links/nested/chain/a/b/c").await.unwrap();
  let ev2 = recv_timeout(&mut rx).await;
  assert_eq!(ev2.kind, WatchEventKind::CreateDir);
  assert_eq!(ev2.url.as_str(), "memory:///real/target/a/b/c/");

  // Direct mkdir without symlinks preserves direct URL.
  fs.mkdir("memory:///real/target/direct").await.unwrap();
  let ev3 = recv_timeout(&mut rx).await;
  assert_eq!(ev3.kind, WatchEventKind::CreateDir);
  assert_eq!(ev3.url.as_str(), "memory:///real/target/direct/");

  watcher.dispose();
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_deep_mkdir_symlinks_metadata_and_quotas() {
  let fs = mounted_mem();
  let depth = 40usize;
  let deep_dir: String = (0..depth).map(|i| format!("d{i}")).collect::<Vec<_>>().join("/");
  let deep_dir_url = format!("memory:///{deep_dir}");
  let deep_file_url = format!("{deep_dir_url}/leaf.txt");

  // Recursive mkdir at depth >= 32 (and idempotent repeat + shared prefix branch).
  fs.mkdir_all(deep_dir_url.as_str()).await.unwrap();
  fs.mkdir_all(deep_dir_url.as_str()).await.unwrap();
  let branch_dir_url = format!("memory:///{}/branch/leaf", (0..32).map(|i| format!("d{i}")).collect::<Vec<_>>().join("/"));
  fs.mkdir_all(branch_dir_url.as_str()).await.unwrap();

  // Read, write, metadata, truncate, copy, rename, and remove at depth 40.
  fs.write_file(deep_file_url.as_str(), "hello-deep-memory").await.unwrap();
  assert_eq!(fs.read_text(deep_file_url.as_str()).await.unwrap(), "hello-deep-memory");
  fs.set_permissions(deep_file_url.as_str(), 0o600).await.unwrap();
  fs.set_times(deep_file_url.as_str(), FileTimes { accessed_ms: None, modified_ms: Some(1_700_000_000_000) }).await.unwrap();
  let st = fs.stat(deep_file_url.as_str()).await.unwrap();
  assert_eq!(st.entry_type, EntryType::File);
  assert_eq!(st.size, 17);
  assert_eq!(st.mode, Some(0o600));
  assert_eq!(st.mtime_ms, 1_700_000_000_000);
  fs.truncate(deep_file_url.as_str(), 10).await.unwrap();
  assert_eq!(fs.read_text(deep_file_url.as_str()).await.unwrap(), "hello-deep");

  let cp_url = format!("{deep_dir_url}/copy.txt");
  assert_eq!(fs.copy(deep_file_url.as_str(), cp_url.as_str()).await.unwrap(), 10);
  let mv_url = format!("{deep_dir_url}/moved.txt");
  fs.rename(cp_url.as_str(), mv_url.as_str()).await.unwrap();
  assert_eq!(fs.read_text(mv_url.as_str()).await.unwrap(), "hello-deep");
  fs.remove(mv_url.as_str()).await.unwrap();
  assert!(!fs.exists(mv_url.as_str()).await.unwrap());

  // Deep relative (`..`), absolute, and chained symlinks + recursive mkdir through deep symlink.
  let sibling_file = format!("{branch_dir_url}/target.txt");
  fs.write_file(sibling_file.as_str(), "via-symlink").await.unwrap();
  let up = vec![".."; depth - 32].join("/");
  let rel_link = format!("{deep_dir_url}/rel_link");
  fs.symlink(format!("{up}/branch/leaf/target.txt"), rel_link.as_str()).await.unwrap();
  assert_eq!(fs.read_text(rel_link.as_str()).await.unwrap(), "via-symlink");
  assert_eq!(fs.realpath(rel_link.as_str()).await.unwrap().as_str(), sibling_file);

  let abs_link = format!("{deep_dir_url}/abs_link");
  fs.symlink(format!("/{deep_dir}/leaf.txt"), abs_link.as_str()).await.unwrap();
  assert_eq!(fs.read_text(abs_link.as_str()).await.unwrap(), "hello-deep");
  assert_eq!(fs.realpath(abs_link.as_str()).await.unwrap().as_str(), deep_file_url);

  let dir_link = format!("{deep_dir_url}/dir_link");
  fs.symlink(format!("{up}/branch/leaf"), dir_link.as_str()).await.unwrap();
  fs.mkdir_all(format!("{dir_link}/sub1/sub2")).await.unwrap();
  assert_eq!(fs.stat(format!("{branch_dir_url}/sub1/sub2")).await.unwrap().entry_type, EntryType::Directory);

  // Symlink loops (self-loop and mutual 2-cycle) must fail cleanly with InvalidPath.
  let self_loop = format!("{deep_dir_url}/self_loop");
  fs.symlink("self_loop", self_loop.as_str()).await.unwrap();
  assert_eq!(fs.read_text(self_loop.as_str()).await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(fs.realpath(self_loop.as_str()).await.unwrap_err().code, FsErrorCode::InvalidPath);

  let loop_a = format!("{deep_dir_url}/loop_a");
  let loop_b = format!("{deep_dir_url}/loop_b");
  fs.symlink("loop_b", loop_a.as_str()).await.unwrap();
  fs.symlink("loop_a", loop_b.as_str()).await.unwrap();
  assert_eq!(fs.stat(loop_a.as_str()).await.unwrap_err().code, FsErrorCode::InvalidPath);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn cross_mount_nested_dir_rename_and_trailing_slash_symlink_parity() {
  let fs = Fs::new();
  let _outer = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
  let _nested = fs.mount("memory:///src/nested", Arc::new(MemoryFs::new())).unwrap();
  let _other = fs.mount("other:", Arc::new(MemoryFs::new())).unwrap();

  fs.mkdir_all("memory:///src").await.unwrap();
  fs.mkdir_all("memory:///src/nested").await.unwrap();
  fs.write_file("memory:///src/file.txt", "outer-file").await.unwrap();
  fs.write_file("memory:///src/nested/existing.txt", "nested-file").await.unwrap();

  // Cross-mount directory rename into a nested child mount must fail immediately with InvalidPath.
  assert_eq!(fs.rename("memory:///src", "memory:///src/nested/dest").await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(fs.rename("memory:///src/", "memory:///src/nested/").await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert!(!fs.exists("memory:///src/nested/dest").await.unwrap());
  assert_eq!(fs.read_text("memory:///src/file.txt").await.unwrap(), "outer-file");
  assert_eq!(fs.read_text("memory:///src/nested/existing.txt").await.unwrap(), "nested-file");

  // Trailing-slash symlink remove/rename on MemoryFs (same-mount and cross-mount) must not mutate targets.
  fs.mkdir_all("memory:///real_dir").await.unwrap();
  fs.write_file("memory:///real_dir/keep.txt", "precious").await.unwrap();
  fs.symlink("real_dir", "memory:///dir_link").await.unwrap();

  assert_eq!(fs.remove("memory:///dir_link/").await.unwrap_err().code, FsErrorCode::NotADirectory);
  assert_eq!(fs.remove_all("memory:///dir_link/").await.unwrap_err().code, FsErrorCode::NotADirectory);
  assert_eq!(fs.rename("memory:///dir_link/", "memory:///moved").await.unwrap_err().code, FsErrorCode::NotADirectory);
  assert_eq!(fs.rename("memory:///dir_link", "memory:///moved/").await.unwrap_err().code, FsErrorCode::NotADirectory);
  assert_eq!(fs.rename("memory:///dir_link/", "other:///moved").await.unwrap_err().code, FsErrorCode::NotADirectory);
  assert_eq!(fs.rename("memory:///dir_link", "other:///moved/").await.unwrap_err().code, FsErrorCode::NotADirectory);

  assert_eq!(fs.lstat("memory:///dir_link").await.unwrap().entry_type, EntryType::Symlink);
  assert_eq!(fs.read_text("memory:///real_dir/keep.txt").await.unwrap(), "precious");
  assert!(!fs.exists("memory:///moved").await.unwrap());
  assert!(!fs.exists("other:///moved").await.unwrap());
}

#[cfg(feature = "memory")]
async fn readdir_names(fs: &Fs, url: &str) -> Vec<(String, EntryType)> {
  let mut out: Vec<(String, EntryType)> = fs.readdir(url).await.unwrap().into_iter().map(|e| (e.name().to_owned(), e.entry_type())).collect();
  out.sort_by(|a, b| a.0.cmp(&b.0));
  out
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_dir_index_consistency_across_mutations() {
  let mem = Arc::new(MemoryFs::new());
  let tree = BTreeMap::from([("alpha".to_string(), MemoryTree::dir([("a.txt", MemoryTree::text("a")), ("sub", MemoryTree::dir([("nested.txt", MemoryTree::text("n"))]))]))]);
  mem.populate("memory:///ws/", &tree).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("memory:", mem).unwrap();

  // Direct children only (no grandchildren leaked into parent readdir).
  assert_eq!(readdir_names(&fs, "memory:///ws/").await, vec![("alpha".into(), EntryType::Directory)]);
  assert_eq!(readdir_names(&fs, "memory:///ws/alpha/").await, vec![("a.txt".into(), EntryType::File), ("sub".into(), EntryType::Directory)]);
  assert_eq!(readdir_names(&fs, "memory:///ws/alpha/sub/").await, vec![("nested.txt".into(), EntryType::File)]);

  // Overwrite, copy, symlink, mkdir must keep direct-children set exact without duplicates.
  fs.write_file("memory:///ws/alpha/a.txt", "a2").await.unwrap();
  fs.copy("memory:///ws/alpha/a.txt", "memory:///ws/alpha/copy.txt").await.unwrap();
  fs.symlink("a.txt", "memory:///ws/alpha/link.txt").await.unwrap();
  fs.mkdir("memory:///ws/empty_dst").await.unwrap();
  assert_eq!(
    readdir_names(&fs, "memory:///ws/alpha/").await,
    vec![("a.txt".into(), EntryType::File), ("copy.txt".into(), EntryType::File), ("link.txt".into(), EntryType::Symlink), ("sub".into(), EntryType::Directory)]
  );

  // Non-empty directory removal & rename-over-non-empty-dir must fail with DirectoryNotEmpty.
  assert_eq!(fs.remove("memory:///ws/alpha").await.unwrap_err().code, FsErrorCode::DirectoryNotEmpty);
  assert_eq!(fs.rename("memory:///ws/empty_dst", "memory:///ws/alpha").await.unwrap_err().code, FsErrorCode::DirectoryNotEmpty);

  // Renaming a populated directory over an existing empty directory updates both parents & subtree.
  fs.rename("memory:///ws/alpha", "memory:///ws/empty_dst").await.unwrap();
  assert_eq!(readdir_names(&fs, "memory:///ws/").await, vec![("empty_dst".into(), EntryType::Directory)]);
  assert_eq!(
    readdir_names(&fs, "memory:///ws/empty_dst/").await,
    vec![("a.txt".into(), EntryType::File), ("copy.txt".into(), EntryType::File), ("link.txt".into(), EntryType::Symlink), ("sub".into(), EntryType::Directory)]
  );
  assert_eq!(readdir_names(&fs, "memory:///ws/empty_dst/sub/").await, vec![("nested.txt".into(), EntryType::File)]);

  // Re-creating at old path and emptying a directory until non-recursive remove succeeds.
  fs.mkdir("memory:///ws/alpha").await.unwrap();
  fs.write_file("memory:///ws/alpha/tmp.txt", "x").await.unwrap();
  assert_eq!(fs.remove("memory:///ws/alpha").await.unwrap_err().code, FsErrorCode::DirectoryNotEmpty);
  fs.remove("memory:///ws/alpha/tmp.txt").await.unwrap();
  assert_eq!(readdir_names(&fs, "memory:///ws/alpha/").await, vec![]);
  fs.remove("memory:///ws/alpha").await.unwrap();
  assert_eq!(readdir_names(&fs, "memory:///ws/").await, vec![("empty_dst".into(), EntryType::Directory)]);

  // Recursive remove cleans subtree while leaving siblings intact.
  fs.mkdir("memory:///ws/keep").await.unwrap();
  fs.write_file("memory:///ws/keep/ok.txt", "ok").await.unwrap();
  fs.remove_all("memory:///ws/empty_dst").await.unwrap();
  assert_eq!(readdir_names(&fs, "memory:///ws/").await, vec![("keep".into(), EntryType::Directory)]);
  assert_eq!(readdir_names(&fs, "memory:///ws/keep/").await, vec![("ok.txt".into(), EntryType::File)]);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_non_quadratic_directory_walk() {
  let mem = Arc::new(MemoryFs::new());
  let dir_count = 300usize;
  let files_per_dir = 8usize;
  let mut root_map = BTreeMap::new();
  for d in 0..dir_count {
    let mut dir_map = BTreeMap::new();
    for f in 0..files_per_dir {
      dir_map.insert(format!("f{f}.txt"), MemoryTree::text("v"));
    }
    root_map.insert(format!("d{d:03}"), MemoryTree::Dir(dir_map));
  }
  mem.populate("memory:///bulk/", &root_map).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("memory:", mem).unwrap();

  let walked: Vec<_> = fs.walk("memory:///bulk/").collect().await;
  let ok_count = walked.into_iter().filter(Result::is_ok).count();
  assert_eq!(ok_count, dir_count * (files_per_dir + 1));

  // Targeted readdir, subtree rename, and subtree remove only affect their subtree.
  assert_eq!(readdir_names(&fs, "memory:///bulk/d042/").await.len(), files_per_dir);
  fs.rename("memory:///bulk/d042", "memory:///bulk/renamed_042").await.unwrap();
  assert!(!fs.exists("memory:///bulk/d042").await.unwrap());
  assert_eq!(readdir_names(&fs, "memory:///bulk/renamed_042/").await.len(), files_per_dir);

  fs.remove_all("memory:///bulk/renamed_042").await.unwrap();
  assert!(!fs.exists("memory:///bulk/renamed_042").await.unwrap());
  assert_eq!(readdir_names(&fs, "memory:///bulk/").await.len(), dir_count - 1);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_truncate_and_write_enforce_memory_cap() {
  // Default MemoryFs enforces DEFAULT_MAX_FILE_BYTES without allocating unbounded memory.
  let default_mem = Arc::new(MemoryFs::new());
  assert_eq!(default_mem.max_file_bytes(), MemoryFs::DEFAULT_MAX_FILE_BYTES);
  let fs = Fs::new();
  let _g1 = fs.mount("memory:", default_mem).unwrap();

  fs.write_file("memory:///f.bin", "hello").await.unwrap();
  let before = fs.stat("memory:///f.bin").await.unwrap();

  let oom_err = fs.truncate("memory:///f.bin", u64::MAX).await.unwrap_err();
  assert_eq!(oom_err.code, FsErrorCode::PermissionDenied);
  let over_err = fs.truncate("memory:///f.bin", MemoryFs::DEFAULT_MAX_FILE_BYTES + 1).await.unwrap_err();
  assert_eq!(over_err.code, FsErrorCode::PermissionDenied);

  // Failed truncate must leave content, size, and version untouched.
  let after = fs.stat("memory:///f.bin").await.unwrap();
  assert_eq!(after.size, before.size);
  assert_eq!(after.version, before.version);
  assert_eq!(fs.read_text("memory:///f.bin").await.unwrap(), "hello");

  // Missing file and directory errors still take precedence.
  assert_eq!(fs.truncate("memory:///missing.bin", u64::MAX).await.unwrap_err().code, FsErrorCode::NotFound);
  fs.mkdir("memory:///dir").await.unwrap();
  assert_eq!(fs.truncate("memory:///dir", u64::MAX).await.unwrap_err().code, FsErrorCode::IsADirectory);

  // Configurable cap enforces limits across truncate, write, append, and populate.
  let capped_mem = Arc::new(MemoryFs::with_max_file_bytes(16));
  assert_eq!(capped_mem.max_file_bytes(), 16);
  let over_tree = BTreeMap::from([("too_big.bin".to_string(), MemoryTree::bytes(vec![b'x'; 17]))]);
  assert_eq!(capped_mem.populate("capped:///", &over_tree).unwrap_err().code, FsErrorCode::PermissionDenied);
  let ok_tree = BTreeMap::from([("exact.bin".to_string(), MemoryTree::bytes(vec![b'a'; 16]))]);
  capped_mem.populate("capped:///", &ok_tree).unwrap();

  let _g2 = fs.mount("capped:", capped_mem).unwrap();
  assert_eq!(fs.read_bytes("capped:///exact.bin").await.unwrap().len(), 16);

  // Oversized write fails without creating file.
  assert_eq!(fs.write_file("capped:///new.bin", vec![b'z'; 17]).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert!(!fs.exists("capped:///new.bin").await.unwrap());

  // Write within cap, append exceeding cap fails, truncate at cap succeeds, truncate > cap fails, shrink succeeds.
  fs.write_file("capped:///grow.bin", "0123456789").await.unwrap();
  let v0 = fs.stat("capped:///grow.bin").await.unwrap().version;
  assert_eq!(fs.write_file_with("capped:///grow.bin", "abcdefg", WriteOptions { append: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(fs.read_text("capped:///grow.bin").await.unwrap(), "0123456789");
  assert_eq!(fs.stat("capped:///grow.bin").await.unwrap().version, v0);

  fs.write_file_with("capped:///grow.bin", "abcdef", WriteOptions { append: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text("capped:///grow.bin").await.unwrap(), "0123456789abcdef");

  assert_eq!(fs.truncate("capped:///grow.bin", 17).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(fs.read_text("capped:///grow.bin").await.unwrap(), "0123456789abcdef");

  fs.truncate("capped:///grow.bin", 4).await.unwrap();
  assert_eq!(fs.read_text("capped:///grow.bin").await.unwrap(), "0123");
  fs.truncate("capped:///grow.bin", 16).await.unwrap();
  assert_eq!(fs.read_bytes("capped:///grow.bin").await.unwrap().len(), 16);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn cross_mount_rename_cleanup_and_empty_dir_replacement() {
  let fs = Fs::new();
  let _m1 = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
  let _m2 = fs.mount("other:", Arc::new(MemoryFs::new())).unwrap();
  let _m_cap = fs.mount("capped:", Arc::new(MemoryFs::with_max_file_bytes(8))).unwrap();

  // 1. Cross-mount file rename failure onto absent destination leaves no partial file behind,
  //    while pre-existing destination file is preserved.
  fs.write_file("memory:///big.bin", "0123456789abcdef").await.unwrap();
  assert_eq!(fs.rename("memory:///big.bin", "capped:///absent.bin").await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert!(!fs.exists("capped:///absent.bin").await.unwrap());
  assert_eq!(fs.read_text("memory:///big.bin").await.unwrap(), "0123456789abcdef");

  fs.write_file("capped:///existing.bin", "keep").await.unwrap();
  assert_eq!(fs.rename("memory:///big.bin", "capped:///existing.bin").await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(fs.read_text("capped:///existing.bin").await.unwrap(), "keep");
  assert_eq!(fs.read_text("memory:///big.bin").await.unwrap(), "0123456789abcdef");

  // 2. Cross-mount directory rename onto an existing empty directory succeeds.
  fs.mkdir_all("memory:///src_dir/sub").await.unwrap();
  fs.write_file("memory:///src_dir/a.txt", "alpha").await.unwrap();
  fs.write_file("memory:///src_dir/sub/b.txt", "beta").await.unwrap();
  fs.mkdir("other:///empty_dst").await.unwrap();

  fs.rename("memory:///src_dir", "other:///empty_dst").await.unwrap();
  assert!(!fs.exists("memory:///src_dir").await.unwrap());
  assert_eq!(fs.read_text("other:///empty_dst/a.txt").await.unwrap(), "alpha");
  assert_eq!(fs.read_text("other:///empty_dst/sub/b.txt").await.unwrap(), "beta");

  // 3. Cross-mount directory rename onto a non-empty directory fails with DirectoryNotEmpty.
  fs.mkdir_all("memory:///src2").await.unwrap();
  fs.write_file("memory:///src2/x.txt", "x").await.unwrap();
  fs.mkdir_all("other:///non_empty").await.unwrap();
  fs.write_file("other:///non_empty/keep.txt", "stay").await.unwrap();
  assert_eq!(fs.rename("memory:///src2", "other:///non_empty").await.unwrap_err().code, FsErrorCode::DirectoryNotEmpty);
  assert_eq!(fs.read_text("memory:///src2/x.txt").await.unwrap(), "x");
  assert_eq!(fs.read_text("other:///non_empty/keep.txt").await.unwrap(), "stay");

  // 4. Cross-mount directory rename onto a regular file fails with NotADirectory.
  fs.write_file("other:///plain_file", "not-a-dir").await.unwrap();
  assert_eq!(fs.rename("memory:///src2", "other:///plain_file").await.unwrap_err().code, FsErrorCode::NotADirectory);
  assert_eq!(fs.read_text("memory:///src2/x.txt").await.unwrap(), "x");
  assert_eq!(fs.read_text("other:///plain_file").await.unwrap(), "not-a-dir");

  // 5. Cross-mount directory rename rollback onto a pre-existing empty directory removes copied
  //    children without deleting the pre-existing empty directory itself.
  fs.mkdir_all("memory:///rb_src").await.unwrap();
  fs.write_file("memory:///rb_src/a_ok.txt", "ok").await.unwrap();
  fs.write_file("memory:///rb_src/z_too_big.txt", "0123456789").await.unwrap();
  fs.mkdir("capped:///empty_keep").await.unwrap();

  assert_eq!(fs.rename("memory:///rb_src", "capped:///empty_keep").await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(fs.stat("capped:///empty_keep").await.unwrap().entry_type, EntryType::Directory);
  assert!(fs.readdir("capped:///empty_keep/").await.unwrap().is_empty(), "rollback must remove copied children while preserving pre-existing empty dir");
  assert_eq!(fs.read_text("memory:///rb_src/a_ok.txt").await.unwrap(), "ok");
  assert_eq!(fs.read_text("memory:///rb_src/z_too_big.txt").await.unwrap(), "0123456789");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_cow_isolation_after_copy_with_append_and_truncate() {
  let fs = mounted_mem();
  let payload = vec![b'A'; 256 * 1024];
  fs.write_file("memory:///src.bin", payload.clone()).await.unwrap();

  assert_eq!(fs.copy("memory:///src.bin", "memory:///dst_append.bin").await.unwrap(), payload.len() as u64);
  assert_eq!(fs.copy("memory:///src.bin", "memory:///dst_trunc.bin").await.unwrap(), payload.len() as u64);
  assert_eq!(fs.copy("memory:///src.bin", "memory:///dst_keep.bin").await.unwrap(), payload.len() as u64);

  // Appending to a CoW copy must not mutate the source or sibling copies.
  fs.write_file_with("memory:///dst_append.bin", b"-tail".to_vec(), WriteOptions { append: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_bytes("memory:///src.bin").await.unwrap(), payload);
  assert_eq!(fs.read_bytes("memory:///dst_keep.bin").await.unwrap(), payload);
  let appended = fs.read_bytes("memory:///dst_append.bin").await.unwrap();
  assert_eq!(appended.len(), payload.len() + 5);
  assert_eq!(&appended[payload.len()..], b"-tail");

  // Truncating a CoW copy (shrink and grow) must not mutate the source.
  fs.truncate("memory:///dst_trunc.bin", 16).await.unwrap();
  assert_eq!(fs.read_bytes("memory:///dst_trunc.bin").await.unwrap(), vec![b'A'; 16]);
  fs.truncate("memory:///dst_trunc.bin", 32).await.unwrap();
  let grown = fs.read_bytes("memory:///dst_trunc.bin").await.unwrap();
  assert_eq!(&grown[..16], &[b'A'; 16]);
  assert_eq!(&grown[16..], &[0u8; 16]);
  assert_eq!(fs.read_bytes("memory:///src.bin").await.unwrap(), payload);

  // Appending to the original source must not mutate remaining copies.
  fs.write_file_with("memory:///src.bin", b"-src".to_vec(), WriteOptions { append: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_bytes("memory:///dst_keep.bin").await.unwrap(), payload);
  assert_eq!(fs.read_bytes("memory:///src.bin").await.unwrap().len(), payload.len() + 4);

  // Concurrent reads and metadata queries on a large file must all succeed cleanly.
  let mut tasks = Vec::new();
  for i in 0..8 {
    let fs_c = fs.clone();
    let expected_len = payload.len();
    tasks.push(tokio::spawn(async move {
      if i % 2 == 0 {
        let got = fs_c.read_bytes("memory:///dst_keep.bin").await.unwrap();
        assert_eq!(got.len(), expected_len);
      } else {
        let st = fs_c.stat("memory:///dst_keep.bin").await.unwrap();
        assert_eq!(st.size, expected_len as u64);
      }
    }));
  }
  for t in tasks {
    t.await.unwrap();
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_deep_path_64_scaling_populate_and_symlinks() {
  let mem = Arc::new(MemoryFs::new());
  let depth = 64usize;

  // Build a 64-level nested MemoryTree and populate it in one pass.
  let mut tree = MemoryTree::text("populated-leaf");
  for i in (0..depth).rev() {
    tree = MemoryTree::Dir(BTreeMap::from([(format!("p{i}"), tree)]));
  }
  let root_tree = BTreeMap::from([("pop".to_string(), tree)]);
  mem.populate("memory:///", &root_tree).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("memory:", mem).unwrap();

  let pop_path: String = (0..depth).map(|i| format!("p{i}")).collect::<Vec<_>>().join("/");
  let pop_url = format!("memory:///pop/{pop_path}");
  assert_eq!(fs.read_text(pop_url.as_str()).await.unwrap(), "populated-leaf");
  assert_eq!(fs.stat(pop_url.as_str()).await.unwrap().size, 14);

  // Recursive mkdir, write, stat, and relative `..` symlink traversal at depth 64.
  let deep_dir: String = (0..depth).map(|i| format!("d{i}")).collect::<Vec<_>>().join("/");
  let deep_dir_url = format!("memory:///{deep_dir}");
  let deep_file_url = format!("{deep_dir_url}/leaf.txt");
  fs.mkdir_all(deep_dir_url.as_str()).await.unwrap();
  fs.write_file(deep_file_url.as_str(), "depth-64-ok").await.unwrap();
  assert_eq!(fs.stat(deep_file_url.as_str()).await.unwrap().size, 11);
  assert_eq!(fs.read_text(deep_file_url.as_str()).await.unwrap(), "depth-64-ok");

  fs.mkdir_all("memory:///sibling").await.unwrap();
  fs.write_file("memory:///sibling/target.txt", "across-64").await.unwrap();
  let up_64 = vec![".."; depth].join("/");
  let rel_link = format!("{deep_dir_url}/to_sibling");
  fs.symlink(format!("{up_64}/sibling/target.txt"), rel_link.as_str()).await.unwrap();
  assert_eq!(fs.read_text(rel_link.as_str()).await.unwrap(), "across-64");
  assert_eq!(fs.realpath(rel_link.as_str()).await.unwrap().as_str(), "memory:///sibling/target.txt");

  // Symlink loop at depth 64 fails cleanly with InvalidPath.
  let loop_link = format!("{deep_dir_url}/loop");
  fs.symlink("loop", loop_link.as_str()).await.unwrap();
  assert_eq!(fs.stat(loop_link.as_str()).await.unwrap_err().code, FsErrorCode::InvalidPath);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_prefix_scoped_watcher_fanout_and_dead_pruning() {
  let fs = mounted_mem();
  fs.mkdir_all("memory:///alpha/sub").await.unwrap();
  fs.mkdir_all("memory:///beta").await.unwrap();

  let w_root = fs.watch("memory:///").unwrap();
  let w_alpha = fs.watch("memory:///alpha/").unwrap();
  let w_beta = fs.watch("memory:///beta/").unwrap();
  let (mut rx_root, _u_root) = watch_rx(&w_root);
  let (mut rx_alpha, _u_alpha) = watch_rx(&w_alpha);
  let (mut rx_beta, _u_beta) = watch_rx(&w_beta);

  // Register 32 unrelated sibling watchers and dispose half to exercise lazy pruning.
  let mut unrelated = Vec::new();
  for i in 0..32 {
    let w = fs.watch(format!("memory:///sib_{i}/")).unwrap();
    if i % 2 == 0 {
      w.dispose();
    } else {
      unrelated.push((w, std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0))));
    }
  }
  let mut _unsubs = Vec::new();
  for (w, cnt) in &unrelated {
    let c = Arc::clone(cnt);
    _unsubs.push(w.on_event(move |_| {
      c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }));
  }

  // Register a dead watcher on alpha/ and dispose it before mutating.
  let w_dead = fs.watch("memory:///alpha/").unwrap();
  w_dead.dispose();

  fs.write_file("memory:///alpha/sub/a.txt", "hello").await.unwrap();
  let ev_r = recv_timeout(&mut rx_root).await;
  let ev_a = recv_timeout(&mut rx_alpha).await;
  assert_eq!(ev_r.kind, WatchEventKind::Create);
  assert_eq!(ev_r.url.as_str(), "memory:///alpha/sub/a.txt");
  assert_eq!(ev_a, ev_r);

  // Subtree remove delivers bottom-up events to matching prefix watchers only.
  fs.remove_all("memory:///alpha/sub").await.unwrap();
  let mut alpha_evs = Vec::new();
  for _ in 0..2 {
    alpha_evs.push(recv_timeout(&mut rx_alpha).await);
    let _ = recv_timeout(&mut rx_root).await;
  }
  assert!(alpha_evs.iter().any(|e| e.kind == WatchEventKind::Remove && e.url.as_str() == "memory:///alpha/sub/a.txt"));
  assert!(alpha_evs.iter().any(|e| e.kind == WatchEventKind::RemoveDir && e.url.as_str() == "memory:///alpha/sub/"));

  // Unrelated beta and sibling watchers must receive zero events.
  assert_eq!(rx_beta.try_recv().unwrap_err(), tokio::sync::mpsc::error::TryRecvError::Empty, "unrelated beta watcher must not receive alpha events");
  for (_, cnt) in &unrelated {
    assert_eq!(cnt.load(std::sync::atomic::Ordering::Relaxed), 0);
  }

  w_root.dispose();
  w_alpha.dispose();
  w_beta.dispose();
  for (w, _) in unrelated {
    w.dispose();
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_and_cross_mount_copy_preserve_timestamps_and_dereference() {
  let fs = mounted_mem();
  let _m2 = fs.mount("mem2:", Arc::new(MemoryFs::new())).unwrap();

  let t_root = 1_650_000_000_000i64;
  let t_sub = 1_660_000_000_000i64;
  let t_file_a = 1_670_000_000_000i64;
  let t_file_b = 1_680_000_000_000i64;

  // Build source tree with distinct historical timestamps.
  fs.mkdir_all("memory:///src/sub").await.unwrap();
  fs.write_file("memory:///src/a.txt", "alpha").await.unwrap();
  fs.write_file("memory:///src/sub/b.txt", "bravo").await.unwrap();
  fs.set_times("memory:///src/a.txt", FileTimes { accessed_ms: None, modified_ms: Some(t_file_a) }).await.unwrap();
  fs.set_times("memory:///src/sub/b.txt", FileTimes { accessed_ms: None, modified_ms: Some(t_file_b) }).await.unwrap();
  fs.set_times("memory:///src/sub", FileTimes { accessed_ms: None, modified_ms: Some(t_sub) }).await.unwrap();
  fs.set_times("memory:///src", FileTimes { accessed_ms: None, modified_ms: Some(t_root) }).await.unwrap();

  // Single-file MemoryFs copy: preserve_timestamps=false uses current time; true preserves source mtime.
  fs.copy_with("memory:///src/a.txt", "memory:///no_ts.txt", CopyOptions::default()).await.unwrap();
  assert!(fs.stat("memory:///no_ts.txt").await.unwrap().mtime_ms > t_file_a);
  fs.copy_with("memory:///src/a.txt", "memory:///with_ts.txt", CopyOptions { preserve_timestamps: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.stat("memory:///with_ts.txt").await.unwrap().mtime_ms, t_file_a);

  // Cross-mount single-file copy preserves timestamps when requested and does not touch skipped files.
  fs.copy_with("memory:///src/a.txt", "mem2:///with_ts.txt", CopyOptions { preserve_timestamps: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.stat("mem2:///with_ts.txt").await.unwrap().mtime_ms, t_file_a);
  let t_keep = 1_690_000_000_000i64;
  fs.write_file("mem2:///keep.txt", "keep").await.unwrap();
  fs.set_times("mem2:///keep.txt", FileTimes { accessed_ms: None, modified_ms: Some(t_keep) }).await.unwrap();
  assert_eq!(fs.copy_with("memory:///src/a.txt", "mem2:///keep.txt", CopyOptions { force: false, preserve_timestamps: true, ..Default::default() }).await.unwrap(), 0);
  assert_eq!(fs.stat("mem2:///keep.txt").await.unwrap().mtime_ms, t_keep);

  // Recursive same-mount and cross-mount copies preserve both file and directory timestamps (post-order).
  for dst_root in ["memory:///dst_tree", "mem2:///dst_tree"] {
    fs.copy_with("memory:///src", dst_root, CopyOptions { recursive: true, preserve_timestamps: true, ..Default::default() }).await.unwrap();
    assert_eq!(fs.stat(format!("{dst_root}/a.txt")).await.unwrap().mtime_ms, t_file_a);
    assert_eq!(fs.stat(format!("{dst_root}/sub/b.txt")).await.unwrap().mtime_ms, t_file_b);
    assert_eq!(fs.stat(format!("{dst_root}/sub")).await.unwrap().mtime_ms, t_sub);
    assert_eq!(fs.stat(dst_root).await.unwrap().mtime_ms, t_root);
  }

  // Symlink dereferencing (file symlink, directory symlink, and non-cyclic sibling symlinks).
  fs.mkdir_all("memory:///shared_dir").await.unwrap();
  fs.write_file("memory:///shared_dir/item.txt", "shared").await.unwrap();
  fs.set_times("memory:///shared_dir/item.txt", FileTimes { accessed_ms: None, modified_ms: Some(t_file_b) }).await.unwrap();
  fs.set_times("memory:///shared_dir", FileTimes { accessed_ms: None, modified_ms: Some(t_sub) }).await.unwrap();

  fs.mkdir_all("memory:///sym_tree").await.unwrap();
  fs.symlink("../src/a.txt", "memory:///sym_tree/file_link").await.unwrap();
  fs.symlink("../shared_dir", "memory:///sym_tree/dir_link_1").await.unwrap();
  fs.symlink("../shared_dir", "memory:///sym_tree/dir_link_2").await.unwrap();

  // Default (dereference: false) preserves symlinks.
  fs.copy_with("memory:///sym_tree", "memory:///copied_links", CopyOptions { recursive: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.lstat("memory:///copied_links/file_link").await.unwrap().entry_type, EntryType::Symlink);
  assert_eq!(fs.lstat("memory:///copied_links/dir_link_1").await.unwrap().entry_type, EntryType::Symlink);

  // dereference: true materializes symlink targets as real files/dirs and preserves target timestamps.
  fs.copy_with("memory:///sym_tree", "memory:///copied_deref", CopyOptions { recursive: true, dereference: true, preserve_timestamps: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.lstat("memory:///copied_deref/file_link").await.unwrap().entry_type, EntryType::File);
  assert_eq!(fs.read_text("memory:///copied_deref/file_link").await.unwrap(), "alpha");
  assert_eq!(fs.stat("memory:///copied_deref/file_link").await.unwrap().mtime_ms, t_file_a);
  for d in ["dir_link_1", "dir_link_2"] {
    assert_eq!(fs.lstat(format!("memory:///copied_deref/{d}")).await.unwrap().entry_type, EntryType::Directory);
    assert_eq!(fs.read_text(format!("memory:///copied_deref/{d}/item.txt")).await.unwrap(), "shared");
    assert_eq!(fs.stat(format!("memory:///copied_deref/{d}/item.txt")).await.unwrap().mtime_ms, t_file_b);
    assert_eq!(fs.stat(format!("memory:///copied_deref/{d}")).await.unwrap().mtime_ms, t_sub);
  }

  // Broken symlink fails with NotFound under dereference: true.
  fs.mkdir_all("memory:///broken_tree").await.unwrap();
  fs.symlink("missing_target.txt", "memory:///broken_tree/dangling").await.unwrap();
  assert_eq!(fs.copy_with("memory:///broken_tree", "memory:///broken_dst", CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::NotFound);

  // Symlink cycle (ancestor back-link) fails with InvalidPath under dereference: true.
  fs.mkdir_all("memory:///cycle_tree/sub").await.unwrap();
  fs.symlink("..", "memory:///cycle_tree/sub/back").await.unwrap();
  assert_eq!(fs.copy_with("memory:///cycle_tree", "memory:///cycle_dst", CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::InvalidPath);

  // Mutual directory symlink 2-cycle fails with InvalidPath under dereference: true.
  fs.mkdir_all("memory:///mutual/a").await.unwrap();
  fs.mkdir_all("memory:///mutual/b").await.unwrap();
  fs.symlink("../b", "memory:///mutual/a/to_b").await.unwrap();
  fs.symlink("../a", "memory:///mutual/b/to_a").await.unwrap();
  assert_eq!(fs.copy_with("memory:///mutual", "memory:///mutual_dst", CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code, FsErrorCode::InvalidPath);

  // Symlink targeting destination, destination's parent, or a destination subdirectory fails with InvalidPath and creates zero nested dirs.
  fs.mkdir_all("memory:///dst_contain/to_dst_src").await.unwrap();
  fs.symlink("../to_dst_out", "memory:///dst_contain/to_dst_src/out").await.unwrap();
  assert_eq!(
    fs.copy_with("memory:///dst_contain/to_dst_src", "memory:///dst_contain/to_dst_out", CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code,
    FsErrorCode::InvalidPath
  );
  assert!(!fs.exists("memory:///dst_contain/to_dst_out/out").await.unwrap());

  fs.mkdir_all("memory:///dst_contain/to_parent_src").await.unwrap();
  fs.symlink("..", "memory:///dst_contain/to_parent_src/parent").await.unwrap();
  assert_eq!(
    fs.copy_with("memory:///dst_contain/to_parent_src", "memory:///dst_contain/to_parent_out", CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code,
    FsErrorCode::InvalidPath
  );
  assert!(!fs.exists("memory:///dst_contain/to_parent_out/parent").await.unwrap());

  fs.mkdir_all("memory:///dst_contain/to_sub_src/sub").await.unwrap();
  fs.symlink("../../to_sub_out/sub", "memory:///dst_contain/to_sub_src/sub/loop").await.unwrap();
  assert_eq!(
    fs.copy_with("memory:///dst_contain/to_sub_src", "memory:///dst_contain/to_sub_out", CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code,
    FsErrorCode::InvalidPath
  );
  assert!(!fs.exists("memory:///dst_contain/to_sub_out/sub/loop").await.unwrap());

  // Valid copy of a subdirectory into its parent directory still succeeds under dereference: true.
  fs.mkdir_all("memory:///sub_to_parent/sub").await.unwrap();
  fs.write_file("memory:///sub_to_parent/sub/ok.txt", "ok").await.unwrap();
  fs.copy_with("memory:///sub_to_parent/sub", "memory:///sub_to_parent", CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text("memory:///sub_to_parent/ok.txt").await.unwrap(), "ok");

  // Policy escape rejection under dereference: true fails with InterceptDenied.
  fs.mkdir_all("memory:///secret").await.unwrap();
  fs.write_file("memory:///secret/token.txt", "top-secret").await.unwrap();
  fs.mkdir_all("memory:///allowed/in").await.unwrap();
  fs.symlink("../../secret/token.txt", "memory:///allowed/in/escape").await.unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::ALL)).unwrap();
  assert_eq!(
    scoped.copy_with("memory:///allowed/in", "memory:///allowed/out", CopyOptions { recursive: true, dereference: true, ..Default::default() }).await.unwrap_err().code,
    FsErrorCode::InterceptDenied
  );
  assert!(!fs.exists("memory:///allowed/out/escape").await.unwrap());
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_randomized_hasher_and_untrusted_path_collision_resistance() {
  use cordis_fs::FastBuildHasher;
  use std::hash::BuildHasher;

  let h1 = FastBuildHasher::new();
  let h2 = FastBuildHasher::new();
  let sample_keys = ["memory:///untrusted/alpha", "memory:///untrusted/beta", "a/b/c/d/e/f", "collision-probe-0"];
  let distinct = sample_keys.iter().filter(|k| h1.hash_one(*k) != h2.hash_one(*k)).count();
  assert!(distinct >= sample_keys.len() - 1, "distinct FastBuildHasher instances must use randomized seeds (only {distinct}/{} differed)", sample_keys.len());

  let fs = Fs::new();
  let _g = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///untrusted/").await.unwrap();
  for i in 0..2_000usize {
    let url = format!("memory:///untrusted/key_{i:04}.txt");
    let body = format!("val-{i}");
    fs.write_file(url.as_str(), body.as_str()).await.unwrap();
  }
  for i in (0..2_000usize).step_by(7) {
    let url = format!("memory:///untrusted/key_{i:04}.txt");
    assert_eq!(fs.read_text(url.as_str()).await.unwrap(), format!("val-{i}"));
    assert_eq!(fs.stat(url.as_str()).await.unwrap().entry_type, EntryType::File);
  }
}

#[test]
fn resolve_path_preserves_empty_authority_root_urls() {
  for (base, rel, expected) in [
    ("mem:///", "sub", "mem:///sub"),
    ("memory:///", "a/b/c.txt", "memory:///a/b/c.txt"),
    ("mem://", "sub", "mem:///sub"),
    ("file:///", "sub", "file:///sub"),
    ("mem:/", "sub", "mem:/sub"),
    ("mem:///a//", "sub", "mem:///a//sub"),
    ("mem://host", "sub", "mem://host/sub"),
    ("mem://host/", "sub", "mem://host/sub"),
  ] {
    let b = Url::parse(base).unwrap();
    assert_eq!(resolve_path(rel, Some(&b)).unwrap().as_str(), expected, "base={base} rel={rel}");
  }
  let long_rel = format!("{}/leaf.txt", "a".repeat(520));
  let b = Url::parse("mem:///").unwrap();
  assert_eq!(resolve_path(long_rel.as_str(), Some(&b)).unwrap().as_str(), format!("mem:///{long_rel}"));
  let fs = Fs::with_base_url("mem:///").unwrap();
  assert_eq!(fs.resolve("sub").unwrap().as_str(), "mem:///sub");
}

#[test]
fn globstar_literal_suffix_matches_root_and_nested_paths() {
  let patterns = ["**/Cargo.toml", "**/cordis.yml", "**/a/b"];
  let gm = GlobMatcher::new(patterns);
  let wf = CompiledWatchFilter::compile(&WatchFilter::Patterns(patterns.into_iter().map(str::to_owned).collect())).unwrap();
  for hit in ["Cargo.toml", "crates/foo/Cargo.toml", "cordis.yml", "x/y/cordis.yml", "a/b", "z/a/b"] {
    assert!(gm.is_match(hit), "GlobMatcher missed {hit}");
    assert!(wf.matches(hit, false), "CompiledWatchFilter missed {hit}");
  }
  for miss in ["myCargo.toml", "Cargo.toml.bak", "other.yml", "xa/b", "a/bc"] {
    assert!(!gm.is_match(miss), "GlobMatcher falsely matched {miss}");
    assert!(!wf.matches(miss, false), "CompiledWatchFilter falsely matched {miss}");
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn prep_confined_checks_policy_before_mount_lookup() {
  let fs = Fs::new();
  let _g = fs.mount("memory:///mounted/", Arc::new(MemoryFs::new())).unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow("memory:///mounted/allowed/", FsPermissionSet::ALL)).unwrap();
  for denied_url in ["memory:///mounted/secret/file.txt", "memory:///unmounted/file.txt", "other:///secret/file.txt"] {
    assert_eq!(scoped.stat(denied_url).await.unwrap_err().code, FsErrorCode::InterceptDenied, "stat {denied_url}");
    assert_eq!(scoped.read_bytes(denied_url).await.unwrap_err().code, FsErrorCode::InterceptDenied, "read_bytes {denied_url}");
    assert_eq!(scoped.mkdir(denied_url).await.unwrap_err().code, FsErrorCode::InterceptDenied, "mkdir {denied_url}");
    assert_eq!(scoped.remove(denied_url).await.unwrap_err().code, FsErrorCode::InterceptDenied, "remove {denied_url}");
    assert_eq!(scoped.readdir(denied_url).await.unwrap_err().code, FsErrorCode::InterceptDenied, "readdir {denied_url}");
    assert_eq!(scoped.resolve_and_stat(denied_url).await.unwrap_err().code, FsErrorCode::InterceptDenied, "resolve_and_stat {denied_url}");
    assert_eq!(scoped.mkdtemp(denied_url).await.unwrap_err().code, FsErrorCode::InterceptDenied, "mkdtemp {denied_url}");
  }
  let unmounted_allowed = fs.with_intercept(FsIntercept::allow("other:///allowed/", FsPermissionSet::ALL)).unwrap();
  assert_eq!(unmounted_allowed.stat("other:///allowed/file.txt").await.unwrap_err().code, FsErrorCode::NoProvider);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_percent_encodes_literal_percent_in_urls() {
  let fs = Fs::with_base_url("memory:///").unwrap();
  let _g = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
  let watcher = fs.watch("memory:///").unwrap();
  let (mut rx, _unsub) = watch_rx(&watcher);

  fs.mkdir_all(["dir%25"]).await.unwrap();
  let cases = [
    (vec!["100%done.txt"], "memory:///100%25done.txt", "p1"),
    (vec!["foo%20bar.txt"], "memory:///foo%2520bar.txt", "p2"),
    (vec!["a%2Fb.txt"], "memory:///a%252Fb.txt", "p3"),
    (vec!["q?h#s b.txt"], "memory:///q%3Fh%23s%20b.txt", "p4"),
    (vec!["dir%25", "café%20.txt"], "memory:///dir%2525/caf%C3%A9%2520.txt", "p5"),
  ];
  for (segs, expected_url, body) in &cases {
    let url = fs.resolve(segs.as_slice()).unwrap();
    assert_eq!(url.as_str(), *expected_url);
    fs.write_file(&url, *body).await.unwrap();
    let real = fs.realpath(&url).await.unwrap();
    assert_eq!(real.as_str(), *expected_url);
    assert_location(&real).unwrap();
    assert_eq!(fs.read_text(&real).await.unwrap(), *body);
  }
  let mut seen = Vec::new();
  while let Ok(ev) = rx.try_recv() {
    assert_location(&ev.url).unwrap();
    seen.push(ev.url.to_string());
  }
  for (_, expected_url, _) in &cases {
    assert!(seen.iter().any(|u| u == expected_url), "missing watch event for {expected_url}; seen={seen:?}");
  }
  let scoped = fs.with_intercept(FsIntercept::allow("memory:///dir%2525/", FsPermissionSet::ALL)).unwrap();
  let w2 = scoped.watch("memory:///dir%2525/").unwrap();
  assert_eq!(w2.url().as_str(), "memory:///dir%2525/");
  w2.dispose();
  watcher.dispose();
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_stats_timestamps_set_times_and_copy_preservation() {
  let fs = Fs::new();
  let _g1 = fs.mount("mem1:", Arc::new(MemoryFs::new())).unwrap();
  let _g2 = fs.mount("mem2:", Arc::new(MemoryFs::new())).unwrap();

  // Virtual root fallback exposes atime_ms and birthtime_ms.
  let root_st = fs.stat("mem1:///").await.unwrap();
  assert!(root_st.atime_ms.is_some());
  assert!(root_st.birthtime_ms.is_some());

  // Newly created file and directory expose atime_ms and birthtime_ms.
  fs.mkdir_all("mem1:///dir/sub").await.unwrap();
  fs.write_file("mem1:///dir/sub/f.txt", "payload").await.unwrap();
  let st0 = fs.stat("mem1:///dir/sub/f.txt").await.unwrap();
  assert_eq!(st0.atime_ms, Some(st0.mtime_ms));
  assert_eq!(st0.birthtime_ms, Some(st0.mtime_ms));
  let orig_birth = st0.birthtime_ms;

  // set_times updates accessed_ms and modified_ms without altering birthtime_ms.
  let target_atime = 1_700_000_111_000;
  let target_mtime = 1_700_000_222_000;
  fs.set_times("mem1:///dir/sub/f.txt", FileTimes { accessed_ms: Some(target_atime), modified_ms: Some(target_mtime) }).await.unwrap();
  let st1 = fs.stat("mem1:///dir/sub/f.txt").await.unwrap();
  assert_eq!(st1.atime_ms, Some(target_atime));
  assert_eq!(st1.mtime_ms, target_mtime);
  assert_eq!(st1.birthtime_ms, orig_birth);

  // Partial update (accessed_ms only, including negative pre-epoch timestamp).
  fs.set_times("mem1:///dir/sub/f.txt", FileTimes { accessed_ms: Some(-86_400_000), modified_ms: None }).await.unwrap();
  let st_neg = fs.stat("mem1:///dir/sub/f.txt").await.unwrap();
  assert_eq!(st_neg.atime_ms, Some(-86_400_000));
  assert_eq!(st_neg.mtime_ms, target_mtime);
  assert_eq!(st_neg.birthtime_ms, orig_birth);

  // Restore positive timestamps for copy tests and also set timestamps on directory.
  fs.set_times("mem1:///dir/sub/f.txt", FileTimes { accessed_ms: Some(target_atime), modified_ms: Some(target_mtime) }).await.unwrap();
  let dir_atime = 1_700_000_333_000;
  let dir_mtime = 1_700_000_444_000;
  fs.set_times("mem1:///dir/sub", FileTimes { accessed_ms: Some(dir_atime), modified_ms: Some(dir_mtime) }).await.unwrap();

  // Same-provider copy preserves both atime_ms and mtime_ms when preserve_timestamps is true.
  fs.copy_with("mem1:///dir/sub/f.txt", "mem1:///same_preserved.txt", CopyOptions { preserve_timestamps: true, ..Default::default() }).await.unwrap();
  let st_same = fs.stat("mem1:///same_preserved.txt").await.unwrap();
  assert_eq!(st_same.atime_ms, Some(target_atime));
  assert_eq!(st_same.mtime_ms, target_mtime);
  assert!(st_same.birthtime_ms.is_some());

  fs.copy_with("mem1:///dir/sub/f.txt", "mem1:///same_fresh.txt", CopyOptions { preserve_timestamps: false, ..Default::default() }).await.unwrap();
  let st_fresh = fs.stat("mem1:///same_fresh.txt").await.unwrap();
  assert_ne!(st_fresh.atime_ms, Some(target_atime));
  assert_ne!(st_fresh.mtime_ms, target_mtime);

  // Cross-provider single-file copy preserves both atime_ms and mtime_ms.
  fs.copy_with("mem1:///dir/sub/f.txt", "mem2:///single.txt", CopyOptions { preserve_timestamps: true, ..Default::default() }).await.unwrap();
  let st_xsingle = fs.stat("mem2:///single.txt").await.unwrap();
  assert_eq!(st_xsingle.atime_ms, Some(target_atime));
  assert_eq!(st_xsingle.mtime_ms, target_mtime);

  // Cross-provider recursive directory copy preserves atime_ms and mtime_ms on both dir and file.
  fs.copy_with("mem1:///dir", "mem2:///dir_copy", CopyOptions { recursive: true, preserve_timestamps: true, ..Default::default() }).await.unwrap();
  let st_xdir = fs.stat("mem2:///dir_copy/sub").await.unwrap();
  assert_eq!(st_xdir.atime_ms, Some(dir_atime));
  assert_eq!(st_xdir.mtime_ms, dir_mtime);
  let st_xfile = fs.stat("mem2:///dir_copy/sub/f.txt").await.unwrap();
  assert_eq!(st_xfile.atime_ms, Some(target_atime));
  assert_eq!(st_xfile.mtime_ms, target_mtime);
}

#[test]
fn walk_options_serde_defaults_contents_first_false() {
  let defaults = WalkOptions::default();
  assert!(!defaults.contents_first);

  let from_empty: WalkOptions = serde_json::from_str("{}").unwrap();
  assert_eq!(from_empty, defaults);

  // Legacy serialized payload without `contents_first` deserializes cleanly.
  let legacy = r#"{"min_depth":1,"max_depth":3,"follow_symlinks":true,"include_dirs":false,"max_entries":10,"exclude":["*.tmp"]}"#;
  let parsed: WalkOptions = serde_json::from_str(legacy).unwrap();
  assert_eq!(parsed.min_depth, 1);
  assert_eq!(parsed.max_depth, Some(3));
  assert!(parsed.follow_symlinks);
  assert!(!parsed.include_dirs);
  assert!(!parsed.contents_first);
  assert_eq!(parsed.max_entries, Some(10));
  assert_eq!(parsed.exclude, vec!["*.tmp".to_owned()]);

  let enabled = WalkOptions { contents_first: true, ..Default::default() };
  let json = serde_json::to_string(&enabled).unwrap();
  let roundtrip: WalkOptions = serde_json::from_str(&json).unwrap();
  assert!(roundtrip.contents_first);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn walk_contents_first_ordering_filters_limits_glob_and_symlinks() {
  let mem = Arc::new(MemoryFs::new());
  let fs = Fs::new();
  let _guard = fs.mount("mem:", mem).unwrap();

  fs.mkdir_all("mem:///root/a/sub").await.unwrap();
  fs.mkdir_all("mem:///root/c").await.unwrap();
  fs.mkdir_all("mem:///root/empty").await.unwrap();
  fs.mkdir_all("mem:///root/ignored").await.unwrap();
  fs.write_file("mem:///root/a/sub/deep.txt", "d").await.unwrap();
  fs.write_file("mem:///root/a/1.txt", "1").await.unwrap();
  fs.write_file("mem:///root/b.txt", "b").await.unwrap();
  fs.write_file("mem:///root/c/2.txt", "2").await.unwrap();
  fs.write_file("mem:///root/ignored/secret.txt", "s").await.unwrap();

  let collect = |opts: WalkOptions| {
    let fs = fs.clone();
    async move { fs.walk_with("mem:///root/", opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| (e.relative_path, e.entry_type, e.depth)).collect::<Vec<_>>() }
  };

  // Post-order: every nested entry is emitted before its parent directory, and empty dirs are emitted.
  let cf = collect(WalkOptions { contents_first: true, exclude: vec!["ignored/**".into()], ..Default::default() }).await;
  let rels: Vec<&str> = cf.iter().map(|(p, _, _)| p.as_str()).collect();
  let pos = |name: &str| rels.iter().position(|&p| p == name).unwrap_or_else(|| panic!("missing {name} in {rels:?}"));
  assert!(pos("a/sub/deep.txt") < pos("a/sub"), "child must precede parent: {rels:?}");
  assert!(pos("a/sub") < pos("a"), "subdir must precede parent: {rels:?}");
  assert!(pos("a/1.txt") < pos("a"), "file must precede parent: {rels:?}");
  assert!(pos("c/2.txt") < pos("c"), "c child must precede c: {rels:?}");
  assert!(rels.contains(&"empty"), "empty dir must be emitted: {rels:?}");
  assert!(rels.contains(&"b.txt"), "root file must be emitted: {rels:?}");
  assert!(!rels.iter().any(|p| p.starts_with("ignored")), "excluded subtree must be omitted: {rels:?}");

  // Same entry set as pre-order walk.
  let pre = collect(WalkOptions { contents_first: false, exclude: vec!["ignored/**".into()], ..Default::default() }).await;
  let mut cf_sorted = cf.clone();
  let mut pre_sorted = pre.clone();
  cf_sorted.sort_by(|a, b| a.0.cmp(&b.0));
  pre_sorted.sort_by(|a, b| a.0.cmp(&b.0));
  assert_eq!(cf_sorted, pre_sorted);

  // min_depth: depth-1 dirs omitted, depth-2 subdir emitted after its depth-3 child.
  let min2 = collect(WalkOptions { contents_first: true, min_depth: 2, exclude: vec!["ignored/**".into()], ..Default::default() }).await;
  let min2_rels: Vec<&str> = min2.iter().map(|(p, _, _)| p.as_str()).collect();
  assert!(!min2_rels.contains(&"a") && !min2_rels.contains(&"c") && !min2_rels.contains(&"empty") && !min2_rels.contains(&"b.txt"));
  let p_deep = min2_rels.iter().position(|&p| p == "a/sub/deep.txt").unwrap();
  let p_sub = min2_rels.iter().position(|&p| p == "a/sub").unwrap();
  assert!(p_deep < p_sub, "a/sub/deep.txt must precede a/sub: {min2_rels:?}");

  // max_depth = 1: descend is false, so depth-1 dirs are yielded immediately without children.
  let max1 = collect(WalkOptions { contents_first: true, max_depth: Some(1), exclude: vec!["ignored/**".into()], ..Default::default() }).await;
  let max1_rels: Vec<&str> = max1.iter().map(|(p, _, _)| p.as_str()).collect();
  assert_eq!(max1_rels, vec!["a", "b.txt", "c", "empty"]);

  // max_depth = 2: a/sub is at max_depth (descend == false), yielded before parent `a` without descending into `a/sub/deep.txt`.
  let max2 = collect(WalkOptions { contents_first: true, max_depth: Some(2), exclude: vec!["ignored/**".into()], ..Default::default() }).await;
  let max2_rels: Vec<&str> = max2.iter().map(|(p, _, _)| p.as_str()).collect();
  assert!(!max2_rels.contains(&"a/sub/deep.txt"));
  assert!(max2_rels.iter().position(|&p| p == "a/sub").unwrap() < max2_rels.iter().position(|&p| p == "a").unwrap());
  assert!(max2_rels.iter().position(|&p| p == "a/1.txt").unwrap() < max2_rels.iter().position(|&p| p == "a").unwrap());

  // include_dirs: false omits all directories.
  let files_only = collect(WalkOptions { contents_first: true, include_dirs: false, exclude: vec!["ignored/**".into()], ..Default::default() }).await;
  assert!(files_only.iter().all(|(_, et, _)| *et == EntryType::File));
  assert_eq!(files_only.len(), 4);

  // max_entries strictly caps output without emitting extra pending Leave entries.
  for cap in [0usize, 1, 2, 3, 5] {
    let capped = collect(WalkOptions { contents_first: true, max_entries: Some(cap), exclude: vec!["ignored/**".into()], ..Default::default() }).await;
    assert_eq!(capped.len(), cap, "max_entries={cap} produced {:?}", capped);
  }

  // glob_with + contents_first emits matching children before matching parent dirs.
  let globbed =
    fs.glob_with("mem:///root/", ["a/**"], WalkOptions { contents_first: true, ..Default::default() }).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect::<Vec<_>>();
  let gpos = |name: &str| globbed.iter().position(|p| p == name).unwrap_or_else(|| panic!("missing {name} in {globbed:?}"));
  assert!(gpos("a/sub/deep.txt") < gpos("a/sub"));
  assert!(gpos("a/sub") < gpos("a"));
  assert!(gpos("a/1.txt") < gpos("a"));

  // follow_symlinks + contents_first: symlinked dir emits children before itself, cycles do not loop.
  fs.mkdir_all("mem:///ext/nested").await.unwrap();
  fs.write_file("mem:///ext/nested/leaf.txt", "leaf").await.unwrap();
  fs.symlink("/ext", "mem:///root/ext_link").await.unwrap();
  fs.symlink("/root", "mem:///ext/nested/loop_back").await.unwrap();
  let followed = collect(WalkOptions { contents_first: true, follow_symlinks: true, exclude: vec!["ignored/**".into()], ..Default::default() }).await;
  let frels: Vec<&str> = followed.iter().map(|(p, _, _)| p.as_str()).collect();
  let fpos = |name: &str| frels.iter().position(|&p| p == name).unwrap_or_else(|| panic!("missing {name} in {frels:?}"));
  assert!(fpos("ext_link/nested/leaf.txt") < fpos("ext_link/nested"));
  assert!(fpos("ext_link/nested") < fpos("ext_link"));
}

#[test]
fn glob_matcher_multibyte_utf8_any_depth_dir_no_panic() {
  for (pattern, seg) in [("**/é/**", "é"), ("**/日本語/**", "日本語"), ("**/🚀/**", "🚀")] {
    let m = GlobMatcher::try_new([pattern]).unwrap();
    for matching in [seg.to_string(), format!("{seg}/file.txt"), format!("a/{seg}/b.txt"), format!("a/b/{seg}"), format!("pre{seg}/{seg}/x"), format!("{seg}suf/{seg}")] {
      assert!(m.is_match(&matching), "expected {pattern} to match {matching:?}");
    }
    for non_matching in [format!("pre{seg}/x"), format!("{seg}suf/x"), format!("pre{seg}suf/x"), format!("{seg}{seg}"), format!("a/pre{seg}/b/{seg}suf/c"), "a/b/c".to_string()] {
      assert!(!m.is_match(&non_matching), "expected {pattern} not to match {non_matching:?}");
    }
  }
}

#[test]
fn policy_fast_path_disjoint_sorted_and_trie_fallback_beyond_eight_rules() {
  // 1. >8 disjoint trailing-slash rules -> PolicyFastPath::DisjointSorted (binary search).
  let mut disjoint_intercept = FsIntercept::allow("file:///r00/", FsPermissionSet::READ);
  for i in 1..12usize {
    let perms = if i % 2 == 0 { FsPermissionSet::READ } else { FsPermissionSet::READ | FsPermissionSet::WRITE };
    disjoint_intercept = disjoint_intercept.with_rule(format!("file:///r{i:02}/"), perms);
  }
  let disjoint_policy = FsPolicy::compile(disjoint_intercept).unwrap();
  for i in 0..12usize {
    let exact_dir = Url::parse(&format!("file:///r{i:02}")).unwrap();
    let child = Url::parse(&format!("file:///r{i:02}/sub/file.txt")).unwrap();
    let sibling = Url::parse(&format!("file:///r{i:02}_extra/file.txt")).unwrap();
    assert!(disjoint_policy.permits(&exact_dir, FsPermissionSet::READ), "exact dir r{i:02} should be permitted");
    assert!(disjoint_policy.permits(&child, FsPermissionSet::READ), "child under r{i:02} should be permitted");
    assert_eq!(disjoint_policy.permits(&child, FsPermissionSet::WRITE), i % 2 == 1, "write perm mismatch for r{i:02}");
    assert!(!disjoint_policy.permits(&sibling, FsPermissionSet::READ), "sibling prefix r{i:02}_extra must be denied");
    assert_eq!(disjoint_policy.confinement_root(&child, FsPermissionSet::READ).unwrap().as_str(), format!("file:///r{i:02}"));
  }
  assert!(!disjoint_policy.permits(&Url::parse("file:///r99/x").unwrap(), FsPermissionSet::READ));
  assert!(!disjoint_policy.permits(&Url::parse("file:///a00/x").unwrap(), FsPermissionSet::READ));

  // 2. >8 overlapping/nested trailing-slash rules -> PolicyFastPath::None (trie walk accumulates ancestor + child perms).
  let mut nested_intercept = FsIntercept::allow("file:///nest/", FsPermissionSet::READ).with_rule("file:///nest/sub/", FsPermissionSet::WRITE);
  for i in 0..9usize {
    nested_intercept = nested_intercept.with_rule(format!("file:///other{i:02}/"), FsPermissionSet::READ);
  }
  let nested_policy = FsPolicy::compile(nested_intercept).unwrap();
  let top_file = Url::parse("file:///nest/top.txt").unwrap();
  let sub_file = Url::parse("file:///nest/sub/inner.txt").unwrap();
  assert!(nested_policy.permits(&top_file, FsPermissionSet::READ));
  assert!(!nested_policy.permits(&top_file, FsPermissionSet::WRITE));
  assert!(nested_policy.permits(&sub_file, FsPermissionSet::READ | FsPermissionSet::WRITE), "nested child must inherit parent READ and own WRITE");
  assert_eq!(nested_policy.confinement_root(&sub_file, FsPermissionSet::READ).unwrap().as_str(), "file:///nest");
  assert_eq!(nested_policy.confinement_root(&sub_file, FsPermissionSet::READ | FsPermissionSet::WRITE).unwrap().as_str(), "file:///nest/sub");
  assert!(nested_policy.permits(&Url::parse("file:///other08/ok.txt").unwrap(), FsPermissionSet::READ));
  assert!(!nested_policy.permits(&Url::parse("file:///other99/no.txt").unwrap(), FsPermissionSet::READ));

  // 3. >8 rules where a rule lacks a trailing slash -> PolicyFastPath::None (trie walk).
  let mut no_slash_intercept = FsIntercept::allow("file:///exact/file.txt", FsPermissionSet::READ);
  for i in 0..9usize {
    no_slash_intercept = no_slash_intercept.with_rule(format!("file:///dir{i:02}/"), FsPermissionSet::READ);
  }
  let no_slash_policy = FsPolicy::compile(no_slash_intercept).unwrap();
  assert!(no_slash_policy.permits(&Url::parse("file:///exact/file.txt").unwrap(), FsPermissionSet::READ));
  assert!(!no_slash_policy.permits(&Url::parse("file:///exact/file.txt.bak").unwrap(), FsPermissionSet::READ));
  assert!(no_slash_policy.permits(&Url::parse("file:///dir05/a.txt").unwrap(), FsPermissionSet::READ));
  assert!(!no_slash_policy.permits(&Url::parse("file:///dir05_x/a.txt").unwrap(), FsPermissionSet::READ));
}

#[test]
fn policy_fast_path_disjoint_fixed_depth_root_urls() {
  // 1. >8 disjoint mem:// root URLs (mem://b0/..mem://b9/)
  let mut mem_ic = FsIntercept::deny_all();
  for i in 0..10usize {
    let perms = if i % 2 == 0 { FsPermissionSet::READ } else { FsPermissionSet::READ | FsPermissionSet::WRITE };
    mem_ic = mem_ic.with_rule(format!("mem://b{i}/"), perms);
  }
  let mem_pol = FsPolicy::compile(mem_ic).unwrap();
  for i in 0..10usize {
    let root = Url::parse(&format!("mem://b{i}/")).unwrap();
    let nested = Url::parse(&format!("mem://b{i}/sub/file.txt")).unwrap();
    let sibling = Url::parse(&format!("mem://b{i}x/file.txt")).unwrap();
    assert!(mem_pol.permits(&root, FsPermissionSet::READ), "mem root b{i} should be permitted");
    assert!(mem_pol.permits(&nested, FsPermissionSet::READ), "nested file under b{i} should be permitted");
    assert_eq!(mem_pol.permits(&nested, FsPermissionSet::WRITE), i % 2 == 1, "write perm mismatch for b{i}");
    assert!(!mem_pol.permits(&sibling, FsPermissionSet::READ), "sibling b{i}x must be denied");
    assert_eq!(mem_pol.confinement_root(&nested, FsPermissionSet::READ), None);
  }
  assert!(!mem_pol.permits(&Url::parse("mem://other/file.txt").unwrap(), FsPermissionSet::READ));

  // 2. >8 disjoint https:// root URLs (https://h0.example/..https://h9.example/)
  let mut https_ic = FsIntercept::deny_all();
  for i in 0..10usize {
    https_ic = https_ic.with_rule(format!("https://h{i}.example/"), FsPermissionSet::READ);
  }
  let https_pol = FsPolicy::compile(https_ic).unwrap();
  for i in 0..10usize {
    let root = Url::parse(&format!("https://h{i}.example/")).unwrap();
    let nested = Url::parse(&format!("https://h{i}.example/api/v1/item.json")).unwrap();
    let sibling = Url::parse(&format!("https://h{i}.example.evil/api")).unwrap();
    assert!(https_pol.permits(&root, FsPermissionSet::READ));
    assert!(https_pol.permits(&nested, FsPermissionSet::READ));
    assert!(!https_pol.permits(&sibling, FsPermissionSet::READ));
    assert_eq!(https_pol.confinement_root(&nested, FsPermissionSet::READ), None);
  }

  // 3. file:/// mixed with >8 other file:// host roots (lcp == "file://", empty key "" for file:///)
  let mut file_ic = FsIntercept::allow("file:///", FsPermissionSet::READ);
  for i in 0..9usize {
    file_ic = file_ic.with_rule(format!("file://a{i}/"), FsPermissionSet::READ | FsPermissionSet::WRITE);
  }
  let file_pol = FsPolicy::compile(file_ic).unwrap();
  assert!(file_pol.permits(&Url::parse("file:///").unwrap(), FsPermissionSet::READ));
  assert!(file_pol.permits(&Url::parse("file:///etc/hosts").unwrap(), FsPermissionSet::READ));
  assert!(!file_pol.permits(&Url::parse("file:///etc/hosts").unwrap(), FsPermissionSet::WRITE));
  assert_eq!(file_pol.confinement_root(&Url::parse("file:///etc/hosts").unwrap(), FsPermissionSet::READ).unwrap().as_str(), "file:///");
  assert!(file_pol.permits(&Url::parse("file://a4/dir/doc.txt").unwrap(), FsPermissionSet::READ | FsPermissionSet::WRITE));
  assert_eq!(file_pol.confinement_root(&Url::parse("file://a4/dir/doc.txt").unwrap(), FsPermissionSet::READ).unwrap().as_str(), "file://a4/");
  assert!(!file_pol.permits(&Url::parse("file://other/doc.txt").unwrap(), FsPermissionSet::READ));

  // 4. file:/// mixed with >8 mem:// roots (lcp == "", rem_slashes == 2)
  let mut mixed_scheme_ic = FsIntercept::allow("file:///", FsPermissionSet::READ);
  for i in 0..9usize {
    mixed_scheme_ic = mixed_scheme_ic.with_rule(format!("mem://b{i}/"), FsPermissionSet::READ);
  }
  let mixed_scheme_pol = FsPolicy::compile(mixed_scheme_ic).unwrap();
  assert!(mixed_scheme_pol.permits(&Url::parse("file:///").unwrap(), FsPermissionSet::READ));
  assert!(mixed_scheme_pol.permits(&Url::parse("file:///var/log/a.txt").unwrap(), FsPermissionSet::READ));
  assert!(mixed_scheme_pol.permits(&Url::parse("mem://b7/").unwrap(), FsPermissionSet::READ));
  assert!(mixed_scheme_pol.permits(&Url::parse("mem://b7/dir/f.txt").unwrap(), FsPermissionSet::READ));
  assert!(!mixed_scheme_pol.permits(&Url::parse("mem://b7x/dir/f.txt").unwrap(), FsPermissionSet::READ));

  // 5. Mixed depths (root URLs + deeper directory) fall back to DisjointSorted cleanly.
  let mut mixed_depth_ic = FsIntercept::deny_all();
  for i in 0..9usize {
    mixed_depth_ic = mixed_depth_ic.with_rule(format!("mem://b{i}/"), FsPermissionSet::READ);
  }
  mixed_depth_ic = mixed_depth_ic.with_rule("mem://deep/sub/", FsPermissionSet::READ);
  let mixed_depth_pol = FsPolicy::compile(mixed_depth_ic).unwrap();
  assert!(mixed_depth_pol.permits(&Url::parse("mem://b3/file.txt").unwrap(), FsPermissionSet::READ));
  assert!(mixed_depth_pol.permits(&Url::parse("mem://deep/sub/file.txt").unwrap(), FsPermissionSet::READ));
  assert!(!mixed_depth_pol.permits(&Url::parse("mem://deep/other.txt").unwrap(), FsPermissionSet::READ));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_operations_under_disjoint_fixed_depth_root_url_policy() {
  let fs = Fs::new();
  let _g = fs.mount("mem:", Arc::new(MemoryFs::new())).unwrap();
  let mut ic = FsIntercept::deny_all();
  for i in 0..10usize {
    ic = ic.with_rule(format!("mem://b{i}/"), FsPermissionSet::ALL);
  }
  let scoped = fs.with_intercept(ic).unwrap();
  scoped.mkdir_all("mem://b3/sub/dir").await.unwrap();
  scoped.write_file("mem://b3/sub/dir/hello.txt", "world").await.unwrap();
  assert_eq!(scoped.read_text("mem://b3/sub/dir/hello.txt").await.unwrap(), "world");
  assert_eq!(scoped.stat("mem://b3/").await.unwrap().entry_type, EntryType::Directory);
  let err = scoped.read_text("mem://b99/nope.txt").await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
}

#[test]
fn glob_matcher_ext_suffixes_binary_search_boundary_over_six() {
  // 8 distinct simple extension suffixes (+ duplicates to exercise sort_unstable + dedup)
  // crosses the ext_suffixes.len() > 6 threshold into binary_search_by.
  let patterns = ["**/*.rs", "**/*.toml", "**/*.ts", "**/*.tsx", "**/*.js", "**/*.json", "**/*.md", "**/*.yml", "**/*.rs", "**/*.md"];
  let m = GlobMatcher::try_new(patterns).unwrap();
  assert_eq!(m.max_depth(), None);

  for ext in ["rs", "toml", "ts", "tsx", "js", "json", "md", "yml"] {
    assert!(m.is_match(&format!("root.{ext}")), "root .{ext} must match");
    assert!(m.is_match(&format!("a/b/c/nested.{ext}")), "nested .{ext} must match");
    assert!(m.is_match(&format!("dir.with.dots/file.min.{ext}")), "multi-dot .{ext} must match");
  }
  for miss in ["a/b/file.txt", "a/b/file.yaml", "a/b/file.jsx", "a/b/file.RS", "a/b/noext", "a/b/rs", "dir.rs/noext", "a/b/trailing."] {
    assert!(!m.is_match(miss), "unexpected match for {miss}");
  }

  // Exact boundary: 6 extensions (linear scan) vs 7 extensions (binary search) agree on shared inputs.
  let six = GlobMatcher::try_new(["**/*.a", "**/*.b", "**/*.c", "**/*.d", "**/*.e", "**/*.f"]).unwrap();
  let seven = GlobMatcher::try_new(["**/*.a", "**/*.b", "**/*.c", "**/*.d", "**/*.e", "**/*.f", "**/*.g"]).unwrap();
  for ext in ["a", "b", "c", "d", "e", "f"] {
    let p = format!("x/y/file.{ext}");
    assert!(six.is_match(&p) && seven.is_match(&p));
  }
  assert!(!six.is_match("x/y/file.g") && seven.is_match("x/y/file.g"));
  assert!(!six.is_match("x/y/file.z") && !seven.is_match("x/y/file.z"));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn glob_trailing_slash_dirs_and_followed_symlinks_on_memory_fs() {
  let fs = mounted_mem();
  fs.mkdir_all("memory:///tree/sub/nested").await.unwrap();
  fs.mkdir_all("memory:///tree/pkg_a").await.unwrap();
  fs.write_file("memory:///tree/sub/file.txt", "f").await.unwrap();
  fs.write_file("memory:///tree/pkg_b", "not-a-dir").await.unwrap();
  fs.write_file("memory:///tree/target_file.txt", "tf").await.unwrap();
  fs.symlink("sub", "memory:///tree/link_dir").await.unwrap();
  fs.symlink("target_file.txt", "memory:///tree/link_file").await.unwrap();
  fs.symlink("missing_target", "memory:///tree/broken_link").await.unwrap();

  let collect_rels = |mut stream: futures_util::stream::BoxStream<'static, cordis_fs::FsResult<cordis_fs::WalkEntry>>| async move {
    let mut out = Vec::new();
    while let Some(e) = stream.try_next().await.unwrap() {
      out.push((e.relative_path, e.entry_type));
    }
    out
  };

  // Literal trailing-slash pattern matches directory only (capped to max_depth = 1).
  let lit = collect_rels(fs.glob("memory:///tree/", ["sub/"])).await;
  assert_eq!(lit, vec![("sub".into(), EntryType::Directory)]);

  // Wildcard trailing-slash pattern matches only directories, not files like pkg_b.
  let wild = collect_rels(fs.glob("memory:///tree/", ["pkg_*/"])).await;
  assert_eq!(wild, vec![("pkg_a".into(), EntryType::Directory)]);

  // include_dirs: false suppresses trailing-slash directory matches.
  let no_dirs = collect_rels(fs.glob_with("memory:///tree/", ["*/"], WalkOptions { include_dirs: false, ..Default::default() })).await;
  assert!(no_dirs.is_empty());

  // Followed symlinks: trailing-slash literal at max_depth=1 yields symlinked dir, never file or broken link.
  let sym_lit = collect_rels(fs.glob_with("memory:///tree/", ["link_dir/"], WalkOptions { follow_symlinks: true, ..Default::default() })).await;
  assert_eq!(sym_lit, vec![("link_dir".into(), EntryType::Directory)]);

  let sym_wild = collect_rels(fs.glob_with("memory:///tree/", ["link_*/"], WalkOptions { follow_symlinks: true, ..Default::default() })).await;
  assert_eq!(sym_wild, vec![("link_dir".into(), EntryType::Directory)]);

  // Excluded symlinked directory is skipped even when follow_symlinks is true.
  let sym_excl = collect_rels(fs.glob_with("memory:///tree/", ["link_*/"], WalkOptions { follow_symlinks: true, exclude: vec!["link_dir/".into()], ..Default::default() })).await;
  assert!(sym_excl.is_empty());

  // Deep wildcard trailing-slash matches nested directories too.
  let deep = collect_rels(fs.glob("memory:///tree/", ["**/nested/"])).await;
  assert_eq!(deep, vec![("sub/nested".into(), EntryType::Directory)]);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn copy_options_exclude_files_subtrees_symlinks_and_invalid_glob() {
  let fs = mounted_mem();
  fs.mkdir_all("memory:///src/keep/sub").await.unwrap();
  fs.mkdir_all("memory:///src/node_modules/pkg").await.unwrap();
  fs.mkdir_all("memory:///src/real_dir").await.unwrap();
  fs.write_file("memory:///src/keep/a.rs", "fn a() {}").await.unwrap();
  fs.write_file("memory:///src/keep/debug.log", "log").await.unwrap();
  fs.write_file("memory:///src/keep/sub/b.tmp", "tmp").await.unwrap();
  fs.write_file("memory:///src/node_modules/pkg/index.js", "js").await.unwrap();
  fs.write_file("memory:///src/real_dir/x.txt", "x").await.unwrap();
  fs.symlink("real_dir", "memory:///src/linked_dir").await.unwrap();

  // Invalid glob fails fast BEFORE creating destination root directory.
  let invalid = "{".repeat(20) + "a" + &"}".repeat(20);
  let err = fs.copy_with("memory:///src", "memory:///dst_bad", CopyOptions { recursive: true, exclude: vec![invalid], ..Default::default() }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InvalidPath);
  assert!(!fs.exists("memory:///dst_bad").await.unwrap());

  // Exclude files, subtrees, and dereferenced symlinked directories.
  let opts = CopyOptions { recursive: true, dereference: true, exclude: vec!["**/*.log".into(), "**/*.tmp".into(), "node_modules/".into(), "linked_dir/".into()], ..Default::default() };
  fs.copy_with("memory:///src", "memory:///dst_ok", opts).await.unwrap();
  assert!(fs.exists("memory:///dst_ok/keep/a.rs").await.unwrap());
  assert!(fs.exists("memory:///dst_ok/real_dir/x.txt").await.unwrap());
  assert!(!fs.exists("memory:///dst_ok/keep/debug.log").await.unwrap());
  assert!(!fs.exists("memory:///dst_ok/keep/sub/b.tmp").await.unwrap());
  assert!(!fs.exists("memory:///dst_ok/node_modules").await.unwrap());
  assert!(!fs.exists("memory:///dst_ok/linked_dir").await.unwrap());
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn resolve_and_open_batch_fallback_on_memory_fs() {
  use cordis_fs::{OpenedBody, collect_stream};

  let fs = mounted_mem();
  fs.mkdir_all("memory:///site/dir").await.unwrap();
  fs.write_file("memory:///site/small.txt", "hello").await.unwrap();
  fs.write_file("memory:///site/large.bin", vec![b'Z'; 128]).await.unwrap();

  let urls =
    [Url::parse("memory:///site/small.txt").unwrap(), Url::parse("memory:///site/large.bin").unwrap(), Url::parse("memory:///site/dir").unwrap(), Url::parse("memory:///site/missing.txt").unwrap()];

  let res = fs.resolve_and_open_batch(&urls, StatOptions::default(), 32).await.unwrap();
  assert_eq!(res.len(), 4);
  match res[0].as_ref().unwrap().body {
    OpenedBody::Inline(ref b) => assert_eq!(b, b"hello"),
    _ => panic!("expected inline body for small.txt"),
  }
  match &res[2].as_ref().unwrap().body {
    OpenedBody::None => assert_eq!(res[2].as_ref().unwrap().stats.entry_type, EntryType::Directory),
    _ => panic!("expected None body for directory"),
  }
  assert_eq!(res[3].as_ref().err().map(|e| e.code), Some(FsErrorCode::NotFound));

  let mut iter = res.into_iter();
  let _ = iter.next();
  let large = iter.next().unwrap().unwrap();
  match large.body {
    OpenedBody::Stream(stream) => assert_eq!(collect_stream(stream).await.unwrap(), vec![b'Z'; 128]),
    _ => panic!("expected streaming body for large.bin"),
  }

  // HEAD mode (inline_limit == 0) skips reading.
  let head = fs.resolve_and_open_batch(&urls[..2], StatOptions::default(), 0).await.unwrap();
  assert!(matches!(head[0].as_ref().unwrap().body, OpenedBody::None));
  assert!(matches!(head[1].as_ref().unwrap().body, OpenedBody::None));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_file_handle_conformance_quota_and_watcher() {
  use cordis_fs::{OpenOptions, WatchEventKind};

  let fs = mounted_mem();
  let root = Url::parse("memory:///handles/").unwrap();
  fs.mkdir_all(&root).await.unwrap();
  crate::common::assert_file_handle_conformance(&fs, &root).await;

  // Direct MemoryFs::open invariants (bypassing Fs/OpenedFile).
  let direct_mem = MemoryFs::new();
  let direct_root = Url::parse("memory:///direct_handles/").unwrap();
  direct_mem.mkdir(direct_root.clone(), true, &OpContext::unconfined()).await.unwrap();
  crate::common::assert_direct_provider_handle_invariants(&direct_mem, &direct_root, &OpContext::unconfined()).await;

  // Quota enforcement on write_at and truncate.
  let capped_fs = Fs::new();
  let _g = capped_fs.mount("capped:", Arc::new(MemoryFs::with_max_file_bytes(16))).unwrap();
  let q_url = Url::parse("capped:///quota.bin").unwrap();
  let qh = capped_fs.open(&q_url, OpenOptions::new().read(true).write(true).create(true)).await.unwrap();
  assert_eq!(qh.write_at(0, b"0123456789abcdef").await.unwrap(), 16);
  assert_eq!(qh.write_at(16, b"!").await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(qh.write_at(100, b"x").await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(qh.truncate(17).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(qh.read_at(0, 32).await.unwrap(), b"0123456789abcdef");

  // Watcher events emitted on open(create), write_at, and truncate.
  let watch_dir = Url::parse("memory:///watched_handles/").unwrap();
  fs.mkdir_all(&watch_dir).await.unwrap();
  let w = fs.watch(&watch_dir).unwrap();
  let (mut rx, _unsub) = watch_rx(&w);
  let wf = watch_dir.join("log.bin").unwrap();
  let h = fs.open(&wf, OpenOptions::new().read(true).write(true).create(true)).await.unwrap();
  assert_eq!(rx.try_recv().unwrap().kind, WatchEventKind::Create);
  h.write_at(0, b"abc").await.unwrap();
  assert_eq!(rx.try_recv().unwrap().kind, WatchEventKind::Modify);
  h.truncate(1).await.unwrap();
  assert_eq!(rx.try_recv().unwrap().kind, WatchEventKind::Modify);
  h.close().await.unwrap();
}

#[tokio::test]
async fn custom_provider_without_open_returns_not_supported() {
  use cordis_fs::{FsProvider, OpenOptions};

  struct NoOpenProvider;
  impl FsProvider for NoOpenProvider {}

  let fs = Fs::new();
  let _g = fs.mount("noop:", Arc::new(NoOpenProvider)).unwrap();
  let err = fs.open("noop:///a.txt", OpenOptions::new().read(true)).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotSupported);
}

#[test]
fn glob_bounds_malformed_and_mid_segment_globstar() {
  // Unclosed brace nesting must hit MAX_BRACE_DEPTH and fail with InvalidPath.
  let unclosed_deep = "{".repeat(17);
  assert_eq!(GlobMatcher::try_new([unclosed_deep]).unwrap_err().code, FsErrorCode::InvalidPath);

  // Multiplicative brace expansion cap (MAX_EXPANDED = 4096): 13 groups of 2 => 8192 > 4096 must fail with InvalidPath.
  let multi = "{a,b}".repeat(13);
  assert_eq!(GlobMatcher::try_new([multi]).unwrap_err().code, FsErrorCode::InvalidPath);
  // 6 groups of 2 => 64 expansions is well under the cap and allowed.
  let under_cap = "{a,b}".repeat(6);
  assert!(GlobMatcher::try_new([under_cap]).is_ok());
  // Nested multiplicative expansion exceeding 4096 (6^5 = 7776) must fail.
  let nested = "{a,b,{c,d,{e,f}}}".repeat(5);
  assert_eq!(GlobMatcher::try_new([nested]).unwrap_err().code, FsErrorCode::InvalidPath);

  // Malformed glob syntax must fail with InvalidPath instead of being silently ignored.
  for bad in ["[abc", "{a,b"] {
    assert_eq!(GlobMatcher::try_new([bad]).unwrap_err().code, FsErrorCode::InvalidPath, "expected InvalidPath for {bad:?}");
  }

  // Mid-segment `**/` must require a literal `/` separator before the suffix.
  let m1 = GlobMatcher::try_new(["a**/*.rs"]).unwrap();
  assert!(!m1.is_match("a.rs"));
  assert!(!m1.is_match("ab.rs"));
  assert!(m1.is_match("a/x.rs"));
  assert!(m1.is_match("a/x/y.rs"));
  assert!(m1.is_match("ab/x.rs"));
  assert!(m1.is_match("ab/x/y.rs"));

  let m2 = GlobMatcher::try_new(["a**/b.rs"]).unwrap();
  assert!(!m2.is_match("ab.rs"));
  assert!(!m2.is_match("a.rs"));
  assert!(!m2.is_match("b.rs"));
  assert!(m2.is_match("a/b.rs"));
  assert!(m2.is_match("a/x/b.rs"));
  assert!(m2.is_match("ab/b.rs"));
  assert!(m2.is_match("ab/x/b.rs"));

  // Separated `**/` and leading `**/` still match both zero and multiple intermediate segments.
  let m3 = GlobMatcher::try_new(["src/**/*.rs"]).unwrap();
  assert!(m3.is_match("src/a.rs"));
  assert!(m3.is_match("src/x/a.rs"));
  assert!(!m3.is_match("src.rs"));
  assert!(!m3.is_match("src2/a.rs"));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_file_handle_posix_inode_parity_and_multi_root() {
  use cordis_fs::{OpenOptions, WatchEventKind};

  let mem = Arc::new(MemoryFs::with_max_file_bytes(128));
  let fs = Fs::new();
  let _g1 = fs.mount("memory:", Arc::clone(&mem) as _).unwrap();
  let _g2 = fs.mount("mem2:", Arc::clone(&mem) as _).unwrap();

  // Multi-root O(1) lookup across distinct authorities/schemes.
  for i in 0..16 {
    let url = format!("memory://root-{i}/file.txt");
    fs.write_file(url.as_str(), format!("v{i}")).await.unwrap();
  }
  fs.write_file("mem2://other/file.txt", "alt").await.unwrap();
  assert_eq!(fs.read_text("memory://root-0/file.txt").await.unwrap(), "v0");
  assert_eq!(fs.read_text("memory://root-15/file.txt").await.unwrap(), "v15");
  assert_eq!(fs.read_text("mem2://other/file.txt").await.unwrap(), "alt");
  for i in 0..16 {
    let url = format!("memory://root-{i}/file.txt");
    fs.remove(url.as_str()).await.unwrap();
  }
  fs.remove("mem2://other/file.txt").await.unwrap();

  fs.mkdir_all("memory:///posix").await.unwrap();

  // 1. Unlink while open: handle keeps reading/writing/truncating/stating its unlinked inode.
  let unlink_url = Url::parse("memory:///posix/unlinked.txt").unwrap();
  fs.write_file(&unlink_url, "hello").await.unwrap();
  let watcher = fs.watch("memory:///posix/").unwrap();
  let (mut rx, _unsub) = watch_rx(&watcher);

  let h = fs.open(&unlink_url, OpenOptions::new().read(true).write(true)).await.unwrap();
  fs.remove(&unlink_url).await.unwrap();
  let rem_ev = recv_timeout(&mut rx).await;
  assert_eq!(rem_ev.kind, WatchEventKind::Remove);
  assert!(!fs.exists(&unlink_url).await.unwrap());

  assert_eq!(h.read_at(0, 16).await.unwrap(), b"hello");
  assert_eq!(h.write_at(5, b"-world".to_vec()).await.unwrap(), 6);
  assert_eq!(h.read_at(0, 32).await.unwrap(), b"hello-world");
  assert_eq!(h.stat().await.unwrap().size, 11);
  // Quota enforcement still applies to unlinked open inode.
  assert_eq!(h.write_at(0, vec![b'x'; 200]).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  h.truncate(4).await.unwrap();
  assert_eq!(h.read_at(0, 16).await.unwrap(), b"hell");
  // Writing to an unlinked handle must not emit a Modify watch event for the removed path.
  assert_eq!(rx.try_recv().unwrap_err(), tokio::sync::mpsc::error::TryRecvError::Empty);
  h.close().await.unwrap();
  watcher.dispose();

  // 2. Rename while open: handle stays attached to the renamed inode.
  let src_url = Url::parse("memory:///posix/orig.txt").unwrap();
  let dst_url = Url::parse("memory:///posix/moved.txt").unwrap();
  fs.write_file(&src_url, "orig").await.unwrap();
  let hr = fs.open(&src_url, OpenOptions::new().read(true).write(true)).await.unwrap();
  fs.rename(&src_url, &dst_url).await.unwrap();
  hr.write_at(4, b"-ext".to_vec()).await.unwrap();
  assert_eq!(fs.read_text(&dst_url).await.unwrap(), "orig-ext");
  // Creating a new file at the old path is a distinct inode.
  fs.write_file(&src_url, "fresh").await.unwrap();
  assert_eq!(hr.read_at(0, 32).await.unwrap(), b"orig-ext");
  hr.close().await.unwrap();

  // 3. Atomic replacement while open: old handle retains old inode, path points to new inode.
  let atom_url = Url::parse("memory:///posix/atomic.txt").unwrap();
  fs.write_file(&atom_url, "v1").await.unwrap();
  let ha = fs.open(&atom_url, OpenOptions::new().read(true)).await.unwrap();
  fs.write_file_with(&atom_url, "v2-replaced", WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(ha.read_at(0, 32).await.unwrap(), b"v1");
  assert_eq!(fs.read_text(&atom_url).await.unwrap(), "v2-replaced");
  // Open-mode check still enforced on old inode.
  assert_eq!(ha.write_at(0, b"nope".to_vec()).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  ha.close().await.unwrap();
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn walk_options_walkdir_parity_sort_and_inline_stat_on_memory_fs() {
  let opts: WalkOptions = serde_json::from_str("{}").unwrap();
  assert!(opts.sort);
  assert!(!opts.same_file_system);
  assert!(!opts.stat);

  let fs = mounted_mem();
  fs.mkdir_all("memory:///w/dir").await.unwrap();
  fs.write_file("memory:///w/z.txt", "zzz").await.unwrap();
  fs.write_file("memory:///w/a.txt", "a").await.unwrap();
  fs.write_file("memory:///w/dir/b.txt", "bb").await.unwrap();
  fs.symlink("a.txt", "memory:///w/link_a").await.unwrap();
  fs.symlink("missing", "memory:///w/broken").await.unwrap();

  let sorted: Vec<_> = fs.walk_with("memory:///w/", WalkOptions { sort: true, stat: true, follow_symlinks: true, ..Default::default() }).map(Result::unwrap).collect().await;
  let rels: Vec<_> = sorted.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(rels, vec!["a.txt", "broken", "dir", "link_a", "z.txt", "dir/b.txt"]);

  for e in &sorted {
    let st = e.stat.as_ref().expect("inline stat must be populated when stat=true");
    assert_eq!(st.entry_type, e.entry_type);
    if e.relative_path == "z.txt" {
      assert_eq!(st.size, 3);
    }
    if e.relative_path == "link_a" {
      assert_eq!(st.size, 1);
    }
    let json = serde_json::to_string(e).unwrap();
    assert!(json.contains("\"stat\""));
    let back: cordis_fs::WalkEntry = serde_json::from_str(&json).unwrap();
    assert_eq!(&back, e);
  }

  // Without stat=true, stat is None and omitted from JSON.
  let no_stat: Vec<_> = fs.walk_with("memory:///w/", WalkOptions { sort: false, stat: false, ..Default::default() }).map(Result::unwrap).collect().await;
  assert!(no_stat.iter().all(|e| e.stat.is_none()));
  assert!(!serde_json::to_string(&no_stat[0]).unwrap().contains("\"stat\""));
  let mut unsorted_rels: Vec<_> = no_stat.iter().map(|e| e.relative_path.clone()).collect();
  unsorted_rels.sort();
  assert_eq!(unsorted_rels, vec!["a.txt", "broken", "dir", "dir/b.txt", "link_a", "z.txt"]);
}
