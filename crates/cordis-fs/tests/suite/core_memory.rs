use cordis_fs::{
  CompiledWatchFilter, CopyOptions, FsIntercept, FsPermissionSet, FsPolicy, GlobError, GlobMatcher, GlobPattern, WatchEvent, WatchEventKind, WatchFilter, WatchOptions, Watcher, assert_location,
  is_temporary_file, is_url, resolve_path,
};
#[cfg(feature = "memory")]
use cordis_fs::{EntryType, FileTimes, Fs, FsErrorCode, FsProvider, MemoryFs, MemoryTree, OpContext, RemoveOptions, StatOptions, WriteOptions};
use futures_util::StreamExt;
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
  assert!(is_url("file:///tmp/a"));
  assert!(is_url("memory:///a/b"));
  assert!(!is_url("/tmp/a"));

  let base = Url::parse("memory:///workspace/").unwrap();
  assert_eq!(resolve_path("src/main.rs", Some(&base)).unwrap().as_str(), "memory:///workspace/src/main.rs");
  assert_eq!(resolve_path("../other/a.txt", Some(&base)).unwrap().as_str(), "memory:///other/a.txt");
  assert_eq!(resolve_path(vec!["dir".to_string(), "file name.txt".to_string()], Some(&base)).unwrap().as_str(), "memory:///workspace/dir/file%20name.txt");
  assert_eq!(resolve_path("memory:///a/b/../c/./d", None).unwrap().as_str(), "memory:///a/c/d");
  assert!(assert_location(&resolve_path("memory:///a?q=1", None).unwrap()).is_err());
  assert!(assert_location(&resolve_path("memory:///a#frag", None).unwrap()).is_err());
  assert!(assert_location(&Url::parse("memory:///a%2fb").unwrap()).is_err());
  assert!(assert_location(&Url::parse("memory:///a%ZZb").unwrap()).is_err());
}

#[test]
fn glob_matcher_indexes_pruning_and_dos_caps() {
  let m = GlobMatcher::try_new(["src/**/*.ts", "README.md", "docs/", "*.json", "pkg/{a,b}/index.js"]).unwrap();
  assert!(m.is_match("src/app/main.ts"));
  assert!(m.is_match("README.md"));
  assert!(m.is_match("package.json"));
  assert!(!m.is_match("sub/package.json"));
  assert!(m.is_match("pkg/a/index.js"));
  assert!(m.is_match("pkg/b/index.js"));
  assert!(!m.is_match("pkg/c/index.js"));

  assert!(m.can_match_under("src"));
  assert!(m.can_match_under("src/deep"));
  assert!(m.can_match_under("pkg"));
  assert!(m.can_match_under("pkg/a"));
  assert!(!m.can_match_under("vendor"));

  let ext = GlobMatcher::try_new(["**/*.{rs,toml}", "*.md"]).unwrap();
  assert!(ext.is_match("a/b/c.rs"));
  assert!(ext.is_match("Cargo.toml"));
  assert!(ext.is_match("README.md"));
  assert!(!ext.is_match("sub/README.md"));
  assert_eq!(ext.max_depth(), None);

  let bounded = GlobMatcher::try_new(["src/a/*.rs", "src/b/c.rs"]).unwrap();
  assert_eq!(bounded.static_prefix_dirs(), vec!["src"]);
  assert_eq!(bounded.max_depth(), Some(3));

  let pat = GlobPattern::try_compile("src/*.rs").unwrap();
  assert!(pat.matches("src/lib.rs"));
  assert!(!pat.matches("src/a/lib.rs"));

  let deep_brace = format!("{}a{}", "{".repeat(20), "}".repeat(20));
  assert!(matches!(GlobMatcher::try_new([&deep_brace]), Err(GlobError::NestedBraceTooDeep { .. })));

  let huge = "a".repeat(5000);
  assert!(matches!(GlobMatcher::try_new([format!("{huge}*")]), Err(GlobError::PatternTooComplex { .. })));

  let dangling = GlobMatcher::try_new(["foo\\"]).unwrap();
  assert!(!dangling.is_match("foo\\"));
}

#[test]
fn watch_filter_and_temp_file_detection() {
  assert!(is_temporary_file(".cordis-0123456789ab.tmp"));
  assert!(is_temporary_file(".cordis-ABCDEF012345.TMP"));
  assert!(!is_temporary_file(".cordis-short.tmp"));
  assert!(!is_temporary_file("main.rs"));

  let f_pat = CompiledWatchFilter::compile(&WatchFilter::Patterns(vec!["src/*.ts".into()])).unwrap();
  assert!(f_pat.matches("src/index.ts", false));
  assert!(!f_pat.matches("src/nested/index.ts", false));

  let f_pred = CompiledWatchFilter::compile(&WatchFilter::Predicate(Arc::new(|p, is_dir| is_dir || p.ends_with(".rs")))).unwrap();
  assert!(f_pred.matches("lib.rs", false));
  assert!(!f_pred.matches("lib.ts", false));
}

#[test]
fn policy_permissions_and_specificity() {
  let rw = FsPermissionSet::READ | FsPermissionSet::WRITE;
  assert!(rw.contains(FsPermissionSet::READ));
  assert!(rw.contains(FsPermissionSet::WRITE));
  assert!(!rw.contains(FsPermissionSet::WATCH));

  let intercept = FsIntercept::allow("file:///app/src/", FsPermissionSet::READ).with_rule("file:///app/out/", FsPermissionSet::ALL);
  let policy = FsPolicy::compile(intercept).unwrap();

  let src_u = Url::parse("file:///app/src/main.rs").unwrap();
  let out_u = Url::parse("file:///app/out/bundle.js").unwrap();
  let other_u = Url::parse("file:///other/file.txt").unwrap();

  assert!(policy.permits(&src_u, FsPermissionSet::READ));
  assert!(!policy.permits(&src_u, FsPermissionSet::WRITE));
  assert!(policy.permits(&out_u, FsPermissionSet::WRITE));
  assert!(!policy.permits(&other_u, FsPermissionSet::READ));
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

  let mut stream = w.stream(2);
  w.emit_ready();
  w.ready().await;
  assert!(w.is_ready());
  assert_eq!(ready_hits.load(Ordering::SeqCst), 1);

  for i in 0..4 {
    w.emit_event(WatchEvent { url: Url::parse(&format!("memory:///w/f{i}.txt")).unwrap(), kind: WatchEventKind::Create });
  }
  assert!(stream.take_overflow());
  assert!(!stream.take_overflow());

  let e1 = stream.next().await.unwrap();
  let e2 = stream.next().await.unwrap();
  assert!(e1.url.as_str().ends_with("f2.txt"));
  assert!(e2.url.as_str().ends_with("f3.txt"));

  w.dispose();
  assert!(w.is_closed());
  assert!(stream.next().await.is_none());
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_crud_versions_symlinks_quotas_mounts_and_watch() {
  let mem = MemoryFs::new().with_max_file_bytes(64).with_max_total_bytes(256).with_max_entries(32);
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
  new_ref.append("123").await.unwrap();
  assert_eq!(new_ref.text().await.unwrap(), "abc123");
  new_ref.truncate(4).await.unwrap();
  assert_eq!(new_ref.text().await.unwrap(), "abc1");
  new_ref.set_permissions(0o600).await.unwrap();
  new_ref.set_times(FileTimes { accessed_ms: None, modified_ms: Some(1_700_000_000_000) }).await.unwrap();
  let st2 = fs.stat("memory:///proj/new.txt").await.unwrap();
  assert_eq!(st2.mode, Some(0o600));
  assert_eq!(st2.mtime_ms, 1_700_000_000_000);

  // Quota enforcement.
  let big = "x".repeat(65);
  assert!(fs.write_file("memory:///proj/big.txt", big).await.is_err());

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
  let mut wstream = watcher.stream(16);
  fs.write_file("memory:///proj/src/watched.txt", "hi").await.unwrap();
  let ev = wstream.next().await.unwrap();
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
  assert_eq!(def, CopyOptions { recursive: false, force: true, error_on_exist: false });
  assert_eq!(serde_json::from_str::<CopyOptions>("{}").unwrap(), def);
  assert_eq!(serde_json::from_str::<CopyOptions>(r#"{"recursive":true}"#).unwrap(), CopyOptions { recursive: true, force: true, error_on_exist: false });
  assert_eq!(serde_json::from_str::<CopyOptions>(r#"{"force":false,"error_on_exist":true}"#).unwrap(), CopyOptions { recursive: false, force: false, error_on_exist: true });
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_and_cross_mount_copy_policies_and_recursive_merge() {
  let fs = mounted_mem();
  let _m2 = fs.mount("mem2:", Arc::new(MemoryFs::new())).unwrap();

  // Single-file copy conflict controls on MemoryFs.
  fs.write_file("memory:///src.txt", "new-data").await.unwrap();
  fs.write_file("memory:///dst.txt", "old").await.unwrap();
  assert_eq!(fs.copy_with("memory:///src.txt", "memory:///dst.txt", CopyOptions { recursive: false, force: false, error_on_exist: false }).await.unwrap(), 0);
  assert_eq!(fs.read_text("memory:///dst.txt").await.unwrap(), "old");
  let err = fs.copy_with("memory:///src.txt", "memory:///dst.txt", CopyOptions { recursive: false, force: false, error_on_exist: true }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.read_text("memory:///dst.txt").await.unwrap(), "old");
  assert_eq!(fs.copy_with("memory:///src.txt", "memory:///dst.txt", CopyOptions::default()).await.unwrap(), 8);
  assert_eq!(fs.read_text("memory:///dst.txt").await.unwrap(), "new-data");

  // Cross-mount single-file copy conflict controls.
  fs.write_file("mem2:///dst.txt", "keep").await.unwrap();
  assert_eq!(fs.copy_with("memory:///src.txt", "mem2:///dst.txt", CopyOptions { recursive: false, force: false, error_on_exist: false }).await.unwrap(), 0);
  assert_eq!(fs.read_text("mem2:///dst.txt").await.unwrap(), "keep");
  assert_eq!(fs.copy_with("memory:///src.txt", "mem2:///dst.txt", CopyOptions { recursive: false, force: false, error_on_exist: true }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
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
  let copied = fs.copy_with("memory:///src_dir", "memory:///dst_dir", CopyOptions { recursive: true, force: false, error_on_exist: false }).await.unwrap();
  assert_eq!(copied, 5);
  assert_eq!(fs.read_text("memory:///dst_dir/existing.txt").await.unwrap(), "untouched");
  assert_eq!(fs.read_text("memory:///dst_dir/shared.txt").await.unwrap(), "from-dst");
  assert_eq!(fs.read_text("memory:///dst_dir/sub/added.txt").await.unwrap(), "added");
  assert_eq!(fs.read_link("memory:///dst_dir/link.txt").await.unwrap(), "existing.txt");

  // error_on_exist fails on conflicting file during merge.
  let merr = fs.copy_with("memory:///src_dir", "memory:///dst_dir", CopyOptions { recursive: true, force: false, error_on_exist: true }).await.unwrap_err();
  assert_eq!(merr.code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.read_text("memory:///dst_dir/shared.txt").await.unwrap(), "from-dst");

  // force: true overwrites conflicting files and symlinks while preserving untouched files.
  let overwritten = fs.copy_with("memory:///src_dir", "memory:///dst_dir", CopyOptions { recursive: true, force: true, error_on_exist: false }).await.unwrap();
  assert_eq!(overwritten, 13);
  assert_eq!(fs.read_text("memory:///dst_dir/existing.txt").await.unwrap(), "untouched");
  assert_eq!(fs.read_text("memory:///dst_dir/shared.txt").await.unwrap(), "from-src");
  assert_eq!(fs.read_link("memory:///dst_dir/link.txt").await.unwrap(), "shared.txt");

  // Cross-mount recursive directory merge.
  fs.mkdir_all("mem2:///merged").await.unwrap();
  fs.write_file("mem2:///merged/shared.txt", "m2-orig").await.unwrap();
  fs.write_file("mem2:///merged/pre.txt", "stay").await.unwrap();
  let xcopied = fs.copy_with("memory:///src_dir", "mem2:///merged", CopyOptions { recursive: true, force: false, error_on_exist: false }).await.unwrap();
  assert_eq!(xcopied, 5);
  assert_eq!(fs.read_text("mem2:///merged/pre.txt").await.unwrap(), "stay");
  assert_eq!(fs.read_text("mem2:///merged/shared.txt").await.unwrap(), "m2-orig");
  assert_eq!(fs.read_text("mem2:///merged/sub/added.txt").await.unwrap(), "added");

  // Directory-over-file and file-over-directory collisions fail cleanly.
  fs.write_file("memory:///collide_file", "not-a-dir").await.unwrap();
  assert_eq!(fs.copy_with("memory:///src_dir", "memory:///collide_file", CopyOptions { recursive: true, force: true, error_on_exist: false }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.read_text("memory:///collide_file").await.unwrap(), "not-a-dir");
  assert_eq!(fs.copy_with("memory:///src.txt", "memory:///dst_dir", CopyOptions { recursive: false, force: false, error_on_exist: false }).await.unwrap_err().code, FsErrorCode::IsADirectory);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn fileref_lifecycle_and_slice_guards_on_memory_fs() {
  let fs = mounted_mem();
  fs.mkdir_all("memory:///work").await.unwrap();
  fs.write_file("memory:///work/a.txt", "hello world").await.unwrap();
  fs.symlink("a.txt", "memory:///work/sym.txt").await.unwrap();

  let a = fs.file("memory:///work/a.txt").unwrap();
  assert!(a.exists().await.unwrap());
  assert_eq!(a.stat().await.unwrap().size, 11);
  assert_eq!(fs.file("memory:///work/sym.txt").unwrap().lstat().await.unwrap().entry_type, EntryType::Symlink);

  // Sliced FileRef rejects mutating lifecycle ops.
  let sl = a.slice(Some(0), Some(5));
  assert_eq!(sl.text().await.unwrap(), "hello");
  assert_eq!(sl.copy("memory:///work/bad.txt").await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(sl.rename("memory:///work/bad.txt").await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(sl.remove().await.unwrap_err().code, FsErrorCode::InvalidPath);

  // Copy, copy_with, rename, remove, remove_with.
  assert_eq!(a.copy("memory:///work/b.txt").await.unwrap(), 11);
  assert_eq!(a.copy_with("memory:///work/b.txt", CopyOptions { recursive: false, force: false, error_on_exist: false }).await.unwrap(), 0);
  assert_eq!(a.copy_with("memory:///work/b.txt", CopyOptions { recursive: false, force: false, error_on_exist: true }).await.unwrap_err().code, FsErrorCode::AlreadyExists);

  let moved = a.rename("memory:///work/c.txt").await.unwrap();
  assert_eq!(moved.url().as_str(), "memory:///work/c.txt");
  assert!(!a.exists().await.unwrap());
  assert!(moved.exists().await.unwrap());
  assert_eq!(moved.text().await.unwrap(), "hello world");

  moved.remove().await.unwrap();
  assert!(!moved.exists().await.unwrap());
  moved.remove_with(RemoveOptions { recursive: false, force: true }).await.unwrap();

  // Policy enforcement on FileRef methods.
  let ro = fs.with_intercept(FsIntercept::allow("memory:///work/", FsPermissionSet::READ)).unwrap();
  let ro_b = ro.file("memory:///work/b.txt").unwrap();
  assert!(ro_b.exists().await.unwrap());
  assert_eq!(ro_b.stat().await.unwrap().size, 11);
  assert_eq!(ro_b.remove().await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(ro_b.copy("memory:///work/x.txt").await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(ro_b.rename("memory:///work/x.txt").await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn mount_prefix_matching_and_memory_dir_rename_watch_and_depth() {
  // Percent-encoding edge cases in assert_location.
  assert!(assert_location(&Url::parse("memory:///ok/file%20name.txt").unwrap()).is_ok());
  assert!(assert_location(&Url::parse("memory:///bad%2Fslash").unwrap()).is_err());
  assert!(assert_location(&Url::parse("memory:///bad%FFutf8").unwrap()).is_err());
  assert!(assert_location(&Url::parse("memory:///bad%2").unwrap()).is_err());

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
  let mut stream = watcher.stream(32);
  fs.rename("memory:///app/sub", "memory:///app/moved").await.unwrap();
  assert_eq!(fs.read_text("memory:///app/moved/inner/b.txt").await.unwrap(), "world");
  assert!(!fs.exists("memory:///app/sub").await.unwrap());
  let mut events = Vec::new();
  for _ in 0..8 {
    events.push(stream.next().await.unwrap());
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
async fn memory_fs_hard_link_shared_inode_unlink_quotas_and_policy() {
  let fs = mounted_mem();
  let _m2 = fs.mount("mem2:", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///dir").await.unwrap();
  fs.write_file("memory:///a.txt", "hello").await.unwrap();
  fs.hard_link("memory:///a.txt", "memory:///b.txt").await.unwrap();

  // Shared dev/ino and content.
  let sa = fs.stat("memory:///a.txt").await.unwrap();
  let sb = fs.stat("memory:///b.txt").await.unwrap();
  assert!(sa.dev.is_some() && sa.ino.is_some());
  assert_eq!((sa.dev, sa.ino), (sb.dev, sb.ino));
  assert_eq!(fs.read_text("memory:///b.txt").await.unwrap(), "hello");

  // Non-atomic write, truncate, and set_permissions mutate shared inode.
  fs.write_file("memory:///b.txt", "shared-update").await.unwrap();
  assert_eq!(fs.read_text("memory:///a.txt").await.unwrap(), "shared-update");
  assert_eq!(fs.stat("memory:///a.txt").await.unwrap().version, fs.stat("memory:///b.txt").await.unwrap().version);
  fs.truncate("memory:///a.txt", 6).await.unwrap();
  assert_eq!(fs.read_text("memory:///b.txt").await.unwrap(), "shared");
  fs.set_permissions("memory:///b.txt", 0o600).await.unwrap();
  assert_eq!(fs.stat("memory:///a.txt").await.unwrap().mode, Some(0o600));

  // Atomic write replaces link with a new inode, leaving the other link untouched.
  fs.write_file_with("memory:///b.txt", "atomic-detached", WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text("memory:///a.txt").await.unwrap(), "shared");
  assert_eq!(fs.read_text("memory:///b.txt").await.unwrap(), "atomic-detached");
  assert_ne!(fs.stat("memory:///a.txt").await.unwrap().ino, fs.stat("memory:///b.txt").await.unwrap().ino);

  // Unlink preserves remaining hard link; FileRef::hard_link works and rejects slices.
  let fref = fs.file("memory:///a.txt").unwrap();
  assert_eq!(fref.slice(Some(0), Some(2)).hard_link("memory:///bad.txt").await.unwrap_err().code, FsErrorCode::InvalidPath);
  fref.hard_link("memory:///c.txt").await.unwrap();
  fs.remove("memory:///a.txt").await.unwrap();
  assert!(!fs.exists("memory:///a.txt").await.unwrap());
  assert_eq!(fs.read_text("memory:///c.txt").await.unwrap(), "shared");

  // Error cases: AlreadyExists, IsADirectory, NotSupported (symlink), CrossesDevices.
  assert_eq!(fs.hard_link("memory:///c.txt", "memory:///b.txt").await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.hard_link("memory:///dir", "memory:///dir_link").await.unwrap_err().code, FsErrorCode::IsADirectory);
  fs.symlink("c.txt", "memory:///sym").await.unwrap();
  assert_eq!(fs.hard_link("memory:///sym", "memory:///sym_hl").await.unwrap_err().code, FsErrorCode::NotSupported);
  assert_eq!(fs.hard_link("memory:///c.txt", "mem2:///x.txt").await.unwrap_err().code, FsErrorCode::CrossesDevices);
  assert_eq!(fs.hard_link("memory:///c.txt", "memory://other-host/x.txt").await.unwrap_err().code, FsErrorCode::CrossesDevices);

  // Policy: read-only source cannot be hard-linked into writable destination.
  fs.mkdir_all("memory:///ro").await.unwrap();
  fs.mkdir_all("memory:///rw").await.unwrap();
  fs.write_file("memory:///ro/src.txt", "secret").await.unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow("memory:///ro/", FsPermissionSet::READ).with_rule("memory:///rw/", FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
  assert_eq!(scoped.hard_link("memory:///ro/src.txt", "memory:///rw/esc.txt").await.unwrap_err().code, FsErrorCode::InterceptDenied);

  // Quota accounting: hard_link charges 0 extra bytes and +1 entry; bytes freed only when nlink reaches 0.
  let qfs = Fs::new();
  let _qm = qfs.mount("qm:", Arc::new(MemoryFs::new().with_max_total_bytes(16).with_max_entries(4))).unwrap();
  qfs.write_file("qm:///f1", "123456789012").await.unwrap(); // 12 bytes, 1 entry
  qfs.hard_link("qm:///f1", "qm:///f2").await.unwrap(); // still 12 bytes, 2 entries
  qfs.hard_link("qm:///f1", "qm:///f3").await.unwrap(); // 3 entries
  qfs.hard_link("qm:///f1", "qm:///f4").await.unwrap(); // 4 entries
  assert!(qfs.hard_link("qm:///f1", "qm:///f5").await.is_err()); // exceeds max_entries
  qfs.remove("qm:///f1").await.unwrap();
  qfs.remove("qm:///f2").await.unwrap();
  qfs.remove("qm:///f3").await.unwrap();
  // f4 still holds the 12-byte inode, so writing 10 bytes must exceed max_total_bytes (16).
  assert!(qfs.write_file("qm:///other", "0123456789").await.is_err());
  qfs.remove("qm:///f4").await.unwrap(); // last link unlinked -> 12 bytes freed
  qfs.write_file("qm:///other", "0123456789abcdef").await.unwrap(); // 16 bytes now fits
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
  // directory trees or leaking entry quotas.
  let mem = Arc::new(MemoryFs::new().with_max_entries(2));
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

  // Both quota slots (max_entries = 2) must still be available after all rejected calls.
  mem.mkdir(Url::parse("memory:///.env").unwrap(), false, &ctx).await.unwrap();
  mem.mkdir(Url::parse("memory:///..foo").unwrap(), false, &ctx).await.unwrap();
  assert!(mem.mkdir(Url::parse("memory:///third").unwrap(), false, &ctx).await.is_err());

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
  let mut stream = watcher.stream(16);

  // Non-recursive mkdir through a symlink must emit canonical URL inside watched root.
  fs.mkdir("memory:///links/to_target/sub1").await.unwrap();
  let ev1 = stream.next().await.unwrap();
  assert_eq!(ev1.kind, WatchEventKind::CreateDir);
  assert_eq!(ev1.url.as_str(), "memory:///real/target/sub1");

  // Recursive mkdir through chained relative symlinks must emit final canonical URL.
  fs.mkdir_all("memory:///links/nested/chain/a/b/c").await.unwrap();
  let ev2 = stream.next().await.unwrap();
  assert_eq!(ev2.kind, WatchEventKind::CreateDir);
  assert_eq!(ev2.url.as_str(), "memory:///real/target/a/b/c");

  // Direct mkdir without symlinks preserves direct URL.
  fs.mkdir("memory:///real/target/direct").await.unwrap();
  let ev3 = stream.next().await.unwrap();
  assert_eq!(ev3.kind, WatchEventKind::CreateDir);
  assert_eq!(ev3.url.as_str(), "memory:///real/target/direct");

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
  fs.file(deep_file_url.as_str()).unwrap().set_times(FileTimes { accessed_ms: None, modified_ms: Some(1_700_000_000_000) }).await.unwrap();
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

  // Quota enforcement on deep recursive mkdir and writes.
  let qfs = Fs::new();
  let _qm = qfs.mount("qm:", Arc::new(MemoryFs::new().with_max_entries(35).with_max_total_bytes(16))).unwrap();
  // 40-level mkdir exceeds max_entries (35) and must not leak partial directories.
  let too_many: String = (0..40).map(|i| format!("q{i}")).collect::<Vec<_>>().join("/");
  assert!(qfs.mkdir_all(format!("qm:///{too_many}")).await.is_err());
  assert!(!qfs.exists("qm:///q0").await.unwrap());
  // 34-level mkdir fits within 35 entries, leaving 1 entry for a file.
  let fits: String = (0..34).map(|i| format!("k{i}")).collect::<Vec<_>>().join("/");
  qfs.mkdir_all(format!("qm:///{fits}")).await.unwrap();
  qfs.write_file(format!("qm:///{fits}/ok.txt"), "1234567890123456").await.unwrap();
  assert!(qfs.write_file(format!("qm:///{fits}/extra.txt"), "x").await.is_err());
  assert!(qfs.truncate(format!("qm:///{fits}/ok.txt"), 17).await.is_err());
  // Exceeding default max_path_depth (64) is rejected.
  let too_deep: String = (0..65).map(|i| format!("z{i}")).collect::<Vec<_>>().join("/");
  assert_eq!(fs.mkdir_all(format!("memory:///{too_deep}")).await.unwrap_err().code, FsErrorCode::InvalidPath);
}
