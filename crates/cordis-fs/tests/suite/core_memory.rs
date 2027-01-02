use crate::common::{assert_err, recv_timeout, watch_rx};
#[cfg(feature = "memory")]
use crate::common::{mkdirs, pos_lt, set_mtime, writes};
use cordis_fs::{
  CompiledWatchFilter, CopyOptions, Fs, FsErrorCode, FsIntercept, FsPermissionSet, FsPolicy, FsProvider, GlobMatcher, MkdirOptions, OpenOptions, PathInput, WalkOptions, WatchEvent, WatchEventKind,
  WatchFilter, WatchOptions, Watcher, assert_location, decode_percent_strict, is_scheme_only, is_temporary_file, is_url, percent_decode_segment, resolve_path,
};
#[cfg(feature = "memory")]
use cordis_fs::{EntryType, FileTimes, MemoryFs, MemoryTree, OpContext, RemoveOptions, StatOptions, WriteOptions};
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

#[cfg(feature = "memory")]
async fn readdir_names(fs: &Fs, url: &str) -> Vec<(String, EntryType)> {
  let mut out: Vec<(String, EntryType)> = fs.readdir(url).await.unwrap().into_iter().map(|e| (e.name().to_owned(), e.entry_type())).collect();
  out.sort_by(|a, b| a.0.cmp(&b.0));
  out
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
    assert_eq!(resolve_path(rel, Some(&Url::parse(base_raw).unwrap())).unwrap().as_str(), exp, "base={base_raw} rel={rel}");
  }
  assert_eq!(resolve_path(vec!["dir".to_string(), "file name.txt".to_string()], Some(&base)).unwrap().as_str(), "memory:///workspace/dir/file%20name.txt");
  assert_eq!(resolve_path(vec!["sub".to_string()], Some(&Url::parse("mem:///").unwrap())).unwrap().as_str(), "mem:///sub");
  for bad in ["memory:///a?q=1", "memory:///a#frag", "memory:///a%2fb", "memory:///a%ZZb"] {
    assert_err!(assert_location(&Url::parse(bad).unwrap()), InvalidPath, "expected InvalidPath for {bad}");
  }
  for (raw, exp) in [
    ("memory:///workspace/dir/", "memory:///workspace/dir"),
    ("memory:///workspace/dir///", "memory:///workspace/dir"),
    ("memory:///workspace/file", "memory:///workspace/file"),
    ("memory:///", "memory:///"),
    ("file:///C:/", "file:///C:/"),
    ("file:///C:/dir/", "file:///C:/dir"),
  ] {
    assert_eq!(cordis_fs::strip_trailing_slash(&Url::parse(raw).unwrap()).as_str(), exp, "strip_trailing_slash({raw})");
  }
}

#[test]
fn glob_matcher_indexes_pruning_and_dos_caps() {
  let m = GlobMatcher::try_new(["src/**/*.ts", "README.md", "docs/", "*.json", "pkg/{a,b}/index.js"]).unwrap();
  for (path, ok) in [("src/app/main.ts", true), ("README.md", true), ("package.json", true), ("sub/package.json", false), ("pkg/a/index.js", true), ("pkg/b/index.js", true), ("pkg/c/index.js", false)]
  {
    assert_eq!(m.is_match(path), ok, "glob mismatch for {path}");
  }
  let ext = GlobMatcher::try_new(["**/*.{rs,toml}", "*.md"]).unwrap();
  for (path, ok) in [("a/b/c.rs", true), ("Cargo.toml", true), ("README.md", true), ("sub/README.md", false)] {
    assert_eq!(ext.is_match(path), ok);
  }
  assert_eq!(ext.max_depth(), None);
  let bounded = GlobMatcher::try_new(["src/a/*.rs", "src/b/c.rs"]).unwrap();
  assert!(bounded.max_depth() == Some(3) && bounded.is_match("src/a/lib.rs") && !bounded.is_match("src/a/sub/lib.rs"));

  for (pat, depth) in [
    ("src/**.rs", None),
    ("a**b", None),
    ("src/***", None),
    ("{a/**.rs,b/*.ts}", None),
    ("src/*.rs", Some(2)),
    ("{a/*.rs,b/c/*.ts}", Some(3)),
    (r"\*\*", Some(1)),
    (r"src/\*\*.rs", Some(2)),
    (r"src/\*\*/foo/*.rs", Some(4)),
    (r"src/\**.rs", Some(2)),
  ] {
    assert_eq!(GlobMatcher::try_new([pat]).unwrap().max_depth(), depth, "depth for {pat}");
  }
  for bad in [format!("{}a{}", "{".repeat(20), "}".repeat(20)), format!("{}*", "a".repeat(5000))] {
    assert_err!(GlobMatcher::try_new([bad]), InvalidPath);
  }
  assert!(!GlobMatcher::try_new(["foo\\"]).unwrap().is_match("foo\\"));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn glob_non_separated_globstar_finds_nested_files() {
  let fs = mounted_mem();
  mkdirs(&fs, &["memory:///ws/src/sub/deep", "memory:///ws/a/x"]).await;
  writes(&fs, &[("memory:///ws/src/top.rs", "top"), ("memory:///ws/src/sub/deep/file.rs", "deep"), ("memory:///ws/a/x/b", "ab")]).await;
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
fn glob_matcher_preserves_unmatched_closing_braces_in_escaped_literals() {
  for (pat, yes, no) in [
    (r"\a}", &["a}"][..], &["a", "a}}"][..]),
    (r"foo\ bar}", &["foo bar}"][..], &["foo bar", "foo\\ bar}"][..]),
    (r"\a}}", &["a}}"][..], &["a", "a}"][..]),
    (r"}\a", &["}a"][..], &["a", "a}"][..]),
    (r"\a}/", &["a}/"][..], &["a", "a/", "a}"][..]),
    ("a}", &["a}"][..], &["a"][..]),
    (r"\a}*", &["a}", "a}foo"][..], &["a", "afoo"][..]),
    ("{a,b}", &["a", "b"][..], &["a}", "b}", "{a,b}"][..]),
  ] {
    let m = GlobMatcher::try_new([pat]).unwrap_or_else(|e| panic!("pattern {pat:?} failed: {e}"));
    for p in yes {
      assert!(m.is_match(p), "expected {pat:?} to match {p:?}");
    }
    for p in no {
      assert!(!m.is_match(p), "expected {pat:?} NOT to match {p:?}");
    }
  }
  assert_eq!(GlobMatcher::try_new([r"\a}"]).unwrap().max_depth(), Some(1));
  assert_eq!(GlobMatcher::try_new([r"\a}/"]).unwrap().max_depth(), Some(1));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_glob_walk_and_copy_preserve_unmatched_closing_braces() {
  let fs = mounted_mem();
  mkdirs(&fs, &["memory:///ws/a}", "memory:///ws/a"]).await;
  writes(
    &fs,
    &[
      ("memory:///ws/f}", "brace"),
      ("memory:///ws/f", "plain"),
      ("memory:///ws/foo%20bar}", "space-brace"),
      ("memory:///ws/foo%20bar", "space-plain"),
      ("memory:///ws/d}}", "double-brace"),
      ("memory:///ws/d", "double-plain"),
      ("memory:///ws/}lead", "lead-brace"),
      ("memory:///ws/lead", "lead-plain"),
      ("memory:///ws/a}/inside.txt", "in-brace-dir"),
      ("memory:///ws/a/inside.txt", "in-plain-dir"),
    ],
  )
  .await;

  let glob_rels = |pats: &[&str]| {
    let fs = fs.clone();
    let pats: Vec<String> = pats.iter().map(|s| (*s).to_owned()).collect();
    async move {
      let mut rels: Vec<String> = fs.glob("memory:///ws/", pats).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
      rels.sort();
      rels
    }
  };
  assert_eq!(glob_rels(&[r"\f}"]).await, vec!["f}"]);
  assert_eq!(glob_rels(&[r"foo\ bar}"]).await, vec!["foo bar}"]);
  assert_eq!(glob_rels(&[r"\d}}"]).await, vec!["d}}"]);
  assert_eq!(glob_rels(&[r"}\lead"]).await, vec!["}lead"]);
  assert_eq!(glob_rels(&[r"\a}/"]).await, vec!["a}"]);
  assert_eq!(glob_rels(&[r"\f}*"]).await, vec!["f}"]);

  let mut walked: Vec<String> = fs
    .walk_with("memory:///ws/", WalkOptions { exclude: vec![r"\f}".into(), r"foo\ bar}".into(), r"\d}}".into(), r"}\lead".into(), r"\a}/".into()], ..WalkOptions::default() })
    .try_collect::<Vec<_>>()
    .await
    .unwrap()
    .into_iter()
    .map(|e| e.relative_path)
    .collect();
  walked.sort();
  assert_eq!(walked, vec!["a", "a/inside.txt", "d", "f", "foo bar", "lead"]);

  fs.copy_with(
    "memory:///ws/",
    "memory:///dst/",
    CopyOptions { recursive: true, exclude: vec![r"\f}".into(), r"foo\ bar}".into(), r"\d}}".into(), r"}\lead".into(), r"\a}/".into()], ..CopyOptions::default() },
  )
  .await
  .unwrap();
  let mut copied: Vec<String> = fs.walk("memory:///dst/").try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
  copied.sort();
  assert_eq!(copied, vec!["a", "a/inside.txt", "d", "f", "foo bar", "lead"]);
}

#[test]
fn watch_filter_and_temp_file_detection() {
  for (name, ok) in [(".cordis-0123456789ab.tmp", true), (".cordis-ABCDEF012345.TMP", true), (".cordis-short.tmp", false), ("main.rs", false)] {
    assert_eq!(is_temporary_file(name), ok);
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
  let (src_u, out_u, other_u) = (Url::parse("file:///app/src/main.rs").unwrap(), Url::parse("file:///app/out/bundle.js").unwrap(), Url::parse("file:///other/file.txt").unwrap());
  for (u, perm, ok) in [(&src_u, FsPermissionSet::READ, true), (&src_u, FsPermissionSet::WRITE, false), (&out_u, FsPermissionSet::WRITE, true), (&other_u, FsPermissionSet::READ, false)] {
    assert_eq!(policy.permits(u, perm), ok);
  }
  assert_eq!(policy.confinement_root(&src_u, FsPermissionSet::READ).unwrap().as_str(), "file:///app/src");
  assert!(policy.confinement_root(&other_u, FsPermissionSet::READ).is_none());
}

#[tokio::test]
async fn watcher_lifecycle_hooks_and_overflow() {
  let w = Arc::new(Watcher::new(Url::parse("memory:///w/").unwrap(), WatchOptions::default()));
  let (ready_hits, change_hits) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (rh, ch) = (Arc::clone(&ready_hits), Arc::clone(&change_hits));
  let _ur = w.on_ready(move || {
    rh.fetch_add(1, Ordering::SeqCst);
  });
  let (mut rx, _ue) = watch_rx(&w);
  let _uc = w.on_change(move |_| {
    ch.fetch_add(1, Ordering::SeqCst);
  });
  w.emit_ready();
  assert!(w.is_ready() && ready_hits.load(Ordering::SeqCst) == 1);
  for i in 0..4 {
    w.emit_event(WatchEvent { url: Url::parse(&format!("memory:///w/f{i}.txt")).unwrap(), kind: WatchEventKind::Create, from_url: None });
  }
  assert_eq!(change_hits.load(Ordering::SeqCst), 4);
  for i in 0..4 {
    assert!(recv_timeout(&mut rx).await.url.as_str().ends_with(&format!("f{i}.txt")));
  }
  w.dispose();
  assert!(w.is_closed());
  w.emit_event(WatchEvent { url: Url::parse("memory:///w/after.txt").unwrap(), kind: WatchEventKind::Create, from_url: None });
  assert_eq!(rx.try_recv().unwrap_err(), tokio::sync::mpsc::error::TryRecvError::Disconnected);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_crud_versions_symlinks_quotas_mounts_and_watch() {
  let mem = MemoryFs::new();
  mem.populate("memory:///proj/", &BTreeMap::from([("src".to_string(), MemoryTree::dir([("a.txt", MemoryTree::text("hello world")), ("b.rs", MemoryTree::text("fn main() {}"))]))])).unwrap();
  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::new(mem)).unwrap();

  assert_eq!(fs.read_text("memory:///proj/src/a.txt").await.unwrap(), "hello world");
  let fref = fs.file("memory:///proj/src/a.txt").unwrap();
  assert_eq!(fref.slice(Some(0), Some(5)).text().await.unwrap(), "hello");
  assert_eq!(fref.slice(Some(-5), None).text().await.unwrap(), "world");

  let ver = fs.stat("memory:///proj/src/a.txt").await.unwrap().version.unwrap();
  assert_err!(fs.write_file_with("memory:///proj/src/a.txt", "nope", WriteOptions { if_match: Some("wrong".into()), ..Default::default() }).await, VersionMismatch);
  fs.write_file_with("memory:///proj/src/a.txt", "updated", WriteOptions { if_match: Some(ver), ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text("memory:///proj/src/a.txt").await.unwrap(), "updated");

  fs.write_file_with("memory:///proj/new.txt", "abc", WriteOptions { exclusive: true, ..Default::default() }).await.unwrap();
  assert_err!(fs.write_file_with("memory:///proj/new.txt", "def", WriteOptions { exclusive: true, ..Default::default() }).await, AlreadyExists);

  let new_ref = fs.file("memory:///proj/new.txt").unwrap();
  new_ref.write_with("123", WriteOptions { append: true, ..Default::default() }).await.unwrap();
  assert_eq!(new_ref.text().await.unwrap(), "abc123");
  fs.truncate("memory:///proj/new.txt", 4).await.unwrap();
  assert_eq!(new_ref.text().await.unwrap(), "abc1");
  fs.set_permissions("memory:///proj/new.txt", 0o600).await.unwrap();
  set_mtime(&fs, "memory:///proj/new.txt", 1_700_000_000_000).await;
  let st2 = fs.stat("memory:///proj/new.txt").await.unwrap();
  assert!(st2.mode == Some(0o600) && st2.mtime_ms == 1_700_000_000_000);

  fs.symlink("a.txt", "memory:///proj/src/link.txt").await.unwrap();
  assert_eq!(fs.lstat("memory:///proj/src/link.txt").await.unwrap().entry_type, EntryType::Symlink);
  assert_eq!(fs.stat("memory:///proj/src/link.txt").await.unwrap().entry_type, EntryType::File);
  assert_eq!(fs.realpath("memory:///proj/src/link.txt").await.unwrap().as_str(), "memory:///proj/src/a.txt");
  fs.symlink("loop_b", "memory:///proj/src/loop_a").await.unwrap();
  fs.symlink("loop_a", "memory:///proj/src/loop_b").await.unwrap();
  assert_err!(fs.stat("memory:///proj/src/loop_a").await, InvalidPath);

  let matches: Vec<_> = fs.glob("memory:///proj/", ["**/*.rs"]).filter_map(|r| async { r.ok() }).collect().await;
  assert!(matches.len() == 1 && matches[0].url.as_str().ends_with("/src/b.rs"));
  let batch = fs.resolve_and_stat_batch(&[Url::parse("memory:///proj/src/a.txt").unwrap(), Url::parse("memory:///proj/missing.txt").unwrap()], StatOptions::default()).await.unwrap();
  assert!(batch[0].is_ok());
  assert_err!(batch[1].as_ref(), NotFound);

  let watcher = fs.watch("memory:///proj/src/").unwrap();
  let (mut wrx, _unsub) = watch_rx(&watcher);
  fs.write_file("memory:///proj/src/watched.txt", "hi").await.unwrap();
  let ev = recv_timeout(&mut wrx).await;
  assert!(ev.kind == WatchEventKind::Create && ev.url.as_str().ends_with("/watched.txt"));
  watcher.dispose();

  fs.copy("memory:///proj/src/a.txt", "memory:///proj/src/copy.txt").await.unwrap();
  fs.rename("memory:///proj/src/copy.txt", "memory:///proj/src/moved.txt").await.unwrap();
  assert!(fs.exists("memory:///proj/src/moved.txt").await.unwrap());
  fs.remove("memory:///proj/src/moved.txt").await.unwrap();
  assert!(!fs.exists("memory:///proj/src/moved.txt").await.unwrap());

  assert_eq!(fs.scope(|s| async move { s.read_text("memory:///proj/src/a.txt").await }).await.unwrap(), "updated");
  assert_eq!(Fs::with_base_url("memory:///proj/src/").unwrap().resolve("a.txt").unwrap().as_str(), "memory:///proj/src/a.txt");

  {
    let _tmp_mount = fs.mount("mem2:", Arc::new(MemoryFs::new())).unwrap();
    fs.write_file("mem2:///x.txt", "mounted").await.unwrap();
    assert_eq!(fs.read_text("mem2:///x.txt").await.unwrap(), "mounted");
  }
  assert_err!(fs.read_text("mem2:///x.txt").await, NoProvider);

  fs.mkdir_all("memory:///proj/deep/a/b").await.unwrap();
  fs.remove_with("memory:///proj/deep", RemoveOptions { recursive: true, force: false }).await.unwrap();
  assert!(!fs.exists("memory:///proj/deep").await.unwrap());
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn policy_enforces_and_redacts_on_memory_fs() {
  let fs = mounted_mem();
  mkdirs(&fs, &["memory:///root/allowed", "memory:///root/secret"]).await;
  writes(&fs, &[("memory:///root/allowed/ok.txt", "ok"), ("memory:///root/secret/pw.txt", "top-secret")]).await;
  fs.symlink("../secret/pw.txt", "memory:///root/allowed/escape").await.unwrap();

  let restricted = fs.with_intercept(FsIntercept::allow("memory:///root/allowed/", FsPermissionSet::READ)).unwrap();
  assert_eq!(restricted.read_text("memory:///root/allowed/ok.txt").await.unwrap(), "ok");
  let err = restricted.read_text("memory:///root/allowed/escape").await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert!(!err.message.contains("secret/pw.txt"), "error leaked target path: {}", err.message);
  assert_err!(restricted.write_file("memory:///root/allowed/ok.txt", "mut").await, InterceptDenied);
  assert!(restricted.file("memory:///root/allowed/ok.txt").unwrap().stream_with(None).is_ok());
}

#[test]
fn copy_options_defaults_and_serde() {
  let def = CopyOptions::default();
  assert_eq!(
    def,
    CopyOptions { recursive: false, force: true, error_on_exist: false, exclusive: false, atomic: false, dereference: false, preserve_timestamps: false, exclude: Vec::new(), filter: None }
  );
  for (json, exp) in [
    ("{}", def.clone()),
    (r#"{"recursive":true}"#, CopyOptions { recursive: true, ..def.clone() }),
    (r#"{"force":false,"error_on_exist":true}"#, CopyOptions { force: false, error_on_exist: true, ..def.clone() }),
    (r#"{"exclusive":true,"atomic":true}"#, CopyOptions { exclusive: true, atomic: true, ..def.clone() }),
    (r#"{"dereference":true,"preserve_timestamps":true}"#, CopyOptions { dereference: true, preserve_timestamps: true, ..def.clone() }),
    (r#"{"recursive":true,"exclude":["*.log","node_modules/"]}"#, CopyOptions { recursive: true, exclude: vec!["*.log".into(), "node_modules/".into()], ..def.clone() }),
  ] {
    assert_eq!(serde_json::from_str::<CopyOptions>(json).unwrap(), exp);
  }
  let with_filter = CopyOptions::default().filter(|e| e.depth == 0);
  assert!(with_filter.filter.is_some());
  assert!(format!("{with_filter:?}").contains("filter: Some(<fn>)"));
  assert_eq!(with_filter, with_filter.clone());
  assert_ne!(with_filter, CopyOptions::default().filter(|e| e.depth == 0));
  assert_ne!(with_filter, def);
  let ser = serde_json::to_string(&with_filter).unwrap();
  assert!(!ser.contains("filter"));
  assert_eq!(serde_json::from_str::<CopyOptions>(&ser).unwrap(), def);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_and_cross_mount_copy_policies_and_recursive_merge() {
  let fs = mounted_mem();
  let _m2 = fs.mount("mem2:", Arc::new(MemoryFs::new())).unwrap();

  fs.write_file("memory:///src.txt", "new-data").await.unwrap();
  for (dst, orig) in [("memory:///dst.txt", "old"), ("mem2:///dst.txt", "keep")] {
    fs.write_file(dst, orig).await.unwrap();
    assert_eq!(fs.copy_with("memory:///src.txt", dst, CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
    assert_eq!(fs.read_text(dst).await.unwrap(), orig);
    assert_err!(fs.copy_with("memory:///src.txt", dst, CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await, AlreadyExists);
    assert_eq!(fs.read_text(dst).await.unwrap(), orig);
    assert_eq!(fs.copy_with("memory:///src.txt", dst, CopyOptions::default()).await.unwrap(), 8);
    assert_eq!(fs.read_text(dst).await.unwrap(), "new-data");
  }

  mkdirs(&fs, &["memory:///src_dir/sub", "memory:///dst_dir/sub", "mem2:///merged"]).await;
  writes(
    &fs,
    &[
      ("memory:///src_dir/shared.txt", "from-src"),
      ("memory:///src_dir/sub/added.txt", "added"),
      ("memory:///dst_dir/existing.txt", "untouched"),
      ("memory:///dst_dir/shared.txt", "from-dst"),
      ("mem2:///merged/shared.txt", "m2-orig"),
      ("mem2:///merged/pre.txt", "stay"),
    ],
  )
  .await;
  fs.symlink("shared.txt", "memory:///src_dir/link.txt").await.unwrap();
  fs.symlink("existing.txt", "memory:///dst_dir/link.txt").await.unwrap();

  assert_eq!(fs.copy_with("memory:///src_dir", "memory:///dst_dir", CopyOptions { recursive: true, force: false, ..Default::default() }).await.unwrap(), 5);
  assert_eq!(fs.read_text("memory:///dst_dir/existing.txt").await.unwrap(), "untouched");
  assert_eq!(fs.read_text("memory:///dst_dir/shared.txt").await.unwrap(), "from-dst");
  assert_eq!(fs.read_text("memory:///dst_dir/sub/added.txt").await.unwrap(), "added");
  assert_eq!(fs.read_link("memory:///dst_dir/link.txt").await.unwrap(), "existing.txt");

  assert_err!(fs.copy_with("memory:///src_dir", "memory:///dst_dir", CopyOptions { recursive: true, force: false, error_on_exist: true, ..Default::default() }).await, AlreadyExists);
  assert_eq!(fs.read_text("memory:///dst_dir/shared.txt").await.unwrap(), "from-dst");

  assert_eq!(fs.copy_with("memory:///src_dir", "memory:///dst_dir", CopyOptions { recursive: true, ..Default::default() }).await.unwrap(), 13);
  assert_eq!(fs.read_text("memory:///dst_dir/existing.txt").await.unwrap(), "untouched");
  assert_eq!(fs.read_text("memory:///dst_dir/shared.txt").await.unwrap(), "from-src");
  assert_eq!(fs.read_link("memory:///dst_dir/link.txt").await.unwrap(), "shared.txt");

  assert_eq!(fs.copy_with("memory:///src_dir", "mem2:///merged", CopyOptions { recursive: true, force: false, ..Default::default() }).await.unwrap(), 5);
  assert_eq!(fs.read_text("mem2:///merged/pre.txt").await.unwrap(), "stay");
  assert_eq!(fs.read_text("mem2:///merged/shared.txt").await.unwrap(), "m2-orig");
  assert_eq!(fs.read_text("mem2:///merged/sub/added.txt").await.unwrap(), "added");

  fs.write_file("memory:///collide_file", "not-a-dir").await.unwrap();
  assert_err!(fs.copy_with("memory:///src_dir", "memory:///collide_file", CopyOptions { recursive: true, ..Default::default() }).await, NotADirectory);
  assert_eq!(fs.read_text("memory:///collide_file").await.unwrap(), "not-a-dir");
  assert_err!(fs.copy_with("memory:///src.txt", "memory:///dst_dir", CopyOptions { force: false, ..Default::default() }).await, IsADirectory);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn fileref_lifecycle_and_slice_guards_on_memory_fs() {
  let fs = mounted_mem();
  fs.mkdir_all("memory:///work").await.unwrap();
  fs.write_file("memory:///work/a.txt", "hello world").await.unwrap();
  let a = fs.file("memory:///work/a.txt").unwrap();
  assert_eq!(a.text().await.unwrap(), "hello world");

  let sl = a.slice(Some(0), Some(5));
  assert_eq!(sl.text().await.unwrap(), "hello");
  assert_err!(sl.write("nope").await, InvalidPath);

  a.write("updated").await.unwrap();
  assert_eq!(a.text().await.unwrap(), "updated");

  let ro = fs.with_intercept(FsIntercept::allow("memory:///work/", FsPermissionSet::READ)).unwrap();
  let ro_a = ro.file("memory:///work/a.txt").unwrap();
  assert_eq!(ro_a.text().await.unwrap(), "updated");
  assert_err!(ro_a.write("denied").await, InterceptDenied);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn mount_prefix_matching_and_memory_dir_rename_watch_and_depth() {
  assert!(assert_location(&Url::parse("memory:///ok/file%20name.txt").unwrap()).is_ok());
  for bad in ["memory:///bad%2Fslash", "memory:///bad%FFutf8", "memory:///bad%2"] {
    assert_err!(assert_location(&Url::parse(bad).unwrap()), InvalidPath);
  }

  let fs = Fs::new();
  let _m = fs.mount("memory:///app", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///app/sub/inner").await.unwrap();
  assert!(fs.stat("memory:///app").await.is_ok() && fs.stat("memory:///app/").await.is_ok());
  assert_err!(fs.stat("memory:///app2/x").await, NoProvider);

  let f = CompiledWatchFilter::compile(&WatchFilter::Patterns(vec!["**/*.ts".into(), "!src/gen/**".into(), "src/gen/keep.ts".into()])).unwrap();
  assert!(f.matches("src/index.ts", false) && !f.matches("src/gen/skip.ts", false) && f.matches("src/gen/keep.ts", false));

  writes(&fs, &[("memory:///app/sub/a.txt", "hello"), ("memory:///app/sub/inner/b.txt", "world")]).await;
  let watcher = fs.watch("memory:///app/").unwrap();
  let (mut rx, _unsub) = watch_rx(&watcher);
  fs.rename("memory:///app/sub", "memory:///app/moved").await.unwrap();
  assert_eq!(fs.read_text("memory:///app/moved/inner/b.txt").await.unwrap(), "world");
  assert!(!fs.exists("memory:///app/sub").await.unwrap());
  let mut events = Vec::new();
  for _ in 0..4 {
    events.push(recv_timeout(&mut rx).await);
  }
  assert_eq!(rx.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty));
  assert!(events.iter().any(|e| { e.kind == WatchEventKind::RenameDir && e.url.as_str().ends_with("/moved/") && e.from_url.as_ref().is_some_and(|u| u.as_str().ends_with("/sub/")) }));
  assert!(
    events.iter().any(|e| { e.kind == WatchEventKind::Rename && e.url.as_str().ends_with("/moved/inner/b.txt") && e.from_url.as_ref().is_some_and(|u| u.as_str().ends_with("/sub/inner/b.txt")) })
  );
  watcher.dispose();
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn copy_tree_reroutes_nested_mounts_for_source_and_destination() {
  let fs = Fs::new();
  let _m_root = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///src/nested").await.unwrap();
  writes(&fs, &[("memory:///src/top.txt", "top"), ("memory:///src/nested/decoy.txt", "decoy")]).await;

  let m_src = fs.mount("memory:///src/nested", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///src/nested").await.unwrap();
  fs.write_file("memory:///src/nested/real.txt", "from-nested").await.unwrap();
  let m_dst = fs.mount("memory:///dst/nested", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///dst/nested").await.unwrap();

  assert_eq!(fs.copy_with("memory:///src", "memory:///dst", CopyOptions { recursive: true, ..Default::default() }).await.unwrap(), 14);
  assert_eq!(fs.read_text("memory:///dst/top.txt").await.unwrap(), "top");
  assert_eq!(fs.read_text("memory:///dst/nested/real.txt").await.unwrap(), "from-nested");
  assert!(!fs.exists("memory:///dst/nested/decoy.txt").await.unwrap());

  drop((m_dst, m_src));
  assert!(!fs.exists("memory:///dst/nested/real.txt").await.unwrap());
  assert_eq!(fs.read_text("memory:///src/nested/decoy.txt").await.unwrap(), "decoy");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_hard_link_not_supported_and_policy() {
  let fs = mounted_mem();
  let _m2 = fs.mount("mem2:", Arc::new(MemoryFs::new())).unwrap();
  fs.write_file("memory:///a.txt", "hello").await.unwrap();
  assert_err!(fs.hard_link("memory:///a.txt", "memory:///b.txt").await, NotSupported);
  assert_err!(fs.hard_link("memory:///a.txt", "mem2:///x.txt").await, CrossesDevices);

  mkdirs(&fs, &["memory:///ro", "memory:///rw"]).await;
  fs.write_file("memory:///ro/src.txt", "secret").await.unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow("memory:///ro/", FsPermissionSet::READ).with_rule("memory:///rw/", FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
  assert_err!(scoped.hard_link("memory:///ro/src.txt", "memory:///rw/esc.txt").await, InterceptDenied);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn encoded_dot_segments_rejected_and_dot_names_allowed() {
  let bad_encoded =
    ["memory:a/%2e", "memory:a/%2e/b", "memory:a/%2E/b", "memory:a/%2e%2e", "memory:a/%2e%2e/b", "memory:a/.%2e/b", "memory:a/%2e./b", "memory:a/%2E%2E/b", "memory:a/%2e%2E", "memory:%2E"];
  for raw in bad_encoded {
    assert!(Url::parse(raw).unwrap().path().contains('%'), "expected percent-encoded segment in {raw}");
  }
  let bad_urls: Vec<&str> = bad_encoded.iter().copied().chain(["memory:a/../b", "memory:a/./b", "memory:.", "memory:.."]).collect();
  for &raw in &bad_urls {
    assert_err!(assert_location(&Url::parse(raw).unwrap()), InvalidPath, "assert_location {raw}");
  }
  for raw in ["memory:///.env", "memory:///..foo", "memory:///dir/file%2etxt", "memory:///dir/%2eenv", "memory:///dir/..bar/file%2etxt", "memory:a/.env", "memory:a/..foo", "memory:a/file%2etxt"] {
    assert!(assert_location(&Url::parse(raw).unwrap()).is_ok(), "assert_location {raw}");
  }

  let mem = Arc::new(MemoryFs::new());
  let ctx = OpContext::unconfined();
  let fs_quota = Fs::new();
  let _qguard = fs_quota.mount("memory:", Arc::clone(&mem) as _).unwrap();
  for &raw in &bad_urls {
    let url = Url::parse(raw).unwrap();
    assert_err!(fs_quota.mkdir_all(raw).await, InvalidPath, "Fs::mkdir_all {raw}");
    assert_err!(mem.mkdir(url.clone(), true, &ctx).await, InvalidPath, "mkdir(true) {raw}");
    assert_err!(mem.mkdir(url.clone(), false, &ctx).await, InvalidPath, "mkdir(false) {raw}");
    assert_err!(mem.stat(url.clone(), true, &ctx).await, InvalidPath, "stat {raw}");
    assert_err!(mem.realpath(url.clone(), &ctx).await, InvalidPath, "realpath {raw}");
    assert_err!(mem.resolve_watch_url(&url).unwrap(), InvalidPath, "resolve_watch_url {raw}");
    assert_eq!(mem.watch(Arc::new(Watcher::new(url, WatchOptions::default()))).err().unwrap().code, FsErrorCode::InvalidPath, "watch {raw}");
    assert_err!(mem.populate("memory:///", &BTreeMap::from([(raw.to_string(), MemoryTree::text("bad"))])), InvalidPath, "populate {raw}");
  }
  assert_err!(mem.mkdir(Url::parse("memory:a/b%2fc").unwrap(), true, &ctx).await, InvalidPath);
  mem.mkdir(Url::parse("memory:///.env").unwrap(), false, &ctx).await.unwrap();
  mem.mkdir(Url::parse("memory:///..foo").unwrap(), false, &ctx).await.unwrap();

  let fs = Fs::new();
  let mem2 = Arc::new(MemoryFs::new());
  let _guard = fs.mount("memory:", Arc::clone(&mem2) as _).unwrap();
  assert_eq!(mem2.resolve_watch_url(&Url::parse("memory:///uncreated/a/b").unwrap()).unwrap().unwrap().as_str(), "memory:///uncreated/a/b");
  mkdirs(&fs, &["memory:///base/dir", "memory:///base/target"]).await;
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
  mkdirs(&fs, &["memory:///real/target", "memory:///links/nested"]).await;
  fs.symlink("../real/target", "memory:///links/to_target").await.unwrap();
  fs.symlink("../to_target", "memory:///links/nested/chain").await.unwrap();

  let watcher = fs.watch("memory:///real/target/").unwrap();
  let (mut rx, _unsub) = watch_rx(&watcher);
  for (op_all, path, exps) in [
    (false, "memory:///links/to_target/sub1", &["memory:///real/target/sub1/"][..]),
    (true, "memory:///links/nested/chain/a/b/c", &["memory:///real/target/a/", "memory:///real/target/a/b/", "memory:///real/target/a/b/c/"][..]),
    (false, "memory:///real/target/direct", &["memory:///real/target/direct/"][..]),
  ] {
    if op_all {
      fs.mkdir_all(path).await.unwrap();
    } else {
      fs.mkdir(path).await.unwrap();
    }
    for &exp in exps {
      let ev = recv_timeout(&mut rx).await;
      assert_eq!((ev.kind, ev.url.as_str()), (WatchEventKind::CreateDir, exp));
    }
  }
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
  let branch_dir_url = format!("memory:///{}/branch/leaf", (0..32).map(|i| format!("d{i}")).collect::<Vec<_>>().join("/"));

  mkdirs(&fs, &[&deep_dir_url, &deep_dir_url, &branch_dir_url]).await;
  fs.write_file(deep_file_url.as_str(), "hello-deep-memory").await.unwrap();
  assert_eq!(fs.read_text(deep_file_url.as_str()).await.unwrap(), "hello-deep-memory");
  fs.set_permissions(deep_file_url.as_str(), 0o600).await.unwrap();
  set_mtime(&fs, &deep_file_url, 1_700_000_000_000).await;
  let st = fs.stat(deep_file_url.as_str()).await.unwrap();
  assert!(st.entry_type == EntryType::File && st.size == 17 && st.mode == Some(0o600) && st.mtime_ms == 1_700_000_000_000);
  fs.truncate(deep_file_url.as_str(), 10).await.unwrap();
  assert_eq!(fs.read_text(deep_file_url.as_str()).await.unwrap(), "hello-deep");

  let (cp_url, mv_url) = (format!("{deep_dir_url}/copy.txt"), format!("{deep_dir_url}/moved.txt"));
  assert_eq!(fs.copy(deep_file_url.as_str(), cp_url.as_str()).await.unwrap(), 10);
  fs.rename(cp_url.as_str(), mv_url.as_str()).await.unwrap();
  assert_eq!(fs.read_text(mv_url.as_str()).await.unwrap(), "hello-deep");
  fs.remove(mv_url.as_str()).await.unwrap();
  assert!(!fs.exists(mv_url.as_str()).await.unwrap());

  let sibling_file = format!("{branch_dir_url}/target.txt");
  fs.write_file(sibling_file.as_str(), "via-symlink").await.unwrap();
  let up = vec![".."; depth - 32].join("/");
  let (rel_link, abs_link, dir_link) = (format!("{deep_dir_url}/rel_link"), format!("{deep_dir_url}/abs_link"), format!("{deep_dir_url}/dir_link"));
  fs.symlink(format!("{up}/branch/leaf/target.txt"), rel_link.as_str()).await.unwrap();
  assert_eq!(fs.read_text(rel_link.as_str()).await.unwrap(), "via-symlink");
  assert_eq!(fs.realpath(rel_link.as_str()).await.unwrap().as_str(), sibling_file);

  fs.symlink(format!("/{deep_dir}/leaf.txt"), abs_link.as_str()).await.unwrap();
  assert_eq!(fs.read_text(abs_link.as_str()).await.unwrap(), "hello-deep");
  assert_eq!(fs.realpath(abs_link.as_str()).await.unwrap().as_str(), deep_file_url);

  fs.symlink(format!("{up}/branch/leaf"), dir_link.as_str()).await.unwrap();
  fs.mkdir_all(format!("{dir_link}/sub1/sub2")).await.unwrap();
  assert_eq!(fs.stat(format!("{branch_dir_url}/sub1/sub2")).await.unwrap().entry_type, EntryType::Directory);

  let (self_loop, loop_a, loop_b) = (format!("{deep_dir_url}/self_loop"), format!("{deep_dir_url}/loop_a"), format!("{deep_dir_url}/loop_b"));
  fs.symlink("self_loop", self_loop.as_str()).await.unwrap();
  assert_err!(fs.read_text(self_loop.as_str()).await, InvalidPath);
  assert_err!(fs.realpath(self_loop.as_str()).await, InvalidPath);
  fs.symlink("loop_b", loop_a.as_str()).await.unwrap();
  fs.symlink("loop_a", loop_b.as_str()).await.unwrap();
  assert_err!(fs.stat(loop_a.as_str()).await, InvalidPath);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn cross_mount_nested_dir_rename_and_trailing_slash_symlink_parity() {
  let fs = Fs::new();
  let _outer = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
  let _nested = fs.mount("memory:///src/nested", Arc::new(MemoryFs::new())).unwrap();
  let _other = fs.mount("other:", Arc::new(MemoryFs::new())).unwrap();

  mkdirs(&fs, &["memory:///src", "memory:///src/nested", "memory:///real_dir"]).await;
  writes(&fs, &[("memory:///src/file.txt", "outer-file"), ("memory:///src/nested/existing.txt", "nested-file"), ("memory:///real_dir/keep.txt", "precious")]).await;

  assert_err!(fs.rename("memory:///src", "memory:///src/nested/dest").await, InvalidPath);
  assert_err!(fs.rename("memory:///src/", "memory:///src/nested/").await, InvalidPath);
  assert!(!fs.exists("memory:///src/nested/dest").await.unwrap());
  assert_eq!(fs.read_text("memory:///src/file.txt").await.unwrap(), "outer-file");
  assert_eq!(fs.read_text("memory:///src/nested/existing.txt").await.unwrap(), "nested-file");

  fs.symlink("real_dir", "memory:///dir_link").await.unwrap();
  assert_err!(fs.remove("memory:///dir_link/").await, NotADirectory);
  assert_err!(fs.remove_all("memory:///dir_link/").await, NotADirectory);
  for (from, to) in [("memory:///dir_link/", "memory:///moved"), ("memory:///dir_link", "memory:///moved/"), ("memory:///dir_link/", "other:///moved"), ("memory:///dir_link", "other:///moved/")] {
    assert_err!(fs.rename(from, to).await, NotADirectory);
  }
  assert_eq!(fs.lstat("memory:///dir_link").await.unwrap().entry_type, EntryType::Symlink);
  assert_eq!(fs.read_text("memory:///real_dir/keep.txt").await.unwrap(), "precious");
  assert!(!fs.exists("memory:///moved").await.unwrap() && !fs.exists("other:///moved").await.unwrap());
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_dir_index_consistency_across_mutations() {
  let mem = Arc::new(MemoryFs::new());
  mem
    .populate("memory:///ws/", &BTreeMap::from([("alpha".to_string(), MemoryTree::dir([("a.txt", MemoryTree::text("a")), ("sub", MemoryTree::dir([("nested.txt", MemoryTree::text("n"))]))]))]))
    .unwrap();
  let fs = Fs::new();
  let _guard = fs.mount("memory:", mem).unwrap();

  assert_eq!(readdir_names(&fs, "memory:///ws/").await, vec![("alpha".into(), EntryType::Directory)]);
  assert_eq!(readdir_names(&fs, "memory:///ws/alpha/").await, vec![("a.txt".into(), EntryType::File), ("sub".into(), EntryType::Directory)]);
  assert_eq!(readdir_names(&fs, "memory:///ws/alpha/sub/").await, vec![("nested.txt".into(), EntryType::File)]);

  fs.write_file("memory:///ws/alpha/a.txt", "a2").await.unwrap();
  fs.copy("memory:///ws/alpha/a.txt", "memory:///ws/alpha/copy.txt").await.unwrap();
  fs.symlink("a.txt", "memory:///ws/alpha/link.txt").await.unwrap();
  fs.mkdir("memory:///ws/empty_dst").await.unwrap();
  let full_alpha = vec![("a.txt".into(), EntryType::File), ("copy.txt".into(), EntryType::File), ("link.txt".into(), EntryType::Symlink), ("sub".into(), EntryType::Directory)];
  assert_eq!(readdir_names(&fs, "memory:///ws/alpha/").await, full_alpha);

  assert_err!(fs.remove("memory:///ws/alpha").await, DirectoryNotEmpty);
  assert_err!(fs.rename("memory:///ws/empty_dst", "memory:///ws/alpha").await, DirectoryNotEmpty);

  fs.rename("memory:///ws/alpha", "memory:///ws/empty_dst").await.unwrap();
  assert_eq!(readdir_names(&fs, "memory:///ws/").await, vec![("empty_dst".into(), EntryType::Directory)]);
  assert_eq!(readdir_names(&fs, "memory:///ws/empty_dst/").await, full_alpha);
  assert_eq!(readdir_names(&fs, "memory:///ws/empty_dst/sub/").await, vec![("nested.txt".into(), EntryType::File)]);

  fs.mkdir("memory:///ws/alpha").await.unwrap();
  fs.write_file("memory:///ws/alpha/tmp.txt", "x").await.unwrap();
  assert_err!(fs.remove("memory:///ws/alpha").await, DirectoryNotEmpty);
  fs.remove("memory:///ws/alpha/tmp.txt").await.unwrap();
  assert_eq!(readdir_names(&fs, "memory:///ws/alpha/").await, vec![]);
  fs.remove("memory:///ws/alpha").await.unwrap();
  assert_eq!(readdir_names(&fs, "memory:///ws/").await, vec![("empty_dst".into(), EntryType::Directory)]);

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
  let (dir_count, files_per_dir) = (300usize, 8usize);
  let root_map: BTreeMap<_, _> = (0..dir_count).map(|d| (format!("d{d:03}"), MemoryTree::Dir((0..files_per_dir).map(|f| (format!("f{f}.txt"), MemoryTree::text("v"))).collect()))).collect();
  mem.populate("memory:///bulk/", &root_map).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("memory:", mem).unwrap();
  assert_eq!(fs.walk("memory:///bulk/").collect::<Vec<_>>().await.into_iter().filter(Result::is_ok).count(), dir_count * (files_per_dir + 1));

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
  let default_mem = Arc::new(MemoryFs::new());
  assert_eq!(default_mem.max_file_bytes(), MemoryFs::DEFAULT_MAX_FILE_BYTES);
  let fs = Fs::new();
  let _g1 = fs.mount("memory:", default_mem).unwrap();

  fs.write_file("memory:///f.bin", "hello").await.unwrap();
  let before = fs.stat("memory:///f.bin").await.unwrap();
  assert_err!(fs.truncate("memory:///f.bin", u64::MAX).await, PermissionDenied);
  assert_err!(fs.truncate("memory:///f.bin", MemoryFs::DEFAULT_MAX_FILE_BYTES + 1).await, PermissionDenied);
  let after = fs.stat("memory:///f.bin").await.unwrap();
  assert!(after.size == before.size && after.version == before.version && fs.read_text("memory:///f.bin").await.unwrap() == "hello");

  assert_err!(fs.truncate("memory:///missing.bin", u64::MAX).await, NotFound);
  fs.mkdir("memory:///dir").await.unwrap();
  assert_err!(fs.truncate("memory:///dir", u64::MAX).await, IsADirectory);

  let capped_mem = Arc::new(MemoryFs::with_max_file_bytes(16));
  assert_eq!(capped_mem.max_file_bytes(), 16);
  assert_err!(capped_mem.populate("capped:///", &BTreeMap::from([("too_big.bin".into(), MemoryTree::bytes(vec![b'x'; 17]))])), PermissionDenied);
  capped_mem.populate("capped:///", &BTreeMap::from([("exact.bin".into(), MemoryTree::bytes(vec![b'a'; 16]))])).unwrap();
  let _g2 = fs.mount("capped:", capped_mem).unwrap();
  assert_eq!(fs.read_bytes("capped:///exact.bin").await.unwrap().len(), 16);

  assert_err!(fs.write_file("capped:///new.bin", vec![b'z'; 17]).await, PermissionDenied);
  assert!(!fs.exists("capped:///new.bin").await.unwrap());

  fs.write_file("capped:///grow.bin", "0123456789").await.unwrap();
  let v0 = fs.stat("capped:///grow.bin").await.unwrap().version;
  assert_err!(fs.write_file_with("capped:///grow.bin", "abcdefg", WriteOptions { append: true, ..Default::default() }).await, PermissionDenied);
  assert!(fs.read_text("capped:///grow.bin").await.unwrap() == "0123456789" && fs.stat("capped:///grow.bin").await.unwrap().version == v0);

  fs.write_file_with("capped:///grow.bin", "abcdef", WriteOptions { append: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text("capped:///grow.bin").await.unwrap(), "0123456789abcdef");
  assert_err!(fs.truncate("capped:///grow.bin", 17).await, PermissionDenied);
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

  fs.write_file("memory:///big.bin", "0123456789abcdef").await.unwrap();
  assert_err!(fs.rename("memory:///big.bin", "capped:///absent.bin").await, PermissionDenied);
  assert!(!fs.exists("capped:///absent.bin").await.unwrap() && fs.read_text("memory:///big.bin").await.unwrap() == "0123456789abcdef");

  fs.write_file("capped:///existing.bin", "keep").await.unwrap();
  assert_err!(fs.rename("memory:///big.bin", "capped:///existing.bin").await, PermissionDenied);
  assert!(fs.read_text("capped:///existing.bin").await.unwrap() == "keep" && fs.read_text("memory:///big.bin").await.unwrap() == "0123456789abcdef");

  mkdirs(&fs, &["memory:///src_dir/sub", "other:///empty_dst", "memory:///src2", "other:///non_empty", "memory:///rb_src", "capped:///empty_keep"]).await;
  writes(
    &fs,
    &[
      ("memory:///src_dir/a.txt", "alpha"),
      ("memory:///src_dir/sub/b.txt", "beta"),
      ("memory:///src2/x.txt", "x"),
      ("other:///non_empty/keep.txt", "stay"),
      ("other:///plain_file", "not-a-dir"),
      ("memory:///rb_src/a_ok.txt", "ok"),
      ("memory:///rb_src/z_too_big.txt", "0123456789"),
    ],
  )
  .await;

  fs.rename("memory:///src_dir", "other:///empty_dst").await.unwrap();
  assert!(!fs.exists("memory:///src_dir").await.unwrap());
  assert_eq!(fs.read_text("other:///empty_dst/a.txt").await.unwrap(), "alpha");
  assert_eq!(fs.read_text("other:///empty_dst/sub/b.txt").await.unwrap(), "beta");

  assert_err!(fs.rename("memory:///src2", "other:///non_empty").await, DirectoryNotEmpty);
  assert!(fs.read_text("memory:///src2/x.txt").await.unwrap() == "x" && fs.read_text("other:///non_empty/keep.txt").await.unwrap() == "stay");

  assert_err!(fs.rename("memory:///src2", "other:///plain_file").await, NotADirectory);
  assert!(fs.read_text("memory:///src2/x.txt").await.unwrap() == "x" && fs.read_text("other:///plain_file").await.unwrap() == "not-a-dir");

  assert_err!(fs.rename("memory:///rb_src", "capped:///empty_keep").await, PermissionDenied);
  assert_eq!(fs.stat("capped:///empty_keep").await.unwrap().entry_type, EntryType::Directory);
  assert!(fs.readdir("capped:///empty_keep/").await.unwrap().is_empty(), "rollback must preserve pre-existing empty dir");
  assert!(fs.read_text("memory:///rb_src/a_ok.txt").await.unwrap() == "ok" && fs.read_text("memory:///rb_src/z_too_big.txt").await.unwrap() == "0123456789");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_cow_isolation_after_copy_with_append_and_truncate() {
  let fs = mounted_mem();
  let payload = vec![b'A'; 256 * 1024];
  fs.write_file("memory:///src.bin", payload.clone()).await.unwrap();
  for dst in ["memory:///dst_append.bin", "memory:///dst_trunc.bin", "memory:///dst_keep.bin"] {
    assert_eq!(fs.copy("memory:///src.bin", dst).await.unwrap(), payload.len() as u64);
  }

  fs.write_file_with("memory:///dst_append.bin", b"-tail".to_vec(), WriteOptions { append: true, ..Default::default() }).await.unwrap();
  assert!(fs.read_bytes("memory:///src.bin").await.unwrap() == payload && fs.read_bytes("memory:///dst_keep.bin").await.unwrap() == payload);
  let appended = fs.read_bytes("memory:///dst_append.bin").await.unwrap();
  assert!(appended.len() == payload.len() + 5 && &appended[payload.len()..] == b"-tail");

  fs.truncate("memory:///dst_trunc.bin", 16).await.unwrap();
  assert_eq!(fs.read_bytes("memory:///dst_trunc.bin").await.unwrap(), vec![b'A'; 16]);
  fs.truncate("memory:///dst_trunc.bin", 32).await.unwrap();
  let grown = fs.read_bytes("memory:///dst_trunc.bin").await.unwrap();
  assert!(grown[..16] == [b'A'; 16] && grown[16..] == [0u8; 16] && fs.read_bytes("memory:///src.bin").await.unwrap() == payload);

  fs.write_file_with("memory:///src.bin", b"-src".to_vec(), WriteOptions { append: true, ..Default::default() }).await.unwrap();
  assert!(fs.read_bytes("memory:///dst_keep.bin").await.unwrap() == payload && fs.read_bytes("memory:///src.bin").await.unwrap().len() == payload.len() + 4);

  let tasks: Vec<_> = (0..8)
    .map(|i| {
      let (fs_c, expected_len) = (fs.clone(), payload.len());
      tokio::spawn(async move {
        if i % 2 == 0 {
          assert_eq!(fs_c.read_bytes("memory:///dst_keep.bin").await.unwrap().len(), expected_len);
        } else {
          assert_eq!(fs_c.stat("memory:///dst_keep.bin").await.unwrap().size, expected_len as u64);
        }
      })
    })
    .collect();
  for t in tasks {
    t.await.unwrap();
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_deep_path_64_scaling_populate_and_symlinks() {
  let mem = Arc::new(MemoryFs::new());
  let depth = 64usize;
  let tree = (0..depth).rev().fold(MemoryTree::text("populated-leaf"), |acc, i| MemoryTree::Dir(BTreeMap::from([(format!("p{i}"), acc)])));
  mem.populate("memory:///", &BTreeMap::from([("pop".to_string(), tree)])).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("memory:", mem).unwrap();
  let pop_url = format!("memory:///pop/{}", (0..depth).map(|i| format!("p{i}")).collect::<Vec<_>>().join("/"));
  assert!(fs.read_text(pop_url.as_str()).await.unwrap() == "populated-leaf" && fs.stat(pop_url.as_str()).await.unwrap().size == 14);

  let deep_dir_url = format!("memory:///{}", (0..depth).map(|i| format!("d{i}")).collect::<Vec<_>>().join("/"));
  let deep_file_url = format!("{deep_dir_url}/leaf.txt");
  mkdirs(&fs, &[&deep_dir_url, "memory:///sibling"]).await;
  writes(&fs, &[(&deep_file_url, "depth-64-ok"), ("memory:///sibling/target.txt", "across-64")]).await;
  assert!(fs.stat(deep_file_url.as_str()).await.unwrap().size == 11 && fs.read_text(deep_file_url.as_str()).await.unwrap() == "depth-64-ok");

  let rel_link = format!("{deep_dir_url}/to_sibling");
  fs.symlink(format!("{}/sibling/target.txt", vec![".."; depth].join("/")), rel_link.as_str()).await.unwrap();
  assert!(fs.read_text(rel_link.as_str()).await.unwrap() == "across-64" && fs.realpath(rel_link.as_str()).await.unwrap().as_str() == "memory:///sibling/target.txt");

  let loop_link = format!("{deep_dir_url}/loop");
  fs.symlink("loop", loop_link.as_str()).await.unwrap();
  assert_err!(fs.stat(loop_link.as_str()).await, InvalidPath);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_prefix_scoped_watcher_fanout_and_dead_pruning() {
  let fs = mounted_mem();
  mkdirs(&fs, &["memory:///alpha/sub", "memory:///beta"]).await;
  let (w_root, w_alpha, w_beta) = (fs.watch("memory:///").unwrap(), fs.watch("memory:///alpha/").unwrap(), fs.watch("memory:///beta/").unwrap());
  let ((mut rx_root, _u_root), (mut rx_alpha, _u_alpha), (mut rx_beta, _u_beta)) = (watch_rx(&w_root), watch_rx(&w_alpha), watch_rx(&w_beta));

  let mut unrelated = Vec::new();
  let mut _unsubs = Vec::new();
  for i in 0..32 {
    let w = fs.watch(format!("memory:///sib_{i}/")).unwrap();
    if i % 2 == 0 {
      w.dispose();
    } else {
      let cnt = Arc::new(AtomicUsize::new(0));
      let c = Arc::clone(&cnt);
      _unsubs.push(w.on_event(move |_| {
        c.fetch_add(1, Ordering::Relaxed);
      }));
      unrelated.push((w, cnt));
    }
  }
  fs.watch("memory:///alpha/").unwrap().dispose();

  fs.write_file("memory:///alpha/sub/a.txt", "hello").await.unwrap();
  let (ev_r, ev_a) = (recv_timeout(&mut rx_root).await, recv_timeout(&mut rx_alpha).await);
  assert!(ev_r.kind == WatchEventKind::Create && ev_r.url.as_str() == "memory:///alpha/sub/a.txt" && ev_a == ev_r);

  fs.remove_all("memory:///alpha/sub").await.unwrap();
  let mut alpha_evs = Vec::new();
  for _ in 0..2 {
    alpha_evs.push(recv_timeout(&mut rx_alpha).await);
    let _ = recv_timeout(&mut rx_root).await;
  }
  assert!(alpha_evs.iter().any(|e| e.kind == WatchEventKind::Remove && e.url.as_str() == "memory:///alpha/sub/a.txt"));
  assert!(alpha_evs.iter().any(|e| e.kind == WatchEventKind::RemoveDir && e.url.as_str() == "memory:///alpha/sub/"));
  assert_eq!(rx_beta.try_recv().unwrap_err(), tokio::sync::mpsc::error::TryRecvError::Empty);
  assert!(unrelated.iter().all(|(_, cnt)| cnt.load(Ordering::Relaxed) == 0));

  for w in [w_root, w_alpha, w_beta].into_iter().chain(unrelated.into_iter().map(|(w, _)| w)) {
    w.dispose();
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_and_cross_mount_copy_preserve_timestamps_and_dereference() {
  let fs = mounted_mem();
  let _m2 = fs.mount("mem2:", Arc::new(MemoryFs::new())).unwrap();
  let (t_root, t_sub, t_file_a, t_file_b) = (1_650_000_000_000i64, 1_660_000_000_000i64, 1_670_000_000_000i64, 1_680_000_000_000i64);

  mkdirs(&fs, &["memory:///src/sub", "memory:///shared_dir", "memory:///sym_tree"]).await;
  writes(&fs, &[("memory:///src/a.txt", "alpha"), ("memory:///src/sub/b.txt", "bravo"), ("memory:///shared_dir/item.txt", "shared")]).await;
  for (u, t) in [
    ("memory:///src/a.txt", t_file_a),
    ("memory:///src/sub/b.txt", t_file_b),
    ("memory:///src/sub", t_sub),
    ("memory:///src", t_root),
    ("memory:///shared_dir/item.txt", t_file_b),
    ("memory:///shared_dir", t_sub),
  ] {
    set_mtime(&fs, u, t).await;
  }

  fs.copy_with("memory:///src/a.txt", "memory:///no_ts.txt", CopyOptions::default()).await.unwrap();
  assert!(fs.stat("memory:///no_ts.txt").await.unwrap().mtime_ms > t_file_a);
  for dst in ["memory:///with_ts.txt", "mem2:///with_ts.txt"] {
    fs.copy_with("memory:///src/a.txt", dst, CopyOptions { preserve_timestamps: true, ..Default::default() }).await.unwrap();
    assert_eq!(fs.stat(dst).await.unwrap().mtime_ms, t_file_a);
  }
  let t_keep = 1_690_000_000_000i64;
  fs.write_file("mem2:///keep.txt", "keep").await.unwrap();
  set_mtime(&fs, "mem2:///keep.txt", t_keep).await;
  assert_eq!(fs.copy_with("memory:///src/a.txt", "mem2:///keep.txt", CopyOptions { force: false, preserve_timestamps: true, ..Default::default() }).await.unwrap(), 0);
  assert_eq!(fs.stat("mem2:///keep.txt").await.unwrap().mtime_ms, t_keep);

  for dst_root in ["memory:///dst_tree", "mem2:///dst_tree"] {
    fs.copy_with("memory:///src", dst_root, CopyOptions { recursive: true, preserve_timestamps: true, ..Default::default() }).await.unwrap();
    for (rel, exp) in [("/a.txt", t_file_a), ("/sub/b.txt", t_file_b), ("/sub", t_sub), ("", t_root)] {
      assert_eq!(fs.stat(format!("{dst_root}{rel}")).await.unwrap().mtime_ms, exp);
    }
  }

  fs.symlink("../src/a.txt", "memory:///sym_tree/file_link").await.unwrap();
  fs.symlink("../shared_dir", "memory:///sym_tree/dir_link_1").await.unwrap();
  fs.symlink("../shared_dir", "memory:///sym_tree/dir_link_2").await.unwrap();

  fs.copy_with("memory:///sym_tree", "memory:///copied_links", CopyOptions { recursive: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.lstat("memory:///copied_links/file_link").await.unwrap().entry_type, EntryType::Symlink);
  assert_eq!(fs.lstat("memory:///copied_links/dir_link_1").await.unwrap().entry_type, EntryType::Symlink);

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

  let deref_opts = CopyOptions { recursive: true, dereference: true, ..Default::default() };
  mkdirs(
    &fs,
    &[
      "memory:///broken_tree", "memory:///cycle_tree/sub", "memory:///mutual/a", "memory:///mutual/b", "memory:///dst_contain/to_dst_src", "memory:///dst_contain/to_parent_src",
      "memory:///dst_contain/to_sub_src/sub", "memory:///sub_to_parent/sub", "memory:///secret", "memory:///allowed/in",
    ],
  )
  .await;
  fs.symlink("missing_target.txt", "memory:///broken_tree/dangling").await.unwrap();
  assert_err!(fs.copy_with("memory:///broken_tree", "memory:///broken_dst", deref_opts.clone()).await, NotFound);

  fs.symlink("..", "memory:///cycle_tree/sub/back").await.unwrap();
  fs.symlink("../b", "memory:///mutual/a/to_b").await.unwrap();
  fs.symlink("../a", "memory:///mutual/b/to_a").await.unwrap();
  fs.symlink("../to_dst_out", "memory:///dst_contain/to_dst_src/out").await.unwrap();
  fs.symlink("..", "memory:///dst_contain/to_parent_src/parent").await.unwrap();
  fs.symlink("../../to_sub_out/sub", "memory:///dst_contain/to_sub_src/sub/loop").await.unwrap();
  for (src, dst, absent) in [
    ("memory:///cycle_tree", "memory:///cycle_dst", None),
    ("memory:///mutual", "memory:///mutual_dst", None),
    ("memory:///dst_contain/to_dst_src", "memory:///dst_contain/to_dst_out", Some("memory:///dst_contain/to_dst_out/out")),
    ("memory:///dst_contain/to_parent_src", "memory:///dst_contain/to_parent_out", Some("memory:///dst_contain/to_parent_out/parent")),
    ("memory:///dst_contain/to_sub_src", "memory:///dst_contain/to_sub_out", Some("memory:///dst_contain/to_sub_out/sub/loop")),
  ] {
    assert_err!(fs.copy_with(src, dst, deref_opts.clone()).await, InvalidPath);
    if let Some(p) = absent {
      assert!(!fs.exists(p).await.unwrap());
    }
  }

  fs.write_file("memory:///sub_to_parent/sub/ok.txt", "ok").await.unwrap();
  fs.copy_with("memory:///sub_to_parent/sub", "memory:///sub_to_parent", deref_opts.clone()).await.unwrap();
  assert_eq!(fs.read_text("memory:///sub_to_parent/ok.txt").await.unwrap(), "ok");

  fs.write_file("memory:///secret/token.txt", "top-secret").await.unwrap();
  fs.symlink("../../secret/token.txt", "memory:///allowed/in/escape").await.unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::ALL)).unwrap();
  assert_err!(scoped.copy_with("memory:///allowed/in", "memory:///allowed/out", deref_opts).await, InterceptDenied);
  assert!(!fs.exists("memory:///allowed/out/escape").await.unwrap());
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_randomized_hasher_and_untrusted_path_collision_resistance() {
  use cordis_fs::FastBuildHasher;
  use std::hash::BuildHasher;

  let (h1, h2) = (FastBuildHasher::new(), FastBuildHasher::new());
  let keys = ["memory:///untrusted/alpha", "memory:///untrusted/beta", "a/b/c/d/e/f", "collision-probe-0"];
  let distinct = keys.iter().filter(|k| h1.hash_one(*k) != h2.hash_one(*k)).count();
  assert!(distinct >= keys.len() - 1, "only {distinct}/{} differed", keys.len());

  let fs = mounted_mem();
  fs.mkdir_all("memory:///untrusted/").await.unwrap();
  for i in 0..2_000usize {
    fs.write_file(format!("memory:///untrusted/key_{i:04}.txt"), format!("val-{i}")).await.unwrap();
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
    assert_eq!(resolve_path(rel, Some(&Url::parse(base).unwrap())).unwrap().as_str(), expected, "base={base} rel={rel}");
  }
  let long_rel = format!("{}/leaf.txt", "a".repeat(520));
  assert_eq!(resolve_path(long_rel.as_str(), Some(&Url::parse("mem:///").unwrap())).unwrap().as_str(), format!("mem:///{long_rel}"));
  assert_eq!(Fs::with_base_url("mem:///").unwrap().resolve("sub").unwrap().as_str(), "mem:///sub");
}

#[test]
fn globstar_literal_suffix_matches_root_and_nested_paths() {
  let patterns = ["**/Cargo.toml", "**/cordis.yml", "**/a/b"];
  let gm = GlobMatcher::new(patterns);
  let wf = CompiledWatchFilter::compile(&WatchFilter::Patterns(patterns.into_iter().map(str::to_owned).collect())).unwrap();
  for hit in ["Cargo.toml", "crates/foo/Cargo.toml", "cordis.yml", "x/y/cordis.yml", "a/b", "z/a/b"] {
    assert!(gm.is_match(hit) && wf.matches(hit, false), "missed {hit}");
  }
  for miss in ["myCargo.toml", "Cargo.toml.bak", "other.yml", "xa/b", "a/bc"] {
    assert!(!gm.is_match(miss) && !wf.matches(miss, false), "falsely matched {miss}");
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn prep_confined_checks_policy_before_mount_lookup() {
  let fs = Fs::new();
  let _g = fs.mount("memory:///mounted/", Arc::new(MemoryFs::new())).unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow("memory:///mounted/allowed/", FsPermissionSet::ALL)).unwrap();
  for u in ["memory:///mounted/secret/file.txt", "memory:///unmounted/file.txt", "other:///secret/file.txt"] {
    assert_err!(scoped.stat(u).await, InterceptDenied, "stat {u}");
    assert_err!(scoped.read_bytes(u).await, InterceptDenied, "read_bytes {u}");
    assert_err!(scoped.mkdir(u).await, InterceptDenied, "mkdir {u}");
    assert_err!(scoped.remove(u).await, InterceptDenied, "remove {u}");
    assert_err!(scoped.readdir(u).await, InterceptDenied, "readdir {u}");
    assert_err!(scoped.resolve_and_stat(u).await, InterceptDenied, "resolve_and_stat {u}");
    assert_err!(scoped.mkdtemp(u).await, InterceptDenied, "mkdtemp {u}");
  }
  let unmounted_allowed = fs.with_intercept(FsIntercept::allow("other:///allowed/", FsPermissionSet::ALL)).unwrap();
  assert_err!(unmounted_allowed.stat("other:///allowed/file.txt").await, NoProvider);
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
  let w2 = fs.with_intercept(FsIntercept::allow("memory:///dir%2525/", FsPermissionSet::ALL)).unwrap().watch("memory:///dir%2525/").unwrap();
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

  let root_st = fs.stat("mem1:///").await.unwrap();
  assert!(root_st.atime_ms.is_some() && root_st.birthtime_ms.is_some());

  fs.mkdir_all("mem1:///dir/sub").await.unwrap();
  fs.write_file("mem1:///dir/sub/f.txt", "payload").await.unwrap();
  let st0 = fs.stat("mem1:///dir/sub/f.txt").await.unwrap();
  assert!(st0.atime_ms == Some(st0.mtime_ms) && st0.birthtime_ms == Some(st0.mtime_ms));
  let orig_birth = st0.birthtime_ms;

  let (t_at, t_mt, d_at, d_mt) = (1_700_000_111_000, 1_700_000_222_000, 1_700_000_333_000, 1_700_000_444_000);
  fs.set_times("mem1:///dir/sub/f.txt", FileTimes { accessed_ms: Some(t_at), modified_ms: Some(t_mt) }).await.unwrap();
  let st1 = fs.stat("mem1:///dir/sub/f.txt").await.unwrap();
  assert_eq!((st1.atime_ms, st1.mtime_ms, st1.birthtime_ms), (Some(t_at), t_mt, orig_birth));

  fs.set_times("mem1:///dir/sub/f.txt", FileTimes { accessed_ms: Some(-86_400_000), modified_ms: None }).await.unwrap();
  let st_neg = fs.stat("mem1:///dir/sub/f.txt").await.unwrap();
  assert_eq!((st_neg.atime_ms, st_neg.mtime_ms, st_neg.birthtime_ms), (Some(-86_400_000), t_mt, orig_birth));

  fs.set_times("mem1:///dir/sub/f.txt", FileTimes { accessed_ms: Some(t_at), modified_ms: Some(t_mt) }).await.unwrap();
  fs.set_times("mem1:///dir/sub", FileTimes { accessed_ms: Some(d_at), modified_ms: Some(d_mt) }).await.unwrap();

  let keep_ts = CopyOptions { preserve_timestamps: true, ..Default::default() };
  fs.copy_with("mem1:///dir/sub/f.txt", "mem1:///same_preserved.txt", keep_ts.clone()).await.unwrap();
  let st_same = fs.stat("mem1:///same_preserved.txt").await.unwrap();
  assert!(st_same.atime_ms == Some(t_at) && st_same.mtime_ms == t_mt && st_same.birthtime_ms.is_some());

  fs.copy_with("mem1:///dir/sub/f.txt", "mem1:///same_fresh.txt", CopyOptions { preserve_timestamps: false, ..Default::default() }).await.unwrap();
  let st_fresh = fs.stat("mem1:///same_fresh.txt").await.unwrap();
  assert!(st_fresh.atime_ms != Some(t_at) && st_fresh.mtime_ms != t_mt);

  fs.copy_with("mem1:///dir/sub/f.txt", "mem2:///single.txt", keep_ts.clone()).await.unwrap();
  let st_xs = fs.stat("mem2:///single.txt").await.unwrap();
  assert!(st_xs.atime_ms == Some(t_at) && st_xs.mtime_ms == t_mt);

  fs.copy_with("mem1:///dir", "mem2:///dir_copy", CopyOptions { recursive: true, ..keep_ts }).await.unwrap();
  let (st_xd, st_xf) = (fs.stat("mem2:///dir_copy/sub").await.unwrap(), fs.stat("mem2:///dir_copy/sub/f.txt").await.unwrap());
  assert!((st_xd.atime_ms, st_xd.mtime_ms) == (Some(d_at), d_mt) && (st_xf.atime_ms, st_xf.mtime_ms) == (Some(t_at), t_mt));
}

#[test]
fn walk_options_serde_defaults_contents_first_false() {
  let defaults = WalkOptions::default();
  assert!(!defaults.contents_first && serde_json::from_str::<WalkOptions>("{}").unwrap() == defaults);

  let parsed: WalkOptions = serde_json::from_str(r#"{"min_depth":1,"max_depth":3,"follow_symlinks":true,"include_dirs":false,"max_entries":10,"exclude":["*.tmp"]}"#).unwrap();
  assert!(
    parsed.min_depth == 1
      && parsed.max_depth == Some(3)
      && parsed.follow_symlinks
      && !parsed.include_dirs
      && !parsed.contents_first
      && parsed.max_entries == Some(10)
      && parsed.exclude == vec!["*.tmp".to_owned()]
  );
  let enabled = WalkOptions { contents_first: true, ..Default::default() };
  assert!(serde_json::from_str::<WalkOptions>(&serde_json::to_string(&enabled).unwrap()).unwrap().contents_first);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn walk_contents_first_ordering_filters_limits_glob_and_symlinks() {
  let fs = Fs::new();
  let _guard = fs.mount("mem:", Arc::new(MemoryFs::new())).unwrap();
  mkdirs(&fs, &["mem:///root/a/sub", "mem:///root/c", "mem:///root/empty", "mem:///root/ignored"]).await;
  writes(&fs, &[("mem:///root/a/sub/deep.txt", "d"), ("mem:///root/a/1.txt", "1"), ("mem:///root/b.txt", "b"), ("mem:///root/c/2.txt", "2"), ("mem:///root/ignored/secret.txt", "s")]).await;

  let collect = |opts: WalkOptions| {
    let fs = fs.clone();
    async move { fs.walk_with("mem:///root/", opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| (e.relative_path, e.entry_type, e.depth)).collect::<Vec<_>>() }
  };
  let base_excl = || vec!["ignored/**".into()];

  let cf = collect(WalkOptions { contents_first: true, exclude: base_excl(), ..Default::default() }).await;
  let rels: Vec<String> = cf.iter().map(|(p, _, _)| p.clone()).collect();
  for (a, b) in [("a/sub/deep.txt", "a/sub"), ("a/sub", "a"), ("a/1.txt", "a"), ("c/2.txt", "c")] {
    pos_lt(&rels, a, b);
  }
  assert!(rels.iter().any(|p| p == "empty") && rels.iter().any(|p| p == "b.txt") && !rels.iter().any(|p| p.starts_with("ignored")));

  let (mut cf_s, mut pre_s) = (cf.clone(), collect(WalkOptions { contents_first: false, exclude: base_excl(), ..Default::default() }).await);
  cf_s.sort_by(|a, b| a.0.cmp(&b.0));
  pre_s.sort_by(|a, b| a.0.cmp(&b.0));
  assert_eq!(cf_s, pre_s);

  let min2_rels: Vec<String> = collect(WalkOptions { contents_first: true, min_depth: 2, exclude: base_excl(), ..Default::default() }).await.into_iter().map(|(p, _, _)| p).collect();
  assert!(["a", "c", "empty", "b.txt"].iter().all(|x| !min2_rels.iter().any(|r| r == x)));
  pos_lt(&min2_rels, "a/sub/deep.txt", "a/sub");

  let max1_rels: Vec<String> = collect(WalkOptions { contents_first: true, max_depth: Some(1), exclude: base_excl(), ..Default::default() }).await.into_iter().map(|(p, _, _)| p).collect();
  assert_eq!(max1_rels, vec!["a", "b.txt", "c", "empty"]);

  let max2_rels: Vec<String> = collect(WalkOptions { contents_first: true, max_depth: Some(2), exclude: base_excl(), ..Default::default() }).await.into_iter().map(|(p, _, _)| p).collect();
  assert!(!max2_rels.iter().any(|r| r == "a/sub/deep.txt"));
  pos_lt(&max2_rels, "a/sub", "a");
  pos_lt(&max2_rels, "a/1.txt", "a");

  let files_only = collect(WalkOptions { contents_first: true, include_dirs: false, exclude: base_excl(), ..Default::default() }).await;
  assert!(files_only.len() == 4 && files_only.iter().all(|(_, et, _)| *et == EntryType::File));

  for cap in [0usize, 1, 2, 3, 5] {
    assert_eq!(collect(WalkOptions { contents_first: true, max_entries: Some(cap), exclude: base_excl(), ..Default::default() }).await.len(), cap);
  }

  let globbed: Vec<String> =
    fs.glob_with("mem:///root/", ["a/**"], WalkOptions { contents_first: true, ..Default::default() }).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
  for (a, b) in [("a/sub/deep.txt", "a/sub"), ("a/sub", "a"), ("a/1.txt", "a")] {
    pos_lt(&globbed, a, b);
  }

  fs.mkdir_all("mem:///ext/nested").await.unwrap();
  fs.write_file("mem:///ext/nested/leaf.txt", "leaf").await.unwrap();
  fs.symlink("/ext", "mem:///root/ext_link").await.unwrap();
  fs.symlink("/root", "mem:///ext/nested/loop_back").await.unwrap();
  let frels: Vec<String> = collect(WalkOptions { contents_first: true, follow_symlinks: true, exclude: base_excl(), ..Default::default() }).await.into_iter().map(|(p, _, _)| p).collect();
  pos_lt(&frels, "ext_link/nested/leaf.txt", "ext_link/nested");
  pos_lt(&frels, "ext_link/nested", "ext_link");
}

#[test]
fn glob_matcher_multibyte_utf8_any_depth_dir_no_panic() {
  for (pattern, seg) in [("**/é/**", "é"), ("**/日本語/**", "日本語"), ("**/🚀/**", "🚀")] {
    let m = GlobMatcher::try_new([pattern]).unwrap();
    for ok in [seg.to_string(), format!("{seg}/file.txt"), format!("a/{seg}/b.txt"), format!("a/b/{seg}"), format!("pre{seg}/{seg}/x"), format!("{seg}suf/{seg}")] {
      assert!(m.is_match(&ok), "expected {pattern} to match {ok:?}");
    }
    for no in [format!("pre{seg}/x"), format!("{seg}suf/x"), format!("pre{seg}suf/x"), format!("{seg}{seg}"), format!("a/pre{seg}/b/{seg}suf/c"), "a/b/c".to_string()] {
      assert!(!m.is_match(&no), "expected {pattern} not to match {no:?}");
    }
  }
}

#[test]
fn policy_fast_path_disjoint_sorted_and_trie_fallback_beyond_eight_rules() {
  let disjoint_pol = FsPolicy::compile((1..12usize).fold(FsIntercept::allow("file:///r00/", FsPermissionSet::READ), |ic, i| {
    ic.with_rule(format!("file:///r{i:02}/"), if i % 2 == 0 { FsPermissionSet::READ } else { FsPermissionSet::READ | FsPermissionSet::WRITE })
  }))
  .unwrap();
  for i in 0..12usize {
    let (exact, child, sib) =
      (Url::parse(&format!("file:///r{i:02}")).unwrap(), Url::parse(&format!("file:///r{i:02}/sub/file.txt")).unwrap(), Url::parse(&format!("file:///r{i:02}_extra/file.txt")).unwrap());
    assert!(disjoint_pol.permits(&exact, FsPermissionSet::READ) && disjoint_pol.permits(&child, FsPermissionSet::READ) && !disjoint_pol.permits(&sib, FsPermissionSet::READ));
    assert_eq!(disjoint_pol.permits(&child, FsPermissionSet::WRITE), i % 2 == 1);
    assert_eq!(disjoint_pol.confinement_root(&child, FsPermissionSet::READ).unwrap().as_str(), format!("file:///r{i:02}"));
  }
  assert!(!disjoint_pol.permits(&Url::parse("file:///r99/x").unwrap(), FsPermissionSet::READ) && !disjoint_pol.permits(&Url::parse("file:///a00/x").unwrap(), FsPermissionSet::READ));

  let nested_pol = FsPolicy::compile((0..9usize).fold(FsIntercept::allow("file:///nest/", FsPermissionSet::READ).with_rule("file:///nest/sub/", FsPermissionSet::WRITE), |ic, i| {
    ic.with_rule(format!("file:///other{i:02}/"), FsPermissionSet::READ)
  }))
  .unwrap();
  let (top_f, sub_f) = (Url::parse("file:///nest/top.txt").unwrap(), Url::parse("file:///nest/sub/inner.txt").unwrap());
  assert!(nested_pol.permits(&top_f, FsPermissionSet::READ) && !nested_pol.permits(&top_f, FsPermissionSet::WRITE) && nested_pol.permits(&sub_f, FsPermissionSet::READ | FsPermissionSet::WRITE));
  assert_eq!(nested_pol.confinement_root(&sub_f, FsPermissionSet::READ).unwrap().as_str(), "file:///nest");
  assert_eq!(nested_pol.confinement_root(&sub_f, FsPermissionSet::READ | FsPermissionSet::WRITE).unwrap().as_str(), "file:///nest/sub");
  assert!(nested_pol.permits(&Url::parse("file:///other08/ok.txt").unwrap(), FsPermissionSet::READ) && !nested_pol.permits(&Url::parse("file:///other99/no.txt").unwrap(), FsPermissionSet::READ));

  let no_slash_pol =
    FsPolicy::compile((0..9usize).fold(FsIntercept::allow("file:///exact/file.txt", FsPermissionSet::READ), |ic, i| ic.with_rule(format!("file:///dir{i:02}/"), FsPermissionSet::READ))).unwrap();
  assert!(no_slash_pol.permits(&Url::parse("file:///exact/file.txt").unwrap(), FsPermissionSet::READ));
  assert!(!no_slash_pol.permits(&Url::parse("file:///exact/file.txt.bak").unwrap(), FsPermissionSet::READ));
  assert!(no_slash_pol.permits(&Url::parse("file:///dir05/a.txt").unwrap(), FsPermissionSet::READ));
  assert!(!no_slash_pol.permits(&Url::parse("file:///dir99/a.txt").unwrap(), FsPermissionSet::READ));
}

#[test]
fn policy_fast_path_disjoint_fixed_depth_root_urls() {
  let mem_pol = FsPolicy::compile(
    (0..10usize).fold(FsIntercept::deny_all(), |ic, i| ic.with_rule(format!("mem://b{i}/"), if i % 2 == 0 { FsPermissionSet::READ } else { FsPermissionSet::READ | FsPermissionSet::WRITE })),
  )
  .unwrap();
  for i in 0..10usize {
    let (root, nested, sib) = (Url::parse(&format!("mem://b{i}/")).unwrap(), Url::parse(&format!("mem://b{i}/sub/file.txt")).unwrap(), Url::parse(&format!("mem://b{i}x/file.txt")).unwrap());
    assert!(mem_pol.permits(&root, FsPermissionSet::READ) && mem_pol.permits(&nested, FsPermissionSet::READ) && !mem_pol.permits(&sib, FsPermissionSet::READ));
    assert_eq!(mem_pol.permits(&nested, FsPermissionSet::WRITE), i % 2 == 1);
    assert_eq!(mem_pol.confinement_root(&nested, FsPermissionSet::READ), None);
  }
  assert!(!mem_pol.permits(&Url::parse("mem://other/file.txt").unwrap(), FsPermissionSet::READ));

  let https_pol = FsPolicy::compile((0..10usize).fold(FsIntercept::deny_all(), |ic, i| ic.with_rule(format!("https://h{i}.example/"), FsPermissionSet::READ))).unwrap();
  for i in 0..10usize {
    let (root, nested, sib) =
      (Url::parse(&format!("https://h{i}.example/")).unwrap(), Url::parse(&format!("https://h{i}.example/api/v1/item.json")).unwrap(), Url::parse(&format!("https://h{i}.example.evil/api")).unwrap());
    assert!(https_pol.permits(&root, FsPermissionSet::READ) && https_pol.permits(&nested, FsPermissionSet::READ) && !https_pol.permits(&sib, FsPermissionSet::READ));
    assert_eq!(https_pol.confinement_root(&nested, FsPermissionSet::READ), None);
  }

  let file_pol =
    FsPolicy::compile((0..9usize).fold(FsIntercept::allow("file:///", FsPermissionSet::READ), |ic, i| ic.with_rule(format!("file://a{i}/"), FsPermissionSet::READ | FsPermissionSet::WRITE))).unwrap();
  let hosts = Url::parse("file:///etc/hosts").unwrap();
  assert!(file_pol.permits(&Url::parse("file:///").unwrap(), FsPermissionSet::READ) && file_pol.permits(&hosts, FsPermissionSet::READ) && !file_pol.permits(&hosts, FsPermissionSet::WRITE));
  assert_eq!(file_pol.confinement_root(&hosts, FsPermissionSet::READ).unwrap().as_str(), "file:///");
  let a4_doc = Url::parse("file://a4/dir/doc.txt").unwrap();
  assert!(file_pol.permits(&a4_doc, FsPermissionSet::READ | FsPermissionSet::WRITE));
  assert_eq!(file_pol.confinement_root(&a4_doc, FsPermissionSet::READ).unwrap().as_str(), "file://a4/");
  assert!(!file_pol.permits(&Url::parse("file://other/doc.txt").unwrap(), FsPermissionSet::READ));

  let mixed_pol = FsPolicy::compile((0..9usize).fold(FsIntercept::allow("file:///", FsPermissionSet::READ), |ic, i| ic.with_rule(format!("mem://b{i}/"), FsPermissionSet::READ))).unwrap();
  for (u, ok) in [("file:///", true), ("file:///var/log/a.txt", true), ("mem://b7/", true), ("mem://b7/dir/f.txt", true), ("mem://b7x/dir/f.txt", false)] {
    assert_eq!(mixed_pol.permits(&Url::parse(u).unwrap(), FsPermissionSet::READ), ok);
  }

  let depth_pol =
    FsPolicy::compile((0..9usize).fold(FsIntercept::deny_all(), |ic, i| ic.with_rule(format!("mem://b{i}/"), FsPermissionSet::READ)).with_rule("mem://deep/sub/", FsPermissionSet::READ)).unwrap();
  for (u, ok) in [("mem://b3/file.txt", true), ("mem://deep/sub/file.txt", true), ("mem://deep/other.txt", false)] {
    assert_eq!(depth_pol.permits(&Url::parse(u).unwrap(), FsPermissionSet::READ), ok);
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_operations_under_disjoint_fixed_depth_root_url_policy() {
  let fs = Fs::new();
  let _g = fs.mount("mem:", Arc::new(MemoryFs::new())).unwrap();
  let scoped = fs.with_intercept((0..10usize).fold(FsIntercept::deny_all(), |ic, i| ic.with_rule(format!("mem://b{i}/"), FsPermissionSet::ALL))).unwrap();
  scoped.mkdir_all("mem://b3/sub/dir").await.unwrap();
  scoped.write_file("mem://b3/sub/dir/hello.txt", "world").await.unwrap();
  assert_eq!(scoped.read_text("mem://b3/sub/dir/hello.txt").await.unwrap(), "world");
  assert_eq!(scoped.stat("mem://b3/").await.unwrap().entry_type, EntryType::Directory);
  assert_err!(scoped.read_text("mem://b99/nope.txt").await, InterceptDenied);
}

#[test]
fn glob_matcher_ext_suffixes_binary_search_boundary_over_six() {
  let m = GlobMatcher::try_new(["**/*.rs", "**/*.toml", "**/*.ts", "**/*.tsx", "**/*.js", "**/*.json", "**/*.md", "**/*.yml", "**/*.rs", "**/*.md"]).unwrap();
  assert_eq!(m.max_depth(), None);
  for ext in ["rs", "toml", "ts", "tsx", "js", "json", "md", "yml"] {
    assert!(m.is_match(&format!("root.{ext}")) && m.is_match(&format!("a/b/c/nested.{ext}")) && m.is_match(&format!("dir.with.dots/file.min.{ext}")));
  }
  for miss in ["a/b/file.txt", "a/b/file.yaml", "a/b/file.jsx", "a/b/file.RS", "a/b/noext", "a/b/rs", "dir.rs/noext", "a/b/trailing."] {
    assert!(!m.is_match(miss), "unexpected match for {miss}");
  }
  let six = GlobMatcher::try_new(["**/*.a", "**/*.b", "**/*.c", "**/*.d", "**/*.e", "**/*.f"]).unwrap();
  let seven = GlobMatcher::try_new(["**/*.a", "**/*.b", "**/*.c", "**/*.d", "**/*.e", "**/*.f", "**/*.g"]).unwrap();
  for ext in ["a", "b", "c", "d", "e", "f"] {
    let p = format!("x/y/file.{ext}");
    assert!(six.is_match(&p) && seven.is_match(&p));
  }
  assert!(!six.is_match("x/y/file.g") && seven.is_match("x/y/file.g") && !six.is_match("x/y/file.z") && !seven.is_match("x/y/file.z"));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn glob_trailing_slash_dirs_and_followed_symlinks_on_memory_fs() {
  let fs = mounted_mem();
  mkdirs(&fs, &["memory:///tree/sub/nested", "memory:///tree/pkg_a"]).await;
  writes(&fs, &[("memory:///tree/sub/file.txt", "f"), ("memory:///tree/pkg_b", "not-a-dir"), ("memory:///tree/target_file.txt", "tf")]).await;
  fs.symlink("sub", "memory:///tree/link_dir").await.unwrap();
  fs.symlink("target_file.txt", "memory:///tree/link_file").await.unwrap();
  fs.symlink("missing_target", "memory:///tree/broken_link").await.unwrap();

  for (pat, opts, expected) in [
    ("sub/", WalkOptions::default(), vec![("sub", EntryType::Directory)]),
    ("pkg_*/", WalkOptions::default(), vec![("pkg_a", EntryType::Directory)]),
    ("*/", WalkOptions { include_dirs: false, ..Default::default() }, vec![]),
    ("link_dir/", WalkOptions { follow_symlinks: true, ..Default::default() }, vec![("link_dir", EntryType::Directory)]),
    ("link_*/", WalkOptions { follow_symlinks: true, ..Default::default() }, vec![("link_dir", EntryType::Directory)]),
    ("link_*/", WalkOptions { follow_symlinks: true, exclude: vec!["link_dir/".into()], ..Default::default() }, vec![]),
    ("**/nested/", WalkOptions::default(), vec![("sub/nested", EntryType::Directory)]),
  ] {
    let got: Vec<_> = fs.glob_with("memory:///tree/", [pat], opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| (e.relative_path, e.entry_type)).collect();
    let exp: Vec<_> = expected.into_iter().map(|(p, t)| (p.to_string(), t)).collect();
    assert_eq!(got, exp, "glob {pat}");
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn copy_options_exclude_files_subtrees_symlinks_and_invalid_glob() {
  let fs = mounted_mem();
  mkdirs(&fs, &["memory:///src/keep/sub", "memory:///src/node_modules/pkg", "memory:///src/real_dir"]).await;
  writes(
    &fs,
    &[
      ("memory:///src/keep/a.rs", "fn a() {}"),
      ("memory:///src/keep/debug.log", "log"),
      ("memory:///src/keep/sub/b.tmp", "tmp"),
      ("memory:///src/node_modules/pkg/index.js", "js"),
      ("memory:///src/real_dir/x.txt", "x"),
    ],
  )
  .await;
  fs.symlink("real_dir", "memory:///src/linked_dir").await.unwrap();

  let invalid = "{".repeat(20) + "a" + &"}".repeat(20);
  assert_err!(fs.copy_with("memory:///src", "memory:///dst_bad", CopyOptions { recursive: true, exclude: vec![invalid], ..Default::default() }).await, InvalidPath);
  assert!(!fs.exists("memory:///dst_bad").await.unwrap());

  let opts = CopyOptions { recursive: true, dereference: true, exclude: vec!["**/*.log".into(), "**/*.tmp".into(), "node_modules/".into(), "linked_dir/".into()], ..Default::default() };
  fs.copy_with("memory:///src", "memory:///dst_ok", opts).await.unwrap();
  for (p, exp) in [
    ("memory:///dst_ok/keep/a.rs", true),
    ("memory:///dst_ok/real_dir/x.txt", true),
    ("memory:///dst_ok/keep/debug.log", false),
    ("memory:///dst_ok/keep/sub/b.tmp", false),
    ("memory:///dst_ok/node_modules", false),
    ("memory:///dst_ok/linked_dir", false),
  ] {
    assert_eq!(fs.exists(p).await.unwrap(), exp, "{p}");
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_copy_filter_single_recursive_pruning_exclude_and_deref() {
  use std::collections::HashSet;
  use std::sync::Mutex;

  let fs = mounted_mem();
  mkdirs(&fs, &["memory:///src/keep", "memory:///src/pruned/deep", "memory:///src/excluded_dir", "memory:///src/real_dir"]).await;
  writes(
    &fs,
    &[
      ("memory:///src/keep/a.rs", "fn a() {}"),
      ("memory:///src/keep/notes.txt", "notes"),
      ("memory:///src/keep/debug.log", "log"),
      ("memory:///src/pruned/deep/secret.rs", "secret"),
      ("memory:///src/excluded_dir/ignored.rs", "ignored"),
      ("memory:///src/real_file.txt", "real-file"),
      ("memory:///src/real_dir/inside.rs", "inside"),
    ],
  )
  .await;
  fs.symlink("real_file.txt", "memory:///src/link_file.txt").await.unwrap();
  fs.symlink("real_dir", "memory:///src/link_dir").await.unwrap();
  fs.symlink("real_dir", "memory:///src/excluded_link_dir").await.unwrap();

  // Single-entry rejection & acceptance
  let single_seen = Arc::new(Mutex::new(Vec::new()));
  let single_seen_cb = Arc::clone(&single_seen);
  let rej_opts = CopyOptions::default().filter(move |e| {
    single_seen_cb.lock().unwrap().push((e.src.as_str().to_owned(), e.dest.as_str().to_owned(), e.relative_path.to_owned(), e.entry_type, e.depth));
    false
  });
  assert_eq!(fs.copy_with("memory:///src/keep/a.rs", "memory:///single_rej.rs", rej_opts).await.unwrap(), 0);
  assert!(!fs.exists("memory:///single_rej.rs").await.unwrap());
  assert_eq!(*single_seen.lock().unwrap(), vec![("memory:///src/keep/a.rs".to_owned(), "memory:///single_rej.rs".to_owned(), String::new(), EntryType::File, 0)]);

  let ok_opts = CopyOptions::default().filter(|e| e.relative_path.is_empty() && e.depth == 0 && e.entry_type == EntryType::File);
  assert_eq!(fs.copy_with("memory:///src/keep/a.rs", "memory:///single_ok.rs", ok_opts).await.unwrap(), 9);
  assert_eq!(fs.read_text("memory:///single_ok.rs").await.unwrap(), "fn a() {}");

  let sym_seen = Arc::new(Mutex::new(Vec::new()));
  let sym_seen_cb = Arc::clone(&sym_seen);
  assert_eq!(
    fs.copy_with(
      "memory:///src/link_file.txt",
      "memory:///single_sym_rej.txt",
      CopyOptions::default().filter(move |e| {
        sym_seen_cb.lock().unwrap().push(e.entry_type);
        false
      }),
    )
    .await
    .unwrap(),
    0
  );
  let sym_deref_seen = Arc::new(Mutex::new(Vec::new()));
  let sym_deref_cb = Arc::clone(&sym_deref_seen);
  assert_eq!(
    fs.copy_with(
      "memory:///src/link_file.txt",
      "memory:///single_sym_deref_rej.txt",
      CopyOptions { dereference: true, ..Default::default() }.filter(move |e| {
        sym_deref_cb.lock().unwrap().push(e.entry_type);
        false
      }),
    )
    .await
    .unwrap(),
    0
  );
  assert_eq!(*sym_seen.lock().unwrap(), vec![EntryType::Symlink]);
  assert_eq!(*sym_deref_seen.lock().unwrap(), vec![EntryType::File]);

  // Root rejection (depth == 0) must return Ok(0), not create destination, and not visit children
  let root_seen = Arc::new(Mutex::new(Vec::new()));
  let root_seen_cb = Arc::clone(&root_seen);
  let root_rej = CopyOptions { recursive: true, ..Default::default() }.filter(move |e| {
    root_seen_cb.lock().unwrap().push((e.relative_path.to_owned(), e.entry_type, e.depth));
    e.depth > 0
  });
  assert_eq!(fs.copy_with("memory:///src", "memory:///dst_root_rej", root_rej).await.unwrap(), 0);
  assert!(!fs.exists("memory:///dst_root_rej").await.unwrap());
  assert_eq!(*root_seen.lock().unwrap(), vec![(String::new(), EntryType::Directory, 0)]);

  // Recursive allowlist, directory pruning without visiting descendants, and exclude precedence
  let rec_seen = Arc::new(Mutex::new(Vec::new()));
  let rec_seen_cb = Arc::clone(&rec_seen);
  let rec_opts = CopyOptions { recursive: true, exclude: vec!["**/*.log".into(), "excluded_dir/".into()], ..Default::default() }.filter(move |e| {
    rec_seen_cb.lock().unwrap().push((e.relative_path.to_owned(), e.entry_type, e.depth));
    if e.relative_path == "pruned" {
      return false;
    }
    e.entry_type == EntryType::Directory || (e.entry_type == EntryType::File && e.relative_path.ends_with(".rs"))
  });
  assert_eq!(fs.copy_with("memory:///src", "memory:///dst_rec", rec_opts).await.unwrap(), 15);
  for (p, exp) in [
    ("memory:///dst_rec/keep/a.rs", true),
    ("memory:///dst_rec/real_dir/inside.rs", true),
    ("memory:///dst_rec/keep/notes.txt", false),
    ("memory:///dst_rec/keep/debug.log", false),
    ("memory:///dst_rec/pruned", false),
    ("memory:///dst_rec/excluded_dir", false),
    ("memory:///dst_rec/link_file.txt", false),
    ("memory:///dst_rec/link_dir", false),
  ] {
    assert_eq!(fs.exists(p).await.unwrap(), exp, "{p}");
  }
  {
    let rec_log = rec_seen.lock().unwrap();
    assert!(rec_log.iter().any(|(r, et, d)| r == "pruned" && *et == EntryType::Directory && *d == 1));
    assert!(!rec_log.iter().any(|(r, _, _)| r.starts_with("pruned/")));
    assert!(!rec_log.iter().any(|(r, _, _)| r == "keep/debug.log" || r == "excluded_dir" || r.starts_with("excluded_dir/")));
    assert!(rec_log.iter().any(|(r, et, d)| r == "link_file.txt" && *et == EntryType::Symlink && *d == 1));
    assert!(rec_log.iter().any(|(r, et, d)| r == "link_dir" && *et == EntryType::Symlink && *d == 1));
  }

  // Dereference symlinks: resolved EntryType, exclude precedence on dereferenced dir symlink, single evaluation per entry
  let deref_seen = Arc::new(Mutex::new(Vec::new()));
  let deref_seen_cb = Arc::clone(&deref_seen);
  let deref_opts = CopyOptions { recursive: true, dereference: true, exclude: vec!["**/*.log".into(), "excluded_dir/".into(), "excluded_link_dir/".into()], ..Default::default() }.filter(move |e| {
    deref_seen_cb.lock().unwrap().push((e.relative_path.to_owned(), e.entry_type, e.depth));
    e.relative_path != "pruned"
  });
  fs.copy_with("memory:///src", "memory:///dst_deref", deref_opts).await.unwrap();
  for (p, exp) in
    [("memory:///dst_deref/link_file.txt", true), ("memory:///dst_deref/link_dir/inside.rs", true), ("memory:///dst_deref/excluded_link_dir", false), ("memory:///dst_deref/pruned", false)]
  {
    assert_eq!(fs.exists(p).await.unwrap(), exp, "{p}");
  }
  assert_eq!(fs.lstat("memory:///dst_deref/link_file.txt").await.unwrap().entry_type, EntryType::File);
  assert_eq!(fs.lstat("memory:///dst_deref/link_dir").await.unwrap().entry_type, EntryType::Directory);
  let deref_log = deref_seen.lock().unwrap();
  assert!(deref_log.iter().any(|(r, et, d)| r == "link_file.txt" && *et == EntryType::File && *d == 1));
  assert!(deref_log.iter().any(|(r, et, d)| r == "link_dir" && *et == EntryType::Directory && *d == 1));
  assert!(!deref_log.iter().any(|(r, _, _)| r == "excluded_link_dir" || r.starts_with("excluded_link_dir/")));
  assert!(!deref_log.iter().any(|(r, _, _)| r.starts_with("pruned/")));
  let unique: HashSet<&str> = deref_log.iter().map(|(r, _, _)| r.as_str()).collect();
  assert_eq!(unique.len(), deref_log.len(), "each entry should be evaluated at most once: {deref_log:?}");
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
  assert!(matches!(&res[0].as_ref().unwrap().body, OpenedBody::Inline(b) if b == b"hello"));
  assert!(matches!(&res[2].as_ref().unwrap().body, OpenedBody::None) && res[2].as_ref().unwrap().stats.entry_type == EntryType::Directory);
  assert_eq!(res[3].as_ref().err().map(|e| e.code), Some(FsErrorCode::NotFound));
  match res.into_iter().nth(1).unwrap().unwrap().body {
    OpenedBody::Stream(stream) => assert_eq!(collect_stream(stream).await.unwrap(), vec![b'Z'; 128]),
    _ => panic!("expected streaming body for large.bin"),
  }
  let head = fs.resolve_and_open_batch(&urls[..2], StatOptions::default(), 0).await.unwrap();
  assert!(matches!(head[0].as_ref().unwrap().body, OpenedBody::None) && matches!(head[1].as_ref().unwrap().body, OpenedBody::None));
}

#[tokio::test]
async fn default_file_handle_lock_methods_return_not_supported() {
  use cordis_fs::{BoxFuture, FileHandle, FsError, FsResult, Stats};
  struct MinimalHandle;
  impl FileHandle for MinimalHandle {
    fn read_at(&self, _: u64, _: usize) -> BoxFuture<'_, FsResult<Vec<u8>>> {
      Box::pin(std::future::ready(Ok(Vec::new())))
    }
    fn write_at(&self, _: u64, _: Vec<u8>) -> BoxFuture<'_, FsResult<usize>> {
      Box::pin(std::future::ready(Ok(0)))
    }
    fn truncate(&self, _: u64) -> BoxFuture<'_, FsResult<()>> {
      Box::pin(std::future::ready(Ok(())))
    }
    fn stat(&self) -> BoxFuture<'_, FsResult<Stats>> {
      Box::pin(std::future::ready(Err(FsError::not_supported(None, "stat"))))
    }
    fn sync_data(&self) -> BoxFuture<'_, FsResult<()>> {
      Box::pin(std::future::ready(Ok(())))
    }
    fn sync_all(&self) -> BoxFuture<'_, FsResult<()>> {
      Box::pin(std::future::ready(Ok(())))
    }
    fn close(&self) -> BoxFuture<'_, FsResult<()>> {
      Box::pin(std::future::ready(Ok(())))
    }
  }
  let h = MinimalHandle;
  assert_err!(h.lock().await, NotSupported);
  assert_err!(h.lock_shared().await, NotSupported);
  assert_err!(h.try_lock().await, NotSupported);
  assert_err!(h.try_lock_shared().await, NotSupported);
  assert_err!(h.unlock().await, NotSupported);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_file_handle_conformance_quota_and_watcher() {
  let fs = mounted_mem();
  let root = Url::parse("memory:///handles/").unwrap();
  fs.mkdir_all(&root).await.unwrap();
  crate::common::assert_file_handle_conformance(&fs, &root).await;

  let direct_mem = MemoryFs::new();
  let direct_root = Url::parse("memory:///direct_handles/").unwrap();
  direct_mem.mkdir(direct_root.clone(), true, &OpContext::unconfined()).await.unwrap();
  crate::common::assert_direct_provider_handle_invariants(&direct_mem, &direct_root, &OpContext::unconfined()).await;

  let capped_fs = Fs::new();
  let _g = capped_fs.mount("capped:", Arc::new(MemoryFs::with_max_file_bytes(16))).unwrap();
  let qh = capped_fs.open("capped:///quota.bin", OpenOptions::new().read(true).write(true).create(true)).await.unwrap();
  assert_eq!(qh.write_at(0, b"0123456789abcdef").await.unwrap(), 16);
  assert_err!(qh.write_at(16, b"!").await, PermissionDenied);
  assert_err!(qh.write_at(100, b"x").await, PermissionDenied);
  assert_err!(qh.truncate(17).await, PermissionDenied);
  assert_eq!(qh.read_at(0, 32).await.unwrap(), b"0123456789abcdef");

  let watch_dir = Url::parse("memory:///watched_handles/").unwrap();
  fs.mkdir_all(&watch_dir).await.unwrap();
  let w = fs.watch(&watch_dir).unwrap();
  let (mut rx, _unsub) = watch_rx(&w);
  let h = fs.open(watch_dir.join("log.bin").unwrap(), OpenOptions::new().read(true).write(true).create(true)).await.unwrap();
  assert_eq!(rx.try_recv().unwrap().kind, WatchEventKind::Create);
  h.write_at(0, b"abc").await.unwrap();
  assert_eq!(rx.try_recv().unwrap().kind, WatchEventKind::Modify);
  h.truncate(1).await.unwrap();
  assert_eq!(rx.try_recv().unwrap().kind, WatchEventKind::Modify);
  h.close().await.unwrap();
}

#[tokio::test]
async fn custom_provider_without_open_returns_not_supported() {
  struct NoOpenProvider;
  impl FsProvider for NoOpenProvider {}
  let fs = Fs::new();
  let _g = fs.mount("noop:", Arc::new(NoOpenProvider)).unwrap();
  assert_err!(fs.open("noop:///a.txt", OpenOptions::new().read(true)).await, NotSupported);
}

#[test]
fn glob_bounds_malformed_and_mid_segment_globstar() {
  for bad in ["{".repeat(17), "{a,b}".repeat(13), "{a,b,{c,d,{e,f}}}".repeat(5), "[abc".into(), "{a,b".into()] {
    assert_err!(GlobMatcher::try_new([bad]), InvalidPath);
  }
  assert!(GlobMatcher::try_new(["{a,b}".repeat(6)]).is_ok());
  for (pat, hits, misses) in [
    ("a**/*.rs", &["a/x.rs", "a/x/y.rs", "ab/x.rs", "ab/x/y.rs"][..], &["a.rs", "ab.rs"][..]),
    ("a**/b.rs", &["a/b.rs", "a/x/b.rs", "ab/b.rs", "ab/x/b.rs"][..], &["ab.rs", "a.rs", "b.rs"][..]),
    ("src/**/*.rs", &["src/a.rs", "src/x/a.rs"][..], &["src.rs", "src2/a.rs"][..]),
  ] {
    let m = GlobMatcher::try_new([pat]).unwrap();
    for h in hits {
      assert!(m.is_match(h), "{pat} should match {h}");
    }
    for no in misses {
      assert!(!m.is_match(no), "{pat} should not match {no}");
    }
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_file_handle_posix_inode_parity_and_multi_root() {
  let mem = Arc::new(MemoryFs::with_max_file_bytes(128));
  let fs = Fs::new();
  let _g1 = fs.mount("memory:", Arc::clone(&mem) as _).unwrap();
  let _g2 = fs.mount("mem2:", Arc::clone(&mem) as _).unwrap();

  for i in 0..16 {
    fs.write_file(format!("memory://root-{i}/file.txt"), format!("v{i}")).await.unwrap();
  }
  fs.write_file("mem2://other/file.txt", "alt").await.unwrap();
  assert!(
    fs.read_text("memory://root-0/file.txt").await.unwrap() == "v0"
      && fs.read_text("memory://root-15/file.txt").await.unwrap() == "v15"
      && fs.read_text("mem2://other/file.txt").await.unwrap() == "alt"
  );
  for i in 0..16 {
    fs.remove(format!("memory://root-{i}/file.txt")).await.unwrap();
  }
  fs.remove("mem2://other/file.txt").await.unwrap();

  fs.mkdir_all("memory:///posix").await.unwrap();
  let unlink_url = Url::parse("memory:///posix/unlinked.txt").unwrap();
  fs.write_file(&unlink_url, "hello").await.unwrap();
  let watcher = fs.watch("memory:///posix/").unwrap();
  let (mut rx, _unsub) = watch_rx(&watcher);
  let h = fs.open(&unlink_url, OpenOptions::new().read(true).write(true)).await.unwrap();
  fs.remove(&unlink_url).await.unwrap();
  assert_eq!(recv_timeout(&mut rx).await.kind, WatchEventKind::Remove);
  assert!(!fs.exists(&unlink_url).await.unwrap());
  assert_eq!(h.read_at(0, 16).await.unwrap(), b"hello");
  assert_eq!(h.write_at(5, b"-world".to_vec()).await.unwrap(), 6);
  assert!(h.read_at(0, 32).await.unwrap() == b"hello-world" && h.stat().await.unwrap().size == 11);
  assert_err!(h.write_at(0, vec![b'x'; 200]).await, PermissionDenied);
  h.truncate(4).await.unwrap();
  assert_eq!(h.read_at(0, 16).await.unwrap(), b"hell");
  assert_eq!(rx.try_recv().unwrap_err(), tokio::sync::mpsc::error::TryRecvError::Empty);
  h.close().await.unwrap();
  watcher.dispose();

  let (src_url, dst_url) = (Url::parse("memory:///posix/orig.txt").unwrap(), Url::parse("memory:///posix/moved.txt").unwrap());
  fs.write_file(&src_url, "orig").await.unwrap();
  let hr = fs.open(&src_url, OpenOptions::new().read(true).write(true)).await.unwrap();
  fs.rename(&src_url, &dst_url).await.unwrap();
  hr.write_at(4, b"-ext".to_vec()).await.unwrap();
  assert_eq!(fs.read_text(&dst_url).await.unwrap(), "orig-ext");
  fs.write_file(&src_url, "fresh").await.unwrap();
  assert_eq!(hr.read_at(0, 32).await.unwrap(), b"orig-ext");
  hr.close().await.unwrap();

  let atom_url = Url::parse("memory:///posix/atomic.txt").unwrap();
  fs.write_file(&atom_url, "v1").await.unwrap();
  let ha = fs.open(&atom_url, OpenOptions::new().read(true)).await.unwrap();
  fs.write_file_with(&atom_url, "v2-replaced", WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert!(ha.read_at(0, 32).await.unwrap() == b"v1" && fs.read_text(&atom_url).await.unwrap() == "v2-replaced");
  assert_err!(ha.write_at(0, b"nope".to_vec()).await, PermissionDenied);
  ha.close().await.unwrap();
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn walk_options_walkdir_parity_sort_and_inline_stat_on_memory_fs() {
  let opts: WalkOptions = serde_json::from_str("{}").unwrap();
  assert!(opts.sort && !opts.same_file_system && !opts.stat);

  let fs = mounted_mem();
  fs.mkdir_all("memory:///w/dir").await.unwrap();
  writes(&fs, &[("memory:///w/z.txt", "zzz"), ("memory:///w/a.txt", "a"), ("memory:///w/dir/b.txt", "bb")]).await;
  fs.symlink("a.txt", "memory:///w/link_a").await.unwrap();
  fs.symlink("missing", "memory:///w/broken").await.unwrap();

  let sorted: Vec<_> = fs.walk_with("memory:///w/", WalkOptions { sort: true, stat: true, follow_symlinks: true, ..Default::default() }).map(Result::unwrap).collect().await;
  assert_eq!(sorted.iter().map(|e| e.relative_path.as_str()).collect::<Vec<_>>(), vec!["a.txt", "broken", "dir", "link_a", "z.txt", "dir/b.txt"]);
  for e in &sorted {
    let st = e.stat.as_ref().expect("inline stat");
    assert_eq!(st.entry_type, e.entry_type);
    if e.relative_path == "z.txt" {
      assert_eq!(st.size, 3);
    }
    if e.relative_path == "link_a" {
      assert_eq!(st.size, 1);
    }
    let json = serde_json::to_string(e).unwrap();
    assert!(json.contains("\"stat\"") && serde_json::from_str::<cordis_fs::WalkEntry>(&json).unwrap() == *e);
  }

  let no_stat: Vec<_> = fs.walk_with("memory:///w/", WalkOptions { sort: false, stat: false, ..Default::default() }).map(Result::unwrap).collect().await;
  assert!(no_stat.iter().all(|e| e.stat.is_none()) && !serde_json::to_string(&no_stat[0]).unwrap().contains("\"stat\""));
  let mut unsorted_rels: Vec<_> = no_stat.iter().map(|e| e.relative_path.clone()).collect();
  unsorted_rels.sort();
  assert_eq!(unsorted_rels, vec!["a.txt", "broken", "dir", "dir/b.txt", "link_a", "z.txt"]);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_enforces_total_bytes_and_entry_limits_with_reclamation() {
  let default_mem = MemoryFs::new();
  assert_eq!(default_mem.max_total_bytes(), MemoryFs::DEFAULT_MAX_TOTAL_BYTES);
  assert_eq!(default_mem.max_entries(), MemoryFs::DEFAULT_MAX_ENTRIES);
  assert_eq!((default_mem.total_bytes(), default_mem.entry_count()), (0, 0));

  let mem = Arc::new(MemoryFs::with_limits(16, 24, 4));
  assert_eq!((mem.max_file_bytes(), mem.max_total_bytes(), mem.max_entries()), (16, 24, 4));
  let fs = Fs::new();
  let _g = fs.mount("capped:", Arc::clone(&mem) as _).unwrap();

  // Total byte cap across multiple files, overwrites, append, stream, copy, and handle ops.
  fs.write_file("capped:///a.bin", vec![b'a'; 12]).await.unwrap();
  fs.write_file("capped:///b.bin", vec![b'b'; 12]).await.unwrap();
  assert_eq!((mem.total_bytes(), mem.entry_count()), (24, 2));

  assert_err!(fs.write_file("capped:///c.bin", b"x".as_slice()).await, PermissionDenied);
  assert!(!fs.exists("capped:///c.bin").await.unwrap());
  assert_eq!((mem.total_bytes(), mem.entry_count()), (24, 2));

  // Non-atomic and atomic overwrite reclaim the replaced file's bytes when no extra handle is open.
  fs.write_file("capped:///a.bin", vec![b'a'; 10]).await.unwrap();
  assert_eq!(mem.total_bytes(), 22);
  fs.write_file_with("capped:///a.bin", vec![b'a'; 12], WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(mem.total_bytes(), 24);
  assert_err!(fs.write_file_with("capped:///a.bin", b"z".as_slice(), WriteOptions { append: true, ..Default::default() }).await, PermissionDenied);
  assert_eq!(mem.total_bytes(), 24);

  // Truncate down reclaims bytes; copy exceeding total bytes fails without leaking an entry slot.
  fs.truncate("capped:///b.bin", 4).await.unwrap();
  assert_eq!(mem.total_bytes(), 16);
  assert_err!(fs.copy("capped:///a.bin", "capped:///c.bin").await, PermissionDenied);
  assert_eq!((mem.total_bytes(), mem.entry_count()), (16, 2));

  // FileHandle write_at / truncate enforce total bytes; unlinked open handle keeps bytes until dropped.
  let h = fs.open("capped:///b.bin", OpenOptions::new().read(true).write(true)).await.unwrap();
  assert_eq!(h.write_at(4, b"12345678").await.unwrap(), 8);
  assert_eq!(mem.total_bytes(), 24);
  assert_err!(h.write_at(12, b"!").await, PermissionDenied);
  assert_err!(h.truncate(13).await, PermissionDenied);
  fs.remove("capped:///b.bin").await.unwrap();
  assert_eq!((mem.total_bytes(), mem.entry_count()), (24, 1));
  drop(h);
  assert_eq!((mem.total_bytes(), mem.entry_count()), (12, 1));

  // Entry count cap across mkdir, symlink, open(create), write, and populate.
  fs.mkdir("capped:///dir").await.unwrap();
  fs.symlink("a.bin", "capped:///sym").await.unwrap();
  let f4 = fs.open("capped:///empty.bin", OpenOptions::new().write(true).create_new(true)).await.unwrap();
  f4.close().await.unwrap();
  assert_eq!(mem.entry_count(), 4);

  assert_err!(fs.write_file("capped:///over.bin", b"".as_slice()).await, PermissionDenied);
  assert_err!(fs.mkdir("capped:///dir2").await, PermissionDenied);
  assert_err!(fs.symlink("a.bin", "capped:///sym2").await, PermissionDenied);
  assert_err!(fs.open("capped:///over2.bin", OpenOptions::new().write(true).create_new(true)).await, PermissionDenied);
  assert_err!(mem.populate("capped:///", &BTreeMap::from([("pop.bin".into(), MemoryTree::text("hi"))])), PermissionDenied);
  assert_eq!(mem.entry_count(), 4);

  // Rename overwriting an existing file reclaims the overwritten entry slot.
  fs.rename("capped:///empty.bin", "capped:///a.bin").await.unwrap();
  assert_eq!((mem.total_bytes(), mem.entry_count()), (0, 3));
  fs.write_file("capped:///reclaimed.bin", vec![b'r'; 8]).await.unwrap();
  assert_eq!((mem.total_bytes(), mem.entry_count()), (8, 4));
}

#[test]
fn glob_matcher_and_watch_filter_enforce_budgets_without_bypasses() {
  // Single oversized literal, escaped literal, and leading-slash padded globstar.
  for bad in ["a".repeat(5000), r"\a".repeat(3000), format!("{}**/*.rs", "/".repeat(5000)), format!("{}**/node_modules/**", "/".repeat(5000)), "/".repeat(5000)] {
    assert_err!(GlobMatcher::try_new([bad]), InvalidPath);
  }
  // Many repeated literals, empty strings, or fast-path globstar patterns must hit the cumulative budget.
  assert_err!(GlobMatcher::try_new(vec!["abc"; 2000]), InvalidPath);
  assert_err!(GlobMatcher::try_new(vec![""; 5000]), InvalidPath);
  assert_err!(GlobMatcher::try_new(vec!["**/*.rs"; 1000]), InvalidPath);
  assert_err!(GlobMatcher::try_new(vec!["**/node_modules/**"; 500]), InvalidPath);

  // CompiledWatchFilter must enforce cumulative budget across root-group, scoped, and literal rules.
  for patterns in [vec!["**/*.rs".into(); 1000], (0..600).map(|i| format!("dir_{i}/*.rs")).collect(), (0..1000).map(|i| format!("file_{i}.txt")).collect()] {
    assert_eq!(CompiledWatchFilter::compile(&WatchFilter::Patterns(patterns)).err().expect("expected budget error").code, FsErrorCode::InvalidPath);
  }

  // Normal filters remain unaffected.
  let ok = CompiledWatchFilter::compile(&WatchFilter::Patterns(vec!["src/**/*.rs".into(), "!src/gen/**".into()])).unwrap();
  assert!(ok.matches("src/lib.rs", false) && !ok.matches("src/gen/out.rs", false));
}

#[test]
fn policy_disjoint_utf8_prefixes_handle_multibyte_lcp_boundary() {
  // 10 disjoint UTF-8 directory prefixes sharing a 2-byte prefix of a 3-byte CJK character
  // ("一" U+4E00 = E4 B8 80 .. "十" U+4E09 = E4 B8 89) so raw byte LCP lands mid-character.
  let prefixes: Vec<String> = (0u32..10)
    .map(|i| {
      let ch = char::from_u32(0x4E00 + i).unwrap();
      format!("memory:///prefix/{ch}/")
    })
    .collect();
  let mut intercept = FsIntercept::deny_all();
  for p in &prefixes {
    intercept = intercept.with_rule(p.as_str(), FsPermissionSet::READ);
  }
  let policy = FsPolicy::compile(intercept).unwrap();
  for p in &prefixes {
    let u = Url::parse(&format!("{p}file.txt")).unwrap();
    assert!(policy.permits(&u, FsPermissionSet::READ), "expected permit for {u}");
  }
  let denied = Url::parse("memory:///prefix/other/file.txt").unwrap();
  assert!(!policy.permits(&denied, FsPermissionSet::READ));
}

#[test]
fn policy_compile_without_prefix_entries_does_not_panic() {
  let mem_url = Url::parse("memory:///dir/file.txt").unwrap();
  let file_url = Url::parse("file:///dir/file.txt").unwrap();

  let deny_all = FsPolicy::compile(FsIntercept::deny_all()).unwrap();
  assert!(!deny_all.permits(&mem_url, FsPermissionSet::READ));
  assert!(!deny_all.permits(&file_url, FsPermissionSet::READ));
  assert!(deny_all.confinement_root(&file_url, FsPermissionSet::READ).is_none());

  let scheme_only = FsPolicy::compile(FsIntercept::deny_all().with_scheme("memory", FsPermissionSet::READ)).unwrap();
  assert!(scheme_only.permits(&mem_url, FsPermissionSet::READ));
  assert!(!scheme_only.permits(&mem_url, FsPermissionSet::WRITE));
  assert!(!scheme_only.permits(&file_url, FsPermissionSet::READ));

  let catch_all = FsPolicy::compile(FsIntercept::allow("", FsPermissionSet::READ)).unwrap();
  assert!(catch_all.permits(&mem_url, FsPermissionSet::READ));
  assert!(catch_all.permits(&file_url, FsPermissionSet::READ));
  assert!(!catch_all.permits(&file_url, FsPermissionSet::WRITE));
  assert!(catch_all.confinement_root(&file_url, FsPermissionSet::READ).is_none());

  let empty_perms = FsPolicy::compile(FsIntercept::allow("memory:///dir/", FsPermissionSet::NONE)).unwrap();
  assert!(!empty_perms.permits(&mem_url, FsPermissionSet::READ));
  assert!(empty_perms.permits(&mem_url, FsPermissionSet::NONE));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_statfs_reflects_quota_and_errors() {
  let mem = Arc::new(MemoryFs::with_limits(64 * 1024, 1024 * 1024, 100));
  assert!(mem.supported_ops().statfs);
  let fs = Fs::new();
  let _g = fs.mount("memory:", mem.clone()).unwrap();

  let before = fs.statfs("memory:///").await.unwrap();
  assert_eq!(before.bsize, 4096);
  assert_eq!(before.blocks, (1024 * 1024) / 4096);
  assert_eq!(before.bfree, before.blocks);
  assert_eq!(before.bavail, before.bfree);
  assert_eq!(before.files, 100);
  assert_eq!(before.ffree, 100);
  let json = serde_json::to_value(before).unwrap();
  assert_eq!(json["type"], 0);

  fs.write_file("memory:///a.bin", vec![b'x'; 8192]).await.unwrap();
  let after = fs.statfs("memory:///a.bin").await.unwrap();
  assert_eq!(after.bfree, before.bfree - 2);
  assert_eq!(after.bavail, after.bfree);
  assert_eq!(after.ffree, before.ffree - 1);

  assert_err!(fs.statfs("memory:///a.bin/").await, NotADirectory);
  assert_err!(fs.statfs("memory:///missing.bin").await, NotFound);

  fs.remove("memory:///a.bin").await.unwrap();
  let freed = fs.statfs("memory:///").await.unwrap();
  assert_eq!(freed.bfree, before.bfree);
  assert_eq!(freed.ffree, before.ffree);

  // Custom provider without statfs returns NotSupported.
  struct NoStatFs;
  impl FsProvider for NoStatFs {}
  let fs2 = Fs::new();
  let _g2 = fs2.mount("custom:", Arc::new(NoStatFs)).unwrap();
  assert!(!NoStatFs.supported_ops().statfs);
  assert_err!(fs2.statfs("custom:///a").await, NotSupported);
}

#[tokio::test]
async fn policy_restricted_watcher_remount_enforces_policy_and_redacts_errors() {
  use cordis_fs::{FsError, FsPolicy, FsProvider, FsResult, SupportedOps, WatchDisposer, Watcher};
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

  enum ResolveMode {
    Same,
    Outside(Url),
    ErrSecret(Url),
    WatchErrSecret(Url),
  }
  struct RemountWatchProvider {
    mode: ResolveMode,
    saw_policy: Arc<AtomicBool>,
    watch_calls: Arc<AtomicUsize>,
    disposed: Arc<AtomicUsize>,
  }
  impl RemountWatchProvider {
    fn new(mode: ResolveMode) -> (Self, Arc<AtomicBool>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
      let saw_policy = Arc::new(AtomicBool::new(false));
      let watch_calls = Arc::new(AtomicUsize::new(0));
      let disposed = Arc::new(AtomicUsize::new(0));
      (Self { mode, saw_policy: Arc::clone(&saw_policy), watch_calls: Arc::clone(&watch_calls), disposed: Arc::clone(&disposed) }, saw_policy, watch_calls, disposed)
    }
  }
  impl FsProvider for RemountWatchProvider {
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { watch: true, realpath: true, ..SupportedOps::default() }
    }
    fn resolve_watch_url_with_policy(&self, url: &Url, policy: Option<&FsPolicy>) -> Option<FsResult<Url>> {
      self.saw_policy.store(policy.is_some(), Ordering::SeqCst);
      Some(match &self.mode {
        ResolveMode::Same | ResolveMode::WatchErrSecret(_) => Ok(url.clone()),
        ResolveMode::Outside(u) => Ok(u.clone()),
        ResolveMode::ErrSecret(u) => Err(FsError::new(FsErrorCode::NotFound, Some(u.clone()), format!("secret {u}"))),
      })
    }
    fn watch(&self, w: Arc<Watcher>) -> FsResult<WatchDisposer> {
      self.watch_calls.fetch_add(1, Ordering::SeqCst);
      if let ResolveMode::WatchErrSecret(u) = &self.mode {
        return Err(FsError::new(FsErrorCode::PermissionDenied, Some(u.clone()), format!("secret {u}")));
      }
      assert!(w.policy().is_some(), "watcher policy must be preserved across remount");
      let disposed = Arc::clone(&self.disposed);
      Ok(Box::new(move || {
        disposed.fetch_add(1, Ordering::SeqCst);
      }))
    }
  }

  let allowed_url = Url::parse("remount:///allowed/").unwrap();
  let secret_url = Url::parse("remount:///secret/private/").unwrap();
  let host_fs = Fs::new();
  let (base_prov, base_pol, base_calls, base_disp) = RemountWatchProvider::new(ResolveMode::Same);
  let _base = host_fs.mount("remount:", Arc::new(base_prov)).unwrap();

  let restricted = host_fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::WATCH)).unwrap();
  let watcher = restricted.watch(&allowed_url).unwrap();
  assert!(base_pol.load(Ordering::SeqCst));
  assert_eq!(base_calls.load(Ordering::SeqCst), 1);

  let (tx_err, mut rx_err) = tokio::sync::mpsc::unbounded_channel();
  let _unsub = watcher.on_error(move |e| {
    let _ = tx_err.send(e);
  });

  // 1. Remount to a provider resolving outside policy: must stay detached and emit redacted InterceptDenied.
  let (out_prov, out_pol, out_calls, _) = RemountWatchProvider::new(ResolveMode::Outside(secret_url.clone()));
  let g_out = host_fs.mount(allowed_url.as_str(), Arc::new(out_prov)).unwrap();
  let err = recv_timeout(&mut rx_err).await;
  assert!(out_pol.load(Ordering::SeqCst), "host remount must forward watcher policy");
  assert_eq!(out_calls.load(Ordering::SeqCst), 0, "denied remount must not attach provider watch");
  assert_eq!(base_disp.load(Ordering::SeqCst), 1, "previous mount disposer must run");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert_eq!(err.url.as_deref(), Some(&allowed_url));
  assert!(!err.message.contains("secret"), "error leaked secret path: {}", err.message);

  // 2. Unmount restores base mount cleanly with policy preserved.
  drop(g_out);
  assert_eq!(base_calls.load(Ordering::SeqCst), 2);
  assert!(watcher.policy().is_some());

  // 3. Remount where resolve_watch_url_with_policy fails with a secret URL: error must be redacted.
  let (err_prov, err_pol, err_calls, _) = RemountWatchProvider::new(ResolveMode::ErrSecret(secret_url.clone()));
  let g_err = host_fs.mount(allowed_url.as_str(), Arc::new(err_prov)).unwrap();
  let err = recv_timeout(&mut rx_err).await;
  assert!(err_pol.load(Ordering::SeqCst));
  assert_eq!(err_calls.load(Ordering::SeqCst), 0);
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert_eq!(err.url.as_deref(), Some(&allowed_url));
  assert!(!err.message.contains("secret"), "error leaked secret path: {}", err.message);
  drop(g_err);

  // 4. Remount where provider.watch() fails with a secret URL: error must be redacted.
  let (werr_prov, _, werr_calls, _) = RemountWatchProvider::new(ResolveMode::WatchErrSecret(secret_url));
  let g_werr = host_fs.mount(allowed_url.as_str(), Arc::new(werr_prov)).unwrap();
  let err = recv_timeout(&mut rx_err).await;
  assert_eq!(werr_calls.load(Ordering::SeqCst), 1);
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert_eq!(err.url.as_deref(), Some(&allowed_url));
  assert!(!err.message.contains("secret"), "error leaked secret path: {}", err.message);
  drop(g_werr);

  // 5. Remount to another permitted provider rebinds cleanly and preserves watcher policy.
  let (ok_prov, ok_pol, ok_calls, ok_disp) = RemountWatchProvider::new(ResolveMode::Same);
  let _g_ok = host_fs.mount(allowed_url.as_str(), Arc::new(ok_prov)).unwrap();
  assert!(ok_pol.load(Ordering::SeqCst));
  assert_eq!(ok_calls.load(Ordering::SeqCst), 1);
  assert!(watcher.policy().is_some());
  watcher.dispose();
  assert_eq!(ok_disp.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_non_recursive_watch_and_prefix_hub() {
  assert!(WatchOptions::default().recursive);

  let mem = Arc::new(MemoryFs::new());
  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap();
  mkdirs(&fs, &["memory:///dir/sub", "memory:///other"]).await;
  fs.write_file("memory:///dir/exact.txt", "init").await.unwrap();

  let nonrec = WatchOptions { recursive: false, ..Default::default() };
  let w_root_nr = fs.watch_with("memory:///", nonrec.clone()).unwrap();
  let w_root_rec = fs.watch("memory:///").unwrap();
  let w_dir_nr = fs.watch_with("memory:///dir/", nonrec.clone()).unwrap();
  let w_dir_rec = fs.watch("memory:///dir/").unwrap();
  let w_dir_filt = fs.watch_with("memory:///dir/", WatchOptions { filter: Some(WatchFilter::Patterns(vec!["*.rs".into()])), debounce_ms: None, recursive: false, ..Default::default() }).unwrap();
  let w_exact_nr = fs.watch_with("memory:///dir/exact.txt", nonrec.clone()).unwrap();

  let (mut rx_root_nr, _u1) = watch_rx(&w_root_nr);
  let (mut rx_root_rec, _u2) = watch_rx(&w_root_rec);
  let (mut rx_dir_nr, _u3) = watch_rx(&w_dir_nr);
  let (mut rx_dir_rec, _u4) = watch_rx(&w_dir_rec);
  let (mut rx_dir_filt, _u5) = watch_rx(&w_dir_filt);
  let (mut rx_exact_nr, _u6) = watch_rx(&w_exact_nr);

  // Many unrelated subtree watchers to exercise prefix-indexed dispatch.
  let mut sib_watchers = Vec::new();
  let mut sib_unsubs = Vec::new();
  let sib_hits = Arc::new(AtomicUsize::new(0));
  for i in 0..64 {
    let opts = if i % 2 == 0 { nonrec.clone() } else { WatchOptions::default() };
    let w = fs.watch_with(format!("memory:///sib_{i}/"), opts).unwrap();
    let c = Arc::clone(&sib_hits);
    sib_unsubs.push(w.on_event(move |_| {
      c.fetch_add(1, Ordering::Relaxed);
    }));
    sib_watchers.push(w);
  }

  // 1. Top-level file: direct child of root only.
  use tokio::sync::mpsc::error::TryRecvError;
  fs.write_file("memory:///top.txt", "t").await.unwrap();
  let ev = recv_timeout(&mut rx_root_nr).await;
  assert_eq!((ev.kind, ev.url.as_str()), (WatchEventKind::Create, "memory:///top.txt"));
  assert_eq!(recv_timeout(&mut rx_root_rec).await, ev);
  assert_eq!(rx_dir_nr.try_recv(), Err(TryRecvError::Empty));
  assert_eq!(rx_dir_rec.try_recv(), Err(TryRecvError::Empty));

  // 2. Direct child of /dir/ (.rs file): delivered to dir_nr, dir_rec, dir_filt, root_rec; ignored by root_nr & exact_nr.
  fs.write_file("memory:///dir/lib.rs", "fn main() {}").await.unwrap();
  let ev_rs = recv_timeout(&mut rx_dir_nr).await;
  assert_eq!((ev_rs.kind, ev_rs.url.as_str()), (WatchEventKind::Create, "memory:///dir/lib.rs"));
  assert_eq!(recv_timeout(&mut rx_dir_rec).await, ev_rs);
  assert_eq!(recv_timeout(&mut rx_dir_filt).await, ev_rs);
  assert_eq!(recv_timeout(&mut rx_root_rec).await, ev_rs);
  assert_eq!(rx_root_nr.try_recv(), Err(TryRecvError::Empty));
  assert_eq!(rx_exact_nr.try_recv(), Err(TryRecvError::Empty));

  // 3. Exact file watch parity with recursive: false.
  fs.write_file("memory:///dir/exact.txt", "v2").await.unwrap();
  let ev_ex = recv_timeout(&mut rx_exact_nr).await;
  assert_eq!((ev_ex.kind, ev_ex.url.as_str()), (WatchEventKind::Modify, "memory:///dir/exact.txt"));
  assert_eq!(recv_timeout(&mut rx_dir_nr).await, ev_ex);
  assert_eq!(recv_timeout(&mut rx_dir_rec).await, ev_ex);
  assert_eq!(recv_timeout(&mut rx_root_rec).await, ev_ex);
  assert_eq!(rx_dir_filt.try_recv(), Err(TryRecvError::Empty));
  assert_eq!(rx_root_nr.try_recv(), Err(TryRecvError::Empty));

  // 4. Nested grandchild under /dir/sub/: delivered to dir_rec & root_rec ONLY; ignored by dir_nr, dir_filt, root_nr, exact_nr.
  fs.write_file("memory:///dir/sub/grandchild.rs", "deep").await.unwrap();
  let ev_deep = recv_timeout(&mut rx_dir_rec).await;
  assert_eq!((ev_deep.kind, ev_deep.url.as_str()), (WatchEventKind::Create, "memory:///dir/sub/grandchild.rs"));
  assert_eq!(recv_timeout(&mut rx_root_rec).await, ev_deep);
  assert_eq!(rx_dir_nr.try_recv(), Err(TryRecvError::Empty));
  assert_eq!(rx_dir_filt.try_recv(), Err(TryRecvError::Empty));
  assert_eq!(rx_root_nr.try_recv(), Err(TryRecvError::Empty));
  assert_eq!(rx_exact_nr.try_recv(), Err(TryRecvError::Empty));

  // 5. Removing direct-child dir /dir/sub recursively: dir_nr receives RemoveDir for /dir/sub/ but NOT Remove for grandchild.rs.
  fs.remove_all("memory:///dir/sub").await.unwrap();
  let ev_rm_dir = recv_timeout(&mut rx_dir_nr).await;
  assert_eq!((ev_rm_dir.kind, ev_rm_dir.url.as_str()), (WatchEventKind::RemoveDir, "memory:///dir/sub/"));
  assert_eq!(rx_dir_nr.try_recv(), Err(TryRecvError::Empty));
  let mut rec_rm = Vec::new();
  for _ in 0..2 {
    rec_rm.push(recv_timeout(&mut rx_dir_rec).await);
    let _ = recv_timeout(&mut rx_root_rec).await;
  }
  assert!(rec_rm.iter().any(|e| e.kind == WatchEventKind::Remove && e.url.as_str() == "memory:///dir/sub/grandchild.rs"));
  assert!(rec_rm.iter().any(|e| e.kind == WatchEventKind::RemoveDir && e.url.as_str() == "memory:///dir/sub/"));
  assert_eq!(sib_hits.load(Ordering::Relaxed), 0);

  // 6. Dead-watcher pruning via uncalled disposers + multi-event batch deduplication alongside live watchers.
  mkdirs(&fs, &["memory:///prune/sub"]).await;
  fs.write_file("memory:///prune/sub/f.txt", "x").await.unwrap();
  let live = fs.watch("memory:///prune/").unwrap();
  let (mut rx_live, _u_live) = watch_rx(&live);
  let prune_url = Url::parse("memory:///prune/").unwrap();
  for i in 0..16 {
    let w = Arc::new(Watcher::new(prune_url.clone(), if i % 2 == 0 { nonrec.clone() } else { WatchOptions::default() }));
    let disp = mem.watch(Arc::clone(&w)).unwrap();
    drop(disp);
    w.dispose();
  }
  // Batch of 2 events (Remove file + RemoveDir) triggers dead pruning once per dead ID without underflow.
  fs.remove_all("memory:///prune/sub").await.unwrap();
  let mut live_evs = Vec::new();
  for _ in 0..2 {
    live_evs.push(recv_timeout(&mut rx_live).await);
  }
  assert!(live_evs.iter().any(|e| e.kind == WatchEventKind::Remove && e.url.as_str() == "memory:///prune/sub/f.txt"));
  assert!(live_evs.iter().any(|e| e.kind == WatchEventKind::RemoveDir && e.url.as_str() == "memory:///prune/sub/"));

  // Dispose all remaining watchers and verify clean disposer cleanup (including repeated disposal).
  drop(sib_unsubs);
  for w in [w_root_nr, w_root_rec, w_dir_nr, w_dir_rec, w_dir_filt, w_exact_nr, live].into_iter().chain(sib_watchers) {
    w.dispose();
    w.dispose();
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_watcher_parity_self_events_same_name_and_recursive_mkdir() {
  let fs = mounted_mem();
  let nonrec = WatchOptions { debounce_ms: None, filter: None, recursive: false, ..Default::default() };
  let nonrec_filt = WatchOptions { debounce_ms: None, filter: Some(WatchFilter::Patterns(vec!["*.rs".into()])), recursive: false, ..Default::default() };

  // 1. Non-recursive root self-events (including with a WatchFilter configured).
  fs.mkdir_all("memory:///self_watch/target").await.unwrap();
  let w_self = fs.watch_with("memory:///self_watch/target/", nonrec.clone()).unwrap();
  let w_self_filt = fs.watch_with("memory:///self_watch/target/", nonrec_filt).unwrap();
  let (mut rx_self, _u1) = watch_rx(&w_self);
  let (mut rx_self_filt, _u2) = watch_rx(&w_self_filt);

  use tokio::sync::mpsc::error::TryRecvError;
  fs.write_file("memory:///self_watch/target/note.txt", "filtered").await.unwrap();
  let ev_child = recv_timeout(&mut rx_self).await;
  assert_eq!((ev_child.kind, ev_child.url.as_str()), (WatchEventKind::Create, "memory:///self_watch/target/note.txt"));
  assert_eq!(rx_self_filt.try_recv(), Err(TryRecvError::Empty));

  fs.remove("memory:///self_watch/target/note.txt").await.unwrap();
  let _ = recv_timeout(&mut rx_self).await;
  assert_eq!(rx_self_filt.try_recv(), Err(TryRecvError::Empty));

  fs.remove("memory:///self_watch/target").await.unwrap();
  let ev_self = recv_timeout(&mut rx_self).await;
  let ev_self_filt = recv_timeout(&mut rx_self_filt).await;
  assert_eq!((ev_self.kind, ev_self.url.as_str()), (WatchEventKind::RemoveDir, "memory:///self_watch/target/"));
  assert_eq!(ev_self_filt, ev_self);
  w_self.dispose();
  w_self_filt.dispose();

  // 2. Same-name parent/file watch (foo/foo) ignores sibling/parent mutations and tracks only foo/foo.
  fs.mkdir_all("memory:///same/foo").await.unwrap();
  fs.write_file("memory:///same/foo/foo", "v1").await.unwrap();
  let w_same = fs.watch_with("memory:///same/foo/foo", nonrec.clone()).unwrap();
  let (mut rx_same, _u3) = watch_rx(&w_same);

  fs.write_file("memory:///same/foo/other.txt", "x").await.unwrap();
  fs.remove("memory:///same/foo/other.txt").await.unwrap();
  assert_eq!(rx_same.try_recv(), Err(TryRecvError::Empty));

  fs.write_file("memory:///same/foo/foo", "v2").await.unwrap();
  let ev_mod = recv_timeout(&mut rx_same).await;
  assert_eq!((ev_mod.kind, ev_mod.url.as_str()), (WatchEventKind::Modify, "memory:///same/foo/foo"));

  fs.remove("memory:///same/foo/foo").await.unwrap();
  let ev_rm = recv_timeout(&mut rx_same).await;
  assert_eq!((ev_rm.kind, ev_rm.url.as_str()), (WatchEventKind::Remove, "memory:///same/foo/foo"));
  w_same.dispose();

  // 3. Recursive mkdir emits per-segment CreateDir in creation order (none for existing segments)
  //    and notifies non-recursive ancestor watchers for newly created direct children.
  fs.mkdir_all("memory:///anc/existing").await.unwrap();
  let w_anc_nr = fs.watch_with("memory:///anc/", nonrec).unwrap();
  let w_anc_rec = fs.watch("memory:///anc/").unwrap();
  let (mut rx_anc_nr, _u4) = watch_rx(&w_anc_nr);
  let (mut rx_anc_rec, _u5) = watch_rx(&w_anc_rec);

  fs.mkdir_all("memory:///anc/existing/mid/leaf").await.unwrap();
  assert_eq!(rx_anc_nr.try_recv(), Err(TryRecvError::Empty), "existing segment must not notify non-recursive ancestor");
  for exp in ["memory:///anc/existing/mid/", "memory:///anc/existing/mid/leaf/"] {
    let ev = recv_timeout(&mut rx_anc_rec).await;
    assert_eq!((ev.kind, ev.url.as_str()), (WatchEventKind::CreateDir, exp));
  }
  assert_eq!(rx_anc_rec.try_recv(), Err(TryRecvError::Empty));

  fs.mkdir_all("memory:///anc/fresh/mid/leaf").await.unwrap();
  let ev_nr = recv_timeout(&mut rx_anc_nr).await;
  assert_eq!((ev_nr.kind, ev_nr.url.as_str()), (WatchEventKind::CreateDir, "memory:///anc/fresh/"));
  assert_eq!(rx_anc_nr.try_recv(), Err(TryRecvError::Empty));
  for exp in ["memory:///anc/fresh/", "memory:///anc/fresh/mid/", "memory:///anc/fresh/mid/leaf/"] {
    let ev = recv_timeout(&mut rx_anc_rec).await;
    assert_eq!((ev.kind, ev.url.as_str()), (WatchEventKind::CreateDir, exp));
  }
  assert_eq!(rx_anc_rec.try_recv(), Err(TryRecvError::Empty));

  w_anc_nr.dispose();
  w_anc_rec.dispose();
}

#[test]
fn walk_options_hooks_serde_debug_and_eq() {
  use cordis_fs::{WalkComparator, WalkFilter};
  use std::cmp::Ordering as CmpOrdering;

  let base = WalkOptions::default();
  assert_eq!(base, WalkOptions::default());

  let filter: WalkFilter = Arc::new(|e| e.name != "skip");
  let cmp: WalkComparator = Arc::new(|a, b| a.name.cmp(&b.name));
  let with_hooks = WalkOptions { filter_entry: Some(Arc::clone(&filter)), sort_by: Some(Arc::clone(&cmp)), ..Default::default() };
  let cloned = with_hooks.clone();
  assert_eq!(with_hooks, cloned);

  let other = WalkOptions::default().filter_entry(|e| e.name != "skip").sort_by(|a, b| b.name.cmp(&a.name));
  assert_ne!(with_hooks, other);
  assert_ne!(with_hooks, base);

  let dbg = format!("{with_hooks:?}");
  assert!(dbg.contains("filter_entry: Some(<fn>)"), "debug output: {dbg}");
  assert!(dbg.contains("sort_by: Some(<fn>)"), "debug output: {dbg}");

  let json = serde_json::to_string(&with_hooks).unwrap();
  assert!(!json.contains("filter_entry") && !json.contains("sort_by"));
  let roundtrip: WalkOptions = serde_json::from_str(&json).unwrap();
  assert_eq!(roundtrip, WalkOptions::default());
  assert!(roundtrip.filter_entry.is_none() && roundtrip.sort_by.is_none());

  let builder = WalkOptions::default().filter_entry(|e| e.depth <= 2).sort_by(|_, _| CmpOrdering::Equal);
  assert!(builder.filter_entry.is_some() && builder.sort_by.is_some());
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn confined_write_fast_path_enforces_non_native_conditional_if_match() {
  use cordis_fs::{BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, FsResult, ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps, WriteResult};

  struct ConfinedNoNativeCondWrite(MemoryFs);
  impl FsProvider for ConfinedNoNativeCondWrite {
    fn capabilities(&self) -> Capabilities {
      Capabilities { local_confinement: true, atomic: true, exclusive: true, conditional: ConditionalCapabilities { stat: true, read: false, write: false }, ..self.0.capabilities() }
    }
    fn supported_ops(&self) -> SupportedOps {
      self.0.supported_ops()
    }
    fn read(&self, url: Url, o: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
      self.0.read(url, o, ctx)
    }
    fn write(&self, url: Url, b: ByteStream, o: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      self.0.write(url, b, o, ctx)
    }
    fn write_bytes(&self, url: Url, data: Vec<u8>, o: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      self.0.write_bytes(url, data, o, ctx)
    }
    fn stat(&self, url: Url, f: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      self.0.stat(url, f, ctx)
    }
    fn mkdir(&self, url: Url, r: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.0.mkdir(url, r, ctx)
    }
    fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      self.0.realpath(url, ctx)
    }
  }

  let fs = Fs::new();
  std::mem::forget(fs.mount("memory:", Arc::new(ConfinedNoNativeCondWrite(MemoryFs::new()))).unwrap());
  let confined = fs.with_intercept(FsIntercept::allow("memory:///confined/", FsPermissionSet::ALL)).unwrap();

  // Unconditional confined write succeeds.
  confined.mkdir_all("memory:///confined/").await.unwrap();
  confined.write_file("memory:///confined/doc.txt", "v1").await.unwrap();
  assert_eq!(confined.read_text("memory:///confined/doc.txt").await.unwrap(), "v1");

  // Stale if_match must fail with VersionMismatch (both non-atomic and atomic) and preserve contents.
  let ver1 = confined.stat("memory:///confined/doc.txt").await.unwrap().version.unwrap();
  for atomic in [false, true] {
    assert_err!(confined.write_file_with("memory:///confined/doc.txt", "stale", WriteOptions { atomic, if_match: Some("wrong-etag".into()), ..Default::default() }).await, VersionMismatch);
    assert_eq!(confined.read_text("memory:///confined/doc.txt").await.unwrap(), "v1");
  }

  // Missing target with if_match fails with VersionMismatch rather than creating.
  assert_err!(confined.write_file_with("memory:///confined/missing.txt", "nope", WriteOptions { if_match: Some("any".into()), ..Default::default() }).await, VersionMismatch);
  assert!(!confined.exists("memory:///confined/missing.txt").await.unwrap());

  // Matching if_match succeeds for both non-atomic and atomic writes.
  confined.write_file_with("memory:///confined/doc.txt", "v2", WriteOptions { if_match: Some(ver1), ..Default::default() }).await.unwrap();
  assert_eq!(confined.read_text("memory:///confined/doc.txt").await.unwrap(), "v2");

  let ver2 = confined.stat("memory:///confined/doc.txt").await.unwrap().version.unwrap();
  confined.write_file_with("memory:///confined/doc.txt", "v3", WriteOptions { atomic: true, if_match: Some(ver2), ..Default::default() }).await.unwrap();
  assert_eq!(confined.read_text("memory:///confined/doc.txt").await.unwrap(), "v3");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn walk_filter_entry_prunes_readdir_and_sort_by_orders_entries() {
  use cordis_fs::{BoxFuture, Capabilities, DirEntryStream, FsResult, RealpathResult, Stats, SupportedOps};
  use std::sync::Mutex;

  // 1. Counting wrapper (does not override FsProvider::walk -> routes through FsWalkBackend::read_dir).
  struct CountingWalkProvider {
    inner: MemoryFs,
    read_dirs: Arc<Mutex<Vec<String>>>,
  }
  impl FsProvider for CountingWalkProvider {
    fn capabilities(&self) -> Capabilities {
      self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
      self.inner.supported_ops()
    }
    fn stat(&self, url: Url, f: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      self.inner.stat(url, f, ctx)
    }
    fn readdir(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      self.read_dirs.lock().unwrap().push(url.as_str().to_string());
      self.inner.readdir(url, ctx)
    }
    fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      self.inner.realpath(url, ctx)
    }
  }

  let mem = MemoryFs::new();
  mem
    .populate(
      "memory:///tree/",
      &BTreeMap::from([
        ("a.txt".to_string(), MemoryTree::text("a")),
        ("z.txt".to_string(), MemoryTree::text("z")),
        ("keep".to_string(), MemoryTree::dir([("b.txt", MemoryTree::text("b")), ("a.txt", MemoryTree::text("a"))])),
        ("pruned".to_string(), MemoryTree::dir([("deep", MemoryTree::dir([("secret.txt", MemoryTree::text("x"))]))])),
      ]),
    )
    .unwrap();
  let read_dirs = Arc::new(Mutex::new(Vec::new()));
  let fs = Fs::new();
  std::mem::forget(fs.mount("memory:", Arc::new(CountingWalkProvider { inner: mem, read_dirs: Arc::clone(&read_dirs) })).unwrap());

  let opts = WalkOptions { sort: false, ..Default::default() }.filter_entry(|e| !(e.entry_type == EntryType::Directory && e.name == "pruned")).sort_by(|a, b| {
    let a_dir = a.entry_type == EntryType::Directory;
    let b_dir = b.entry_type == EntryType::Directory;
    b_dir.cmp(&a_dir).then_with(|| b.name.cmp(&a.name))
  });
  let rels: Vec<String> = fs.walk_with("memory:///tree/", opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
  assert_eq!(rels, vec!["keep", "z.txt", "a.txt", "keep/b.txt", "keep/a.txt"]);
  let dirs_read = read_dirs.lock().unwrap().clone();
  assert!(!dirs_read.iter().any(|u| u.contains("/pruned")), "pruned subtree must never trigger readdir: {dirs_read:?}");

  // 2. MemoryFs fast-path walk: contents_first + filter_entry + sort_by + symlinked directory pruning.
  let mfs = mounted_mem();
  mkdirs(&mfs, &["memory:///mw/keep", "memory:///mw/target_dir"]).await;
  writes(&mfs, &[("memory:///mw/b.txt", "b"), ("memory:///mw/a.txt", "a"), ("memory:///mw/keep/c.txt", "c"), ("memory:///mw/target_dir/hidden.txt", "h")]).await;
  mfs.symlink("target_dir", "memory:///mw/link_dir").await.unwrap();

  let cf_opts = WalkOptions { contents_first: true, sort: false, ..Default::default() }.filter_entry(|e| e.name != "target_dir" && e.name != "link_dir").sort_by(|a, b| b.name.cmp(&a.name));
  let cf_rels: Vec<String> = mfs.walk_with("memory:///mw/", cf_opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
  assert_eq!(cf_rels, vec!["b.txt", "a.txt", "keep/c.txt", "keep"]);

  // follow_symlinks: filter_entry is called once post-resolution with resolved Directory type.
  let sym_opts = WalkOptions { follow_symlinks: true, ..Default::default() }.filter_entry(|e| !(e.name == "link_dir" && e.entry_type == EntryType::Directory));
  let sym_rels: Vec<String> = mfs.walk_with("memory:///mw/", sym_opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
  assert!(!sym_rels.iter().any(|r| r.starts_with("link_dir")), "followed symlink dir should be pruned on Directory eval: {sym_rels:?}");
  assert!(sym_rels.contains(&"target_dir/hidden.txt".to_string()));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn walk_follow_symlinks_filter_entry_called_once_with_resolved_type() {
  use std::sync::Mutex;

  let fs = mounted_mem();
  mkdirs(&fs, &["memory:///w/real_dir"]).await;
  writes(&fs, &[("memory:///w/real_dir/child.txt", "c"), ("memory:///w/real_file.txt", "f")]).await;
  fs.symlink("real_dir", "memory:///w/link_dir").await.unwrap();
  fs.symlink("real_file.txt", "memory:///w/link_file").await.unwrap();
  fs.symlink("does_not_exist", "memory:///w/dangling").await.unwrap();

  let seen: Arc<Mutex<Vec<(String, EntryType)>>> = Arc::new(Mutex::new(Vec::new()));
  let seen_c = Arc::clone(&seen);
  let opts = WalkOptions { follow_symlinks: true, ..Default::default() }.filter_entry(move |e| {
    seen_c.lock().unwrap().push((e.relative_path.to_string(), e.entry_type));
    true
  });
  let rels: Vec<String> = fs.walk_with("memory:///w/", opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
  assert!(rels.contains(&"link_dir/child.txt".to_string()));
  assert!(rels.contains(&"link_file".to_string()));
  assert!(rels.contains(&"dangling".to_string()));

  let calls = seen.lock().unwrap().clone();
  let for_path = |p: &str| calls.iter().filter(|(rp, _)| rp == p).map(|(_, t)| *t).collect::<Vec<_>>();
  assert_eq!(for_path("link_dir"), vec![EntryType::Directory]);
  assert_eq!(for_path("link_file"), vec![EntryType::File]);
  assert_eq!(for_path("dangling"), vec![EntryType::Symlink]);

  // Filtering out resolved File and Directory symlinks prunes both without seeing them as Symlink.
  let prune_opts = WalkOptions { follow_symlinks: true, ..Default::default() }
    .filter_entry(|e| !((e.relative_path == "link_file" && e.entry_type == EntryType::File) || (e.relative_path == "link_dir" && e.entry_type == EntryType::Directory)));
  let pruned: Vec<String> = fs.walk_with("memory:///w/", prune_opts).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
  assert!(!pruned.iter().any(|r| r == "link_file" || r.starts_with("link_dir")));
  assert!(pruned.contains(&"dangling".to_string()));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_file_handle_set_permissions_set_times_and_unlinked_watch() {
  let fs = mounted_mem();
  fs.mkdir_all("memory:///hmeta/").await.unwrap();
  let watcher = fs.watch("memory:///hmeta/").unwrap();
  let (mut rx, _unsub) = watch_rx(&watcher);

  let h = fs.open("memory:///hmeta/doc.bin", OpenOptions::new().read(true).write(true).create(true)).await.unwrap();
  let ev_create = recv_timeout(&mut rx).await;
  assert_eq!(ev_create.kind, WatchEventKind::Create);

  h.set_permissions(0o640).await.unwrap();
  let ev_perm = recv_timeout(&mut rx).await;
  assert_eq!((ev_perm.kind, ev_perm.url.as_str()), (WatchEventKind::Modify, "memory:///hmeta/doc.bin"));

  let target_mtime = 1_700_000_999_000;
  h.set_times(FileTimes { accessed_ms: Some(1_700_000_111_000), modified_ms: Some(target_mtime) }).await.unwrap();
  let ev_time = recv_timeout(&mut rx).await;
  assert_eq!((ev_time.kind, ev_time.url.as_str()), (WatchEventKind::Modify, "memory:///hmeta/doc.bin"));

  let st = h.stat().await.unwrap();
  assert_eq!(st.mode, Some(0o640));
  assert_eq!(st.mtime_ms, target_mtime);
  assert_eq!(st.atime_ms, Some(1_700_000_111_000));

  // Unlink while handle remains open: metadata mutations still succeed on the open handle
  // without emitting watcher events for the unlinked path.
  fs.remove("memory:///hmeta/doc.bin").await.unwrap();
  let ev_rm = recv_timeout(&mut rx).await;
  assert_eq!(ev_rm.kind, WatchEventKind::Remove);

  h.set_permissions(0o600).await.unwrap();
  h.set_times(FileTimes { accessed_ms: None, modified_ms: Some(1_700_001_234_000) }).await.unwrap();
  let st_unlinked = h.stat().await.unwrap();
  assert_eq!(st_unlinked.mode, Some(0o600));
  assert_eq!(st_unlinked.mtime_ms, 1_700_001_234_000);
  assert_eq!(rx.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty), "unlinked handle metadata mutations must not emit watcher events");

  h.close().await.unwrap();
  watcher.dispose();
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn direct_memory_write_validates_options_before_stream_collection() {
  let mem = MemoryFs::new();
  let ctx = OpContext::unconfined();
  let url = Url::parse("memory:///validate/target.txt").unwrap();
  mem.mkdir(Url::parse("memory:///validate/").unwrap(), true, &ctx).await.unwrap();
  let wr = mem.write_bytes(url.clone(), b"original".to_vec(), WriteOptions::default(), &ctx).await.unwrap();
  let ver = wr.version.expect("memory write version");

  // Non-atomic exclusive + if_match must fail with InvalidPath and preserve original content.
  let bad_excl = WriteOptions { exclusive: true, if_match: Some(ver.clone()), ..Default::default() };
  assert_err!(mem.write_bytes(url.clone(), b"clobber".to_vec(), bad_excl.clone(), &ctx).await, InvalidPath);

  let polled = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let polled_flag = Arc::clone(&polled);
  let body: cordis_fs::ByteStream = Box::pin(futures_util::stream::unfold((), move |()| {
    polled_flag.store(true, Ordering::SeqCst);
    std::future::ready(Some((Ok(b"clobber".to_vec()), ())))
  }));
  assert_err!(mem.write(url.clone(), body, bad_excl, &ctx).await, InvalidPath);
  assert!(!polled.load(Ordering::SeqCst), "invalid WriteOptions must reject before polling stream");

  // atomic + append must also fail with InvalidPath.
  let bad_append = WriteOptions { atomic: true, append: true, ..Default::default() };
  assert_err!(mem.write_bytes(url.clone(), b"extra".to_vec(), bad_append.clone(), &ctx).await, InvalidPath);
  assert_err!(mem.write(url.clone(), cordis_fs::bytes_stream(b"extra".to_vec()), bad_append, &ctx).await, InvalidPath);

  assert_eq!(mem.read_bytes(url, &ctx).await.unwrap(), b"original");
}

#[tokio::test]
async fn concurrent_remount_during_start_watcher_preserves_new_mount_and_quota() {
  use cordis_fs::{FsProvider, FsResult, SupportedOps};
  use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
  };

  struct SlowWatchProvider {
    entered_tx: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
    release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    disposed: Arc<AtomicUsize>,
  }
  impl FsProvider for SlowWatchProvider {
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { watch: true, ..SupportedOps::default() }
    }
    fn watch(&self, _watcher: Arc<Watcher>) -> FsResult<cordis_fs::WatchDisposer> {
      if let Some(tx) = self.entered_tx.lock().unwrap().take() {
        let _ = tx.send(());
      }
      if let Some(rx) = self.release_rx.lock().unwrap().take() {
        let _ = rx.recv();
      }
      let disposed = Arc::clone(&self.disposed);
      Ok(Box::new(move || {
        disposed.fetch_add(1, Ordering::SeqCst);
      }))
    }
  }

  struct NewWatchProvider {
    watch_calls: Arc<AtomicUsize>,
    disposed: Arc<AtomicUsize>,
  }
  impl FsProvider for NewWatchProvider {
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { watch: true, ..SupportedOps::default() }
    }
    fn watch(&self, _watcher: Arc<Watcher>) -> FsResult<cordis_fs::WatchDisposer> {
      self.watch_calls.fetch_add(1, Ordering::SeqCst);
      let disposed = Arc::clone(&self.disposed);
      Ok(Box::new(move || {
        disposed.fetch_add(1, Ordering::SeqCst);
      }))
    }
  }

  let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
  let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
  let old_disposed = Arc::new(AtomicUsize::new(0));
  let new_watch_calls = Arc::new(AtomicUsize::new(0));
  let new_disposed = Arc::new(AtomicUsize::new(0));

  let fs = Fs::new().with_max_watchers(1);
  let old_guard = fs.mount("race:", Arc::new(SlowWatchProvider { entered_tx: Mutex::new(Some(entered_tx)), release_rx: Mutex::new(Some(release_rx)), disposed: Arc::clone(&old_disposed) })).unwrap();

  let fs_bg = fs.clone();
  let handle = std::thread::spawn(move || fs_bg.watch("race:///dir/"));

  // Wait until start_watcher is inside OldProvider::watch().
  entered_rx.recv().unwrap();

  // Remount while start_watcher is in-flight.
  drop(old_guard);
  let _new_guard = fs.mount("race:", Arc::new(NewWatchProvider { watch_calls: Arc::clone(&new_watch_calls), disposed: Arc::clone(&new_disposed) })).unwrap();

  // Release OldProvider::watch() and wait for start_watcher to complete.
  release_tx.send(()).unwrap();
  let watcher = handle.join().unwrap().expect("start_watcher should succeed across concurrent remount");

  assert_eq!(old_disposed.load(Ordering::SeqCst), 1, "stale old mount disposer must be disposed");
  assert_eq!(new_watch_calls.load(Ordering::SeqCst), 1, "watcher must be attached to new mount");
  assert_eq!(new_disposed.load(Ordering::SeqCst), 0, "new mount disposer must NOT be prematurely disposed");

  // Quota tracking (max_watchers = 1) must still account for the watcher.
  assert_eq!(fs.watch("race:///dir2/").err().expect("watcher quota must remain occupied").code, FsErrorCode::Busy);

  // Disposing the watcher disposes the new mount watcher and frees quota.
  watcher.dispose();
  assert_eq!(new_disposed.load(Ordering::SeqCst), 1);
  let w2 = fs.watch("race:///dir2/").expect("quota must be freed after dispose");
  w2.dispose();
}

#[tokio::test]
async fn remount_error_during_start_watcher_reconciles_active_mount() {
  use cordis_fs::{FsError, FsResult, SupportedOps};
  use std::sync::Mutex;

  struct BlockingWatchProvider {
    entered_tx: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
    release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    fail_watch: bool,
    fail_resolve: bool,
    disposed: Arc<AtomicUsize>,
  }
  impl FsProvider for BlockingWatchProvider {
    fn is_confined(&self) -> bool {
      self.fail_resolve
    }
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { watch: true, realpath: self.fail_resolve, ..SupportedOps::default() }
    }
    fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
      if !self.fail_resolve {
        return None;
      }
      if let Some(tx) = self.entered_tx.lock().unwrap().take() {
        let _ = tx.send(());
      }
      if let Some(rx) = self.release_rx.lock().unwrap().take() {
        let _ = rx.recv();
      }
      Some(Err(FsError::new(FsErrorCode::PermissionDenied, Some(url.clone()), "resolve failed")))
    }
    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<cordis_fs::WatchDisposer> {
      if let Some(tx) = self.entered_tx.lock().unwrap().take() {
        let _ = tx.send(());
      }
      if let Some(rx) = self.release_rx.lock().unwrap().take() {
        let _ = rx.recv();
      }
      if self.fail_watch {
        return Err(FsError::new(FsErrorCode::Unknown, Some(watcher.url().clone()), "remount watch failed"));
      }
      let disposed = Arc::clone(&self.disposed);
      Ok(Box::new(move || {
        disposed.fetch_add(1, Ordering::SeqCst);
      }))
    }
  }

  struct HealthyWatchProvider {
    watch_calls: Arc<AtomicUsize>,
    disposed: Arc<AtomicUsize>,
  }
  impl FsProvider for HealthyWatchProvider {
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { watch: true, ..SupportedOps::default() }
    }
    fn watch(&self, _watcher: Arc<Watcher>) -> FsResult<cordis_fs::WatchDisposer> {
      self.watch_calls.fetch_add(1, Ordering::SeqCst);
      let disposed = Arc::clone(&self.disposed);
      Ok(Box::new(move || {
        disposed.fetch_add(1, Ordering::SeqCst);
      }))
    }
  }

  // 1. Failing remount (provider.watch error) superseded by a healthy mount retries immediately.
  {
    let (m1_in_tx, m1_in_rx) = std::sync::mpsc::sync_channel(1);
    let (m1_go_tx, m1_go_rx) = std::sync::mpsc::sync_channel(1);
    let (m2_in_tx, m2_in_rx) = std::sync::mpsc::sync_channel(1);
    let (m2_go_tx, m2_go_rx) = std::sync::mpsc::sync_channel(1);
    let (m1_disp, m2_disp, m3_calls, m3_disp) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));

    let fs = Fs::new().with_max_watchers(1);
    let m1 = fs
      .mount(
        "rerr1:",
        Arc::new(BlockingWatchProvider { entered_tx: Mutex::new(Some(m1_in_tx)), release_rx: Mutex::new(Some(m1_go_rx)), fail_watch: false, fail_resolve: false, disposed: Arc::clone(&m1_disp) }),
      )
      .unwrap();
    let fs_bg = fs.clone();
    let handle = std::thread::spawn(move || fs_bg.watch("rerr1:///dir/"));

    m1_in_rx.recv().unwrap();
    drop(m1);
    let m2 = fs
      .mount(
        "rerr1:",
        Arc::new(BlockingWatchProvider { entered_tx: Mutex::new(Some(m2_in_tx)), release_rx: Mutex::new(Some(m2_go_rx)), fail_watch: true, fail_resolve: false, disposed: Arc::clone(&m2_disp) }),
      )
      .unwrap();
    m1_go_tx.send(()).unwrap();

    // Wait until start_watcher enters the failing remount's provider.watch().
    m2_in_rx.recv().unwrap();
    drop(m2);
    let _m3 = fs.mount("rerr1:", Arc::new(HealthyWatchProvider { watch_calls: Arc::clone(&m3_calls), disposed: Arc::clone(&m3_disp) })).unwrap();
    m2_go_tx.send(()).unwrap();

    let w = handle.join().unwrap().expect("start_watcher should recover onto healthy mount");
    assert_eq!(m1_disp.load(Ordering::SeqCst), 1);
    assert_eq!(m3_calls.load(Ordering::SeqCst), 1, "watcher must attach to healthy mount");
    assert_eq!(m3_disp.load(Ordering::SeqCst), 0);
    assert_eq!(fs.watch("rerr1:///other/").err().unwrap().code, FsErrorCode::Busy);
    w.dispose();
    assert_eq!(m3_disp.load(Ordering::SeqCst), 1);
    fs.watch("rerr1:///other/").unwrap().dispose();
  }

  // 2. Failing remount (resolve_watch_for_mount error) superseded by a healthy mount retries immediately.
  {
    let (m1_in_tx, m1_in_rx) = std::sync::mpsc::sync_channel(1);
    let (m1_go_tx, m1_go_rx) = std::sync::mpsc::sync_channel(1);
    let (m2_in_tx, m2_in_rx) = std::sync::mpsc::sync_channel(1);
    let (m2_go_tx, m2_go_rx) = std::sync::mpsc::sync_channel(1);
    let (m1_disp, m2_disp, m3_calls, m3_disp) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));

    let fs = Fs::new().with_max_watchers(1);
    let m1 = fs
      .mount(
        "rerr2:",
        Arc::new(BlockingWatchProvider { entered_tx: Mutex::new(Some(m1_in_tx)), release_rx: Mutex::new(Some(m1_go_rx)), fail_watch: false, fail_resolve: false, disposed: Arc::clone(&m1_disp) }),
      )
      .unwrap();
    let fs_bg = fs.clone();
    let handle = std::thread::spawn(move || fs_bg.watch("rerr2:///dir/"));

    m1_in_rx.recv().unwrap();
    drop(m1);
    let m2 = fs
      .mount(
        "rerr2:",
        Arc::new(BlockingWatchProvider { entered_tx: Mutex::new(Some(m2_in_tx)), release_rx: Mutex::new(Some(m2_go_rx)), fail_watch: false, fail_resolve: true, disposed: Arc::clone(&m2_disp) }),
      )
      .unwrap();
    m1_go_tx.send(()).unwrap();

    // Wait until start_watcher enters the failing remount's resolve_watch_url().
    m2_in_rx.recv().unwrap();
    drop(m2);
    let _m3 = fs.mount("rerr2:", Arc::new(HealthyWatchProvider { watch_calls: Arc::clone(&m3_calls), disposed: Arc::clone(&m3_disp) })).unwrap();
    m2_go_tx.send(()).unwrap();

    let w = handle.join().unwrap().expect("start_watcher should recover from resolve error onto healthy mount");
    assert_eq!(m3_calls.load(Ordering::SeqCst), 1);
    assert_eq!(m3_disp.load(Ordering::SeqCst), 0);
    w.dispose();
    assert_eq!(m3_disp.load(Ordering::SeqCst), 1);
  }

  // 3. Failing remount superseded by an unmount detaches cleanly and later reroutes on a new mount.
  {
    let (m1_in_tx, m1_in_rx) = std::sync::mpsc::sync_channel(1);
    let (m1_go_tx, m1_go_rx) = std::sync::mpsc::sync_channel(1);
    let (m2_in_tx, m2_in_rx) = std::sync::mpsc::sync_channel(1);
    let (m2_go_tx, m2_go_rx) = std::sync::mpsc::sync_channel(1);
    let (m1_disp, m2_disp, m3_calls, m3_disp) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));

    let fs = Fs::new();
    let m1 = fs
      .mount(
        "rerr3:",
        Arc::new(BlockingWatchProvider { entered_tx: Mutex::new(Some(m1_in_tx)), release_rx: Mutex::new(Some(m1_go_rx)), fail_watch: false, fail_resolve: false, disposed: Arc::clone(&m1_disp) }),
      )
      .unwrap();
    let fs_bg = fs.clone();
    let handle = std::thread::spawn(move || fs_bg.watch("rerr3:///dir/"));

    m1_in_rx.recv().unwrap();
    drop(m1);
    let m2 = fs
      .mount(
        "rerr3:",
        Arc::new(BlockingWatchProvider { entered_tx: Mutex::new(Some(m2_in_tx)), release_rx: Mutex::new(Some(m2_go_rx)), fail_watch: true, fail_resolve: false, disposed: Arc::clone(&m2_disp) }),
      )
      .unwrap();
    m1_go_tx.send(()).unwrap();

    m2_in_rx.recv().unwrap();
    drop(m2);
    m2_go_tx.send(()).unwrap();

    let w = handle.join().unwrap().expect("start_watcher should detach cleanly on unmount");
    let _m3 = fs.mount("rerr3:", Arc::new(HealthyWatchProvider { watch_calls: Arc::clone(&m3_calls), disposed: Arc::clone(&m3_disp) })).unwrap();
    assert_eq!(m3_calls.load(Ordering::SeqCst), 1, "detached watcher must reroute when a new mount arrives");
    w.dispose();
    assert_eq!(m3_disp.load(Ordering::SeqCst), 1);
  }

  // 4. Failing remount that remains active activates on the failed mount and emits its error.
  {
    let (m1_in_tx, m1_in_rx) = std::sync::mpsc::sync_channel(1);
    let (m1_go_tx, m1_go_rx) = std::sync::mpsc::sync_channel(1);
    let (m1_disp, m2_disp) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let errors = Arc::new(AtomicUsize::new(0));

    struct RecordingFailWatchProvider {
      errors: Arc<AtomicUsize>,
    }
    impl FsProvider for RecordingFailWatchProvider {
      fn supported_ops(&self) -> SupportedOps {
        SupportedOps { watch: true, ..SupportedOps::default() }
      }
      fn watch(&self, watcher: Arc<Watcher>) -> FsResult<cordis_fs::WatchDisposer> {
        let errs = Arc::clone(&self.errors);
        let _unsub = watcher.on_error(move |_| {
          errs.fetch_add(1, Ordering::SeqCst);
        });
        std::mem::forget(_unsub);
        Err(FsError::new(FsErrorCode::Unknown, Some(watcher.url().clone()), "active remount failed"))
      }
    }

    let fs = Fs::new().with_max_watchers(1);
    let m1 = fs
      .mount(
        "rerr4:",
        Arc::new(BlockingWatchProvider { entered_tx: Mutex::new(Some(m1_in_tx)), release_rx: Mutex::new(Some(m1_go_rx)), fail_watch: false, fail_resolve: false, disposed: Arc::clone(&m1_disp) }),
      )
      .unwrap();
    let fs_bg = fs.clone();
    let handle = std::thread::spawn(move || fs_bg.watch("rerr4:///dir/"));

    m1_in_rx.recv().unwrap();
    drop(m1);
    let m2 = fs.mount("rerr4:", Arc::new(RecordingFailWatchProvider { errors: Arc::clone(&errors) })).unwrap();
    m1_go_tx.send(()).unwrap();

    let w = handle.join().unwrap().expect("active failing remount returns watcher");
    assert_eq!(errors.load(Ordering::SeqCst), 1, "active failing remount must emit its error");
    assert_eq!(m2_disp.load(Ordering::SeqCst), 0);
    assert_eq!(fs.watch("rerr4:///other/").err().unwrap().code, FsErrorCode::Busy);
    w.dispose();
    drop(m2);
    let _m3 = fs.mount("rerr4:", Arc::new(HealthyWatchProvider { watch_calls: Arc::new(AtomicUsize::new(0)), disposed: Arc::new(AtomicUsize::new(0)) })).unwrap();
    fs.watch("rerr4:///other/").unwrap().dispose();
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn confined_raii_temp_dir_and_temp_file_memory() {
  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///sandbox/").await.unwrap();
  fs.mkdir_all("memory:///outside/").await.unwrap();

  let scoped = fs.with_intercept(FsIntercept::allow("memory:///sandbox/", FsPermissionSet::ALL)).unwrap();

  // 1. TempDir drop cleans up synchronously on MemoryFs.
  let dropped_dir_url = {
    let td = scoped.temp_dir("memory:///sandbox/work-").await.unwrap();
    assert!(scoped.exists(td.url()).await.unwrap());
    td.file("item.txt").unwrap().write("hello").await.unwrap();
    assert_eq!(td.file("item.txt").unwrap().text().await.unwrap(), "hello");
    assert_err!(td.resolve("../escape.txt"), InterceptDenied);
    td.url().clone()
  };
  assert!(!scoped.exists(&dropped_dir_url).await.unwrap(), "MemoryFs TempDir must clean up on drop");

  // 2. TempDir::close() and TempDir::keep().
  let td_close = scoped.temp_dir("memory:///sandbox/").await.unwrap();
  let close_url = td_close.url().clone();
  td_close.close().await.unwrap();
  assert!(!scoped.exists(&close_url).await.unwrap());

  let kept_dir_url = {
    let td = scoped.temp_dir("memory:///sandbox/keep-").await.unwrap();
    td.file("stay.txt").unwrap().write("ok").await.unwrap();
    td.keep()
  };
  assert!(scoped.exists(&kept_dir_url).await.unwrap());
  assert_eq!(scoped.read_text(kept_dir_url.join("stay.txt").unwrap()).await.unwrap(), "ok");
  scoped.remove_all(&kept_dir_url).await.unwrap();

  // 3. TempFile drop, close(), keep().
  let dropped_file_url = {
    let tf = scoped.temp_file("memory:///sandbox/f-").await.unwrap();
    assert!(scoped.exists(tf.url()).await.unwrap());
    tf.write("temp-data").await.unwrap();
    assert_eq!(tf.read_text().await.unwrap(), "temp-data");
    tf.url().clone()
  };
  assert!(!scoped.exists(&dropped_file_url).await.unwrap(), "MemoryFs TempFile must clean up on drop");

  let tf_close = scoped.temp_file("memory:///sandbox/").await.unwrap();
  let tf_close_url = tf_close.url().clone();
  tf_close.close().await.unwrap();
  assert!(!scoped.exists(&tf_close_url).await.unwrap());

  let kept_file_url = {
    let tf = scoped.temp_file("memory:///sandbox/kept-").await.unwrap();
    tf.write("kept").await.unwrap();
    tf.keep()
  };
  assert_eq!(scoped.read_text(&kept_file_url).await.unwrap(), "kept");
  scoped.remove(&kept_file_url).await.unwrap();

  // 4. Policy confinement rejects temp_dir/temp_file outside allowed prefix.
  assert_err!(scoped.temp_dir("memory:///outside/bad-").await, InterceptDenied);
  assert_err!(scoped.temp_file("memory:///outside/bad-").await, InterceptDenied);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn temp_file_persist_and_noclobber_memory() {
  use cordis_fs::PersistError;
  use std::error::Error as _;

  let fs = Fs::new();
  let _g1 = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
  let _g2 = fs.mount("mem2:", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///sandbox/").await.unwrap();
  fs.mkdir_all("memory:///outside/").await.unwrap();
  fs.mkdir_all("mem2:///dest/").await.unwrap();

  let scoped = fs.with_intercept(FsIntercept::allow("memory:///sandbox/", FsPermissionSet::ALL)).unwrap();

  // 1. persist() creates destination and overwrites existing destination.
  let tf1 = scoped.temp_file("memory:///sandbox/stage-").await.unwrap();
  let tf1_url = tf1.url().clone();
  tf1.write("first").await.unwrap();
  let dest = scoped.resolve("memory:///sandbox/final.txt").unwrap();
  let persisted = tf1.persist(&dest).await.unwrap();
  assert_eq!(persisted, dest);
  assert!(!scoped.exists(&tf1_url).await.unwrap());
  assert_eq!(scoped.read_text(&dest).await.unwrap(), "first");

  let tf2 = scoped.temp_file("memory:///sandbox/stage-").await.unwrap();
  let tf2_url = tf2.url().clone();
  tf2.write("overwritten").await.unwrap();
  assert_eq!(tf2.persist(&dest).await.unwrap(), dest);
  assert!(!scoped.exists(&tf2_url).await.unwrap());
  assert_eq!(scoped.read_text(&dest).await.unwrap(), "overwritten");

  // 2. persist() and persist_noclobber() to self URL disarm without deleting.
  let tf_self = scoped.temp_file("memory:///sandbox/self-").await.unwrap();
  let self_url = tf_self.url().clone();
  tf_self.write("stay-1").await.unwrap();
  assert_eq!(tf_self.persist(&self_url).await.unwrap(), self_url);
  assert_eq!(scoped.read_text(&self_url).await.unwrap(), "stay-1");
  scoped.remove(&self_url).await.unwrap();

  let tf_self_nc = scoped.temp_file("memory:///sandbox/self-nc-").await.unwrap();
  let self_nc_url = tf_self_nc.url().clone();
  tf_self_nc.write("stay-2").await.unwrap();
  assert_eq!(tf_self_nc.persist_noclobber(&self_nc_url).await.unwrap(), self_nc_url);
  assert_eq!(scoped.read_text(&self_nc_url).await.unwrap(), "stay-2");
  scoped.remove(&self_nc_url).await.unwrap();

  // 3. persist_noclobber() fails closed with NotSupported on MemoryFs (which does not support hard_link)
  //    without clobbering existing destination or creating a new file, retaining TempFile in PersistError.
  let tf_nc = scoped.temp_file("memory:///sandbox/nc-").await.unwrap();
  let nc_tmp_url = tf_nc.url().clone();
  tf_nc.write("new-payload").await.unwrap();
  let err: PersistError = tf_nc.persist_noclobber(&dest).await.unwrap_err();
  assert_eq!(err.error.code, FsErrorCode::NotSupported);
  assert!(err.to_string().contains(nc_tmp_url.as_str()));
  assert!(err.source().is_some());
  assert_eq!(scoped.read_text(&dest).await.unwrap(), "overwritten", "destination must not be clobbered");
  assert!(scoped.exists(&nc_tmp_url).await.unwrap(), "temp file must remain intact on failure");
  assert_eq!(err.file.read_text().await.unwrap(), "new-payload");

  let fresh = scoped.resolve("memory:///sandbox/fresh.txt").unwrap();
  let err2 = err.file.persist_noclobber(&fresh).await.unwrap_err();
  assert_eq!(err2.error.code, FsErrorCode::NotSupported);
  assert!(!scoped.exists(&fresh).await.unwrap(), "fail-closed persist_noclobber must leave target untouched");
  assert_eq!(err2.file.persist(&fresh).await.unwrap(), fresh);
  assert!(!scoped.exists(&nc_tmp_url).await.unwrap());
  assert_eq!(scoped.read_text(&fresh).await.unwrap(), "new-payload");

  // 4. Cross-mount persist() succeeds via destination staging; persist_noclobber() fails closed when dest lacks hard_link.
  let tf_xm = fs.temp_file("memory:///sandbox/xm-").await.unwrap();
  let xm_tmp_url = tf_xm.url().clone();
  tf_xm.write("cross-mount-1").await.unwrap();
  let xm_dest = fs.resolve("mem2:///dest/committed.txt").unwrap();
  assert_eq!(tf_xm.persist(&xm_dest).await.unwrap(), xm_dest);
  assert!(!fs.exists(&xm_tmp_url).await.unwrap());
  assert_eq!(fs.read_text(&xm_dest).await.unwrap(), "cross-mount-1");

  let tf_xm_nc = fs.temp_file("memory:///sandbox/xm-nc-").await.unwrap();
  let xm_nc_tmp_url = tf_xm_nc.url().clone();
  tf_xm_nc.write("cross-mount-2").await.unwrap();
  let xm_dest2 = fs.resolve("mem2:///dest/committed-2.txt").unwrap();
  let xm_err = tf_xm_nc.persist_noclobber(&xm_dest2).await.unwrap_err();
  assert_eq!(xm_err.error.code, FsErrorCode::NotSupported);
  assert!(!fs.exists(&xm_dest2).await.unwrap());
  assert!(fs.exists(&xm_nc_tmp_url).await.unwrap());
  drop(xm_err);
  assert!(!fs.exists(&xm_nc_tmp_url).await.unwrap());

  // 5. Confinement boundary rejection and automatic drop cleanup on PersistError conversion/drop.
  let tf_deny = scoped.temp_file("memory:///sandbox/deny-").await.unwrap();
  let deny_tmp_url = tf_deny.url().clone();
  tf_deny.write("secret").await.unwrap();
  let deny_err = tf_deny.persist("memory:///outside/escape.txt").await.unwrap_err();
  assert_eq!(deny_err.error.code, FsErrorCode::InterceptDenied);
  assert!(scoped.exists(&deny_tmp_url).await.unwrap());
  let fs_err: cordis_fs::FsError = deny_err.into();
  assert_eq!(fs_err.code, FsErrorCode::InterceptDenied);
  assert!(!scoped.exists(&deny_tmp_url).await.unwrap(), "converting PersistError into FsError must clean up temp file");

  let tf_deny_nc = scoped.temp_file("memory:///sandbox/deny-nc-").await.unwrap();
  let deny_nc_url = tf_deny_nc.url().clone();
  tf_deny_nc.write("secret").await.unwrap();
  {
    let err = tf_deny_nc.persist_noclobber("memory:///outside/escape-nc.txt").await.unwrap_err();
    assert_eq!(err.error.code, FsErrorCode::InterceptDenied);
    assert!(scoped.exists(&deny_nc_url).await.unwrap());
  }
  assert!(!scoped.exists(&deny_nc_url).await.unwrap(), "dropping PersistError must clean up temp file");
}

#[test]
fn walk_options_max_open_defaults_clamping_and_serde() {
  let defaults = WalkOptions::default();
  assert_eq!(defaults.max_open, 10);
  assert_eq!(WalkOptions::default().max_open(0).max_open, 1);
  assert_eq!(WalkOptions::default().max_open(4).max_open, 4);
  assert_ne!(WalkOptions::default().max_open(4), defaults);
  assert!(format!("{:?}", WalkOptions::default().max_open(4)).contains("max_open: 4"));
  let parsed: WalkOptions = serde_json::from_str("{}").unwrap();
  assert_eq!(parsed.max_open, 10);
  let custom: WalkOptions = serde_json::from_str(r#"{"max_open":4}"#).unwrap();
  assert_eq!(custom.max_open, 4);
  assert_eq!(serde_json::from_str::<WalkOptions>(&serde_json::to_string(&custom).unwrap()).unwrap().max_open, 4);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn walk_continues_on_nonfatal_errors_in_memory_and_fs_backend() {
  struct FailSubdirProvider {
    inner: MemoryFs,
    fail_segment: String,
  }
  impl FsProvider for FailSubdirProvider {
    fn supported_ops(&self) -> cordis_fs::SupportedOps {
      self.inner.supported_ops()
    }
    fn capabilities(&self) -> cordis_fs::Capabilities {
      self.inner.capabilities()
    }
    fn readdir(&self, url: Url, ctx: &OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::DirEntryStream>> {
      if url.path().trim_end_matches('/').ends_with(&format!("/{}", self.fail_segment)) {
        return Box::pin(std::future::ready(Err(cordis_fs::FsError::new(FsErrorCode::PermissionDenied, Some(url), "injected permission denied"))));
      }
      self.inner.readdir(url, ctx)
    }
    fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::Stats>> {
      self.inner.stat(url, follow, ctx)
    }
    fn mkdir(&self, url: Url, recursive: bool, ctx: &OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<()>> {
      self.inner.mkdir(url, recursive, ctx)
    }
    fn write_bytes(&self, url: Url, data: Vec<u8>, opts: WriteOptions, ctx: &OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::WriteResult>> {
      self.inner.write_bytes(url, data, opts, ctx)
    }
  }

  // 1. FsWalkBackend (provider without custom walk()) continues after per-directory error.
  let fs = Fs::new();
  let _g = fs.mount("custom:", Arc::new(FailSubdirProvider { inner: MemoryFs::new(), fail_segment: "b_denied".into() })).unwrap();
  mkdirs(&fs, &["custom:///root/a_good", "custom:///root/b_denied", "custom:///root/c_good"]).await;
  writes(&fs, &[("custom:///root/a_good/1.txt", "1"), ("custom:///root/b_denied/hidden.txt", "x"), ("custom:///root/c_good/2.txt", "2")]).await;
  let items: Vec<_> = fs.walk("custom:///root/").collect().await;
  let errs: Vec<_> = items.iter().filter_map(|r| r.as_ref().err()).collect();
  let ok_rels: Vec<&str> = items.iter().filter_map(|r| r.as_ref().ok().map(|e| e.relative_path.as_str())).collect();
  assert_eq!(errs.len(), 1);
  assert_eq!(errs[0].code, FsErrorCode::PermissionDenied);
  assert_eq!(errs[0].url().map(Url::as_str), Some("custom:///root/b_denied/"));
  assert!(ok_rels.contains(&"a_good/1.txt") && ok_rels.contains(&"c_good/2.txt"));

  // 2. MemoryFs continues after a per-entry symlink loop error and still yields sibling entries.
  let mem_fs = mounted_mem();
  mkdirs(&mem_fs, &["memory:///w/a_dir", "memory:///w/z_good"]).await;
  writes(&mem_fs, &[("memory:///w/z_good/ok.txt", "ok")]).await;
  mem_fs.symlink("b_loop", "memory:///w/a_loop").await.unwrap();
  mem_fs.symlink("a_loop", "memory:///w/b_loop").await.unwrap();
  let mem_items: Vec<_> = mem_fs.walk_with("memory:///w/", WalkOptions { follow_symlinks: true, ..Default::default() }).collect().await;
  let mem_errs: Vec<_> = mem_items.iter().filter_map(|r| r.as_ref().err()).collect();
  let mem_ok: Vec<&str> = mem_items.iter().filter_map(|r| r.as_ref().ok().map(|e| e.relative_path.as_str())).collect();
  assert!(!mem_errs.is_empty(), "expected symlink loop errors");
  assert!(mem_ok.contains(&"z_good/ok.txt"), "expected sibling entry after non-fatal errors, got {mem_ok:?}");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn temp_file_builder_prefix_suffix_rand_bytes_cleanup_and_validation() {
  use cordis_fs::TempFileBuilder;

  let fs = mounted_mem();
  fs.mkdir_all("memory:///tmp").await.unwrap();

  // 1. Custom prefix, suffix, and rand_bytes via Fs::temp_file_with and TempFileBuilder::create_in.
  let tf = fs.temp_file_with("memory:///tmp", &TempFileBuilder::new().prefix("cfg-").suffix(".json").rand_bytes(8)).await.unwrap();
  let name = tf.url().path_segments().unwrap().next_back().unwrap().to_owned();
  assert!(name.starts_with("cfg-") && name.ends_with(".json"), "unexpected name: {name}");
  assert_eq!(name.len(), "cfg-".len() + 16 + ".json".len());
  let tf_url = tf.url().clone();
  assert!(fs.exists(&tf_url).await.unwrap());
  tf.close().await.unwrap();
  assert!(!fs.exists(&tf_url).await.unwrap(), "default cleanup(true) must remove temp file on close");

  // 2. keep(true) / cleanup(false) leaves temp file and temp dir intact on drop.
  let kept_file = TempFileBuilder::new().prefix("keep-").suffix(".txt").rand_bytes(4).keep(true).create_in(&fs, "memory:///tmp").await.unwrap();
  let kept_file_url = kept_file.url().clone();
  drop(kept_file);
  assert!(fs.exists(&kept_file_url).await.unwrap(), "keep(true) must preserve temp file on drop");

  let kept_dir = TempFileBuilder::new().prefix("dir-").suffix(".d").rand_bytes(4).cleanup(false).create_dir_in(&fs, "memory:///tmp").await.unwrap();
  let kept_dir_url = kept_dir.url().clone();
  let dir_name = kept_dir_url.path().trim_end_matches('/').rsplit('/').next().unwrap().to_owned();
  assert!(dir_name.starts_with("dir-") && dir_name.ends_with(".d"), "unexpected dir name: {dir_name}");
  drop(kept_dir);
  assert!(fs.exists(&kept_dir_url).await.unwrap(), "cleanup(false) must preserve temp dir on drop");

  // 3. TempDir::temp_file_with and TempDir::temp_dir_with inherit scoped dir + deterministic rand_bytes(0).
  let td = fs.temp_dir_with("memory:///tmp", &TempFileBuilder::new().prefix("scope-")).await.unwrap();
  let det_file = td.temp_file_with(&TempFileBuilder::new().prefix("exact").suffix(".bin").rand_bytes(0)).await.unwrap();
  assert!(det_file.url().as_str().ends_with("/exact.bin"), "unexpected deterministic file URL: {}", det_file.url());
  let det_dir = td.temp_dir_with(&TempFileBuilder::new().prefix("sub").suffix(".dir").rand_bytes(0)).await.unwrap();
  assert!(det_dir.url().as_str().ends_with("/sub.dir/"), "unexpected deterministic dir URL: {}", det_dir.url());
  det_file.close().await.unwrap();
  det_dir.close().await.unwrap();
  td.close().await.unwrap();

  // 4. Validation rejects path separators, NUL bytes, excessive rand_bytes, and empty/dot deterministic names.
  for bad in [
    TempFileBuilder::new().prefix("a/b"),
    TempFileBuilder::new().prefix("a\\b"),
    TempFileBuilder::new().prefix("a\0b"),
    TempFileBuilder::new().suffix(".txt/bad"),
    TempFileBuilder::new().suffix(".txt\\bad"),
    TempFileBuilder::new().suffix("bad\0"),
    TempFileBuilder::new().rand_bytes(65),
    TempFileBuilder::new().prefix("").suffix("").rand_bytes(0),
    TempFileBuilder::new().prefix(".").suffix("").rand_bytes(0),
    TempFileBuilder::new().prefix(".").suffix(".").rand_bytes(0),
  ] {
    assert_eq!(fs.temp_file_with("memory:///tmp", &bad).await.unwrap_err().code, FsErrorCode::InvalidPath);
    assert_eq!(fs.temp_dir_with("memory:///tmp", &bad).await.unwrap_err().code, FsErrorCode::InvalidPath);
  }
}

#[test]
fn percent_decoding_and_scheme_boundaries() {
  // 1. decode_percent_strict: valid ASCII, multi-byte UTF-8, null byte, and invalid/truncated/overlong/surrogate sequences.
  assert_eq!(decode_percent_strict(""), Some(String::new()));
  assert_eq!(decode_percent_strict("plain-name_1.txt"), Some("plain-name_1.txt".to_owned()));
  assert_eq!(decode_percent_strict("hello%20world%2f%2F"), Some("hello world//".to_owned()));
  assert_eq!(decode_percent_strict("caf%C3%A9-%f0%9f%a6%80"), Some("café-🦀".to_owned()));
  assert_eq!(decode_percent_strict("a%00b"), Some("a\0b".to_owned()));
  for bad in ["%", "%2", "abc%", "abc%2", "%ZZ", "%G0", "%0G", "%%20", "% 20", "%FF", "%C0%AF", "%E0%80%AF", "%ED%A0%80", "%C3", "%E2%82"] {
    assert_eq!(decode_percent_strict(bad), None, "expected None for {bad:?}");
  }

  // 2. percent_decode_segment propagates InvalidPath with URL context on invalid escapes.
  let sample_url = Url::parse("memory:///dir/file").unwrap();
  assert_eq!(percent_decode_segment("caf%C3%A9", &sample_url).unwrap(), "café");
  assert_eq!(percent_decode_segment("a%00b", &sample_url).unwrap(), "a\0b");
  for bad in ["%", "%2", "%ZZ", "%FF", "%ED%A0%80"] {
    let err = percent_decode_segment(bad, &sample_url).unwrap_err();
    assert_eq!(err.code, FsErrorCode::InvalidPath, "segment={bad:?}");
    assert_eq!(err.url(), Some(&sample_url));
    assert!(err.message.contains("invalid percent-encoding"), "unexpected message: {}", err.message);
  }

  // 3. is_url and is_scheme_only scheme prefix boundaries.
  for (raw, expected) in [
    ("", false),
    ("a:", false),
    ("c:/foo", false),
    ("c:\\foo", false),
    ("ab:", true),
    ("ab:x", true),
    ("file:///tmp", true),
    ("a1+.-:rest", true),
    ("1abc:rest", false),
    ("+abc:rest", false),
    (":rest", false),
    ("a_b:rest", false),
    ("a/b:rest", false),
    ("a b:rest", false),
    ("noscheme", false),
  ] {
    assert_eq!(is_url(raw), expected, "is_url({raw:?})");
  }
  for (raw, expected) in [
    ("", false),
    (":", false),
    ("a:", true),
    ("file:", true),
    ("memory:", true),
    ("my.scheme+1-2:", true),
    ("1a:", false),
    ("+a:", false),
    ("a_b:", false),
    ("file://", false),
    ("file:/", false),
    ("file", false),
  ] {
    assert_eq!(is_scheme_only(raw), expected, "is_scheme_only({raw:?})");
  }

  // 4. assert_location boundaries: >256-byte percent-encoded fallback, SWAR 8-byte offsets, trailing ?/#, traversal, encoded slash.
  let long_valid = format!("memory:///{}%20tail.txt", "a".repeat(260));
  assert!(assert_location(&Url::parse(&long_valid).unwrap()).is_ok());
  let long_invalid_pct = format!("memory:///{}%ZZtail.txt", "a".repeat(260));
  assert_err!(assert_location(&Url::parse(&long_invalid_pct).unwrap()), InvalidPath);
  let long_encoded_slash = format!("memory:///{}%2Ftail.txt", "a".repeat(260));
  assert_err!(assert_location(&Url::parse(&long_encoded_slash).unwrap()), InvalidPath);

  for pad in 0..=16 {
    let prefix = "a".repeat(pad);
    assert_err!(assert_location(&Url::parse(&format!("memory:///{prefix}%2fend")).unwrap()), InvalidPath, "pad={pad}");
    assert_err!(assert_location(&Url::parse(&format!("memory:///{prefix}%ZZend")).unwrap()), InvalidPath, "pad={pad}");
    assert_err!(assert_location(&Url::parse(&format!("memory:a{prefix}/%2e")).unwrap()), InvalidPath, "pad={pad}");
    assert_err!(assert_location(&Url::parse(&format!("memory:a{prefix}/%2e%2e")).unwrap()), InvalidPath, "pad={pad}");
    assert!(assert_location(&Url::parse(&format!("memory:///{prefix}%20ok")).unwrap()).is_ok(), "pad={pad}");
  }

  for bad in [
    "memory:///a?", "memory:///a#", "memory:///a?x=1", "memory:///a#frag", "memory:///a%2Fb", "memory:///a%2fb", "memory:.", "memory:..", "memory:a/./b", "memory:a/../b", "memory:a/.", "memory:a/..",
    "memory:a/%2e", "memory:a/%2E%2E",
  ] {
    assert_err!(assert_location(&Url::parse(bad).unwrap()), InvalidPath, "assert_location({bad:?})");
  }
  // Non-hierarchical opaque URL permits %2F in opaque path (not hierarchical), while still rejecting invalid escapes.
  assert!(assert_location(&Url::parse("opaque:a%2Fb").unwrap()).is_ok());
  assert_err!(assert_location(&Url::parse("opaque:a%ZZb").unwrap()), InvalidPath);

  // 5. resolve_path boundaries: missing base, non-hierarchical base, invalid segments, Windows drive pipe on file:.
  assert_err!(resolve_path("rel/file.txt", None), InvalidPath);
  let opaque_base = Url::parse("opaque:root").unwrap();
  assert_err!(resolve_path("rel/file.txt", Some(&opaque_base)), InvalidPath);
  let file_base = Url::parse("file:///root/").unwrap();
  for bad_segs in [vec![String::new()], vec![".".to_owned()], vec!["..".to_owned()], vec!["a/b".to_owned()]] {
    assert_err!(resolve_path(PathInput::Segments(bad_segs), Some(&file_base)), InvalidPath);
  }
  assert_eq!(resolve_path(["c|", "file.txt"], Some(&Url::parse("file:///").unwrap())).unwrap().as_str(), "file:///c%7C/file.txt");
  assert_eq!(resolve_path(["c|", "file.txt"], Some(&file_base)).unwrap().as_str(), "file:///root/c|/file.txt");
  assert_eq!(resolve_path("sub/a.txt", Some(&Url::parse("memory:///base/?q=1#frag").unwrap())).unwrap().as_str(), "memory:///base/sub/a.txt");
}

#[test]
fn mkdir_options_default_and_serde_backwards_compat() {
  assert_eq!(MkdirOptions::default(), MkdirOptions { recursive: false, mode: None });
  assert_eq!(serde_json::from_str::<MkdirOptions>("{}").unwrap(), MkdirOptions { recursive: false, mode: None });
  assert_eq!(serde_json::from_str::<MkdirOptions>(r#"{"recursive":true}"#).unwrap(), MkdirOptions { recursive: true, mode: None });
  assert_eq!(serde_json::from_str::<MkdirOptions>(r#"{"recursive":true,"mode":448}"#).unwrap(), MkdirOptions { recursive: true, mode: Some(0o700) });
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_mkdir_with_mode_single_recursive_and_masking() {
  let fs = mounted_mem();

  // Single directory: explicit 0o700, default None (0o755), and 0o7777 masking.
  fs.mkdir_with("memory:///private", MkdirOptions { recursive: false, mode: Some(0o700) }).await.unwrap();
  assert_eq!(fs.stat("memory:///private").await.unwrap().mode, Some(0o700));

  fs.mkdir_with("memory:///default_mode", MkdirOptions { recursive: false, mode: None }).await.unwrap();
  assert_eq!(fs.stat("memory:///default_mode").await.unwrap().mode, Some(0o755));

  fs.mkdir_with("memory:///masked_single", MkdirOptions { recursive: false, mode: Some(0o17_0750) }).await.unwrap();
  assert_eq!(fs.stat("memory:///masked_single").await.unwrap().mode, Some(0o750));

  fs.mkdir_with("memory:///masked_all_bits", MkdirOptions { recursive: false, mode: Some(0o10_7777) }).await.unwrap();
  assert_eq!(fs.stat("memory:///masked_all_bits").await.unwrap().mode, Some(0o7777));

  // Recursive directory creation: pre-existing parent keeps its permissions; newly created dirs get mode.
  fs.mkdir_with("memory:///existing", MkdirOptions { recursive: false, mode: Some(0o755) }).await.unwrap();
  fs.mkdir_with("memory:///existing/nested/private", MkdirOptions { recursive: true, mode: Some(0o700) }).await.unwrap();
  assert_eq!(fs.stat("memory:///existing").await.unwrap().mode, Some(0o755));
  assert_eq!(fs.stat("memory:///existing/nested").await.unwrap().mode, Some(0o700));
  assert_eq!(fs.stat("memory:///existing/nested/private").await.unwrap().mode, Some(0o700));

  fs.mkdir_with("memory:///rec_default/a/b", MkdirOptions { recursive: true, mode: None }).await.unwrap();
  assert_eq!(fs.stat("memory:///rec_default").await.unwrap().mode, Some(0o755));
  assert_eq!(fs.stat("memory:///rec_default/a").await.unwrap().mode, Some(0o755));
  assert_eq!(fs.stat("memory:///rec_default/a/b").await.unwrap().mode, Some(0o755));

  fs.mkdir_with("memory:///rec_masked/mid/leaf", MkdirOptions { recursive: true, mode: Some(0o20_0700) }).await.unwrap();
  assert_eq!(fs.stat("memory:///rec_masked").await.unwrap().mode, Some(0o700));
  assert_eq!(fs.stat("memory:///rec_masked/mid").await.unwrap().mode, Some(0o700));
  assert_eq!(fs.stat("memory:///rec_masked/mid/leaf").await.unwrap().mode, Some(0o700));
}

#[cfg(feature = "memory")]
struct BusyRenameProvider {
  inner: MemoryFs,
  remaining_busy: Arc<AtomicUsize>,
  rename_calls: Arc<AtomicUsize>,
}

#[cfg(feature = "memory")]
impl BusyRenameProvider {
  fn new(remaining_busy: usize) -> (Arc<Self>, Arc<AtomicUsize>) {
    let rename_calls = Arc::new(AtomicUsize::new(0));
    let prov = Arc::new(Self { inner: MemoryFs::new(), remaining_busy: Arc::new(AtomicUsize::new(remaining_busy)), rename_calls: Arc::clone(&rename_calls) });
    (prov, rename_calls)
  }
}

#[cfg(feature = "memory")]
impl FsProvider for BusyRenameProvider {
  fn capabilities(&self) -> cordis_fs::Capabilities {
    cordis_fs::Capabilities { atomic: false, ..self.inner.capabilities() }
  }
  fn supported_ops(&self) -> cordis_fs::SupportedOps {
    self.inner.supported_ops()
  }
  fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::Stats>> {
    self.inner.stat(url, follow, ctx)
  }
  fn write(&self, url: Url, body: cordis_fs::ByteStream, opts: WriteOptions, ctx: &OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::WriteResult>> {
    self.inner.write(url, body, opts, ctx)
  }
  fn read_bytes(&self, url: Url, ctx: &OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<Vec<u8>>> {
    self.inner.read_bytes(url, ctx)
  }
  fn rename(&self, src: Url, dest: Url, ctx: &OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<()>> {
    self.rename_calls.fetch_add(1, Ordering::AcqRel);
    if self.remaining_busy.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)).is_ok() {
      return Box::pin(async move { Err(cordis_fs::FsError::new(FsErrorCode::Busy, Some(dest), "transient busy")) });
    }
    self.inner.rename(src, dest, ctx)
  }
  fn remove(&self, url: Url, recursive: bool, ctx: &OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<()>> {
    self.inner.remove(url, recursive, ctx)
  }
  fn realpath(&self, url: Url, ctx: &OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::RealpathResult>> {
    self.inner.realpath(url, ctx)
  }
}

#[cfg(feature = "memory")]
struct CountingWaker(AtomicUsize);

#[cfg(feature = "memory")]
impl std::task::Wake for CountingWaker {
  fn wake(self: Arc<Self>) {
    self.0.fetch_add(1, Ordering::AcqRel);
  }
  fn wake_by_ref(self: &Arc<Self>) {
    self.0.fetch_add(1, Ordering::AcqRel);
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn atomic_rename_busy_retry_uses_non_spinning_backoff() {
  use std::future::Future;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::task::{Context, Poll, Waker};

  let (prov, rename_calls) = BusyRenameProvider::new(1);
  let fs = Fs::new();
  let _mount = fs.mount("memory:///", prov).unwrap();

  let mut fut = Box::pin(fs.write_file_with("memory:///retry.txt", "hello", WriteOptions { atomic: true, ..Default::default() }));
  let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
  let waker = Waker::from(Arc::clone(&counter));
  let mut cx = Context::from_waker(&waker);

  // First poll hits Busy on rename() and enters retry_backoff(0).
  // It must return Pending WITHOUT synchronously calling wake_by_ref() (no busy-spin).
  assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
  assert_eq!(rename_calls.load(Ordering::Acquire), 1);
  assert_eq!(counter.0.load(Ordering::Acquire), 0, "retry_backoff must not busy-spin by waking immediately during poll");

  // Completing the future awaits the bounded backoff timer and succeeds on attempt 2.
  fut.await.unwrap();
  assert_eq!(rename_calls.load(Ordering::Acquire), 2);
  assert_eq!(fs.read_text("memory:///retry.txt").await.unwrap(), "hello");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn atomic_rename_busy_retry_dedups_repoll_wakers_and_cancels_on_drop() {
  use std::future::Future;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::task::{Context, Poll, Waker};

  // 1. Repeated polls with distinct wakers replace the slot waker in place (no duplicate wake of old waker).
  {
    let (prov, rename_calls) = BusyRenameProvider::new(1);
    let fs = Fs::new();
    let _mount = fs.mount("memory:///", prov).unwrap();

    let mut fut = Box::pin(fs.write_file_with("memory:///repoll.txt", "dedup", WriteOptions { atomic: true, ..Default::default() }));
    let first = Arc::new(CountingWaker(AtomicUsize::new(0)));
    let w1 = Waker::from(Arc::clone(&first));
    let mut cx1 = Context::from_waker(&w1);
    assert!(matches!(fut.as_mut().poll(&mut cx1), Poll::Pending));
    assert_eq!(rename_calls.load(Ordering::Acquire), 1);

    let second = Arc::new(CountingWaker(AtomicUsize::new(0)));
    let w2 = Waker::from(Arc::clone(&second));
    let mut cx2 = Context::from_waker(&w2);
    for _ in 0..4 {
      assert!(matches!(fut.as_mut().poll(&mut cx2), Poll::Pending));
    }
    drop(w1);
    assert_eq!(Arc::strong_count(&first), 1, "superseded waker must be released immediately on re-poll");
    assert_eq!(first.0.load(Ordering::Acquire), 0);
    drop(w2);

    fut.await.unwrap();
    assert_eq!(rename_calls.load(Ordering::Acquire), 2);
    assert_eq!(first.0.load(Ordering::Acquire), 0, "superseded waker must never be woken");
    assert_eq!(fs.read_text("memory:///repoll.txt").await.unwrap(), "dedup");
  }

  // 2. Dropping a pending retry future cancels its slot immediately and releases the waker; subsequent retries still work.
  {
    let (prov, rename_calls) = BusyRenameProvider::new(2);
    let fs = Fs::new();
    let _mount = fs.mount("memory:///", prov).unwrap();

    let dropped_counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
    {
      let mut fut = Box::pin(fs.write_file_with("memory:///canceled.txt", "cancel", WriteOptions { atomic: true, ..Default::default() }));
      let w = Waker::from(Arc::clone(&dropped_counter));
      let mut cx = Context::from_waker(&w);
      assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
      assert_eq!(rename_calls.load(Ordering::Acquire), 1);
      drop(w);
      assert!(Arc::strong_count(&dropped_counter) > 1, "timer wheel should hold the registered waker while pending");
    }
    assert_eq!(Arc::strong_count(&dropped_counter), 1, "Drop must cancel the timer slot and release the waker immediately");
    assert_eq!(dropped_counter.0.load(Ordering::Acquire), 0, "canceled future must not be woken");

    // A follow-up retry on the same timer wheel completes cleanly after skipping the canceled entry.
    fs.write_file_with("memory:///after_cancel.txt", "ok", WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
    assert_eq!(dropped_counter.0.load(Ordering::Acquire), 0);
    assert_eq!(fs.read_text("memory:///after_cancel.txt").await.unwrap(), "ok");
  }
}

#[cfg(feature = "memory")]
#[test]
fn atomic_rename_busy_retry_outside_tokio_runtime_does_not_panic_or_spawn_backoff_thread() {
  use std::future::Future;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::task::{Context, Poll, Waker};

  assert!(tokio::runtime::Handle::try_current().is_err(), "test must run outside any Tokio runtime");

  let (prov, rename_calls) = BusyRenameProvider::new(2);
  let fs = Fs::new();
  let _mount = fs.mount("memory:///", prov).unwrap();

  let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
  let waker = Waker::from(Arc::clone(&counter));
  let mut cx = Context::from_waker(&waker);

  let mut write_fut = Box::pin(fs.write_file_with("memory:///outside_rt.txt", "no-tokio-ok", WriteOptions { atomic: true, ..Default::default() }));
  let write_res = loop {
    if let Poll::Ready(res) = write_fut.as_mut().poll(&mut cx) {
      break res;
    }
  };
  write_res.unwrap();
  assert_eq!(rename_calls.load(Ordering::Acquire), 3);

  let mut read_fut = Box::pin(fs.read_text("memory:///outside_rt.txt"));
  let text = loop {
    if let Poll::Ready(res) = read_fut.as_mut().poll(&mut cx) {
      break res.unwrap();
    }
  };
  assert_eq!(text, "no-tokio-ok");
  drop(waker);
  assert_eq!(Arc::strong_count(&counter), 1, "no waker references may be retained after completion");

  #[cfg(target_os = "linux")]
  {
    let has_backoff_thread =
      std::fs::read_dir("/proc/self/task").into_iter().flatten().flatten().filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok()).any(|name| name.trim() == "cordis-fs-backoff");
    assert!(!has_backoff_thread, "native cordis-fs must not spawn a permanent cordis-fs-backoff OS thread");
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn non_recursive_copy_preserves_symlinks_on_memory_and_cross_mount() {
  let fs = Fs::new();
  let _m1 = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
  let _m2 = fs.mount("mem2:", Arc::new(MemoryFs::new())).unwrap();
  mkdirs(&fs, &["memory:///dir", "memory:///existing_dir", "mem2:///existing_dir"]).await;
  writes(&fs, &[("memory:///target.txt", "hello-target"), ("memory:///dir/inner.txt", "inner"), ("memory:///existing.txt", "stay")]).await;
  fs.symlink("target.txt", "memory:///file_link").await.unwrap();
  fs.symlink("dir", "memory:///dir_link").await.unwrap();
  fs.symlink("missing.txt", "memory:///dangling_link").await.unwrap();

  for (src, dst, target) in [
    ("memory:///file_link", "memory:///file_link_cp", "target.txt"),
    ("memory:///dir_link", "memory:///dir_link_cp", "dir"),
    ("memory:///dangling_link", "memory:///dangling_link_cp", "missing.txt"),
    ("memory:///file_link", "mem2:///file_link_cp", "target.txt"),
    ("memory:///dir_link", "mem2:///dir_link_cp", "dir"),
    ("memory:///dangling_link", "mem2:///dangling_link_cp", "missing.txt"),
  ] {
    assert_eq!(fs.copy(src, dst).await.unwrap(), 0);
    assert_eq!(fs.lstat(dst).await.unwrap().entry_type, EntryType::Symlink);
    assert_eq!(fs.read_link(dst).await.unwrap(), target);
  }

  // Self-copy with force: true preserves the symlink target; force: false skips or errors.
  assert_eq!(fs.copy("memory:///file_link", "memory:///file_link").await.unwrap(), 0);
  assert_eq!(fs.read_link("memory:///file_link").await.unwrap(), "target.txt");
  assert_eq!(fs.copy_with("memory:///file_link", "memory:///file_link", CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
  assert_eq!(fs.read_link("memory:///file_link").await.unwrap(), "target.txt");
  assert_err!(fs.copy_with("memory:///file_link", "memory:///file_link", CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await, AlreadyExists);
  assert_eq!(fs.read_link("memory:///file_link").await.unwrap(), "target.txt");

  // File self-copy (direct and via aliased symlinked parent) and conflict options.
  assert_eq!(fs.copy("memory:///target.txt", "memory:///target.txt").await.unwrap(), 12);
  assert_eq!(fs.read_text("memory:///target.txt").await.unwrap(), "hello-target");
  assert_eq!(fs.copy_with("memory:///target.txt", "memory:///target.txt", CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
  assert_err!(fs.copy_with("memory:///target.txt", "memory:///target.txt", CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await, AlreadyExists);
  fs.write_file("memory:///dir/inner.txt", "inner-data").await.unwrap();
  assert_eq!(fs.copy("memory:///dir/inner.txt", "memory:///dir_link/inner.txt").await.unwrap(), 10);
  assert_eq!(fs.read_text("memory:///dir/inner.txt").await.unwrap(), "inner-data");

  // File copy onto an existing symlink destination: force: false preserves link; force: true follows link to target.
  fs.write_file("memory:///sym_dest_target.txt", "before").await.unwrap();
  fs.symlink("sym_dest_target.txt", "memory:///sym_dest_link").await.unwrap();
  assert_eq!(fs.copy_with("memory:///dir/inner.txt", "memory:///sym_dest_link", CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
  assert_eq!(fs.read_text("memory:///sym_dest_target.txt").await.unwrap(), "before");
  assert_err!(fs.copy_with("memory:///dir/inner.txt", "memory:///sym_dest_link", CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await, AlreadyExists);
  assert_eq!(fs.copy("memory:///dir/inner.txt", "memory:///sym_dest_link").await.unwrap(), 10);
  assert_eq!(fs.lstat("memory:///sym_dest_link").await.unwrap().entry_type, EntryType::Symlink);
  assert_eq!(fs.read_text("memory:///sym_dest_target.txt").await.unwrap(), "inner-data");

  // force: false, error_on_exist, and force: true replacement on existing destinations.
  assert_eq!(fs.copy_with("memory:///file_link", "memory:///existing.txt", CopyOptions { force: false, ..Default::default() }).await.unwrap(), 0);
  assert_eq!(fs.lstat("memory:///existing.txt").await.unwrap().entry_type, EntryType::File);
  assert_eq!(fs.read_text("memory:///existing.txt").await.unwrap(), "stay");
  assert_err!(fs.copy_with("memory:///file_link", "memory:///existing.txt", CopyOptions { force: false, error_on_exist: true, ..Default::default() }).await, AlreadyExists);
  assert_eq!(fs.copy("memory:///file_link", "memory:///existing.txt").await.unwrap(), 0);
  assert_eq!(fs.lstat("memory:///existing.txt").await.unwrap().entry_type, EntryType::Symlink);
  assert_eq!(fs.read_link("memory:///existing.txt").await.unwrap(), "target.txt");

  // Copying a symlink onto an existing directory fails with IsADirectory.
  assert_err!(fs.copy("memory:///file_link", "memory:///existing_dir").await, IsADirectory);
  assert_err!(fs.copy("memory:///file_link", "mem2:///existing_dir").await, IsADirectory);

  // filter receives EntryType::Symlink at depth 0 and honors reject/accept.
  let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
  let seen_rej = Arc::clone(&seen);
  let rej_opts = CopyOptions::default().filter(move |e| {
    seen_rej.lock().unwrap().push((e.entry_type, e.relative_path.to_owned(), e.depth));
    false
  });
  assert_eq!(fs.copy_with("memory:///dangling_link", "memory:///filtered_out", rej_opts).await.unwrap(), 0);
  assert_err!(fs.lstat("memory:///filtered_out").await, NotFound);
  assert_eq!(*seen.lock().unwrap(), vec![(EntryType::Symlink, String::new(), 0)]);

  let accept_opts = CopyOptions::default().filter(|e| e.entry_type == EntryType::Symlink && e.depth == 0);
  assert_eq!(fs.copy_with("memory:///dangling_link", "memory:///filtered_in", accept_opts).await.unwrap(), 0);
  assert_eq!(fs.read_link("memory:///filtered_in").await.unwrap(), "missing.txt");

  // dereference: true follows symlinks to regular files and fails on dangling/directory links.
  assert_eq!(fs.copy_with("memory:///file_link", "memory:///deref_file.txt", CopyOptions { dereference: true, ..Default::default() }).await.unwrap(), 12);
  assert_eq!(fs.lstat("memory:///deref_file.txt").await.unwrap().entry_type, EntryType::File);
  assert_eq!(fs.read_text("memory:///deref_file.txt").await.unwrap(), "hello-target");
  assert_eq!(fs.copy_with("memory:///file_link", "mem2:///deref_file.txt", CopyOptions { dereference: true, ..Default::default() }).await.unwrap(), 12);
  assert_eq!(fs.lstat("mem2:///deref_file.txt").await.unwrap().entry_type, EntryType::File);
  assert_eq!(fs.read_text("mem2:///deref_file.txt").await.unwrap(), "hello-target");
  assert_err!(fs.copy_with("memory:///dangling_link", "memory:///deref_dangling", CopyOptions { dereference: true, ..Default::default() }).await, NotFound);
  assert_err!(fs.copy_with("memory:///dir_link", "memory:///deref_dir", CopyOptions { dereference: true, ..Default::default() }).await, IsADirectory);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn copy_symlink_self_copy_atomic_overwrite_and_rename_failure_cleanup() {
  use cordis_fs::{BoxFuture, Capabilities, DirEntryStream, FsError, FsProvider, FsResult, OpContext, RealpathResult, Stats, SupportedOps, WriteOptions, WriteResult};

  struct SymlinkRenameWrapper {
    inner: MemoryFs,
    fail_rename: bool,
    allow_rename: bool,
  }
  impl FsProvider for SymlinkRenameWrapper {
    fn capabilities(&self) -> Capabilities {
      self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { copy: false, rename: self.allow_rename, ..self.inner.supported_ops() }
    }
    fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      self.inner.stat(url, follow, ctx)
    }
    fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      self.inner.realpath(url, ctx)
    }
    fn readdir(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      self.inner.readdir(url, ctx)
    }
    fn mkdir(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.inner.mkdir(url, recursive, ctx)
    }
    fn write_bytes(&self, url: Url, data: Vec<u8>, opts: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      self.inner.write_bytes(url, data, opts, ctx)
    }
    fn read_bytes(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<Vec<u8>>> {
      self.inner.read_bytes(url, ctx)
    }
    fn symlink(&self, target: String, link: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.inner.symlink(target, link, ctx)
    }
    fn read_link(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
      self.inner.read_link(url, ctx)
    }
    fn remove(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.inner.remove(url, recursive, ctx)
    }
    fn rename(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      if self.fail_rename {
        return Box::pin(async move { Err(FsError::new(FsErrorCode::PermissionDenied, Some(dest), "injected rename failure")) });
      }
      self.inner.rename(src, dest, ctx)
    }
  }

  let fs = Fs::new();
  let _m1 = fs.mount("mem:", Arc::new(MemoryFs::new())).unwrap();
  let _m2 = fs.mount("atomic:", Arc::new(SymlinkRenameWrapper { inner: MemoryFs::new(), fail_rename: false, allow_rename: true })).unwrap();
  let _m3 = fs.mount("failren:", Arc::new(SymlinkRenameWrapper { inner: MemoryFs::new(), fail_rename: true, allow_rename: true })).unwrap();
  let _m4 = fs.mount("noren:", Arc::new(SymlinkRenameWrapper { inner: MemoryFs::new(), fail_rename: false, allow_rename: false })).unwrap();

  // MemoryFs native copy_with & Fs::copy_symlink (copy: false) both guard self-copy via same path and aliased parent.
  for scheme in ["mem", "atomic", "noren"] {
    fs.mkdir(format!("{scheme}:///real_dir")).await.unwrap();
    fs.write_file(format!("{scheme}:///real_dir/a.txt"), "alpha").await.unwrap();
    fs.write_file(format!("{scheme}:///real_dir/b.txt"), "beta").await.unwrap();
    fs.symlink("a.txt", format!("{scheme}:///real_dir/link_a")).await.unwrap();
    fs.symlink("b.txt", format!("{scheme}:///real_dir/link_b")).await.unwrap();
    fs.symlink("real_dir", format!("{scheme}:///alias_dir")).await.unwrap();
    fs.mkdir(format!("{scheme}:///real_dir/sub_dir")).await.unwrap();

    // Self-copy via same path and via aliased parent symlink preserves link.
    assert_eq!(fs.copy(format!("{scheme}:///real_dir/link_a"), format!("{scheme}:///real_dir/link_a")).await.unwrap(), 0);
    assert_eq!(fs.copy(format!("{scheme}:///real_dir/link_a"), format!("{scheme}:///alias_dir/link_a")).await.unwrap(), 0);
    assert_eq!(fs.read_link(format!("{scheme}:///real_dir/link_a")).await.unwrap(), "a.txt");

    // Overwrite existing symlink replaces the link itself without touching b.txt and leaves no temp entries.
    assert_eq!(fs.copy(format!("{scheme}:///real_dir/link_a"), format!("{scheme}:///real_dir/link_b")).await.unwrap(), 0);
    assert_eq!(fs.read_link(format!("{scheme}:///real_dir/link_b")).await.unwrap(), "a.txt");
    assert_eq!(fs.read_text(format!("{scheme}:///real_dir/b.txt")).await.unwrap(), "beta");

    // Directory destination rejected.
    assert_err!(fs.copy(format!("{scheme}:///real_dir/link_a"), format!("{scheme}:///real_dir/sub_dir")).await, IsADirectory);

    let names: Vec<_> = fs.readdir(format!("{scheme}:///real_dir/")).await.unwrap().into_iter().map(|e| e.name().to_owned()).collect();
    assert!(!names.iter().any(|n| n.contains(".tmp-")), "unexpected temp entry in {scheme}: {names:?}");
  }

  // Rename failure cleans up the temporary sibling symlink and preserves the existing destination.
  fs.mkdir("failren:///d").await.unwrap();
  fs.write_file("failren:///d/a.txt", "alpha").await.unwrap();
  fs.write_file("failren:///d/b.txt", "beta").await.unwrap();
  fs.symlink("a.txt", "failren:///d/src_link").await.unwrap();
  fs.symlink("b.txt", "failren:///d/dst_link").await.unwrap();
  assert_err!(fs.copy("failren:///d/src_link", "failren:///d/dst_link").await, PermissionDenied);
  assert_eq!(fs.read_link("failren:///d/dst_link").await.unwrap(), "b.txt");
  let names: Vec<_> = fs.readdir("failren:///d/").await.unwrap().into_iter().map(|e| e.name().to_owned()).collect();
  assert!(!names.iter().any(|n| n.contains(".tmp-")), "orphan temp symlink left after rename failure: {names:?}");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn walk_ignore_hidden_and_hierarchical_gitignore_memory_and_serde() {
  // 1. Defaults, builders, and serde backwards-compat.
  let def = WalkOptions::default();
  assert!(!def.ignore_hidden && !def.gitignore);
  assert_eq!(serde_json::from_str::<WalkOptions>("{}").unwrap(), def);
  let built = WalkOptions::default().ignore_hidden(true).gitignore(true);
  assert!(built.ignore_hidden && built.gitignore);
  assert_eq!(serde_json::from_str::<WalkOptions>(&serde_json::to_string(&built).unwrap()).unwrap(), built);

  let fs = mounted_mem();
  mkdirs(&fs, &["memory:///proj/.git", "memory:///proj/build", "memory:///proj/src/sub", "memory:///proj/src/gen", "memory:///proj/docs"]).await;
  writes(
    &fs,
    &[
      ("memory:///proj/.gitignore", "# root ignore\n*.log\n!important.log\nbuild/\n/root_only.txt\nsrc/gen/*.tmp\n**/deep_skip.txt\n"),
      ("memory:///proj/.env", "secret"),
      ("memory:///proj/.git/HEAD", "ref"),
      ("memory:///proj/root_only.txt", "ignored-at-root"),
      ("memory:///proj/debug.log", "ignored"),
      ("memory:///proj/important.log", "kept"),
      ("memory:///proj/keep.rs", "fn main() {}"),
      ("memory:///proj/build/out.o", "ignored-dir"),
      ("memory:///proj/src/.gitignore", "# child override\n!debug.log\n*.bak\n"),
      ("memory:///proj/src/.hidden_in_src", "hidden"),
      ("memory:///proj/src/root_only.txt", "kept-in-src"),
      ("memory:///proj/src/debug.log", "re-included-by-child"),
      ("memory:///proj/src/old.bak", "ignored-by-child"),
      ("memory:///proj/src/lib.rs", "pub fn f() {}"),
      ("memory:///proj/src/sub/deep_skip.txt", "ignored-globstar"),
      ("memory:///proj/src/sub/ok.rs", "ok"),
      ("memory:///proj/src/gen/a.tmp", "ignored-anchored"),
      ("memory:///proj/src/gen/keep.rs", "kept"),
      ("memory:///proj/docs/build", "file-named-build-not-dir"),
    ],
  )
  .await;

  let collect_rels = |opts: WalkOptions| {
    let fs = fs.clone();
    async move { fs.walk_with("memory:///proj/", opts).map(Result::unwrap).map(|e| e.relative_path).collect::<Vec<_>>().await }
  };

  // 2. ignore_hidden only: skips .git/, .env, .gitignore, src/.gitignore, src/.hidden_in_src; keeps build/ and *.log.
  let no_hidden = collect_rels(WalkOptions::default().ignore_hidden(true)).await;
  assert!(!no_hidden.iter().any(|p| p.split('/').any(|seg| seg.starts_with('.'))), "hidden entries leaked: {no_hidden:?}");
  assert!(no_hidden.contains(&"build/out.o".to_owned()));
  assert!(no_hidden.contains(&"debug.log".to_owned()));

  // 3. gitignore only: honors comments, negation, dir-only, anchored, globstar, and child overrides; still yields dotfiles.
  let gi = collect_rels(WalkOptions::default().gitignore(true)).await;
  for expected in [".env", ".git", ".git/HEAD", ".gitignore", "important.log", "keep.rs", "docs/build", "src/root_only.txt", "src/debug.log", "src/lib.rs", "src/sub/ok.rs", "src/gen/keep.rs"] {
    assert!(gi.iter().any(|p| p == expected), "expected {expected:?} in gitignore walk, got {gi:?}");
  }
  for skipped in ["debug.log", "root_only.txt", "build", "build/out.o", "src/old.bak", "src/sub/deep_skip.txt", "src/gen/a.tmp"] {
    assert!(!gi.iter().any(|p| p == skipped), "expected {skipped:?} to be gitignored, got {gi:?}");
  }

  // 4. Both ignore_hidden + gitignore: .gitignore files are still loaded even though hidden files are omitted from output.
  let both = collect_rels(WalkOptions::default().ignore_hidden(true).gitignore(true)).await;
  assert!(!both.iter().any(|p| p.split('/').any(|seg| seg.starts_with('.'))), "hidden entries leaked: {both:?}");
  assert!(!both.iter().any(|p| p == "build" || p == "debug.log" || p == "src/old.bak"), "gitignore rules not applied with ignore_hidden: {both:?}");
  assert!(both.contains(&"important.log".to_owned()) && both.contains(&"src/debug.log".to_owned()) && both.contains(&"docs/build".to_owned()));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn walk_gitignore_trailing_globstar_descendants_and_negation() {
  let fs = mounted_mem();
  mkdirs(
    &fs,
    &[
      "memory:///gi/build/keep", "memory:///gi/build/other", "memory:///gi/dist", "memory:///gi/sub/dist/keep", "memory:///gi/pruned", "memory:///gi/multi", "memory:///gi/sub/deep_multi",
      "memory:///gi/esc", "memory:///gi/esc2", "memory:///gi/esc_slash", "memory:///gi/logs", "memory:///gi/sub/logs/nested", "memory:///gi/out/allow/inner", "memory:///gi/wild/x/gen",
    ],
  )
  .await;
  writes(
    &fs,
    &[
      (
        "memory:///gi/.gitignore",
        concat!(
          "build/**\n", "!build/keep.txt\n", "!build/keep/\n", "!build/keep/inner.txt\n", "**/dist/**\n", "!sub/dist/keep.txt\n", "!sub/dist/keep/\n", "!sub/dist/keep/inner.txt\n", "pruned/\n",
          "!pruned/keep.txt\n", "multi/**/**\n", "!multi/keep.txt\n", "**/deep_multi/**/**\n", "!sub/deep_multi/keep.txt\n", "esc/\\*\\*\n", "esc2/\\**\n", "esc_slash\\/**\n",
          "!esc_slash/keep.txt\n", "*.log\n", "!**/logs/**\n", "keepfile\n", "!**/keepfile/**\n", "wild/*/gen/**\n", "!wild/x/gen/keep.txt\n", "out/**\n", "!out/allow/\n", "!**/allow/**\n",
        ),
      ),
      ("memory:///gi/build/keep.txt", "keep"),
      ("memory:///gi/build/drop.txt", "drop"),
      ("memory:///gi/build/keep/inner.txt", "keep"),
      ("memory:///gi/build/keep/drop.txt", "drop"),
      ("memory:///gi/build/other/drop.txt", "drop"),
      ("memory:///gi/dist/drop.txt", "drop"),
      ("memory:///gi/sub/dist/keep.txt", "keep"),
      ("memory:///gi/sub/dist/drop.txt", "drop"),
      ("memory:///gi/sub/dist/keep/inner.txt", "keep"),
      ("memory:///gi/sub/dist/keep/drop.txt", "drop"),
      ("memory:///gi/pruned/keep.txt", "pruned-dir"),
      ("memory:///gi/multi/keep.txt", "keep"),
      ("memory:///gi/multi/drop.txt", "drop"),
      ("memory:///gi/sub/deep_multi/keep.txt", "keep"),
      ("memory:///gi/sub/deep_multi/drop.txt", "drop"),
      ("memory:///gi/esc/**", "literal-stars"),
      ("memory:///gi/esc/keep.txt", "keep"),
      ("memory:///gi/esc2/*star", "escaped-first-star"),
      ("memory:///gi/esc2/plain.txt", "keep"),
      ("memory:///gi/esc_slash/keep.txt", "keep"),
      ("memory:///gi/esc_slash/drop.txt", "drop"),
      ("memory:///gi/top.log", "drop"),
      ("memory:///gi/logs/a.log", "keep"),
      ("memory:///gi/sub/logs/b.log", "keep"),
      ("memory:///gi/sub/logs/nested/c.log", "keep"),
      ("memory:///gi/sub/keepfile", "stays-ignored"),
      ("memory:///gi/wild/x/gen/keep.txt", "keep"),
      ("memory:///gi/wild/x/gen/drop.txt", "drop"),
      ("memory:///gi/out/drop.txt", "drop"),
      ("memory:///gi/out/allow/a.txt", "keep"),
      ("memory:///gi/out/allow/inner/b.txt", "keep"),
    ],
  )
  .await;

  let rels: Vec<_> = fs.walk_with("memory:///gi/", WalkOptions::default().gitignore(true)).map(Result::unwrap).map(|e| e.relative_path).collect().await;

  for expected in [
    "build", "build/keep.txt", "build/keep", "build/keep/inner.txt", "dist", "sub/dist", "sub/dist/keep.txt", "sub/dist/keep", "sub/dist/keep/inner.txt", "multi", "multi/keep.txt", "sub/deep_multi",
    "sub/deep_multi/keep.txt", "esc", "esc/keep.txt", "esc2/plain.txt", "esc_slash", "esc_slash/keep.txt", "logs/a.log", "sub/logs/b.log", "sub/logs/nested/c.log", "wild/x/gen/keep.txt", "out",
    "out/allow", "out/allow/a.txt", "out/allow/inner", "out/allow/inner/b.txt",
  ] {
    assert!(rels.iter().any(|p| p == expected), "expected {expected:?} in gitignore walk, got {rels:?}");
  }

  for skipped in [
    "build/drop.txt", "build/keep/drop.txt", "build/other", "build/other/drop.txt", "dist/drop.txt", "sub/dist/drop.txt", "sub/dist/keep/drop.txt", "pruned", "pruned/keep.txt", "multi/drop.txt",
    "sub/deep_multi/drop.txt", "esc/**", "esc2/*star", "esc_slash/drop.txt", "top.log", "sub/keepfile", "wild/x/gen/drop.txt", "out/drop.txt",
  ] {
    assert!(!rels.iter().any(|p| p == skipped), "expected {skipped:?} to be gitignored, got {rels:?}");
  }

  // Non-gitignore GlobMatcher semantics remain unchanged: D/** and **/D/** still match D itself.
  let direct = GlobMatcher::try_new(["build/**", "**/dist/**"]).unwrap();
  assert!(direct.is_match("build") && direct.is_match("build/a.txt"));
  assert!(direct.is_match("dist") && direct.is_match("sub/dist") && direct.is_match("sub/dist/a.txt"));
  let multi_any = GlobMatcher::new(["**/build/**/**"]);
  assert!(multi_any.is_match("build") && multi_any.is_match("sub/build") && multi_any.is_match("sub/build/a.txt"));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn level1_parity_access_dir_ref_and_copy_memory() {
  use cordis_fs::{AccessMode, EntryRef};

  let fs = Fs::new();
  fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap().detach();
  fs.mkdir_all("memory:///p/sub/").await.unwrap();
  fs.write_file("memory:///p/hello.txt", "hello").await.unwrap();
  fs.write_file("memory:///p/sub/nested.txt", "nested").await.unwrap();
  fs.symlink("hello.txt", "memory:///p/link.txt").await.unwrap();
  fs.symlink("missing.txt", "memory:///p/dangling.txt").await.unwrap();

  // 1. access(Write)
  fs.access("memory:///p/hello.txt", AccessMode::Write).await.unwrap();
  fs.access("memory:///p/sub/", AccessMode::Write).await.unwrap();
  fs.access("memory:///p/link.txt", AccessMode::Write).await.unwrap();
  assert_err!(fs.access("memory:///p/hello.txt/", AccessMode::Write).await, NotADirectory);
  assert_err!(fs.access("memory:///p/missing.txt", AccessMode::Write).await, NotFound);
  assert_err!(fs.access("memory:///p/dangling.txt", AccessMode::Write).await, NotFound);

  fs.set_permissions("memory:///p/hello.txt", 0o444).await.unwrap();
  assert_err!(fs.access("memory:///p/hello.txt", AccessMode::Write).await, PermissionDenied);
  assert_err!(fs.access("memory:///p/link.txt", AccessMode::Write).await, PermissionDenied);
  fs.set_permissions("memory:///p/hello.txt", 0o644).await.unwrap();

  let ro_fs = fs.with_intercept(FsIntercept::allow("memory:///p/", FsPermissionSet::READ)).unwrap();
  assert_err!(ro_fs.access("memory:///p/hello.txt", AccessMode::Write).await, InterceptDenied);

  // 2. DirRef, EntryRef, DirEntryRef
  let root = fs.dir("memory:///p").unwrap();
  assert_eq!(root.url().as_str(), "memory:///p/");
  assert_eq!(root.name(), "p");
  assert_eq!(root.file("hello.txt").unwrap().text().await.unwrap(), "hello");
  let sub = root.dir("sub").unwrap();
  assert_eq!(sub.url().as_str(), "memory:///p/sub/");
  assert_eq!(sub.file("nested.txt").unwrap().text().await.unwrap(), "nested");
  assert_err!(fs.dir("data:text/plain,hi"), InvalidPath);

  let entries = root.list().await.unwrap();
  let hello_ent = entries.iter().find(|e| e.name() == "hello.txt").unwrap();
  assert_eq!(hello_ent.entry_type(), EntryType::File);
  assert!(matches!(hello_ent.entry_ref(), Some(EntryRef::File(_))));
  assert_eq!(hello_ent.file().unwrap().text().await.unwrap(), "hello");
  let sub_ent = entries.iter().find(|e| e.name() == "sub").unwrap();
  assert_eq!(sub_ent.entry_type(), EntryType::Directory);
  assert!(matches!(sub_ent.entry_ref(), Some(EntryRef::Dir(_))));
  assert_eq!(sub_ent.dir().unwrap().file("nested.txt").unwrap().text().await.unwrap(), "nested");
  let sym_ent = entries.iter().find(|e| e.name() == "link.txt").unwrap();
  assert_eq!(sym_ent.entry_type(), EntryType::Symlink);
  assert!(sym_ent.entry_ref().is_none());

  let streamed: Vec<_> = root.list_stream().await.unwrap().map(Result::unwrap).collect().await;
  assert_eq!(streamed.len(), entries.len());

  // 3. CopyOptions { exclusive, atomic }
  fs.write_file("memory:///p/dst.txt", "orig").await.unwrap();
  assert_err!(fs.copy_with("memory:///p/hello.txt", "memory:///p/dst.txt", CopyOptions { exclusive: true, ..Default::default() }).await, AlreadyExists);
  assert_eq!(fs.read_text("memory:///p/dst.txt").await.unwrap(), "orig");

  let n = fs.copy_with("memory:///p/hello.txt", "memory:///p/atomic_new.txt", CopyOptions { atomic: true, exclusive: true, ..Default::default() }).await.unwrap();
  assert_eq!(n, 5);
  assert_eq!(fs.read_text("memory:///p/atomic_new.txt").await.unwrap(), "hello");
  assert_err!(fs.copy_with("memory:///p/hello.txt", "memory:///p/atomic_new.txt", CopyOptions { atomic: true, exclusive: true, ..Default::default() }).await, AlreadyExists);

  // Atomic overwrite replaces destination cleanly.
  fs.write_file("memory:///p/hello.txt", "updated").await.unwrap();
  let n2 = fs.copy_with("memory:///p/hello.txt", "memory:///p/atomic_new.txt", CopyOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert_eq!(n2, 7);
  assert_eq!(fs.read_text("memory:///p/atomic_new.txt").await.unwrap(), "updated");

  // Atomic rejects directories and non-dereferenced symlinks before mutation.
  assert_err!(fs.copy_with("memory:///p/sub/", "memory:///p/sub_copy/", CopyOptions { atomic: true, recursive: true, ..Default::default() }).await, NotSupported);
  assert_err!(fs.stat("memory:///p/sub_copy/").await, NotFound);
  assert_err!(fs.copy_with("memory:///p/link.txt", "memory:///p/sym_atomic.txt", CopyOptions { atomic: true, ..Default::default() }).await, NotSupported);
  assert_err!(fs.stat("memory:///p/sym_atomic.txt").await, NotFound);

  // Dereferenced atomic copy on symlink to regular file succeeds.
  fs.copy_with("memory:///p/link.txt", "memory:///p/sym_deref.txt", CopyOptions { atomic: true, dereference: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text("memory:///p/sym_deref.txt").await.unwrap(), "updated");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn access_mode_flags_serde_memory_permissions_and_policy() {
  use cordis_fs::AccessMode;

  // Bitflag constants, aliases, and operations.
  assert_eq!(AccessMode::F_OK, AccessMode::EXISTS);
  assert_eq!(AccessMode::R_OK, AccessMode::READ);
  assert_eq!(AccessMode::W_OK, AccessMode::WRITE);
  assert_eq!(AccessMode::X_OK, AccessMode::EXECUTE);
  assert_eq!(AccessMode::Write, AccessMode::W_OK);
  assert_eq!(AccessMode::default(), AccessMode::W_OK);
  assert_eq!(AccessMode::R_OK | AccessMode::W_OK, AccessMode::READ_WRITE);
  assert_eq!(AccessMode::R_OK | AccessMode::W_OK | AccessMode::X_OK, AccessMode::ALL);
  assert!(AccessMode::F_OK.is_exists_only());
  assert!(!AccessMode::R_OK.is_exists_only());
  assert!((AccessMode::R_OK | AccessMode::X_OK).contains(AccessMode::R_OK));
  assert!((AccessMode::R_OK | AccessMode::X_OK).contains(AccessMode::X_OK));
  assert!(!(AccessMode::R_OK | AccessMode::X_OK).contains(AccessMode::W_OK));
  assert_eq!(AccessMode::from_bits_truncate(0xFF), AccessMode::ALL);

  // Serde roundtrip for integer masks and backward-compatible string forms.
  for (raw, expected) in [
    ("0", AccessMode::F_OK),
    ("1", AccessMode::X_OK),
    ("2", AccessMode::W_OK),
    ("4", AccessMode::R_OK),
    ("6", AccessMode::READ_WRITE),
    ("7", AccessMode::ALL),
    (r#""write""#, AccessMode::W_OK),
    (r#""Write""#, AccessMode::W_OK),
    (r#""read""#, AccessMode::R_OK),
    (r#""execute""#, AccessMode::X_OK),
    (r#""exists""#, AccessMode::F_OK),
    (r#""r_ok""#, AccessMode::R_OK),
    (r#""w_ok""#, AccessMode::W_OK),
    (r#""x_ok""#, AccessMode::X_OK),
    (r#""f_ok""#, AccessMode::F_OK),
    (r#""rw""#, AccessMode::READ_WRITE),
    (r#""all""#, AccessMode::ALL),
  ] {
    let parsed: AccessMode = serde_json::from_str(raw).unwrap();
    assert_eq!(parsed, expected, "raw={raw}");
  }
  assert_eq!(serde_json::to_string(&AccessMode::READ_WRITE).unwrap(), "6");
  assert!(serde_json::from_str::<AccessMode>("8").is_err());
  assert!(serde_json::from_str::<AccessMode>(r#""bogus""#).is_err());

  // MemoryFs permission matrix across modes.
  let fs = mounted_mem();
  fs.mkdir_all("memory:///perm/").await.unwrap();
  fs.write_file("memory:///perm/f.txt", "data").await.unwrap();
  fs.symlink("f.txt", "memory:///perm/link.txt").await.unwrap();

  for (file_mode, allow_r, allow_w, allow_x) in [
    (0o000u32, false, false, false),
    (0o444, true, false, false),
    (0o222, false, true, false),
    (0o111, false, false, true),
    (0o644, true, true, false),
    (0o555, true, false, true),
    (0o755, true, true, true),
  ] {
    fs.set_permissions("memory:///perm/f.txt", file_mode).await.unwrap();
    for path in ["memory:///perm/f.txt", "memory:///perm/link.txt"] {
      fs.access(path, AccessMode::F_OK).await.unwrap();
      assert_eq!(fs.access(path, AccessMode::R_OK).await.is_ok(), allow_r, "mode={file_mode:#o} R_OK");
      assert_eq!(fs.access(path, AccessMode::W_OK).await.is_ok(), allow_w, "mode={file_mode:#o} W_OK");
      assert_eq!(fs.access(path, AccessMode::X_OK).await.is_ok(), allow_x, "mode={file_mode:#o} X_OK");
      assert_eq!(fs.access(path, AccessMode::R_OK | AccessMode::W_OK).await.is_ok(), allow_r && allow_w, "mode={file_mode:#o} RW");
      assert_eq!(fs.access(path, AccessMode::ALL).await.is_ok(), allow_r && allow_w && allow_x, "mode={file_mode:#o} ALL");
    }
  }
  fs.set_permissions("memory:///perm/f.txt", 0o755).await.unwrap();

  // Policy permission mapping: F_OK/R_OK/X_OK require READ; W_OK requires WRITE; combined requires both.
  let ro = fs.with_intercept(FsIntercept::allow("memory:///perm/", FsPermissionSet::READ)).unwrap();
  ro.access("memory:///perm/f.txt", AccessMode::F_OK).await.unwrap();
  ro.access("memory:///perm/f.txt", AccessMode::R_OK).await.unwrap();
  ro.access("memory:///perm/f.txt", AccessMode::X_OK).await.unwrap();
  ro.access("memory:///perm/f.txt", AccessMode::R_OK | AccessMode::X_OK).await.unwrap();
  assert_err!(ro.access("memory:///perm/f.txt", AccessMode::W_OK).await, InterceptDenied);
  assert_err!(ro.access("memory:///perm/f.txt", AccessMode::R_OK | AccessMode::W_OK).await, InterceptDenied);
  assert_err!(ro.access("memory:///perm/f.txt", AccessMode::ALL).await, InterceptDenied);

  let wo = fs.with_intercept(FsIntercept::allow("memory:///perm/", FsPermissionSet::WRITE)).unwrap();
  wo.access("memory:///perm/f.txt", AccessMode::W_OK).await.unwrap();
  assert_err!(wo.access("memory:///perm/f.txt", AccessMode::F_OK).await, InterceptDenied);
  assert_err!(wo.access("memory:///perm/f.txt", AccessMode::R_OK).await, InterceptDenied);
  assert_err!(wo.access("memory:///perm/f.txt", AccessMode::X_OK).await, InterceptDenied);
  assert_err!(wo.access("memory:///perm/f.txt", AccessMode::R_OK | AccessMode::W_OK).await, InterceptDenied);
}
