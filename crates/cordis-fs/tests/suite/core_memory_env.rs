use crate::common::TestDir;
use cordis_fs::env::{
  DEFAULT_ENV_PREFIX, DEFAULT_MAX_ENV_FILE_BYTES, EnvConfig, EnvError, EnvLoadOptions, EnvMap, EnvParseDiagnosticKind, EnvValueSource, ExpandHooks, FileReader, FsFileReader, expand_env,
  expand_template, is_sensitive_key, load_env_from_files, load_env_with_config, parse_dotenv, parse_dotenv_with_diagnostics, push_str_capped, read_bounded_regular_file, try_resolve_env_files,
};
use cordis_fs::{
  CompiledWatchFilter, CopyOptions, EntryType, FileTimes, Fs, FsErrorCode, FsIntercept, FsPermissionSet, FsPolicy, GlobError, GlobMatcher, GlobPattern, MemoryFs, MemoryTree, RemoveOptions,
  StatOptions, WatchEvent, WatchEventKind, WatchFilter, WatchOptions, Watcher, WriteOptions, assert_location, is_temporary_file, is_url, resolve_path,
};
use futures_util::StreamExt;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use url::Url;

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
fn env_parsing_expansion_and_diagnostics() {
  let src = "\
# comment
export FOO = bar # inline comment
QUOTED=\"line1\\nline2\\t\\\"q\\\"\"
SINGLE='raw $FOO'
COLON: value
BAD LINE
=empty_key
UNCLOSED=\"oops
";
  let parsed = parse_dotenv_with_diagnostics(src, Some(".env"));
  let map: BTreeMap<_, _> = parsed.entries.iter().map(|e| (e.key.as_str(), e.value.as_str())).collect();
  assert_eq!(map["FOO"], "bar");
  assert_eq!(map["QUOTED"], "line1\nline2\t\"q\"");
  assert_eq!(map["SINGLE"], "raw $FOO");
  assert_eq!(map["COLON"], "value");
  assert_eq!(map["UNCLOSED"], "oops\n");
  assert!(parsed.diagnostics.iter().any(|d| d.kind == EnvParseDiagnosticKind::MissingSeparator));
  assert!(parsed.diagnostics.iter().any(|d| d.kind == EnvParseDiagnosticKind::InvalidKey));
  assert!(parsed.diagnostics.iter().any(|d| d.kind == EnvParseDiagnosticKind::UnclosedQuote));

  let pairs = parse_dotenv("A=hello\nB=${A}_world\nC=${MISSING:-fallback}\nD=${A:+alt}\nE=\\$A\nCYC1=$CYC2\nCYC2=$CYC1\n");
  let proc_env = BTreeMap::from([("PROC".to_string(), "from_proc".to_string()), ("A".to_string(), "override".to_string())]);
  let expanded = expand_env(&pairs, &proc_env);
  assert_eq!(expanded["A"], "override");
  assert_eq!(expanded["B"], "override_world");
  assert_eq!(expanded["C"], "fallback");
  assert_eq!(expanded["D"], "alt");
  assert_eq!(expanded["E"], "$A");
  assert_eq!(expanded["CYC1"], "");

  struct SimpleHooks;
  impl ExpandHooks for SimpleHooks {
    fn max_depth(&self) -> usize {
      4
    }
    fn max_bytes(&self) -> Option<usize> {
      Some(8)
    }
    fn escape_double_dollar_brace(&self) -> bool {
      true
    }
    fn on_depth_exceeded(&mut self) {}
    fn resolve_braced(&mut self, expr: &str, out: &mut String, _depth: usize) -> Option<bool> {
      Some(push_str_capped(out, if expr == "X" { "123456789" } else { "" }, self.max_bytes()))
    }
  }
  let mut out = String::new();
  assert!(expand_template("a$${b}${X}", &mut out, 0, &mut SimpleHooks));
  assert_eq!(out, "a${b}123");
}

#[test]
fn env_resolution_loading_redaction_and_fs_reader_security() {
  assert_eq!(DEFAULT_ENV_PREFIX, "CORDIS");
  assert_eq!(EnvLoadOptions::default().env_prefix.as_deref(), Some("CORDIS"));
  assert!(is_sensitive_key("API_SECRET_KEY"));
  assert!(is_sensitive_key("db_password"));
  assert!(!is_sensitive_key("PUBLIC_HOST"));

  let env_map = EnvMap::new(BTreeMap::from([("PUBLIC_HOST".into(), "localhost".into()), ("AUTH_TOKEN".into(), "supersecret".into())]));
  let dbg = format!("{env_map:?}");
  assert!(dbg.contains("localhost"));
  assert!(dbg.contains("[REDACTED]"));
  assert!(!dbg.contains("supersecret"));

  let proc = BTreeMap::from([("CORDIS_ENV".into(), "prod".into())]);
  let files = try_resolve_env_files(&EnvConfig::default(), &proc).unwrap();
  assert_eq!(files, vec!["./.env", "./.env.local", "./.env.prod", "./.env.prod.local"]);

  assert!(matches!(try_resolve_env_files(&EnvConfig { env_dir: Some("../etc".into()), ..Default::default() }, &proc), Err(EnvError::Config(_))));
  assert!(matches!(try_resolve_env_files(&EnvConfig { env_file_path: vec!["/etc/passwd".into()], ..Default::default() }, &proc), Err(EnvError::Config(_))));
  assert!(matches!(try_resolve_env_files(&EnvConfig { mode: Some("../bad".into()), ..Default::default() }, &proc), Err(EnvError::Config(_))));

  let dir = TestDir::new("env-sec");
  let outside = TestDir::new("env-out");
  outside.write("secret.env", "SECRET=leaked\n");
  dir.write(".env", "CORDIS_HOST=127.0.0.1\nOTHER=skip\n");
  dir.write(".env.local", "CORDIS_PORT=8080\n");

  let reader = FsFileReader::new(dir.path());
  let cfg = EnvConfig { env_prefix: vec!["CORDIS_".into()], ..Default::default() };
  let loaded = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap();
  assert_eq!(loaded.env.get("CORDIS_HOST"), Some("127.0.0.1"));
  assert_eq!(loaded.env.get("CORDIS_PORT"), Some("8080"));
  assert_eq!(loaded.env.get("OTHER"), None);
  assert!(matches!(loaded.sources.get("CORDIS_HOST"), Some(EnvValueSource::File { .. })));

  assert!(matches!(reader.read_to_string("../outside.env"), Err(EnvError::PermissionDenied(_))));
  assert!(matches!(reader.read_to_string("/etc/hosts"), Err(EnvError::PermissionDenied(_))));
  assert!(matches!(reader.read_to_string("a\0b"), Err(EnvError::PermissionDenied(_))));

  #[cfg(unix)]
  {
    dir.symlink(outside.join("secret.env"), "sym.env");
    assert!(matches!(reader.read_to_string("sym.env"), Err(EnvError::PermissionDenied(_))));
  }

  let big_p = dir.write("big.env", "A".repeat(128));
  assert!(read_bounded_regular_file(&big_p, &big_p, 64).is_err());
  assert_eq!(read_bounded_regular_file(&big_p, &big_p, 128).unwrap().len(), 128);
  const { assert!(DEFAULT_MAX_ENV_FILE_BYTES >= 1024 * 1024) };

  assert!(matches!(load_env_from_files(&reader, &BTreeMap::new(), &["missing.env".into()], true, &EnvConfig::default()), Err(EnvError::NotFound(_))));
}

#[test]
fn copy_options_defaults_and_serde() {
  let def = CopyOptions::default();
  assert_eq!(def, CopyOptions { recursive: false, force: true, error_on_exist: false });
  assert_eq!(serde_json::from_str::<CopyOptions>("{}").unwrap(), def);
  assert_eq!(serde_json::from_str::<CopyOptions>(r#"{"recursive":true}"#).unwrap(), CopyOptions { recursive: true, force: true, error_on_exist: false });
  assert_eq!(serde_json::from_str::<CopyOptions>(r#"{"force":false,"error_on_exist":true}"#).unwrap(), CopyOptions { recursive: false, force: false, error_on_exist: true });
}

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
