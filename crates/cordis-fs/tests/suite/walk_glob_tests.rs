#[cfg(feature = "memory")]
use std::collections::BTreeMap;
#[cfg(any(feature = "memory", feature = "local"))]
use std::sync::Arc;
#[cfg(feature = "memory")]
use std::sync::Mutex;

#[cfg(feature = "memory")]
use cordis_core::lock::lock;
#[cfg(feature = "local")]
use cordis_fs::LocalFs;
#[cfg(feature = "memory")]
use cordis_fs::{
  EntryType, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, FsResult, MemoryFs, MemoryTree, MkdirOptions, OpContext, RealpathResult, Stats, SupportedOps, TransferOptions, WriteOptions,
  WriteResult, provider::BoxFuture, provider::ByteStream, provider::Capabilities, provider::DirEntryStream,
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
    let (prov, readdir_urls, _) = Self::with_realpath(inner);
    (prov, readdir_urls)
  }
  fn with_realpath(inner: Arc<dyn FsProvider>) -> (Arc<Self>, CallLog, CallLog) {
    let readdir_urls = Arc::new(Mutex::new(Vec::new()));
    let realpath_urls = Arc::new(Mutex::new(Vec::new()));
    (Arc::new(Self { inner, readdir_urls: Arc::clone(&readdir_urls), realpath_urls: Arc::clone(&realpath_urls) }), readdir_urls, realpath_urls)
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
async fn collect_walk(mut stream: futures_util::stream::BoxStream<'static, cordis_fs::FsResult<WalkEntry>>) -> Vec<WalkEntry> {
  let mut out = Vec::new();
  while let Some(item) = stream.next().await {
    out.push(item.expect("walk entry"));
  }
  out
}

#[cfg(feature = "memory")]
fn mem_from_tree(tree: BTreeMap<String, MemoryTree>) -> Arc<MemoryFs> {
  let mem = MemoryFs::new();
  mem.populate("mem:", &tree).unwrap();
  Arc::new(mem)
}

#[cfg(feature = "memory")]
fn sample_memory_tree() -> BTreeMap<String, MemoryTree> {
  BTreeMap::from([
    ("README.md".into(), MemoryTree::text("readme")),
    ("src".into(), MemoryTree::dir([("lib.rs", MemoryTree::text("pub fn a() {}")), ("nested", MemoryTree::dir([("mod.rs", MemoryTree::text("pub mod m;")), ("notes.txt", MemoryTree::text("hi"))]))])),
    ("target".into(), MemoryTree::dir([("debug", MemoryTree::dir([("app.rs", MemoryTree::text("generated"))]))])),
    (".git".into(), MemoryTree::dir([("HEAD", MemoryTree::text("ref: refs/heads/main"))])),
  ])
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_walk_and_glob_recursive() {
  let fs = Fs::new();
  let _guard = fs.mount("mem:", mem_from_tree(sample_memory_tree())).unwrap();

  let entries = collect_walk(fs.walk("mem:///", WalkOptions::default())).await;
  let summary: Vec<(&str, EntryType, usize)> = entries.iter().map(|e| (e.relative_path.as_str(), e.entry_type, e.depth)).collect();
  assert!(summary.contains(&("README.md", EntryType::File, 1)));
  assert!(summary.contains(&("src", EntryType::Directory, 1)));
  assert!(summary.contains(&("src/lib.rs", EntryType::File, 2)));
  assert!(summary.contains(&("src/nested", EntryType::Directory, 2)));
  assert!(summary.contains(&("src/nested/mod.rs", EntryType::File, 3)));
  assert_eq!(entries.iter().find(|e| e.relative_path == "src/lib.rs").unwrap().url.as_str(), "mem:///src/lib.rs");

  let glob_opts = WalkOptions { exclude: vec![".git".into(), "target".into()], ..WalkOptions::default() };
  let rs_files = collect_walk(fs.glob("mem:///", &["**/*.rs".into()], glob_opts)).await;
  let paths: Vec<&str> = rs_files.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(paths, vec!["src/lib.rs", "src/nested/mod.rs"]);

  let empty = collect_walk(fs.glob("mem:///", &[], WalkOptions::default())).await;
  assert!(empty.is_empty());

  let mut bad = fs.glob("mem:///", &["{a,{b,{c,{d,{e,{f,{g,{h,{i,{j,{k,{l,{m,{n,{o,{p,{q}}}}}}}}}}}}}}}}}".into()], WalkOptions::default());
  let err = bad.next().await.unwrap().unwrap_err();
  assert_eq!(err.code, FsErrorCode::InvalidPath);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn walk_depth_include_dirs_and_max_entries_controls() {
  let fs = Fs::new();
  let (prov, calls) = CountingProvider::new(mem_from_tree(sample_memory_tree()));
  let _guard = fs.mount("mem:", prov).unwrap();

  // max_depth = 0 yields nothing and does not call readdir
  let d0 = collect_walk(fs.walk("mem:///", WalkOptions { max_depth: Some(0), ..WalkOptions::default() })).await;
  assert!(d0.is_empty());
  assert!(lock(&calls).is_empty());

  // max_depth = 1 reads only root, does not descend into child dirs
  let d1 = collect_walk(fs.walk("mem:///", WalkOptions { max_depth: Some(1), ..WalkOptions::default() })).await;
  let d1_paths: Vec<&str> = d1.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(d1_paths, vec![".git", "README.md", "src", "target"]);
  assert_eq!(lock(&calls).as_slice(), &["mem:///"]);

  // min_depth = 2, max_depth = 2, include_dirs = false
  let d2_files = collect_walk(fs.walk("mem:///", WalkOptions { min_depth: 2, max_depth: Some(2), include_dirs: false, exclude: vec![".git".into(), "target".into()], ..WalkOptions::default() })).await;
  let d2_paths: Vec<&str> = d2_files.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(d2_paths, vec!["src/lib.rs"]);

  // max_entries = 0 yields nothing
  let m0 = collect_walk(fs.walk("mem:///", WalkOptions { max_entries: Some(0), ..WalkOptions::default() })).await;
  assert!(m0.is_empty());

  // max_entries on walk caps total yielded items
  let m2 = collect_walk(fs.walk("mem:///", WalkOptions { max_entries: Some(2), include_dirs: false, ..WalkOptions::default() })).await;
  assert_eq!(m2.len(), 2);

  // max_entries on glob caps matched items (not non-matching entries)
  let g1 = collect_walk(fs.glob("mem:///", &["**/*.rs".into()], WalkOptions { max_entries: Some(1), exclude: vec!["target".into()], ..WalkOptions::default() })).await;
  assert_eq!(g1.len(), 1);
  assert_eq!(g1[0].relative_path, "src/lib.rs");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn exclude_prunes_directories_before_readdir() {
  let fs = Fs::new();
  let (prov, calls) = CountingProvider::new(mem_from_tree(sample_memory_tree()));
  let _guard = fs.mount("mem:", prov).unwrap();

  let entries = collect_walk(fs.walk("mem:///", WalkOptions { exclude: vec![".git".into(), "target/**".into()], ..WalkOptions::default() })).await;
  let paths: Vec<&str> = entries.iter().map(|e| e.relative_path.as_str()).collect();
  assert!(!paths.iter().any(|p| p.starts_with(".git") || p.starts_with("target")));
  assert!(paths.contains(&"src/nested/mod.rs"));

  let read_dirs = lock(&calls).clone();
  assert!(!read_dirs.iter().any(|u| u.contains("/.git") || u.contains("/target")), "excluded dirs must not be read: {read_dirs:?}");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn policy_prunes_denied_root_and_symlink_targets_before_readdir() {
  let base = Fs::new();
  let (prov, calls) = CountingProvider::new(Arc::new(MemoryFs::new()));
  let _guard = base.mount("mem:", prov).unwrap();

  base.mkdir("mem:///public/sub", MkdirOptions { recursive: true }).await.unwrap();
  base.mkdir("mem:///secret/deep", MkdirOptions { recursive: true }).await.unwrap();
  base.write_file("mem:///public/a.txt", "ok", WriteOptions::default()).await.unwrap();
  base.write_file("mem:///public/sub/b.rs", "fn b() {}", WriteOptions::default()).await.unwrap();
  base.write_file("mem:///secret/deep/leak.rs", "secret", WriteOptions::default()).await.unwrap();
  base.symlink("../secret", "mem:///public/escape").await.unwrap();

  let restricted = base.with_intercept(FsIntercept::allow("mem:///public/", FsPermissionSet::READ)).unwrap();

  // Denied root fails with InterceptDenied and never calls readdir
  let mut denied_stream = restricted.walk("mem:///secret/", WalkOptions::default());
  let err = denied_stream.next().await.unwrap().unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert!(lock(&calls).is_empty(), "denied root must not call readdir");

  // Symlink escaping allowed prefix is pruned before readdir under follow_symlinks: true
  let entries = collect_walk(restricted.glob("mem:///public/", &["**/*.rs".into()], WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await;
  let paths: Vec<&str> = entries.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(paths, vec!["sub/b.rs"]);

  let read_dirs = lock(&calls).clone();
  assert!(!read_dirs.iter().any(|u| u.contains("/secret") || u.contains("/escape")), "policy-denied target must not be read: {read_dirs:?}");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_symlink_cycles_terminate_without_duplicate_traversal() {
  let fs = Fs::new();
  let (prov, calls) = CountingProvider::new(Arc::new(MemoryFs::new()));
  let _guard = fs.mount("mem:", prov).unwrap();

  fs.mkdir("mem:///root/a", MkdirOptions { recursive: true }).await.unwrap();
  fs.mkdir("mem:///root/b", MkdirOptions { recursive: true }).await.unwrap();
  fs.write_file("mem:///root/a/one.txt", "1", WriteOptions::default()).await.unwrap();
  fs.write_file("mem:///root/b/two.txt", "2", WriteOptions::default()).await.unwrap();
  // Parent cycle + mutual cycle + dangling symlink
  fs.symlink("..", "mem:///root/a/back").await.unwrap();
  fs.symlink("../b", "mem:///root/a/to_b").await.unwrap();
  fs.symlink("../a", "mem:///root/b/to_a").await.unwrap();
  fs.symlink("missing_target", "mem:///root/dangling").await.unwrap();

  // follow_symlinks = false: symlinks are reported as Symlink and never followed
  let no_follow = collect_walk(fs.walk("mem:///root", WalkOptions { follow_symlinks: false, ..WalkOptions::default() })).await;
  assert_eq!(no_follow.iter().find(|e| e.relative_path == "a/to_b").unwrap().entry_type, EntryType::Symlink);
  assert!(!no_follow.iter().any(|e| e.relative_path.contains("to_b/two.txt")));

  lock(&calls).clear();

  // follow_symlinks = true: terminates cleanly, each directory read once, no duplicate traversal
  let followed = collect_walk(fs.walk("mem:///root", WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await;
  let two_matches: Vec<&str> = followed.iter().filter(|e| e.relative_path.ends_with("two.txt")).map(|e| e.relative_path.as_str()).collect();
  assert_eq!(two_matches.len(), 1, "two.txt should be visited exactly once: {two_matches:?}");
  assert!(followed.iter().any(|e| e.relative_path == "dangling" && e.entry_type == EntryType::Symlink));
  // root + a + b = 3 directories total
  assert_eq!(lock(&calls).len(), 3, "expected exactly 3 readdir calls: {:?}", lock(&calls));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn early_stream_drop_stops_further_readdir_calls() {
  let tree = BTreeMap::from([
    ("a".into(), MemoryTree::dir([("a1", MemoryTree::dir([("f1.txt", MemoryTree::text("1"))]))])),
    ("b".into(), MemoryTree::dir([("b1", MemoryTree::dir([("f2.txt", MemoryTree::text("2"))]))])),
    ("c".into(), MemoryTree::dir([("c1", MemoryTree::dir([("f3.txt", MemoryTree::text("3"))]))])),
    ("d".into(), MemoryTree::dir([("d1", MemoryTree::dir([("f4.txt", MemoryTree::text("4"))]))])),
  ]);
  let fs = Fs::new();
  let (prov, calls) = CountingProvider::new(mem_from_tree(tree));
  let _guard = fs.mount("mem:", prov).unwrap();

  let mut stream = fs.walk("mem:///", WalkOptions::default());
  let first = stream.next().await.unwrap().unwrap();
  assert_eq!(first.relative_path, "a");
  drop(stream);

  assert_eq!(lock(&calls).as_slice(), &["mem:///"], "dropping stream early must stop further readdir calls");
}

#[cfg(feature = "local")]
#[tokio::test]
async fn local_fs_walk_and_glob_recursive() {
  let dir = crate::common::TempDir::new("walk-glob");
  std::fs::create_dir_all(dir.path().join("src/deep")).unwrap();
  std::fs::create_dir_all(dir.path().join("target/out")).unwrap();
  std::fs::write(dir.path().join("Cargo.toml"), "[package]").unwrap();
  std::fs::write(dir.path().join("src/main.rs"), "fn main() {}").unwrap();
  std::fs::write(dir.path().join("src/deep/helper.rs"), "pub fn h() {}").unwrap();
  std::fs::write(dir.path().join("target/out/gen.rs"), "// gen").unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();

  let root = dir.url("");
  let all = collect_walk(fs.walk(&root, WalkOptions { exclude: vec!["target".into()], include_dirs: false, ..WalkOptions::default() })).await;
  let all_paths: Vec<&str> = all.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(all_paths, vec!["Cargo.toml", "src/main.rs", "src/deep/helper.rs"]);

  let rs = collect_walk(fs.glob(&root, &["**/*.rs".into()], WalkOptions { exclude: vec!["target".into()], ..WalkOptions::default() })).await;
  let rs_paths: Vec<&str> = rs.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(rs_paths, vec!["src/main.rs", "src/deep/helper.rs"]);
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_symlink_cycle_and_policy_pruning() {
  use std::os::unix::fs::symlink;

  let allowed = crate::common::TempDir::new("walk-allowed");
  let outside = crate::common::TempDir::new("walk-outside");
  std::fs::create_dir_all(allowed.path().join("sub")).unwrap();
  std::fs::write(allowed.path().join("sub/ok.txt"), "ok").unwrap();
  std::fs::write(outside.path().join("secret.txt"), "secret").unwrap();
  symlink(allowed.path(), allowed.path().join("sub/loop_root")).unwrap();
  symlink(outside.path(), allowed.path().join("escape")).unwrap();

  let (confined, _guard) = crate::common::make_confined_fs(allowed.path());
  let root = allowed.url("");

  let entries = collect_walk(confined.walk(&root, WalkOptions { follow_symlinks: true, include_dirs: false, ..WalkOptions::default() })).await;
  let paths: Vec<&str> = entries.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(paths, vec!["sub/ok.txt"]);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn glob_static_prefix_rooting_and_missing_or_excluded_prefix() {
  let tree = BTreeMap::from([
    ("README.md".into(), MemoryTree::text("readme")),
    (
      "target_dir".into(),
      MemoryTree::dir([
        (
          "sub_0",
          MemoryTree::dir([
            ("a.rs", MemoryTree::text("fn a() {}")),
            ("b.rs", MemoryTree::text("fn b() {}")),
            ("note.txt", MemoryTree::text("n")),
            ("deep", MemoryTree::dir([("c.rs", MemoryTree::text("fn c() {}"))])),
          ]),
        ),
        ("sub_1", MemoryTree::dir([("other.rs", MemoryTree::text("fn o() {}"))])),
      ]),
    ),
    ("unrelated".into(), MemoryTree::dir([("x", MemoryTree::dir([("y.rs", MemoryTree::text("fn y() {}"))]))])),
  ]);
  let fs = Fs::new();
  let (prov, calls) = CountingProvider::new(mem_from_tree(tree));
  let _guard = fs.mount("mem:", prov).unwrap();

  // Narrow static-prefix glob executes exactly 1 readdir call on target_dir/sub_0/
  let matched = collect_walk(fs.glob("mem:///", &["target_dir/sub_0/*.rs".into()], WalkOptions::default())).await;
  let paths: Vec<(&str, usize)> = matched.iter().map(|e| (e.relative_path.as_str(), e.depth)).collect();
  assert_eq!(paths, vec![("target_dir/sub_0/a.rs", 3), ("target_dir/sub_0/b.rs", 3)]);
  assert_eq!(lock(&calls).as_slice(), &["mem:///target_dir/sub_0/"]);

  // Missing static prefix returns empty stream with no error and 0 readdir calls
  lock(&calls).clear();
  let missing = collect_walk(fs.glob("mem:///", &["missing/sub/*.rs".into()], WalkOptions::default())).await;
  assert!(missing.is_empty());
  assert!(lock(&calls).is_empty());

  // Non-directory static prefix returns empty stream with no error
  lock(&calls).clear();
  let not_dir = collect_walk(fs.glob("mem:///", &["README.md/*.rs".into()], WalkOptions::default())).await;
  assert!(not_dir.is_empty());
  assert!(lock(&calls).is_empty());

  // Excluded static prefix (with and without trailing slash) returns empty stream and 0 readdir calls
  for ex in ["target_dir", "target_dir/", "target_dir/sub_0/"] {
    lock(&calls).clear();
    let excluded = collect_walk(fs.glob("mem:///", &["target_dir/sub_0/*.rs".into()], WalkOptions { exclude: vec![ex.into()], ..WalkOptions::default() })).await;
    assert!(excluded.is_empty(), "expected empty for exclude={ex:?}");
    assert!(lock(&calls).is_empty(), "expected 0 readdir calls for exclude={ex:?}");
  }

  // Matching static prefix directory is emitted when include_dirs is true (and omitted when false)
  lock(&calls).clear();
  let with_dir = collect_walk(fs.glob("mem:///", &["target_dir/sub_0/**".into()], WalkOptions { include_dirs: true, max_depth: Some(2), ..WalkOptions::default() })).await;
  let with_dir_paths: Vec<(&str, EntryType, usize)> = with_dir.iter().map(|e| (e.relative_path.as_str(), e.entry_type, e.depth)).collect();
  assert_eq!(with_dir_paths, vec![("target_dir/sub_0", EntryType::Directory, 2)]);
  assert!(lock(&calls).is_empty(), "max_depth=2 should not descend into depth 3");

  lock(&calls).clear();
  let no_dir = collect_walk(fs.glob("mem:///", &["target_dir/sub_0/**".into()], WalkOptions { include_dirs: false, ..WalkOptions::default() })).await;
  let no_dir_paths: Vec<&str> = no_dir.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(no_dir_paths, vec!["target_dir/sub_0/a.rs", "target_dir/sub_0/b.rs", "target_dir/sub_0/note.txt", "target_dir/sub_0/deep/c.rs"]);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn glob_max_depth_and_can_match_under_prune_subtrees() {
  let tree = BTreeMap::from([
    (
      "crates".into(),
      MemoryTree::dir([
        ("alpha", MemoryTree::dir([("src", MemoryTree::dir([("lib.rs", MemoryTree::text("pub fn a() {}"))]))])),
        ("beta", MemoryTree::dir([("src", MemoryTree::dir([("lib.rs", MemoryTree::text("pub fn b() {}"))]))])),
      ]),
    ),
    ("src".into(), MemoryTree::dir([("main.rs", MemoryTree::text("fn main() {}"))])),
    ("lib".into(), MemoryTree::dir([("mod.rs", MemoryTree::text("pub mod m;"))])),
    ("docs".into(), MemoryTree::dir([("guide.md", MemoryTree::text("# guide"))])),
    ("target".into(), MemoryTree::dir([("debug", MemoryTree::dir([("gen.rs", MemoryTree::text("// gen"))]))])),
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
  let _guard = fs.mount("mem:", prov).unwrap();

  // crates/* roots at crates/ and caps depth at 2 without descending into crates/alpha or crates/beta
  let members = collect_walk(fs.glob("mem:///", &["crates/*".into()], WalkOptions::default())).await;
  let member_paths: Vec<&str> = members.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(member_paths, vec!["crates/alpha", "crates/beta"]);
  assert_eq!(lock(&calls).as_slice(), &["mem:///crates/"]);

  // {src,lib}/**/*.rs prunes docs, target, crates, and a via can_match_under
  lock(&calls).clear();
  let brace = collect_walk(fs.glob("mem:///", &["{src,lib}/**/*.rs".into()], WalkOptions::default())).await;
  let brace_paths: Vec<&str> = brace.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(brace_paths, vec!["lib/mod.rs", "src/main.rs"]);
  let read_dirs = lock(&calls).clone();
  assert_eq!(read_dirs, vec!["mem:///", "mem:///lib/", "mem:///src/"]);

  // a/*/keep/*.rs prunes a/x/skip and a/x/keep/deep
  lock(&calls).clear();
  let nested = collect_walk(fs.glob("mem:///", &["a/*/keep/*.rs".into()], WalkOptions::default())).await;
  let nested_paths: Vec<&str> = nested.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(nested_paths, vec!["a/x/keep/ok.rs"]);
  let read_dirs = lock(&calls).clone();
  assert_eq!(read_dirs, vec!["mem:///a/", "mem:///a/x/", "mem:///a/x/keep/"]);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn follow_symlinks_skips_realpath_on_regular_dirs_and_detects_cycles() {
  let fs = Fs::new();
  let (prov, readdir_calls, realpath_calls) = CountingProvider::with_realpath(Arc::new(MemoryFs::new()));
  let _guard = fs.mount("mem:", prov).unwrap();

  fs.mkdir("mem:///tree/a/b/c", MkdirOptions { recursive: true }).await.unwrap();
  fs.mkdir("mem:///tree/d/e", MkdirOptions { recursive: true }).await.unwrap();
  fs.write_file("mem:///tree/a/b/c/one.rs", "1", WriteOptions::default()).await.unwrap();
  fs.write_file("mem:///tree/d/e/two.rs", "2", WriteOptions::default()).await.unwrap();

  // Symlink-free tree: exactly 1 root realpath call and 0 per-directory realpath calls
  let all = collect_walk(fs.glob("mem:///tree", &["**/*.rs".into()], WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await;
  let paths: Vec<&str> = all.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(paths, vec!["a/b/c/one.rs", "d/e/two.rs"]);
  assert_eq!(lock(&realpath_calls).as_slice(), &["mem:///tree/"]);

  // Static-prefix glob with follow_symlinks: 1 realpath on prefix root, 0 on child dirs
  lock(&readdir_calls).clear();
  lock(&realpath_calls).clear();
  let scoped = collect_walk(fs.glob("mem:///tree", &["a/b/**/*.rs".into()], WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await;
  let scoped_paths: Vec<&str> = scoped.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(scoped_paths, vec!["a/b/c/one.rs"]);
  assert_eq!(lock(&realpath_calls).as_slice(), &["mem:///tree/a/b/"]);
  assert_eq!(lock(&readdir_calls).as_slice(), &["mem:///tree/a/b/", "mem:///tree/a/b/c/"]);

  // Add symlink cycle under static prefix: terminates cleanly and calls realpath only on prefix + symlinks
  fs.symlink("..", "mem:///tree/a/b/back").await.unwrap();
  fs.symlink(".", "mem:///tree/a/b/c/self_loop").await.unwrap();
  lock(&realpath_calls).clear();
  let cyc = collect_walk(fs.glob("mem:///tree", &["a/b/**/*.rs".into()], WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await;
  let cyc_paths: Vec<&str> = cyc.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(cyc_paths, vec!["a/b/c/one.rs"]);
  assert!(!lock(&realpath_calls).iter().any(|u| u == "mem:///tree/a/b/c"), "regular subdir must not call realpath: {:?}", lock(&realpath_calls));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn static_prefix_respects_policy_confinement_and_nofollow_symlinks() {
  let base = Fs::new();
  let (prov, calls) = CountingProvider::new(Arc::new(MemoryFs::new()));
  let _guard = base.mount("mem:", prov).unwrap();

  base.mkdir("mem:///public/ok", MkdirOptions { recursive: true }).await.unwrap();
  base.mkdir("mem:///public/denied", MkdirOptions { recursive: true }).await.unwrap();
  base.mkdir("mem:///real_target", MkdirOptions { recursive: true }).await.unwrap();
  base.write_file("mem:///public/ok/a.rs", "a", WriteOptions::default()).await.unwrap();
  base.write_file("mem:///public/denied/secret.rs", "s", WriteOptions::default()).await.unwrap();
  base.write_file("mem:///real_target/link.rs", "l", WriteOptions::default()).await.unwrap();
  base.symlink("../real_target", "mem:///public/sym_dir").await.unwrap();

  let restricted = base.with_intercept(FsIntercept::allow("mem:///public/", FsPermissionSet::READ)).unwrap();

  // Denied root with static prefix fails with InterceptDenied and 0 readdir calls
  let mut denied_root = restricted.glob("mem:///real_target/", &["sub/*.rs".into()], WalkOptions::default());
  let err = denied_root.next().await.unwrap().unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert!(lock(&calls).is_empty());

  // Allowed static prefix reads only the prefix directory
  let ok_sub = collect_walk(restricted.glob("mem:///public/", &["ok/*.rs".into()], WalkOptions::default())).await;
  let ok_paths: Vec<&str> = ok_sub.iter().map(|e| e.relative_path.as_str()).collect();
  assert_eq!(ok_paths, vec!["ok/a.rs"]);
  assert_eq!(lock(&calls).as_slice(), &["mem:///public/ok/"]);

  // Symlink prefix is NOT traversed when follow_symlinks is false
  lock(&calls).clear();
  let nofollow = collect_walk(base.glob("mem:///public/", &["sym_dir/*.rs".into()], WalkOptions { follow_symlinks: false, ..WalkOptions::default() })).await;
  assert!(nofollow.is_empty());
  assert!(lock(&calls).is_empty());

  // Symlink escaping policy via static prefix is blocked when follow_symlinks is true
  lock(&calls).clear();
  let escaped = collect_walk(restricted.glob("mem:///public/", &["sym_dir/*.rs".into()], WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await;
  assert!(escaped.is_empty());
  assert!(lock(&calls).is_empty());
}

#[cfg(feature = "local")]
#[tokio::test]
async fn local_fs_batched_readdir_and_static_prefix_glob() {
  let dir = crate::common::TempDir::new("walk-batched");
  let sub = dir.path().join("pkg/sub");
  std::fs::create_dir_all(&sub).unwrap();
  // Create > 256 files to exercise multi-batch streaming in LocalFs::readdir
  for i in 0..300 {
    std::fs::write(sub.join(format!("f_{i:03}.rs")), format!("// {i}")).unwrap();
  }
  std::fs::create_dir_all(dir.path().join("other/deep")).unwrap();
  std::fs::write(dir.path().join("other/deep/skip.rs"), "// skip").unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();

  let matched = collect_walk(fs.glob(dir.url(""), &["pkg/sub/*.rs".into()], WalkOptions::default())).await;
  assert_eq!(matched.len(), 300);
  assert_eq!(matched.first().unwrap().relative_path, "pkg/sub/f_000.rs");
  assert_eq!(matched.last().unwrap().relative_path, "pkg/sub/f_299.rs");
  assert!(matched.windows(2).all(|w| w[0].relative_path < w[1].relative_path));
}
