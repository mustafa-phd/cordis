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
struct CountingProvider {
  inner: Arc<dyn FsProvider>,
  readdir_urls: Arc<Mutex<Vec<String>>>,
}

#[cfg(feature = "memory")]
impl CountingProvider {
  fn new(inner: Arc<dyn FsProvider>) -> (Arc<Self>, Arc<Mutex<Vec<String>>>) {
    let readdir_urls = Arc::new(Mutex::new(Vec::new()));
    (Arc::new(Self { inner, readdir_urls: Arc::clone(&readdir_urls) }), readdir_urls)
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
