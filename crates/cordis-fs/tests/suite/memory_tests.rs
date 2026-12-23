use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{
  BoxFuture, EntryType, Fs, FsErrorCode, FsProvider, ReadOptions, RemoveOptions, StatOptions, TransferOptions, WatchEvent, WatchEventKind, WatchFilter, WatchOptions, WriteOptions, bytes_stream,
  collect_stream,
};
use futures_util::TryStreamExt;
use url::Url;

use crate::conformance::{ConformanceCapabilities, ConformanceConditional, ConformanceFixture, ConformanceHarness};

struct MemoryFullHarness;

impl ConformanceHarness for MemoryFullHarness {
  fn setup(&self) -> BoxFuture<'_, ConformanceFixture> {
    Box::pin(async {
      let fs = Fs::new();
      let provider = Arc::new(MemoryFs::new());
      fs.mount("memory:", provider).unwrap().detach();
      ConformanceFixture::new(
        fs,
        Url::parse("memory://conformance/").unwrap(),
        ConformanceCapabilities { symlink: false, exclusive: true, atomic: true, conditional: ConformanceConditional { stat: true, read: true, write: true, atomic_write: true }, windows: false },
      )
    })
  }
}

define_conformance_tests!(memory_fs_full, MemoryFullHarness);

#[tokio::test]
async fn memory_watch_synchronous_notifications_and_glob_filter() {
  let mem = Arc::new(MemoryFs::new());
  let tree = BTreeMap::from([("dir/src/".to_owned(), MemoryTree::Dir(BTreeMap::new())), ("dir/lib/".to_owned(), MemoryTree::Dir(BTreeMap::new()))]);
  mem.populate("memory:", &tree).unwrap();

  let fs = Fs::with_base_url("memory:///").unwrap();
  fs.mount("memory:", mem).unwrap().detach();

  let seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_cb = Arc::clone(&seen);
  let watcher = fs.watch("dir", WatchOptions { filter: Some(WatchFilter::Patterns(vec!["src/**/*.ts".to_owned(), "!src/**/*.spec.ts".to_owned()])), ..Default::default() }).unwrap();
  assert!(watcher.is_ready());
  let _unsub = watcher.on_change(move |url| {
    seen_cb.lock().unwrap().push(url.to_string());
  });

  for name in ["src/a.ts", "src/a.spec.ts", "lib/b.ts"] {
    fs.file(format!("dir/{name}")).unwrap().write("", WriteOptions::default()).await.unwrap();
  }
  assert_eq!(*seen.lock().unwrap(), vec!["memory:///dir/src/a.ts"]);

  watcher.dispose();
  fs.file("dir/src/c.ts").unwrap().write("", WriteOptions::default()).await.unwrap();
  assert_eq!(*seen.lock().unwrap(), vec!["memory:///dir/src/a.ts"]);
}

#[tokio::test]
async fn memory_opaque_url_rejection() {
  let fs = Fs::with_base_url("memory:///").unwrap();
  let one = Arc::new(MemoryFs::new());
  fs.mount("memory://one/", one).unwrap().detach();

  let err = fs.file("memory:opaque").unwrap().text(None).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NoProvider);
}

#[tokio::test]
async fn memory_root_directory_operations_and_if_match() {
  let mem = Arc::new(MemoryFs::new());
  let tree = BTreeMap::from([("dir/a.txt".to_owned(), MemoryTree::text("hello")), ("top.txt".to_owned(), MemoryTree::text("world"))]);
  mem.populate("memory:", &tree).unwrap();

  let root_url = Url::parse("memory:///").unwrap();
  let stats = mem.stat(root_url.clone(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(stats.entry_type, EntryType::Directory);
  assert_eq!(stats.size, 0);
  assert_eq!(stats.version, None);

  let entries: Vec<_> = mem.readdir(root_url.clone(), &cordis_fs::OpContext::unconfined()).await.unwrap().try_collect().await.unwrap();
  let names: Vec<_> = entries.iter().map(|e| (e.name.as_str(), e.entry_type)).collect();
  assert_eq!(names, vec![("dir", EntryType::Directory), ("top.txt", EntryType::File)]);

  assert_eq!(mem.remove(root_url.clone(), true, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(mem.rename(root_url.clone(), Url::parse("memory:///moved").unwrap(), &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(mem.rename(Url::parse("memory:///dir").unwrap(), root_url.clone(), &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::PermissionDenied);

  // Non-trailing-slash root URL exercises check_write_target with names.is_empty().
  let host_root = Url::parse("memory://host").unwrap();
  let write_if_match_err =
    mem.write(host_root.clone(), bytes_stream(b"x".to_vec()), TransferOptions { if_match: Some("1".to_owned()), ..Default::default() }, &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(write_if_match_err.code, FsErrorCode::VersionMismatch);

  let write_root_err = mem.write(host_root, bytes_stream(b"x".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(write_root_err.code, FsErrorCode::IsADirectory);

  let dir_url = Url::parse("memory:///dir").unwrap();
  let read_if_match_err = mem
    .read(dir_url.clone(), ReadOptions { if_match: Some("1".to_owned()), ..Default::default() }, &cordis_fs::OpContext::unconfined())
    .await
    .err()
    .expect("reading directory with if_match should fail");
  assert_eq!(read_if_match_err.code, FsErrorCode::VersionMismatch);

  let read_dir_err = mem.read(dir_url, ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.err().expect("reading directory should fail");
  assert_eq!(read_dir_err.code, FsErrorCode::IsADirectory);
}

#[tokio::test]
async fn memory_rename_subtree_preserves_contents_mtime_and_watcher_order() {
  let mem = Arc::new(MemoryFs::new());
  let tree = BTreeMap::from([
    ("src/a/1.txt".to_owned(), MemoryTree::text("one")),
    ("src/a/2.txt".to_owned(), MemoryTree::text("two")),
    ("src/b/3.txt".to_owned(), MemoryTree::text("three")),
    ("dst/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
    ("occupied/keep.txt".to_owned(), MemoryTree::text("keep")),
  ]);
  mem.populate("memory:", &tree).unwrap();

  let fs = Fs::with_base_url("memory:///").unwrap();
  fs.mount("memory:", mem).unwrap().detach();

  let orig_stat = fs.stat("src/a/1.txt", StatOptions::default()).await.unwrap();

  let seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_cb = Arc::clone(&seen);
  let watcher = fs.watch("memory:///", WatchOptions::default()).unwrap();
  let _unsub = watcher.on_change(move |url| {
    seen_cb.lock().unwrap().push(url.to_string());
  });

  fs.rename("src", "dst").await.unwrap();

  assert_eq!(fs.stat("src", StatOptions::default()).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(fs.file("dst/a/1.txt").unwrap().text(None).await.unwrap(), "one");
  assert_eq!(fs.file("dst/a/2.txt").unwrap().text(None).await.unwrap(), "two");
  assert_eq!(fs.file("dst/b/3.txt").unwrap().text(None).await.unwrap(), "three");

  let moved_stat = fs.stat("dst/a/1.txt", StatOptions::default()).await.unwrap();
  assert_eq!(moved_stat.version, orig_stat.version);
  assert_eq!(moved_stat.mtime_ms, orig_stat.mtime_ms);

  assert_eq!(*seen.lock().unwrap(), vec!["memory:///src/a/1.txt", "memory:///src/a/2.txt", "memory:///src/b/3.txt", "memory:///dst/a/1.txt", "memory:///dst/a/2.txt", "memory:///dst/b/3.txt",]);

  // Renaming onto a non-empty directory fails without mutating either side.
  assert_eq!(fs.rename("dst", "occupied").await.unwrap_err().code, FsErrorCode::DirectoryNotEmpty);
  assert_eq!(fs.file("dst/a/1.txt").unwrap().text(None).await.unwrap(), "one");
  assert_eq!(fs.file("occupied/keep.txt").unwrap().text(None).await.unwrap(), "keep");

  // Non-recursive remove rejects non-empty directory; recursive succeeds.
  assert_eq!(fs.remove("dst", RemoveOptions::default()).await.unwrap_err().code, FsErrorCode::DirectoryNotEmpty);
  fs.remove("dst", RemoveOptions { recursive: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.stat("dst", StatOptions::default()).await.unwrap_err().code, FsErrorCode::NotFound);
}

#[tokio::test]
async fn memory_directory_ops_on_large_subtree() {
  let mem = Arc::new(MemoryFs::new());
  let mut subdirs = BTreeMap::new();
  for d in 0..10 {
    let mut files = BTreeMap::new();
    for f in 0..200 {
      files.insert(format!("file_{f:04}.txt"), MemoryTree::text("payload"));
    }
    subdirs.insert(format!("sub_{d:02}"), MemoryTree::Dir(files));
  }
  let tree = BTreeMap::from([("tree_a".to_owned(), MemoryTree::Dir(subdirs))]);
  mem.populate("memory:", &tree).unwrap();

  let tree_a = Url::parse("memory:///tree_a").unwrap();
  let tree_b = Url::parse("memory:///tree_b").unwrap();

  assert_eq!(mem.stat(tree_a.clone(), false, &cordis_fs::OpContext::unconfined()).await.unwrap().entry_type, EntryType::Directory);

  let direct: Vec<_> = mem.readdir(tree_a.clone(), &cordis_fs::OpContext::unconfined()).await.unwrap().try_collect().await.unwrap();
  assert_eq!(direct.len(), 10);

  assert_eq!(mem.remove(tree_a.clone(), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::DirectoryNotEmpty);

  mem.rename(tree_a.clone(), tree_b.clone(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.stat(tree_a, false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(Url::parse("memory:///tree_b/sub_09/file_0199.txt").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap().size, 7);
}

#[tokio::test]
async fn memory_watch_trailing_negated_rule_and_custom_predicate_exclusions() {
  let mem = Arc::new(MemoryFs::new());
  let tree = BTreeMap::from([
    ("dir/node_modules/pkg/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
    ("dir/src/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
    ("dir/ignored/sub/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
    ("dir/kept/sub/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
  ]);
  mem.populate("memory:", &tree).unwrap();

  let fs = Fs::with_base_url("memory:///").unwrap();
  fs.mount("memory:", mem).unwrap().detach();

  // 1. Trailing negated pattern: ["**", "!node_modules"]
  let seen_pat = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_pat_cb = Arc::clone(&seen_pat);
  let watcher_pat = fs.watch("dir", WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".to_owned(), "!node_modules".to_owned()])), ..Default::default() }).unwrap();
  let _unsub_pat = watcher_pat.on_change(move |url| {
    seen_pat_cb.lock().unwrap().push(url.to_string());
  });

  // 2. Custom WatchFilter::Predicate excluding an ancestor directory
  let seen_pred = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_pred_cb = Arc::clone(&seen_pred);
  let watcher_pred = fs.watch("dir", WatchOptions { filter: Some(WatchFilter::Predicate(Arc::new(|rel, is_dir| !(is_dir && rel == "ignored")))), ..Default::default() }).unwrap();
  let _unsub_pred = watcher_pred.on_change(move |url| {
    seen_pred_cb.lock().unwrap().push(url.to_string());
  });

  for name in ["node_modules/pkg/index.js", "src/index.ts", "ignored/sub/skip.txt", "kept/sub/ok.txt"] {
    fs.file(format!("dir/{name}")).unwrap().write("payload", WriteOptions::default()).await.unwrap();
  }

  assert_eq!(*seen_pat.lock().unwrap(), vec!["memory:///dir/src/index.ts", "memory:///dir/ignored/sub/skip.txt", "memory:///dir/kept/sub/ok.txt",]);
  assert_eq!(*seen_pred.lock().unwrap(), vec!["memory:///dir/node_modules/pkg/index.js", "memory:///dir/src/index.ts", "memory:///dir/kept/sub/ok.txt",]);

  watcher_pat.dispose();
  watcher_pred.dispose();
}

fn mem_url(path: &str) -> Url {
  Url::parse(&format!("memory://test{path}")).expect("valid memory url")
}

#[tokio::test]
async fn memory_quota_max_entries_enforced_across_mkdir_write_populate() {
  let mem = MemoryFs::new().with_max_entries(4);

  // 1. mkdir creates 1 entry (total = 1)
  mem.mkdir(mem_url("/d1"), false, &cordis_fs::OpContext::unconfined()).await.unwrap();

  // 2. write creates 1 entry (total = 2)
  mem.write(mem_url("/d1/a.txt"), bytes_stream(b"alpha".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();

  // 3. write creates 1 entry (total = 3)
  mem.write(mem_url("/d1/b.txt"), bytes_stream(b"beta".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();

  // 4. recursive mkdir needing 2 new entries exceeds limit of 4 -> atomic rejection.
  let err = mem.mkdir(mem_url("/p1/p2"), true, &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  assert_eq!(mem.stat(mem_url("/p1"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);

  // 5. write creating 1 final entry succeeds (total = 4).
  mem.write(mem_url("/d1/c.txt"), bytes_stream(b"gamma".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();

  // 6. At full entry quota: mkdir and write (new) fail with Unknown.
  assert_eq!(mem.mkdir(mem_url("/d2"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::Unknown);
  assert_eq!(mem.write(mem_url("/d1/d.txt"), bytes_stream(b"delta".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::Unknown);

  // 7. Overwriting an existing file at full entry quota still succeeds.
  mem.write(mem_url("/d1/a.txt"), bytes_stream(b"updated".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();

  // 8. populate that would exceed max_entries is rejected atomically.
  let mut tree = BTreeMap::new();
  tree.insert("f1.txt".to_string(), MemoryTree::bytes(b"1".to_vec()));
  tree.insert("f2.txt".to_string(), MemoryTree::bytes(b"2".to_vec()));
  let err = mem.populate("memory://test/pop", &tree).unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);

  // 9. Removing an entry reclaims quota so a subsequent populate/write succeeds.
  mem.remove(mem_url("/d1/c.txt"), false, &cordis_fs::OpContext::unconfined()).await.unwrap();

  let mut single = BTreeMap::new();
  single.insert("ok.txt".to_string(), MemoryTree::bytes(b"ok".to_vec()));
  mem.populate("memory://test/", &single).unwrap();
}

#[tokio::test]
async fn memory_remove_and_rename_large_nested_subtree_o1_accounting() {
  let mem = MemoryFs::new().with_max_entries(2_111);

  // Populate a large nested tree:
  // 1 top dir ("tree") + 10 branch dirs + 100 leaf dirs + 2000 files = 2111 entries.
  // Each file is 128 bytes => 256,000 total bytes.
  let mut branches = BTreeMap::new();
  for b in 0..10usize {
    let mut subdirs = BTreeMap::new();
    for s in 0..10usize {
      let mut files = BTreeMap::new();
      for f in 0..20usize {
        files.insert(format!("f-{f:02}.bin"), MemoryTree::bytes(vec![0x5a; 128]));
      }
      subdirs.insert(format!("s-{s:02}"), MemoryTree::dir(files));
    }
    branches.insert(format!("b-{b:02}"), MemoryTree::dir(subdirs));
  }
  let mut root_map = BTreeMap::new();
  root_map.insert("tree".to_string(), MemoryTree::dir(branches));

  mem.populate("memory://test/", &root_map).unwrap();

  // At exact 2,111 entry limit, writing 1 more file or creating 1 more dir must be rejected.
  assert_eq!(mem.write(mem_url("/overflow.bin"), bytes_stream(b"x".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::Unknown);
  assert_eq!(mem.mkdir(mem_url("/overflow"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::Unknown);

  // Rename entire large subtree -> totals must remain exact (still at 2,111 limit).
  mem.rename(mem_url("/tree"), mem_url("/moved"), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.stat(mem_url("/tree"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(mem_url("/moved/b-00/s-00/f-00.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap().size, 128);
  assert_eq!(mem.write(mem_url("/overflow.bin"), bytes_stream(b"x".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::Unknown);
  assert_eq!(mem.mkdir(mem_url("/overflow"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::Unknown);

  // Move one branch out to top-level -> totals still exact (2,111).
  mem.rename(mem_url("/moved/b-00"), mem_url("/detached_b00"), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.stat(mem_url("/moved/b-00"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(mem_url("/detached_b00/s-00/f-00.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap().size, 128);
  assert_eq!(mem.mkdir(mem_url("/overflow"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::Unknown);

  // Remove the detached branch (1 branch dir + 10 leaf dirs + 200 files = 211 entries reclaimed).
  mem.remove(mem_url("/detached_b00"), true, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.stat(mem_url("/detached_b00"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(mem_url("/detached_b00/s-00/f-00.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);

  // Verify exact 211 entries reclaimed: 212 new entries fail atomically, 211 succeed to exact limit.
  let probe_tree = |count: usize| -> BTreeMap<String, MemoryTree> {
    let mut files = BTreeMap::new();
    for i in 0..count - 1 {
      files.insert(format!("p-{i:03}.bin"), MemoryTree::bytes(b"p".to_vec()));
    }
    BTreeMap::from([("probe".to_string(), MemoryTree::dir(files))])
  };
  assert_eq!(mem.populate("memory://test/", &probe_tree(212)).unwrap_err().code, FsErrorCode::Unknown);
  mem.populate("memory://test/", &probe_tree(211)).unwrap();
  assert_eq!(mem.mkdir(mem_url("/overflow"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::Unknown);
  mem.remove(mem_url("/probe"), true, &cordis_fs::OpContext::unconfined()).await.unwrap();

  // Rename a file over another existing file -> reclaims 1 additional entry (212 free total).
  mem.rename(mem_url("/moved/b-01/s-00/f-00.bin"), mem_url("/moved/b-01/s-00/f-01.bin"), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.stat(mem_url("/moved/b-01/s-00/f-00.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(mem_url("/moved/b-01/s-00/f-01.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap().size, 128);
  assert_eq!(mem.populate("memory://test/", &probe_tree(213)).unwrap_err().code, FsErrorCode::Unknown);
  mem.populate("memory://test/", &probe_tree(212)).unwrap();
  assert_eq!(mem.mkdir(mem_url("/overflow"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::Unknown);
  mem.remove(mem_url("/probe"), true, &cordis_fs::OpContext::unconfined()).await.unwrap();

  // Remove the remaining large subtree recursively -> reclaims all 2,111 entries.
  mem.remove(mem_url("/moved"), true, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.stat(mem_url("/moved"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(mem_url("/moved/b-01/s-00/f-01.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);

  // Full 2,111-entry tree can be populated again, and 1 more entry still hits the exact limit.
  mem.populate("memory://test/", &root_map).unwrap();
  assert_eq!(mem.mkdir(mem_url("/overflow"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::Unknown);
}

#[tokio::test]
async fn memory_populate_rejects_existing_file_ancestor_conflicts_atomically() {
  let mem = MemoryFs::new();

  mem.write(mem_url("/existing_file"), bytes_stream(b"original".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();

  // File descendant under an existing file ancestor, preceded by a valid sibling key.
  let mut file_conflict_tree = BTreeMap::new();
  file_conflict_tree.insert("00_sibling.txt".to_string(), MemoryTree::bytes(b"should-not-be-written".to_vec()));
  file_conflict_tree.insert("existing_file/child.txt".to_string(), MemoryTree::bytes(b"conflict".to_vec()));
  let err = mem.populate("memory://test/", &file_conflict_tree).unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
  assert_eq!(mem.stat(mem_url("/00_sibling.txt"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);

  // Directory entry colliding with an existing file, preceded by a valid sibling key.
  let mut dir_conflict_tree = BTreeMap::new();
  dir_conflict_tree.insert("00_sibling.txt".to_string(), MemoryTree::bytes(b"should-not-be-written".to_vec()));
  dir_conflict_tree.insert("existing_file".to_string(), MemoryTree::Dir(BTreeMap::new()));
  let err = mem.populate("memory://test/", &dir_conflict_tree).unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
  assert_eq!(mem.stat(mem_url("/00_sibling.txt"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
}

#[tokio::test]
async fn memory_populate_rejects_same_tree_file_and_dir_conflicts_atomically() {
  let mem = MemoryFs::new();

  // Case 1: File followed by a descendant file under the same path -> NotADirectory.
  let mut file_then_child = BTreeMap::new();
  file_then_child.insert("00_before.txt".to_string(), MemoryTree::bytes(b"before".to_vec()));
  file_then_child.insert("node".to_string(), MemoryTree::bytes(b"file".to_vec()));
  file_then_child.insert("node/child.txt".to_string(), MemoryTree::bytes(b"child".to_vec()));
  let err = mem.populate("memory://test/", &file_then_child).unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
  assert_eq!(mem.stat(mem_url("/00_before.txt"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);

  // Case 2: File followed by a directory at the same path -> NotADirectory.
  let mut file_then_dir = BTreeMap::new();
  file_then_dir.insert("00_before.txt".to_string(), MemoryTree::bytes(b"before".to_vec()));
  file_then_dir.insert("node".to_string(), MemoryTree::bytes(b"file".to_vec()));
  file_then_dir.insert("node/".to_string(), MemoryTree::Dir(BTreeMap::new()));
  let err = mem.populate("memory://test/", &file_then_dir).unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);

  // Case 3: Planned directory followed by a file at the same path -> IsADirectory.
  let mut nested = BTreeMap::new();
  nested.insert("sub".to_string(), MemoryTree::Dir(BTreeMap::new()));
  let mut dir_then_file = BTreeMap::new();
  dir_then_file.insert("00_before.txt".to_string(), MemoryTree::bytes(b"before".to_vec()));
  dir_then_file.insert("dir".to_string(), MemoryTree::dir(nested));
  dir_then_file.insert("dir/sub".to_string(), MemoryTree::bytes(b"collides-with-dir".to_vec()));
  let err = mem.populate("memory://test/", &dir_then_file).unwrap_err();
  assert_eq!(err.code, FsErrorCode::IsADirectory);
  assert_eq!(mem.stat(mem_url("/00_before.txt"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(mem_url("/dir"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
}

#[tokio::test]
async fn memory_populate_rollback_preserves_untouched_files_and_versions() {
  use cordis_fs::{ReadOptions, collect_stream};

  let mem = MemoryFs::new().with_max_entries(5).with_max_file_bytes(1024);

  // Seed an untouched file and capture its version.
  let seeded = mem.write(mem_url("/untouched.bin"), bytes_stream(vec![0xAB; 512]), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  let orig_ver = seeded.version.unwrap();

  // 1. Rollback on max_entries quota exceeded leaves untouched file and version intact.
  let mut too_many = BTreeMap::new();
  for i in 0..6 {
    too_many.insert(format!("f{i}.txt"), MemoryTree::bytes(b"data".to_vec()));
  }
  let err = mem.populate("memory://test/", &too_many).unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);

  let st = mem.stat(mem_url("/untouched.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(st.version.as_deref(), Some(orig_ver.as_str()));
  assert_eq!(st.size, 512);
  assert_eq!(mem.stat(mem_url("/f0.txt"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);

  // 2. Rollback on type error leaves untouched file and earlier sibling untouched.
  let mut conflict = BTreeMap::new();
  conflict.insert("00_ok.txt".to_string(), MemoryTree::bytes(b"ok".to_vec()));
  conflict.insert("untouched.bin/sub.txt".to_string(), MemoryTree::bytes(b"bad".to_vec()));
  let err = mem.populate("memory://test/", &conflict).unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
  assert_eq!(mem.stat(mem_url("/00_ok.txt"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);

  // 3. Valid overwrite via populate updates byte accounting and preserves untouched file.
  let mut valid = BTreeMap::new();
  valid.insert("a.txt".to_string(), MemoryTree::bytes(b"first-version".to_vec()));
  mem.populate("memory://test/", &valid).unwrap();

  let mut overwrite = BTreeMap::new();
  overwrite.insert("a.txt".to_string(), MemoryTree::bytes(b"v2".to_vec()));
  mem.populate("memory://test/", &overwrite).unwrap();

  let rd = mem.read(mem_url("/a.txt"), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(collect_stream(rd.stream).await.unwrap(), b"v2");
  let rd_u = mem.read(mem_url("/untouched.bin"), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(collect_stream(rd_u.stream).await.unwrap(), vec![0xAB; 512]);
}

#[tokio::test]
async fn memory_write_overwrite_and_append_in_place_semantics() {
  use cordis_fs::{ReadOptions, collect_stream};

  let mem = MemoryFs::new().with_max_file_bytes(16);

  // Initial write with custom mode.
  let w1 = mem.write(mem_url("/doc.txt"), bytes_stream(b"hello".to_vec()), TransferOptions { mode: Some(0o600), ..Default::default() }, &cordis_fs::OpContext::unconfined()).await.unwrap();
  let v1 = w1.version.unwrap();

  // Overwrite preserves previous mode when opts.mode is None and checks if_match.
  let w2 = mem.write(mem_url("/doc.txt"), bytes_stream(b"world!".to_vec()), TransferOptions { if_match: Some(v1), ..Default::default() }, &cordis_fs::OpContext::unconfined()).await.unwrap();
  let v2 = w2.version.unwrap();
  let st2 = mem.stat(mem_url("/doc.txt"), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(st2.mode, Some(0o600));
  assert_eq!(st2.size, 6);

  // Append extends existing bytes in place and updates version.
  let w3 = mem
    .write(mem_url("/doc.txt"), bytes_stream(b"_appended".to_vec()), TransferOptions { append: true, if_match: Some(v2.clone()), ..Default::default() }, &cordis_fs::OpContext::unconfined())
    .await
    .unwrap();
  let v3 = w3.version.unwrap();
  assert_ne!(v3, v2);
  let rd = mem.read(mem_url("/doc.txt"), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(collect_stream(rd.stream).await.unwrap(), b"world!_appended");

  // Append exceeding max_file_bytes (15 + 4 > 16) fails atomically without mutating file.
  let err = mem.write(mem_url("/doc.txt"), bytes_stream(b"1234".to_vec()), TransferOptions { append: true, ..Default::default() }, &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  let rd_after = mem.read(mem_url("/doc.txt"), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(collect_stream(rd_after.stream).await.unwrap(), b"world!_appended");
}

#[tokio::test]
async fn missing_root_read_stat_readdir_and_nested_not_found() {
  let mem = Arc::new(MemoryFs::new());

  let root_url = Url::parse("memory://fresh/").unwrap();
  let root_no_slash = Url::parse("memory://fresh").unwrap();

  let s1 = mem.stat(root_url.clone(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(s1.entry_type, EntryType::Directory);
  assert_eq!(s1.size, 0);

  let s2 = mem.stat(root_no_slash.clone(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(s2.entry_type, EntryType::Directory);

  let entries: Vec<_> = mem.readdir(root_url.clone(), &cordis_fs::OpContext::unconfined()).await.unwrap().try_collect().await.unwrap();
  assert!(entries.is_empty());

  let read_root_err = mem.read(root_no_slash, ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.err().unwrap();
  assert_eq!(read_root_err.code, FsErrorCode::IsADirectory);

  // Nested and top-level missing paths under missing root return NotFound.
  for missing in ["memory://fresh/file.txt", "memory://fresh/sub/deep.txt"] {
    let url = Url::parse(missing).unwrap();
    assert_eq!(mem.stat(url.clone(), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
    assert_eq!(mem.readdir(url.clone(), &cordis_fs::OpContext::unconfined()).await.err().unwrap().code, FsErrorCode::NotFound);
    assert_eq!(mem.read(url, ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.err().unwrap().code, FsErrorCode::NotFound);
  }

  // Writing a top-level file on a fresh root succeeds and materializes the root.
  mem.write(Url::parse("memory://fresh/hello.txt").unwrap(), bytes_stream(b"hi".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.stat(Url::parse("memory://fresh/hello.txt").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap().size, 2);
}

#[test]
fn concurrent_memory_fs_reads() {
  let mem = Arc::new(MemoryFs::new());
  let mut tree = BTreeMap::new();
  for i in 0..16 {
    tree.insert(format!("dir/file_{i}.txt"), MemoryTree::text(format!("payload-{i}")));
  }
  mem.populate("memory:", &tree).unwrap();

  std::thread::scope(|scope| {
    for t in 0..4 {
      let mem = Arc::clone(&mem);
      scope.spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async move {
          for iter in 0..32 {
            let idx = (t + iter) % 16;
            let url = Url::parse(&format!("memory:///dir/file_{idx}.txt")).unwrap();
            let stats = mem.stat(url.clone(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
            assert_eq!(stats.entry_type, EntryType::File);
            let read = mem.read(url, ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
            let bytes = collect_stream(read.stream).await.unwrap();
            assert_eq!(bytes, format!("payload-{idx}").into_bytes());
          }
          let dir_entries: Vec<_> = mem.readdir(Url::parse("memory:///dir").unwrap(), &cordis_fs::OpContext::unconfined()).await.unwrap().try_collect().await.unwrap();
          assert_eq!(dir_entries.len(), 16);
        });
      });
    }
  });
}

#[tokio::test]
async fn prefix_trie_watchers_delivery_disposal_and_rename() {
  let mem = Arc::new(MemoryFs::new());
  let tree = BTreeMap::from([
    ("src/sub/a.txt".to_owned(), MemoryTree::text("a")),
    ("src/sub/b.log".to_owned(), MemoryTree::text("b")),
    ("src/other/c.txt".to_owned(), MemoryTree::text("c")),
    ("dst/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
    ("unrelated/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
  ]);
  mem.populate("memory:", &tree).unwrap();

  let fs = Fs::with_base_url("memory:///").unwrap();
  fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap().detach();

  let attach = |path: &str, opts: WatchOptions| {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_cb = Arc::clone(&seen);
    let watcher = fs.watch(path, opts).unwrap();
    let unsub = watcher.on_change(move |url| {
      lock(&seen_cb).push(url.to_string());
    });
    (watcher, unsub, seen)
  };

  let (w_root, _u1, seen_root) = attach("memory:///", WatchOptions::default());
  let (w_dst, _u2, seen_dst) = attach("memory:///dst", WatchOptions::default());
  let (w_dst_sub_txt, _u3, seen_dst_sub_txt) = attach("memory:///dst/sub", WatchOptions { filter: Some(WatchFilter::Patterns(vec!["*.txt".to_owned()])), ..Default::default() });
  let (w_exact, _u4, seen_exact) = attach("memory:///dst/sub/a.txt", WatchOptions::default());
  let (w_unrelated, _u5, seen_unrelated) = attach("memory:///unrelated", WatchOptions::default());
  let (w_other_root, _u6, seen_other_root) = attach("memory://other-root/", WatchOptions::default());

  // Rename src -> dst exercises ancestor, destination-root, descendant, exact, and skipped subtrees.
  fs.rename("src", "dst").await.unwrap();

  assert_eq!(
    *lock(&seen_root),
    vec!["memory:///src/other/c.txt", "memory:///src/sub/a.txt", "memory:///src/sub/b.log", "memory:///dst/other/c.txt", "memory:///dst/sub/a.txt", "memory:///dst/sub/b.log",]
  );
  assert_eq!(*lock(&seen_dst), vec!["memory:///dst/other/c.txt", "memory:///dst/sub/a.txt", "memory:///dst/sub/b.log",]);
  assert_eq!(*lock(&seen_dst_sub_txt), vec!["memory:///dst/sub/a.txt"]);
  assert_eq!(*lock(&seen_exact), vec!["memory:///dst/sub/a.txt"]);
  assert!(lock(&seen_unrelated).is_empty());
  assert!(lock(&seen_other_root).is_empty());

  // Dispose w_dst and w_exact; remaining watchers still receive notifications.
  w_dst.dispose();
  w_exact.dispose();

  fs.file("dst/sub/a.txt").unwrap().write("updated", WriteOptions::default()).await.unwrap();

  assert_eq!(lock(&seen_root).len(), 7);
  assert_eq!(lock(&seen_dst).len(), 3);
  assert_eq!(lock(&seen_dst_sub_txt).len(), 2);
  assert_eq!(lock(&seen_exact).len(), 1);

  // Dispose remaining watchers.
  w_root.dispose();
  w_dst_sub_txt.dispose();
  w_unrelated.dispose();
  w_other_root.dispose();
}

#[tokio::test]
async fn dropping_memory_watcher_without_dispose_frees_state_and_prunes_trie() {
  let mem = Arc::new(MemoryFs::new());
  let tree = BTreeMap::from([("dir/a.txt".to_owned(), MemoryTree::text("a")), ("src/b.txt".to_owned(), MemoryTree::text("b")), ("dst/".to_owned(), MemoryTree::Dir(BTreeMap::new()))]);
  mem.populate("memory:", &tree).unwrap();

  let fs = Fs::with_base_url("memory:///").unwrap();
  fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap().detach();

  // 1. Dropping Arc<Watcher> without calling dispose() breaks any reference cycle.
  let watcher = fs.watch("memory:///dir/", WatchOptions::default()).unwrap();
  let weak_watcher = Arc::downgrade(&watcher);
  drop(watcher);
  assert!(weak_watcher.upgrade().is_none(), "Watcher must not be kept alive by MemoryState");

  // 2. Dead weak subscriptions whose disposer never ran are pruned on write/rename.
  let raw_watcher = Arc::new(cordis_fs::Watcher::new(Url::parse("memory:///dir/").unwrap(), WatchOptions::default()));
  let _orphan_disposer = mem.watch(Arc::clone(&raw_watcher)).unwrap();
  let weak_raw = Arc::downgrade(&raw_watcher);
  drop(raw_watcher);
  assert!(weak_raw.upgrade().is_none());

  fs.file("dir/a.txt").unwrap().write("updated", WriteOptions::default()).await.unwrap();

  // 3. Dead weak subscriptions are also pruned on rename.
  let raw_tree_watcher = Arc::new(cordis_fs::Watcher::new(Url::parse("memory:///dst/").unwrap(), WatchOptions::default()));
  let _orphan_tree_disposer = mem.watch(Arc::clone(&raw_tree_watcher)).unwrap();
  drop(raw_tree_watcher);

  fs.rename("src", "dst").await.unwrap();

  // 4. Dropping MemoryFs before Watcher::dispose() disposes cleanly.
  let live_watcher = fs.watch("memory:///dst/", WatchOptions::default()).unwrap();
  drop(mem);
  drop(fs);
  live_watcher.dispose();
}

#[tokio::test]
async fn bounded_write_append_and_populate_enforce_max_file_bytes() {
  let mem = MemoryFs::new().with_max_file_bytes(10);
  let a_url = Url::parse("memory:///a.bin").unwrap();

  // Multi-chunk stream exceeding max_file_bytes is rejected before committing.
  let multi_chunk: cordis_fs::ByteStream = Box::pin(futures_util::stream::iter(vec![Ok(vec![1u8; 6]), Ok(vec![2u8; 5])]));
  let err = mem.write(a_url.clone(), multi_chunk, TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  assert_eq!(mem.stat(a_url.clone(), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);

  // Valid write (8 bytes) + append (2 bytes -> 10 bytes == max_file_bytes).
  mem.write(a_url.clone(), bytes_stream(b"12345678".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  mem.write(a_url.clone(), bytes_stream(b"90".to_vec()), TransferOptions { append: true, ..Default::default() }, &cordis_fs::OpContext::unconfined()).await.unwrap();

  // Appending 1 more byte exceeds max_file_bytes (11 > 10).
  let err = mem.write(a_url.clone(), bytes_stream(b"x".to_vec()), TransferOptions { append: true, ..Default::default() }, &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);

  // Single file in populate exceeding max_file_bytes is rejected.
  let too_big_file = BTreeMap::from([("big.bin".to_owned(), MemoryTree::bytes(vec![0u8; 11]))]);
  let err = mem.populate("memory:", &too_big_file).unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
}

#[tokio::test]
async fn memory_fs_accepts_sync_option_as_noop() {
  let mem = Arc::new(MemoryFs::new());
  let fs = Fs::new();
  let _g = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap();

  // Direct provider write with sync: true
  let url = Url::parse("memory:///sync.txt").unwrap();
  mem.write(url.clone(), bytes_stream(b"hello".to_vec()), TransferOptions { sync: true, ..Default::default() }, &cordis_fs::OpContext::unconfined()).await.unwrap();

  // Append with sync: true via Fs
  fs.append_file("memory:///sync.txt", "-world", WriteOptions { sync: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text("memory:///sync.txt", None).await.unwrap(), "hello-world");

  // Atomic write with sync: true via Fs
  fs.write_file("memory:///atomic-sync.txt", "snapshot", WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text("memory:///atomic-sync.txt", None).await.unwrap(), "snapshot");
}

#[tokio::test]
async fn readdir_skips_deep_subtrees_and_handles_sibling_prefixes() {
  let mem = MemoryFs::new();
  let tree = BTreeMap::from([
    ("a/nested/deep/file.txt".to_owned(), MemoryTree::text("a")),
    ("a0/child.txt".to_owned(), MemoryTree::text("a0")),
    ("a0.txt".to_owned(), MemoryTree::text("a0-file")),
    ("dir/sub1/sub2/x.txt".to_owned(), MemoryTree::text("x")),
    ("dir/direct.txt".to_owned(), MemoryTree::text("direct")),
    ("dir/empty".to_owned(), MemoryTree::Dir(BTreeMap::new())),
    ("dir2/other.txt".to_owned(), MemoryTree::text("other")),
    ("dir2.txt".to_owned(), MemoryTree::text("dir2-file")),
    ("z.txt".to_owned(), MemoryTree::text("z")),
  ]);
  mem.populate("memory:", &tree).unwrap();

  let list = |u: &str| {
    let mem = &mem;
    let url = Url::parse(u).unwrap();
    async move {
      let entries: Vec<_> = mem.readdir(url, &cordis_fs::OpContext::unconfined()).await.unwrap().try_collect().await.unwrap();
      entries.into_iter().map(|e| (e.name, e.entry_type)).collect::<Vec<_>>()
    }
  };

  // Root readdir must skip all nested descendants and emit only direct children.
  assert_eq!(
    list("memory:///").await,
    vec![
      ("a".to_owned(), EntryType::Directory),
      ("a0".to_owned(), EntryType::Directory),
      ("a0.txt".to_owned(), EntryType::File),
      ("dir".to_owned(), EntryType::Directory),
      ("dir2".to_owned(), EntryType::Directory),
      ("dir2.txt".to_owned(), EntryType::File),
      ("z.txt".to_owned(), EntryType::File),
    ]
  );

  // Nested directory with and without trailing slash must exclude sibling prefixes (/dir2, /dir2.txt).
  let expected_dir = vec![("direct.txt".to_owned(), EntryType::File), ("empty".to_owned(), EntryType::Directory), ("sub1".to_owned(), EntryType::Directory)];
  assert_eq!(list("memory:///dir").await, expected_dir);
  assert_eq!(list("memory:///dir/").await, expected_dir);

  // Sibling prefix /a must not include /a0 or /a0.txt.
  assert_eq!(list("memory:///a").await, vec![("nested".to_owned(), EntryType::Directory)]);
  assert_eq!(list("memory:///a0/").await, vec![("child.txt".to_owned(), EntryType::File)]);
  assert!(list("memory:///dir/empty").await.is_empty());
}

#[tokio::test]
async fn remove_respects_directory_emptiness_and_sibling_prefix_boundaries() {
  let mem = MemoryFs::new();
  let tree = BTreeMap::from([
    ("dir/nested/a.txt".to_owned(), MemoryTree::text("a")),
    ("dir2/b.txt".to_owned(), MemoryTree::text("b")),
    ("a/c.txt".to_owned(), MemoryTree::text("c")),
    ("a0/d.txt".to_owned(), MemoryTree::text("d")),
    ("empty".to_owned(), MemoryTree::Dir(BTreeMap::new())),
    ("solo.txt".to_owned(), MemoryTree::text("solo")),
  ]);
  mem.populate("memory:", &tree).unwrap();

  // Non-recursive remove on non-empty dir fails and leaves contents intact.
  let err = mem.remove(Url::parse("memory:///dir").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::DirectoryNotEmpty);
  assert!(mem.stat(Url::parse("memory:///dir/nested/a.txt").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.is_ok());

  // Non-recursive remove on empty dir and single file succeeds.
  mem.remove(Url::parse("memory:///empty").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.stat(Url::parse("memory:///empty").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
  mem.remove(Url::parse("memory:///solo.txt").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.stat(Url::parse("memory:///solo.txt").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);

  // Recursive remove on /dir and /a must not affect sibling prefixes /dir2 or /a0.
  mem.remove(Url::parse("memory:///dir").unwrap(), true, &cordis_fs::OpContext::unconfined()).await.unwrap();
  mem.remove(Url::parse("memory:///a/").unwrap(), true, &cordis_fs::OpContext::unconfined()).await.unwrap();

  assert_eq!(mem.stat(Url::parse("memory:///dir").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(Url::parse("memory:///a").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(collect_stream(mem.read(Url::parse("memory:///dir2/b.txt").unwrap(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap().stream).await.unwrap(), b"b");
  assert_eq!(collect_stream(mem.read(Url::parse("memory:///a0/d.txt").unwrap(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap().stream).await.unwrap(), b"d");
}

#[tokio::test]
async fn rename_preserves_bytes_quotas_and_max_depth_atomicity() {
  // 1. Single-file rename overwriting existing destination reclaims entry quota and preserves bytes.
  let mem = MemoryFs::new().with_max_entries(2);
  mem.write(Url::parse("memory:///src.bin").unwrap(), bytes_stream(vec![0xAB; 64]), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  mem.write(Url::parse("memory:///dst.bin").unwrap(), bytes_stream(vec![0xCD; 16]), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();

  // At max_entries == 2, creating a third file fails.
  assert_eq!(
    mem.write(Url::parse("memory:///extra.bin").unwrap(), bytes_stream(b"x".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap_err().code,
    FsErrorCode::Unknown
  );

  // Overwriting rename frees 1 entry so creating extra.bin now succeeds.
  mem.rename(Url::parse("memory:///src.bin").unwrap(), Url::parse("memory:///dst.bin").unwrap(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.stat(Url::parse("memory:///src.bin").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);
  let moved = collect_stream(mem.read(Url::parse("memory:///dst.bin").unwrap(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap().stream).await.unwrap();
  assert_eq!(moved, vec![0xAB; 64]);

  mem.write(Url::parse("memory:///extra.bin").unwrap(), bytes_stream(b"ok".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();

  // 2. Directory rename exceeding max_depth rejects atomically without mutating src or empty dst.
  let deep_mem = MemoryFs::new();
  let mut nested_segments = vec!["src".to_owned()];
  for i in 1..MemoryFs::DEFAULT_MAX_PATH_DEPTH - 1 {
    nested_segments.push(format!("d{i}"));
  }
  nested_segments.push("leaf.txt".to_owned());
  assert_eq!(nested_segments.len(), MemoryFs::DEFAULT_MAX_PATH_DEPTH);
  let deep_rel = nested_segments.join("/");
  let deep_url = Url::parse(&format!("memory:///{deep_rel}")).unwrap();

  let mut deep_tree = BTreeMap::new();
  deep_tree.insert(deep_rel, MemoryTree::bytes(b"deep-payload".to_vec()));
  deep_tree.insert("a/b/dst".to_owned(), MemoryTree::Dir(BTreeMap::new()));
  deep_mem.populate("memory:", &deep_tree).unwrap();

  let err = deep_mem.rename(Url::parse("memory:///src").unwrap(), Url::parse("memory:///a/b/dst").unwrap(), &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InvalidPath);

  // Source subtree and empty destination directory must remain completely intact.
  assert_eq!(collect_stream(deep_mem.read(deep_url, ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap().stream).await.unwrap(), b"deep-payload");
  assert_eq!(deep_mem.stat(Url::parse("memory:///a/b/dst").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap().entry_type, EntryType::Directory);
}

#[tokio::test]
async fn large_tree_bounded_readdir_remove_and_rename() {
  let mem = MemoryFs::new();
  let mut tree = BTreeMap::new();
  for d in 0..200usize {
    let mut files = BTreeMap::new();
    for f in 0..25usize {
      files.insert(format!("f_{f:02}.bin"), MemoryTree::bytes(vec![d as u8; 64]));
    }
    tree.insert(format!("dir_{d:03}"), MemoryTree::dir(files));
  }
  mem.populate("memory:", &tree).unwrap();

  // Root readdir skips 5,000 nested files and returns exactly 200 directories in sorted order.
  let root_entries: Vec<_> = mem.readdir(Url::parse("memory:///").unwrap(), &cordis_fs::OpContext::unconfined()).await.unwrap().try_collect().await.unwrap();
  assert_eq!(root_entries.len(), 200);
  assert_eq!(root_entries[0].name, "dir_000");
  assert_eq!(root_entries[199].name, "dir_199");

  // Nested readdir returns exactly 25 files.
  let sub_entries: Vec<_> = mem.readdir(Url::parse("memory:///dir_100").unwrap(), &cordis_fs::OpContext::unconfined()).await.unwrap().try_collect().await.unwrap();
  assert_eq!(sub_entries.len(), 25);

  // Single-file rename and remove preserve neighboring entries.
  mem.rename(Url::parse("memory:///dir_100/f_00.bin").unwrap(), Url::parse("memory:///dir_100/f_renamed.bin").unwrap(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(
    collect_stream(mem.read(Url::parse("memory:///dir_100/f_renamed.bin").unwrap(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap().stream).await.unwrap(),
    vec![100u8; 64]
  );
  mem.remove(Url::parse("memory:///dir_100/f_01.bin").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();

  // Subtree rename and recursive remove operate cleanly on large trees.
  mem.rename(Url::parse("memory:///dir_050").unwrap(), Url::parse("memory:///moved_050").unwrap(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.readdir(Url::parse("memory:///moved_050").unwrap(), &cordis_fs::OpContext::unconfined()).await.unwrap().try_collect::<Vec<_>>().await.unwrap().len(), 25);
  mem.remove(Url::parse("memory:///moved_050").unwrap(), true, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.readdir(Url::parse("memory:///").unwrap(), &cordis_fs::OpContext::unconfined()).await.unwrap().try_collect::<Vec<_>>().await.unwrap().len(), 199);
}

#[tokio::test]
async fn memory_watcher_emits_typed_events_and_filters_directories_from_on_change() {
  let mem = Arc::new(MemoryFs::new());
  let fs = Fs::with_base_url("memory:///").unwrap();
  fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap().detach();

  let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
  let changes = Arc::new(Mutex::new(Vec::<String>::new()));
  let w = fs.watch("memory:///", WatchOptions::default()).unwrap();
  let ev_cb = Arc::clone(&events);
  let _u1 = w.on_event(move |ev| lock(&ev_cb).push(ev));
  let ch_cb = Arc::clone(&changes);
  let _u2 = w.on_change(move |u| lock(&ch_cb).push(u.to_string()));

  // mkdir -> CreateDir (on_event only, not on_change).
  mem.mkdir(Url::parse("memory:///dir").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
  // set_permissions on dir -> skipped entirely.
  mem.set_permissions(Url::parse("memory:///dir").unwrap(), 0o700, &cordis_fs::OpContext::unconfined()).await.unwrap();
  // write new file -> Create.
  mem.write(Url::parse("memory:///dir/a.txt").unwrap(), bytes_stream(b"v1".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  // write existing file -> Modify.
  mem.write(Url::parse("memory:///dir/a.txt").unwrap(), bytes_stream(b"v2".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  // set_permissions on file -> Modify.
  mem.set_permissions(Url::parse("memory:///dir/a.txt").unwrap(), 0o600, &cordis_fs::OpContext::unconfined()).await.unwrap();
  // remove file -> Remove.
  mem.remove(Url::parse("memory:///dir/a.txt").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
  // remove empty dir -> RemoveDir (on_event only, not on_change).
  mem.remove(Url::parse("memory:///dir").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();

  let evs: Vec<(String, WatchEventKind)> = lock(&events).iter().map(|e| (e.url.to_string(), e.kind)).collect();
  assert_eq!(
    evs,
    vec![
      ("memory:///dir".to_owned(), WatchEventKind::CreateDir),
      ("memory:///dir/a.txt".to_owned(), WatchEventKind::Create),
      ("memory:///dir/a.txt".to_owned(), WatchEventKind::Modify),
      ("memory:///dir/a.txt".to_owned(), WatchEventKind::Modify),
      ("memory:///dir/a.txt".to_owned(), WatchEventKind::Remove),
      ("memory:///dir".to_owned(), WatchEventKind::RemoveDir),
    ]
  );

  // on_change must only see file events (Create, Modify, Modify, Remove) and zero directory events.
  assert_eq!(*lock(&changes), vec!["memory:///dir/a.txt", "memory:///dir/a.txt", "memory:///dir/a.txt", "memory:///dir/a.txt"]);

  w.dispose();
}

#[tokio::test]
async fn memory_watcher_applies_directory_aware_filter_rules() {
  let mem = Arc::new(MemoryFs::new());
  let fs = Fs::with_base_url("memory:///").unwrap();
  fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap().detach();

  // Directory-only exclusion rule `!build/` should ignore directory events for `build`
  // while still matching a file literally named `build` if one existed, and matching `src`.
  let events = Arc::new(Mutex::new(Vec::<(String, WatchEventKind)>::new()));
  let w = fs.watch("memory:///", WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".to_owned(), "!build/".to_owned()])), ..Default::default() }).unwrap();
  let ev_cb = Arc::clone(&events);
  let _u = w.on_event(move |ev| lock(&ev_cb).push((ev.url.to_string(), ev.kind)));

  mem.mkdir(Url::parse("memory:///build").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
  mem.mkdir(Url::parse("memory:///src").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
  mem.write(Url::parse("memory:///src/main.rs").unwrap(), bytes_stream(b"fn main() {}".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  mem.remove(Url::parse("memory:///build").unwrap(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();

  assert_eq!(*lock(&events), vec![("memory:///src".to_owned(), WatchEventKind::CreateDir), ("memory:///src/main.rs".to_owned(), WatchEventKind::Create),]);

  w.dispose();
}

#[tokio::test]
async fn memory_watcher_notifies_source_and_destination_on_file_and_dir_rename() {
  let mem = Arc::new(MemoryFs::new());
  let tree = BTreeMap::from([
    ("from/file.txt".to_owned(), MemoryTree::text("hello")),
    ("from/existing.txt".to_owned(), MemoryTree::text("new")),
    ("to/existing.txt".to_owned(), MemoryTree::text("old")),
    ("dir_src/sub/item.txt".to_owned(), MemoryTree::text("item")),
  ]);
  mem.populate("memory:", &tree).unwrap();

  let fs = Fs::with_base_url("memory:///").unwrap();
  fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap().detach();

  let attach_events = |path: &str| {
    let seen = Arc::new(Mutex::new(Vec::<(String, WatchEventKind)>::new()));
    let cb = Arc::clone(&seen);
    let w = fs.watch(path, WatchOptions::default()).unwrap();
    let u = w.on_event(move |ev| lock(&cb).push((ev.url.to_string(), ev.kind)));
    (w, u, seen)
  };

  let (w_from, _u1, seen_from) = attach_events("memory:///from");
  let (w_to, _u2, seen_to) = attach_events("memory:///to");
  let (w_dir_src, _u3, seen_dir_src) = attach_events("memory:///dir_src");
  let (w_dir_dst, _u4, seen_dir_dst) = attach_events("memory:///dir_dst");

  // 1. File rename to new destination -> Remove on source, Create on destination.
  mem.rename(Url::parse("memory:///from/file.txt").unwrap(), Url::parse("memory:///to/file.txt").unwrap(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  // 2. File rename overwriting existing destination -> Remove on source, Modify on destination.
  mem.rename(Url::parse("memory:///from/existing.txt").unwrap(), Url::parse("memory:///to/existing.txt").unwrap(), &cordis_fs::OpContext::unconfined()).await.unwrap();

  assert_eq!(*lock(&seen_from), vec![("memory:///from/file.txt".to_owned(), WatchEventKind::Remove), ("memory:///from/existing.txt".to_owned(), WatchEventKind::Remove),]);
  assert_eq!(*lock(&seen_to), vec![("memory:///to/file.txt".to_owned(), WatchEventKind::Create), ("memory:///to/existing.txt".to_owned(), WatchEventKind::Modify),]);

  // 3. Directory rename -> RemoveDir/Remove on source subtree, CreateDir/Create on destination subtree.
  mem.rename(Url::parse("memory:///dir_src").unwrap(), Url::parse("memory:///dir_dst").unwrap(), &cordis_fs::OpContext::unconfined()).await.unwrap();

  assert_eq!(
    *lock(&seen_dir_src),
    vec![
      ("memory:///dir_src".to_owned(), WatchEventKind::RemoveDir),
      ("memory:///dir_src/sub".to_owned(), WatchEventKind::RemoveDir),
      ("memory:///dir_src/sub/item.txt".to_owned(), WatchEventKind::Remove),
    ]
  );
  assert_eq!(
    *lock(&seen_dir_dst),
    vec![
      ("memory:///dir_dst".to_owned(), WatchEventKind::CreateDir),
      ("memory:///dir_dst/sub".to_owned(), WatchEventKind::CreateDir),
      ("memory:///dir_dst/sub/item.txt".to_owned(), WatchEventKind::Create),
    ]
  );

  w_from.dispose();
  w_to.dispose();
  w_dir_src.dispose();
  w_dir_dst.dispose();
}

#[tokio::test]
async fn memory_copy_symlink_read_link_and_quotas() {
  let mem = Arc::new(MemoryFs::new().with_max_entries(6).with_max_file_bytes(32));
  let fs = Fs::with_base_url("memory:///").unwrap();
  let _guard = fs.mount("memory:", mem).unwrap();

  fs.mkdir("dir", Default::default()).await.unwrap();
  fs.write_file("dir/orig.txt", "hello world", cordis_fs::WriteOptions::default()).await.unwrap();

  // Copy creates an independent file and returns byte count.
  assert_eq!(fs.copy("dir/orig.txt", "dir/copy.txt").await.unwrap(), 11);
  assert_eq!(fs.read_text("dir/copy.txt", None).await.unwrap(), "hello world");

  // Symlink + read_link + stat(follow=false/true) + read through symlink.
  fs.symlink("orig.txt", "dir/link.txt").await.unwrap();
  assert_eq!(fs.read_link("dir/link.txt").await.unwrap(), "orig.txt");
  assert_eq!(fs.stat("dir/link.txt", cordis_fs::StatOptions { follow: false }).await.unwrap().entry_type, EntryType::Symlink);
  assert_eq!(fs.stat("dir/link.txt", cordis_fs::StatOptions { follow: true }).await.unwrap().entry_type, EntryType::File);
  assert_eq!(fs.read_text("dir/link.txt", None).await.unwrap(), "hello world");
  assert_eq!(fs.realpath("dir/link.txt").await.unwrap().as_str(), "memory:///dir/orig.txt");

  // Symlink loop detection returns InvalidPath.
  fs.symlink("loop_b", "dir/loop_a").await.unwrap();
  fs.symlink("loop_a", "dir/loop_b").await.unwrap();
  assert_eq!(fs.read_text("dir/loop_a", None).await.unwrap_err().code, FsErrorCode::InvalidPath);

  // Quota enforcement: 6 entries already used (dir, orig.txt, copy.txt, link.txt, loop_a, loop_b).
  assert_eq!(fs.copy("dir/orig.txt", "dir/over_quota.txt").await.unwrap_err().code, FsErrorCode::Unknown);
  assert_eq!(fs.symlink("orig.txt", "dir/over_link").await.unwrap_err().code, FsErrorCode::Unknown);
}

#[tokio::test]
async fn cross_mount_rename_files_dirs_and_cleanup_on_error() {
  let mem_a = Arc::new(MemoryFs::new());
  let mem_b = Arc::new(MemoryFs::new().with_max_file_bytes(16));
  let fs = Fs::new();
  let _ga = fs.mount("mema:", mem_a).unwrap();
  let _gb = fs.mount("memb:", mem_b).unwrap();

  // 1. Cross-mount file rename.
  fs.write_file("mema:///a.txt", "cross-mount", cordis_fs::WriteOptions::default()).await.unwrap();
  fs.rename("mema:///a.txt", "memb:///b.txt").await.unwrap();
  assert!(!fs.exists("mema:///a.txt").await.unwrap());
  assert_eq!(fs.read_text("memb:///b.txt", None).await.unwrap(), "cross-mount");

  // 2. Cross-mount directory rename (with nested file and symlink).
  fs.mkdir("mema:///tree/sub", cordis_fs::MkdirOptions { recursive: true }).await.unwrap();
  fs.write_file("mema:///tree/sub/item.txt", "nested", cordis_fs::WriteOptions::default()).await.unwrap();
  fs.symlink("sub/item.txt", "mema:///tree/lnk").await.unwrap();
  fs.rename("mema:///tree", "memb:///moved").await.unwrap();
  assert!(!fs.exists("mema:///tree").await.unwrap());
  assert_eq!(fs.read_text("memb:///moved/sub/item.txt", None).await.unwrap(), "nested");
  assert_eq!(fs.read_link("memb:///moved/lnk").await.unwrap(), "sub/item.txt");

  // 3. Cross-mount rename cleans up partial destination on error (memb max_file_bytes == 16).
  fs.mkdir("mema:///bigtree", Default::default()).await.unwrap();
  fs.write_file("mema:///bigtree/ok.txt", "small", cordis_fs::WriteOptions::default()).await.unwrap();
  fs.write_file("mema:///bigtree/too_big.txt", "this payload exceeds 16 bytes!", cordis_fs::WriteOptions::default()).await.unwrap();
  assert!(fs.rename("mema:///bigtree", "memb:///partial").await.is_err());
  assert!(!fs.exists("memb:///partial").await.unwrap(), "partial destination must be cleaned up on cross-mount rename error");
  assert!(fs.exists("mema:///bigtree/too_big.txt").await.unwrap(), "source must remain intact on failed cross-mount rename");
}

#[tokio::test]
async fn failed_cross_mount_rename_preserves_preexisting_destination_directory() {
  let mem_a = Arc::new(MemoryFs::new());
  let mem_b = Arc::new(MemoryFs::new());
  let fs = Fs::new();
  let _ga = fs.mount("mema:", mem_a).unwrap();
  let _gb = fs.mount("memb:", mem_b).unwrap();

  fs.mkdir("mema:///src_dir", Default::default()).await.unwrap();
  fs.write_file("mema:///src_dir/new.txt", "from-src", cordis_fs::WriteOptions::default()).await.unwrap();

  fs.mkdir("memb:///existing_dir/nested", cordis_fs::MkdirOptions { recursive: true }).await.unwrap();
  fs.write_file("memb:///existing_dir/keep.txt", "precious", cordis_fs::WriteOptions::default()).await.unwrap();
  fs.write_file("memb:///existing_dir/nested/deep.txt", "also-precious", cordis_fs::WriteOptions::default()).await.unwrap();

  let err = fs.rename("mema:///src_dir", "memb:///existing_dir").await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::AlreadyExists);

  // Pre-existing destination directory and all of its contents must survive intact.
  assert!(fs.exists("memb:///existing_dir").await.unwrap());
  assert_eq!(fs.read_text("memb:///existing_dir/keep.txt", None).await.unwrap(), "precious");
  assert_eq!(fs.read_text("memb:///existing_dir/nested/deep.txt", None).await.unwrap(), "also-precious");
  // Source directory must also survive intact.
  assert_eq!(fs.read_text("mema:///src_dir/new.txt", None).await.unwrap(), "from-src");
}

#[tokio::test]
async fn failed_copy_stream_preserves_preexisting_target_file_and_directory() {
  let mem_a = Arc::new(MemoryFs::new());
  let mem_b = Arc::new(MemoryFs::new().with_max_file_bytes(16));
  let fs = Fs::new();
  let _ga = fs.mount("mema:", mem_a).unwrap();
  let _gb = fs.mount("memb:", mem_b).unwrap();

  // 1. Cross-mount copy_stream fails (exceeds destination quota) onto an existing target file:
  //    existing target file and its contents must survive intact.
  fs.write_file("mema:///oversized.txt", "payload larger than 16 byte limit", cordis_fs::WriteOptions::default()).await.unwrap();
  fs.write_file("memb:///existing.txt", "original", cordis_fs::WriteOptions::default()).await.unwrap();

  let err = fs.copy("mema:///oversized.txt", "memb:///existing.txt").await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  assert!(fs.exists("memb:///existing.txt").await.unwrap());
  assert_eq!(fs.read_text("memb:///existing.txt", None).await.unwrap(), "original");

  // 2. Cross-mount copy_stream fails with IsADirectory onto an existing directory:
  //    existing directory and its contents must survive intact.
  fs.write_file("mema:///small.txt", "small", cordis_fs::WriteOptions::default()).await.unwrap();
  fs.mkdir("memb:///existing_dir", Default::default()).await.unwrap();
  fs.write_file("memb:///existing_dir/inside.txt", "safe", cordis_fs::WriteOptions::default()).await.unwrap();

  let err = fs.copy("mema:///small.txt", "memb:///existing_dir").await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::IsADirectory);
  assert!(fs.exists("memb:///existing_dir").await.unwrap());
  assert_eq!(fs.read_text("memb:///existing_dir/inside.txt", None).await.unwrap(), "safe");
}

#[tokio::test]
async fn memory_mkdir_resolves_symlinks_with_local_parity() {
  use cordis_fs::MkdirOptions;

  let mem = Arc::new(MemoryFs::new());
  let fs = Fs::with_base_url("memory:///").unwrap();
  let _guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap();

  fs.mkdir("dir", MkdirOptions::default()).await.unwrap();
  fs.write_file("file.txt", "hello", WriteOptions::default()).await.unwrap();
  fs.symlink("dir", "link").await.unwrap();
  fs.symlink("file.txt", "file_link").await.unwrap();
  fs.symlink("missing", "dangling").await.unwrap();
  fs.symlink("loop_b", "loop_a").await.unwrap();
  fs.symlink("loop_a", "loop_b").await.unwrap();

  // Watcher on resolved target directory observes CreateDir through symlink.
  let events = Arc::new(Mutex::new(Vec::<(String, WatchEventKind)>::new()));
  let w = fs.watch("memory:///dir", WatchOptions::default()).unwrap();
  let ev_cb = Arc::clone(&events);
  let _u = w.on_event(move |ev| lock(&ev_cb).push((ev.url.to_string(), ev.kind)));

  // 1. Parent symlink to directory: non-recursive and recursive creation succeed.
  fs.mkdir("link/sub", MkdirOptions { recursive: false }).await.unwrap();
  assert_eq!(fs.stat("dir/sub", StatOptions { follow: false }).await.unwrap().entry_type, EntryType::Directory);

  fs.mkdir("link/a/b", MkdirOptions { recursive: true }).await.unwrap();
  assert_eq!(fs.stat("dir/a/b", StatOptions { follow: false }).await.unwrap().entry_type, EntryType::Directory);
  assert_eq!(*lock(&events), vec![("memory:///link/sub".to_owned(), WatchEventKind::CreateDir), ("memory:///link/a/b".to_owned(), WatchEventKind::CreateDir)]);
  w.dispose();

  // 2. Leaf symlink to existing directory: recursive returns Ok(()), non-recursive returns AlreadyExists.
  fs.mkdir("link", MkdirOptions { recursive: true }).await.unwrap();
  assert_eq!(fs.mkdir("link", MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::AlreadyExists);

  // 3. Symlink to regular file: parent fails with NotADirectory, leaf fails with AlreadyExists.
  assert_eq!(fs.mkdir("file_link/sub", MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::NotADirectory);
  assert_eq!(fs.mkdir("file_link/sub", MkdirOptions { recursive: true }).await.unwrap_err().code, FsErrorCode::NotADirectory);
  assert_eq!(fs.mkdir("file_link", MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.mkdir("file_link", MkdirOptions { recursive: true }).await.unwrap_err().code, FsErrorCode::AlreadyExists);

  // 4. Dangling symlink: never creates target; leaf -> AlreadyExists, parent non-recursive -> NotFound, parent recursive -> AlreadyExists.
  assert_eq!(fs.mkdir("dangling", MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.mkdir("dangling", MkdirOptions { recursive: true }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.mkdir("dangling/sub", MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(fs.mkdir("dangling/sub", MkdirOptions { recursive: true }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert!(!fs.exists("missing").await.unwrap(), "mkdir through or on dangling symlink must not create target");

  // 5. Symlink loop: parent fails with InvalidPath; leaf non-recursive -> AlreadyExists, recursive -> InvalidPath.
  assert_eq!(fs.mkdir("loop_a/sub", MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(fs.mkdir("loop_a/sub", MkdirOptions { recursive: true }).await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(fs.mkdir("loop_a", MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.mkdir("loop_a", MkdirOptions { recursive: true }).await.unwrap_err().code, FsErrorCode::InvalidPath);

  // 6. Verify parity against LocalFs on Unix.
  #[cfg(all(feature = "local", unix))]
  {
    use std::os::unix::fs::symlink;

    let tmp = crate::common::TempDir::new("mem-mkdir-symlink-parity");
    let root = tmp.path();
    std::fs::create_dir(root.join("dir")).unwrap();
    std::fs::write(root.join("file.txt"), "hello").unwrap();
    symlink("dir", root.join("link")).unwrap();
    symlink("file.txt", root.join("file_link")).unwrap();
    symlink("missing", root.join("dangling")).unwrap();
    symlink("loop_b", root.join("loop_a")).unwrap();
    symlink("loop_a", root.join("loop_b")).unwrap();

    let local_fs = Fs::new();
    let _local_guard = local_fs.mount("file:", Arc::new(cordis_fs::local::LocalFs::new())).unwrap();

    local_fs.mkdir(tmp.url("link/sub"), MkdirOptions { recursive: false }).await.unwrap();
    assert!(root.join("dir/sub").is_dir());

    local_fs.mkdir(tmp.url("link/a/b"), MkdirOptions { recursive: true }).await.unwrap();
    assert!(root.join("dir/a/b").is_dir());

    local_fs.mkdir(tmp.url("link"), MkdirOptions { recursive: true }).await.unwrap();
    assert_eq!(local_fs.mkdir(tmp.url("link"), MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::AlreadyExists);

    assert_eq!(local_fs.mkdir(tmp.url("file_link/sub"), MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::NotADirectory);
    assert_eq!(local_fs.mkdir(tmp.url("file_link/sub"), MkdirOptions { recursive: true }).await.unwrap_err().code, FsErrorCode::NotADirectory);
    assert_eq!(local_fs.mkdir(tmp.url("file_link"), MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
    assert_eq!(local_fs.mkdir(tmp.url("file_link"), MkdirOptions { recursive: true }).await.unwrap_err().code, FsErrorCode::AlreadyExists);

    assert_eq!(local_fs.mkdir(tmp.url("dangling"), MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
    assert_eq!(local_fs.mkdir(tmp.url("dangling"), MkdirOptions { recursive: true }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
    assert_eq!(local_fs.mkdir(tmp.url("dangling/sub"), MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::NotFound);
    assert_eq!(local_fs.mkdir(tmp.url("dangling/sub"), MkdirOptions { recursive: true }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
    assert!(!root.join("missing").exists());

    assert_eq!(local_fs.mkdir(tmp.url("loop_a/sub"), MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::InvalidPath);
    assert_eq!(local_fs.mkdir(tmp.url("loop_a/sub"), MkdirOptions { recursive: true }).await.unwrap_err().code, FsErrorCode::InvalidPath);
    assert_eq!(local_fs.mkdir(tmp.url("loop_a"), MkdirOptions { recursive: false }).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  }
}

#[tokio::test]
async fn memory_quota_max_total_bytes_enforcement_and_budget_guard_rollback() {
  use cordis_fs::{ByteStream, FsError};
  use futures_util::stream;

  let mem = MemoryFs::new().with_max_total_bytes(64);

  // 1. Direct write exceeding max_total_bytes fails without persisting.
  let err = mem.write(mem_url("/too_big.bin"), bytes_stream(vec![1u8; 65]), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  assert_eq!(mem.stat(mem_url("/too_big.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);

  // 2. Cumulative writes up to max_total_bytes succeed; exceeding fails.
  mem.write(mem_url("/a.bin"), bytes_stream(vec![0xAA; 40]), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  let err = mem.write(mem_url("/b.bin"), bytes_stream(vec![0xBB; 25]), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  mem.write(mem_url("/b.bin"), bytes_stream(vec![0xBB; 24]), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.stat(mem_url("/b.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap().size, 24);

  // Clean up so full 64-byte budget is available for BudgetGuard rollback tests.
  mem.remove(mem_url("/a.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
  mem.remove(mem_url("/b.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap();

  // 3. BudgetGuard rollback on stream error after reserving 48 bytes.
  let failing_stream: ByteStream = Box::pin(stream::iter(vec![Ok(vec![0x11; 48]), Err(FsError::new(FsErrorCode::Unknown, None, "injected stream failure"))]));
  let err = mem.write(mem_url("/err.bin"), failing_stream, TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  assert_eq!(mem.stat(mem_url("/err.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::NotFound);

  // Full 64 bytes must be available again after rollback.
  mem.write(mem_url("/full1.bin"), bytes_stream(vec![0x22; 64]), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  mem.remove(mem_url("/full1.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap();

  // 4. BudgetGuard rollback on multi-chunk write exceeding max_total on second chunk (40 + 30 > 64).
  let over_stream: ByteStream = Box::pin(stream::iter(vec![Ok(vec![0x33; 40]), Ok(vec![0x44; 30])]));
  let err = mem.write(mem_url("/over.bin"), over_stream, TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  mem.write(mem_url("/full2.bin"), bytes_stream(vec![0x55; 64]), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  mem.remove(mem_url("/full2.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap();

  // 5. BudgetGuard rollback when an in-flight write future is dropped mid-stream after reserving 48 bytes.
  let (reserved_tx, reserved_rx) = tokio::sync::oneshot::channel::<()>();
  let (_hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
  let pending_stream: ByteStream = Box::pin(stream::unfold((0u8, Some(reserved_tx), Some(hold_rx)), |(step, mut rtx, mut hrx)| async move {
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

  let write_fut = mem.write(mem_url("/dropped.bin"), pending_stream, TransferOptions::default(), &cordis_fs::OpContext::unconfined());
  let mut pinned = Box::pin(write_fut);
  tokio::select! {
    _ = &mut pinned => panic!("pending write should not finish before hold_rx"),
    res = reserved_rx => res.expect("first chunk must be reserved before dropping future"),
  }
  // Drop the in-flight write future; BudgetGuard::drop must release the 48 reserved bytes.
  drop(pinned);

  // Full 64-byte write must succeed now that reserved capacity was released.
  mem.write(mem_url("/full3.bin"), bytes_stream(vec![0x77; 64]), TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(mem.stat(mem_url("/full3.bin"), false, &cordis_fs::OpContext::unconfined()).await.unwrap().size, 64);
}

#[tokio::test]
async fn memory_fs_prefix_indexed_watcher_delivers_ancestors_ignores_unrelated_and_prunes_closed() {
  let mem = Arc::new(MemoryFs::new());
  let fs = Fs::new();
  let _guard = fs.mount("memory:", mem).unwrap();

  fs.mkdir("memory:///a/b/sub", cordis_fs::MkdirOptions { recursive: true }).await.unwrap();
  fs.mkdir("memory:///unrelated", cordis_fs::MkdirOptions { recursive: true }).await.unwrap();
  fs.mkdir("memory:///a/other", cordis_fs::MkdirOptions { recursive: true }).await.unwrap();

  let collect = |w: &Arc<cordis_fs::Watcher>| {
    let evs = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let c = Arc::clone(&evs);
    let _u = w.on_event(move |ev| c.lock().unwrap().push(ev));
    evs
  };

  let w_root = fs.watch("memory:///", WatchOptions::default()).unwrap();
  let w_a = fs.watch("memory:///a", WatchOptions::default()).unwrap();
  let w_ab = fs.watch("memory:///a/b", WatchOptions::default()).unwrap();
  let w_ab_closed = fs.watch("memory:///a/b", WatchOptions::default()).unwrap();
  let w_exact = fs.watch("memory:///a/b/c.txt", WatchOptions::default()).unwrap();
  let w_unrel = fs.watch("memory:///unrelated", WatchOptions::default()).unwrap();
  let w_other = fs.watch("memory:///a/other", WatchOptions::default()).unwrap();

  let e_root = collect(&w_root);
  let e_a = collect(&w_a);
  let e_ab = collect(&w_ab);
  let e_closed = collect(&w_ab_closed);
  let e_exact = collect(&w_exact);
  let e_unrel = collect(&w_unrel);
  let e_other = collect(&w_other);

  // Close one watcher on /a/b before mutating to verify lazy pruning does not disturb sibling watchers.
  w_ab_closed.dispose();

  fs.write_file("memory:///a/b/c.txt", b"hello".to_vec(), WriteOptions::default()).await.unwrap();
  fs.write_file("memory:///a/b/sub/d.txt", b"world".to_vec(), WriteOptions::default()).await.unwrap();

  assert_eq!(e_root.lock().unwrap().len(), 2);
  assert_eq!(e_a.lock().unwrap().len(), 2);
  assert_eq!(e_ab.lock().unwrap().len(), 2);
  assert_eq!(e_exact.lock().unwrap().len(), 1);
  assert_eq!(e_exact.lock().unwrap()[0].url.as_str(), "memory:///a/b/c.txt");
  assert!(e_closed.lock().unwrap().is_empty());
  assert!(e_unrel.lock().unwrap().is_empty());
  assert!(e_other.lock().unwrap().is_empty());
}

#[tokio::test]
async fn memory_policy_exclusive_write_rejects_dangling_and_existing_leaf_symlinks() {
  let mem = Arc::new(MemoryFs::new());
  let base = Fs::new();
  base.mount("memory:", mem).unwrap().detach();

  base.mkdir("memory:///allowed", cordis_fs::MkdirOptions::default()).await.unwrap();
  base.mkdir("memory:///outside", cordis_fs::MkdirOptions::default()).await.unwrap();
  base.write_file("memory:///allowed/existing.txt", b"keep".to_vec(), WriteOptions::default()).await.unwrap();
  base.symlink("missing.txt", "memory:///allowed/dangling.txt").await.unwrap();
  base.symlink("existing.txt", "memory:///allowed/live.txt").await.unwrap();
  base.symlink("/outside", "memory:///allowed/escape_dir").await.unwrap();

  let fs = base.with_intercept(cordis_fs::FsIntercept::allow("memory:///allowed/", cordis_fs::FsPermissionSet::ALL)).unwrap();
  let excl = WriteOptions { exclusive: true, ..Default::default() };

  let err = fs.write_file("memory:///allowed/dangling.txt", b"nope".to_vec(), excl.clone()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::AlreadyExists);
  assert_eq!(base.stat("memory:///allowed/missing.txt", StatOptions::default()).await.unwrap_err().code, FsErrorCode::NotFound);

  let err = fs.write_file("memory:///allowed/live.txt", b"overwrite".to_vec(), excl.clone()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::AlreadyExists);
  assert_eq!(base.read_bytes("memory:///allowed/existing.txt", None).await.unwrap(), b"keep");

  // Exclusive write through an escaping parent directory symlink still enforces policy confinement.
  let err = fs.write_file("memory:///allowed/escape_dir/new.txt", b"pwn".to_vec(), excl).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert_eq!(base.stat("memory:///outside/new.txt", StatOptions::default()).await.unwrap_err().code, FsErrorCode::NotFound);
}

#[tokio::test]
async fn memory_truncate_and_set_times_quotas_watch_and_policy() {
  use cordis_fs::{FileTimes, FsIntercept, FsPermissionSet, MkdirOptions};

  let mem = Arc::new(MemoryFs::new().with_max_file_bytes(16).with_max_total_bytes(24));
  let base = Fs::new();
  base.mount("memory:", mem).unwrap().detach();

  base.mkdir("memory:///dir", MkdirOptions::default()).await.unwrap();
  base.write_file("memory:///dir/a.txt", b"hello world".to_vec(), WriteOptions::default()).await.unwrap();
  base.write_file("memory:///dir/b.txt", b"12345678".to_vec(), WriteOptions::default()).await.unwrap();

  let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
  let ev_cb = Arc::clone(&events);
  let watcher = base.watch("memory:///dir", WatchOptions::default()).unwrap();
  let _unsub = watcher.on_event(move |ev| lock(&ev_cb).push(ev));

  let s0 = base.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap();

  // Shrink via Fs::truncate.
  base.truncate("memory:///dir/a.txt", 5).await.unwrap();
  assert_eq!(base.read_bytes("memory:///dir/a.txt", None).await.unwrap(), b"hello");
  let s1 = base.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap();
  assert_eq!(s1.size, 5);
  assert_ne!(s1.version, s0.version);

  // Zero-extend via FileRef::truncate.
  base.file("memory:///dir/a.txt").unwrap().truncate(8).await.unwrap();
  assert_eq!(base.read_bytes("memory:///dir/a.txt", None).await.unwrap(), b"hello\0\0\0");
  let s2 = base.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap();
  assert_eq!(s2.size, 8);
  assert_ne!(s2.version, s1.version);

  // Quota enforcement: max_file_bytes (16) and max_total_bytes (24; b.txt uses 8, so a.txt can grow up to 16, not 17).
  assert_eq!(base.truncate("memory:///dir/a.txt", 17).await.unwrap_err().code, FsErrorCode::Unknown);
  base.truncate("memory:///dir/a.txt", 16).await.unwrap();
  assert_eq!(base.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap().size, 16);
  // Now total_bytes == 24; growing b.txt by 1 byte must fail max_total_bytes.
  assert_eq!(base.truncate("memory:///dir/b.txt", 9).await.unwrap_err().code, FsErrorCode::Unknown);
  // Shrinking a.txt to 0 frees budget so b.txt can grow to 16.
  base.truncate("memory:///dir/a.txt", 0).await.unwrap();
  assert_eq!(base.read_bytes("memory:///dir/a.txt", None).await.unwrap(), b"");
  base.truncate("memory:///dir/b.txt", 16).await.unwrap();
  assert_eq!(base.stat("memory:///dir/b.txt", StatOptions::default()).await.unwrap().size, 16);

  // Errors: IsADirectory on directory & trailing slash, NotFound on missing path.
  assert_eq!(base.truncate("memory:///dir", 0).await.unwrap_err().code, FsErrorCode::IsADirectory);
  assert_eq!(base.truncate("memory:///dir/", 0).await.unwrap_err().code, FsErrorCode::IsADirectory);
  assert_eq!(base.truncate("memory:///dir/missing.txt", 0).await.unwrap_err().code, FsErrorCode::NotFound);

  // set_times updates mtime_ms (positive and pre-epoch negative) and bumps version.
  let before_times = base.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap();
  base.set_times("memory:///dir/a.txt", FileTimes { accessed_ms: Some(1_700_000_000_000), modified_ms: Some(1_700_000_123_456) }).await.unwrap();
  let after_pos = base.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap();
  assert_eq!(after_pos.mtime_ms, 1_700_000_123_456);
  assert_ne!(after_pos.version, before_times.version);

  base.file("memory:///dir/a.txt").unwrap().set_times(FileTimes { accessed_ms: Some(-5_000), modified_ms: Some(-86_400_500) }).await.unwrap();
  let after_neg = base.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap();
  assert_eq!(after_neg.mtime_ms, -86_400_500);
  assert_ne!(after_neg.version, after_pos.version);

  // modified_ms: None preserves existing mtime_ms.
  base.set_times("memory:///dir/a.txt", FileTimes { accessed_ms: Some(1234), modified_ms: None }).await.unwrap();
  assert_eq!(base.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap().mtime_ms, -86_400_500);

  // set_times on missing path fails with NotFound.
  assert_eq!(base.set_times("memory:///dir/missing.txt", FileTimes::default()).await.unwrap_err().code, FsErrorCode::NotFound);

  // Watch events: all successful file truncate & set_times calls emitted Modify.
  {
    let seen = lock(&events);
    assert!(seen.len() >= 7, "expected Modify watch events for truncate and set_times, got {seen:?}");
    assert!(seen.iter().all(|e| e.kind == WatchEventKind::Modify));
  }

  // Policy enforcement: read-only policy denies truncate & set_times.
  let ro = base.with_intercept(FsIntercept::allow("memory:///dir/", FsPermissionSet::READ)).unwrap();
  assert_eq!(ro.truncate("memory:///dir/a.txt", 0).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(ro.set_times("memory:///dir/a.txt", FileTimes { accessed_ms: None, modified_ms: Some(1000) }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}
