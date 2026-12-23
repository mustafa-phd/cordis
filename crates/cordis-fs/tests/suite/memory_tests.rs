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

use crate::common::{assert_err, mem_fs, u};
use crate::conformance::{ConformanceCapabilities, ConformanceConditional, ConformanceFixture, ConformanceHarness};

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
  let w = fs.watch(path, opts).unwrap();
  let un = w.on_change(move |url| lock(&cb).push(url.to_string()));
  (w, un, seen)
}

fn attach_evs(fs: &Fs, path: &str, opts: WatchOptions) -> WatchHandle<(String, WatchEventKind)> {
  let seen = Arc::new(Mutex::new(Vec::new()));
  let cb = Arc::clone(&seen);
  let w = fs.watch(path, opts).unwrap();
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
  assert_err(fs_one.file("memory:opaque").unwrap().text(None).await, FsErrorCode::NoProvider);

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
  fs.append_file("sync.txt", "-world", WriteOptions { sync: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text("sync.txt", None).await.unwrap(), "hello-world");
  fs.write_file("atomic-sync.txt", "snapshot", WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();
  assert_eq!(fs.read_text("atomic-sync.txt", None).await.unwrap(), "snapshot");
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
  let orig = fs.stat("src/a/1.txt", StatOptions::default()).await.unwrap();
  let (w, _uw, seen) = attach_changes(&fs, "memory:///", WatchOptions::default());
  fs.rename("src", "dst").await.unwrap();
  assert_err(fs.stat("src", StatOptions::default()).await, FsErrorCode::NotFound);
  for (p, t) in [("dst/a/1.txt", "one"), ("dst/a/2.txt", "two"), ("dst/b/3.txt", "three")] {
    assert_eq!(fs.read_text(p, None).await.unwrap(), t);
  }
  let moved = fs.stat("dst/a/1.txt", StatOptions::default()).await.unwrap();
  assert_eq!((moved.version, moved.mtime_ms), (orig.version, orig.mtime_ms));
  assert_eq!(*lock(&seen), vec!["memory:///src/a/1.txt", "memory:///src/a/2.txt", "memory:///src/b/3.txt", "memory:///dst/a/1.txt", "memory:///dst/a/2.txt", "memory:///dst/b/3.txt"]);
  w.dispose();

  assert_err(fs.rename("dst", "occupied").await, FsErrorCode::DirectoryNotEmpty);
  assert_eq!(fs.read_text("occupied/keep.txt", None).await.unwrap(), "keep");
  assert_err(fs.remove("dst", RemoveOptions::default()).await, FsErrorCode::DirectoryNotEmpty);
  fs.remove("dst", RemoveOptions { recursive: true, ..Default::default() }).await.unwrap();
  assert_err(fs.stat("dst", StatOptions::default()).await, FsErrorCode::NotFound);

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
    fs.write_file(format!("dir/{name}"), "x", WriteOptions::default()).await.unwrap();
  }
  assert_eq!(*lock(&s1), vec!["memory:///dir/src/a.ts"]);
  assert!(!lock(&s2).iter().any(|p| p.contains("node_modules")) && lock(&s2).iter().any(|p| p.ends_with("kept/sub/ok.txt")));
  assert!(!lock(&s3).iter().any(|p| p.contains("ignored")) && lock(&s3).iter().any(|p| p.contains("node_modules")));
  w1.dispose();
  fs.write_file("dir/src/c.ts", "", WriteOptions::default()).await.unwrap();
  assert_eq!(*lock(&s1), vec!["memory:///dir/src/a.ts"]);
  w2.dispose();
  w3.dispose();

  // Typed events, directory filter, rename fanout, ancestor index, and weak pruning
  let (fs2, mem2) = mem_fs();
  let (wc, _uc, chs) = attach_changes(&fs2, "memory:///", WatchOptions::default());
  let (wf, _uf, f_evs) = attach_evs(&fs2, "memory:///", WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".into(), "!build/".into()])), ..Default::default() });

  fs2.mkdir("build", Default::default()).await.unwrap();
  fs2.mkdir("d", Default::default()).await.unwrap();
  fs2.set_permissions("d", 0o700).await.unwrap();
  fs2.write_file("d/a.txt", "v1", WriteOptions::default()).await.unwrap();
  fs2.write_file("d/a.txt", "v2", WriteOptions::default()).await.unwrap();
  fs2.set_permissions("d/a.txt", 0o600).await.unwrap();
  fs2.remove("d/a.txt", Default::default()).await.unwrap();
  fs2.remove("d", Default::default()).await.unwrap();
  fs2.remove("build", Default::default()).await.unwrap();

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
    vec![("memory:///dir_src".into(), WatchEventKind::RemoveDir), ("memory:///dir_src/sub".into(), WatchEventKind::RemoveDir), ("memory:///dir_src/sub/item.txt".into(), WatchEventKind::Remove)]
  );
  assert_eq!(
    *lock(&s_dd),
    vec![("memory:///dir_dst".into(), WatchEventKind::CreateDir), ("memory:///dir_dst/sub".into(), WatchEventKind::CreateDir), ("memory:///dir_dst/sub/item.txt".into(), WatchEventKind::Create)]
  );
  assert!(lock(&s_unrel).is_empty() && lock(&s_closed).is_empty());
  for w in [w_from, w_to, w_ds, w_dd, w_unrel] {
    w.dispose();
  }

  // Dropping watcher without dispose breaks Arc cycle and prunes weak refs
  let w_drop = fs2.watch("memory:///to", WatchOptions::default()).unwrap();
  let weak = Arc::downgrade(&w_drop);
  drop(w_drop);
  assert!(weak.upgrade().is_none());
  let raw = Arc::new(cordis_fs::Watcher::new(u("memory:///to/"), WatchOptions::default()));
  let _orphan = mem2.watch(Arc::clone(&raw)).unwrap();
  drop(raw);
  fs2.write_file("to/file.txt", "upd", WriteOptions::default()).await.unwrap();
  let live = fs2.watch("memory:///to/", WatchOptions::default()).unwrap();
  drop(mem2);
  drop(fs2);
  live.dispose();
}

#[tokio::test]
async fn memory_copy_symlink_cross_mount_and_mkdir_symlink_parity() {
  let mem = Arc::new(MemoryFs::new().with_max_entries(6).with_max_file_bytes(32));
  let fs = Fs::with_base_url("memory:///").unwrap();
  let _g = fs.mount("memory:", mem).unwrap();
  fs.mkdir("dir", Default::default()).await.unwrap();
  fs.write_file("dir/orig.txt", "hello world", WriteOptions::default()).await.unwrap();
  assert_eq!(fs.copy("dir/orig.txt", "dir/copy.txt").await.unwrap(), 11);
  assert_eq!(fs.read_text("dir/copy.txt", None).await.unwrap(), "hello world");

  fs.symlink("orig.txt", "dir/link.txt").await.unwrap();
  assert_eq!(fs.read_link("dir/link.txt").await.unwrap(), "orig.txt");
  assert_eq!(fs.stat("dir/link.txt", StatOptions { follow: false }).await.unwrap().entry_type, EntryType::Symlink);
  assert_eq!(fs.stat("dir/link.txt", StatOptions { follow: true }).await.unwrap().entry_type, EntryType::File);
  assert_eq!(fs.realpath("dir/link.txt").await.unwrap().as_str(), "memory:///dir/orig.txt");
  fs.symlink("loop_b", "dir/loop_a").await.unwrap();
  fs.symlink("loop_a", "dir/loop_b").await.unwrap();
  assert_err(fs.read_text("dir/loop_a", None).await, FsErrorCode::InvalidPath);
  assert_err(fs.copy("dir/orig.txt", "dir/over.txt").await, FsErrorCode::Unknown);
  assert_err(fs.symlink("orig.txt", "dir/over_l").await, FsErrorCode::Unknown);

  // Cross-mount rename & copy_stream cleanup / preservation
  let xfs = Fs::new();
  let _ga = xfs.mount("mema:", Arc::new(MemoryFs::new())).unwrap();
  let _gb = xfs.mount("memb:", Arc::new(MemoryFs::new().with_max_file_bytes(16))).unwrap();
  xfs.write_file("mema:///a.txt", "cross-mount", WriteOptions::default()).await.unwrap();
  xfs.rename("mema:///a.txt", "memb:///b.txt").await.unwrap();
  assert!(!xfs.exists("mema:///a.txt").await.unwrap() && xfs.read_text("memb:///b.txt", None).await.unwrap() == "cross-mount");

  xfs.mkdir("mema:///tree/sub", MkdirOptions { recursive: true }).await.unwrap();
  xfs.write_file("mema:///tree/sub/item.txt", "nested", WriteOptions::default()).await.unwrap();
  xfs.symlink("sub/item.txt", "mema:///tree/lnk").await.unwrap();
  xfs.rename("mema:///tree", "memb:///moved").await.unwrap();
  assert_eq!((xfs.read_text("memb:///moved/sub/item.txt", None).await.unwrap().as_str(), xfs.read_link("memb:///moved/lnk").await.unwrap().as_str()), ("nested", "sub/item.txt"));

  xfs.mkdir("mema:///big", Default::default()).await.unwrap();
  xfs.write_file("mema:///big/ok.txt", "ok", WriteOptions::default()).await.unwrap();
  xfs.write_file("mema:///big/too_big.txt", "exceeds 16 bytes limit!", WriteOptions::default()).await.unwrap();
  assert!(xfs.rename("mema:///big", "memb:///partial").await.is_err());
  assert!(!xfs.exists("memb:///partial").await.unwrap() && xfs.exists("mema:///big/too_big.txt").await.unwrap());

  xfs.mkdir("memb:///existing_dir", Default::default()).await.unwrap();
  xfs.write_file("memb:///existing_dir/keep.txt", "precious", WriteOptions::default()).await.unwrap();
  assert_err(xfs.rename("mema:///big", "memb:///existing_dir").await, FsErrorCode::AlreadyExists);
  assert_eq!(xfs.read_text("memb:///existing_dir/keep.txt", None).await.unwrap(), "precious");
  assert_err(xfs.copy("mema:///big/too_big.txt", "memb:///b.txt").await, FsErrorCode::Unknown);
  assert_eq!(xfs.read_text("memb:///b.txt", None).await.unwrap(), "cross-mount");
  assert_err(xfs.copy("mema:///big/ok.txt", "memb:///existing_dir").await, FsErrorCode::IsADirectory);
  assert_eq!(xfs.read_text("memb:///existing_dir/keep.txt", None).await.unwrap(), "precious");

  // Exclusive write under policy rejects dangling/existing leaf symlinks and escaping parent
  let (pfs, _) = mem_fs();
  pfs.mkdir("allowed", Default::default()).await.unwrap();
  pfs.mkdir("outside", Default::default()).await.unwrap();
  pfs.write_file("allowed/existing.txt", "keep", WriteOptions::default()).await.unwrap();
  pfs.symlink("missing.txt", "allowed/dangling.txt").await.unwrap();
  pfs.symlink("existing.txt", "allowed/live.txt").await.unwrap();
  pfs.symlink("/outside", "allowed/escape_dir").await.unwrap();
  let confined = pfs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::ALL)).unwrap();
  let excl = WriteOptions { exclusive: true, ..Default::default() };
  assert_err(confined.write_file("allowed/dangling.txt", "no", excl.clone()).await, FsErrorCode::AlreadyExists);
  assert_err(confined.write_file("allowed/live.txt", "no", excl.clone()).await, FsErrorCode::AlreadyExists);
  assert_err(confined.write_file("allowed/escape_dir/new.txt", "no", excl).await, FsErrorCode::InterceptDenied);
  assert_eq!(pfs.read_text("allowed/existing.txt", None).await.unwrap(), "keep");

  // mkdir symlink resolution parity with LocalFs
  let (mfs, _) = mem_fs();
  mfs.mkdir("dir", Default::default()).await.unwrap();
  mfs.write_file("file.txt", "hello", WriteOptions::default()).await.unwrap();
  for (t, l) in [("dir", "link"), ("file.txt", "file_link"), ("missing", "dangling"), ("loop_b", "loop_a"), ("loop_a", "loop_b")] {
    mfs.symlink(t, l).await.unwrap();
  }
  let (wm, _um, evm) = attach_evs(&mfs, "memory:///dir", WatchOptions::default());
  mfs.mkdir("link/sub", MkdirOptions { recursive: false }).await.unwrap();
  mfs.mkdir("link/a/b", MkdirOptions { recursive: true }).await.unwrap();
  assert_eq!(*lock(&evm), vec![("memory:///link/sub".into(), WatchEventKind::CreateDir), ("memory:///link/a/b".into(), WatchEventKind::CreateDir)]);
  wm.dispose();
  mfs.mkdir("link", MkdirOptions { recursive: true }).await.unwrap();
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
    assert_err(mfs.mkdir(p, MkdirOptions { recursive: rec }).await, code);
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
    lfs.mkdir(tmp.url("link/sub"), MkdirOptions { recursive: false }).await.unwrap();
    lfs.mkdir(tmp.url("link/a/b"), MkdirOptions { recursive: true }).await.unwrap();
    lfs.mkdir(tmp.url("link"), MkdirOptions { recursive: true }).await.unwrap();
    for (p, rec, code) in &cases[..cases.len() - 1] {
      assert_err(lfs.mkdir(tmp.url(p), MkdirOptions { recursive: *rec }).await, *code);
    }
    assert!(!tmp.join("missing").exists());
  }
}

#[tokio::test]
async fn memory_truncate_and_set_times_quotas_watch_and_policy() {
  let mem = Arc::new(MemoryFs::new().with_max_file_bytes(16).with_max_total_bytes(24));
  let fs = Fs::new();
  fs.mount("memory:", mem).unwrap().detach();
  fs.mkdir("memory:///dir", Default::default()).await.unwrap();
  fs.write_file("memory:///dir/a.txt", "hello world", WriteOptions::default()).await.unwrap();
  fs.write_file("memory:///dir/b.txt", "12345678", WriteOptions::default()).await.unwrap();

  let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
  let ec = Arc::clone(&events);
  let w = fs.watch("memory:///dir", WatchOptions::default()).unwrap();
  let _u = w.on_event(move |ev| lock(&ec).push(ev));

  let s0 = fs.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap();
  fs.truncate("memory:///dir/a.txt", 5).await.unwrap();
  assert_eq!(fs.read_bytes("memory:///dir/a.txt", None).await.unwrap(), b"hello");
  let s1 = fs.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap();
  assert_ne!(s1.version, s0.version);

  fs.file("memory:///dir/a.txt").unwrap().truncate(8).await.unwrap();
  assert_eq!(fs.read_bytes("memory:///dir/a.txt", None).await.unwrap(), b"hello\0\0\0");
  assert_err(fs.truncate("memory:///dir/a.txt", 17).await, FsErrorCode::Unknown);
  fs.truncate("memory:///dir/a.txt", 16).await.unwrap();
  assert_err(fs.truncate("memory:///dir/b.txt", 9).await, FsErrorCode::Unknown);
  fs.truncate("memory:///dir/a.txt", 0).await.unwrap();
  fs.truncate("memory:///dir/b.txt", 16).await.unwrap();
  assert_err(fs.truncate("memory:///dir", 0).await, FsErrorCode::IsADirectory);
  assert_err(fs.truncate("memory:///dir/", 0).await, FsErrorCode::IsADirectory);
  assert_err(fs.truncate("memory:///dir/missing.txt", 0).await, FsErrorCode::NotFound);

  let bt = fs.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap();
  fs.set_times("memory:///dir/a.txt", FileTimes { accessed_ms: Some(1_700_000_000_000), modified_ms: Some(1_700_000_123_456) }).await.unwrap();
  let ap = fs.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap();
  assert_eq!(ap.mtime_ms, 1_700_000_123_456);
  assert_ne!(ap.version, bt.version);
  fs.file("memory:///dir/a.txt").unwrap().set_times(FileTimes { accessed_ms: Some(-5_000), modified_ms: Some(-86_400_500) }).await.unwrap();
  assert_eq!(fs.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap().mtime_ms, -86_400_500);
  fs.set_times("memory:///dir/a.txt", FileTimes { accessed_ms: Some(1234), modified_ms: None }).await.unwrap();
  assert_eq!(fs.stat("memory:///dir/a.txt", StatOptions::default()).await.unwrap().mtime_ms, -86_400_500);
  assert_err(fs.set_times("memory:///dir/missing.txt", FileTimes::default()).await, FsErrorCode::NotFound);
  assert!(lock(&events).len() >= 7 && lock(&events).iter().all(|e| e.kind == WatchEventKind::Modify));

  let ro = fs.with_intercept(FsIntercept::allow("memory:///dir/", FsPermissionSet::READ)).unwrap();
  assert_err(ro.truncate("memory:///dir/a.txt", 0).await, FsErrorCode::InterceptDenied);
  assert_err(ro.set_times("memory:///dir/a.txt", FileTimes { accessed_ms: None, modified_ms: Some(1000) }).await, FsErrorCode::InterceptDenied);
}
