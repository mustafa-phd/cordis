use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_fs::local::LocalFs;
use cordis_fs::{
  BoxFuture, ByteStream, EntryType, FileTimes, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, MkdirOptions, OpContext, ReadOptions, ResolveAndStatResult, StatOptions, Stats,
  TransferOptions, WatchOptions, WriteOptions, bytes_stream, collect_stream, is_temporary_file,
};
use futures_util::StreamExt;
use url::Url;

use crate::common::{ResolveStatProvider, TempDir, assert_err, local_fs, u};
use crate::conformance::{ConformanceCapabilities, ConformanceConditional, ConformanceFixture, ConformanceHarness};

const CHUNK_SIZE: usize = 256 * 1024;

struct LocalFsHarness;

impl ConformanceHarness for LocalFsHarness {
  fn setup(&self) -> BoxFuture<'_, ConformanceFixture> {
    Box::pin(async {
      let dir = TempDir::new("conf");
      let base = dir.url("");
      let fs = local_fs();
      ConformanceFixture::new(
        fs,
        base,
        ConformanceCapabilities {
          symlink: true,
          exclusive: true,
          atomic: true,
          conditional: ConformanceConditional { stat: true, read: true, write: true, atomic_write: true },
          windows: cfg!(windows),
        },
      )
      .with_teardown(move || drop(dir))
    })
  }
}

define_conformance_tests!(local_fs, LocalFsHarness);

fn assert_no_temp_files(dir: &std::path::Path) {
  for entry in std::fs::read_dir(dir).unwrap() {
    let name = entry.unwrap().file_name().to_string_lossy().into_owned();
    assert!(!is_temporary_file(&name), "unexpected temp file: {name}");
  }
}

#[cfg(unix)]
#[tokio::test]
async fn local_fifo_nonblocking_reads_writes_and_version_mismatch() {
  use std::io::{Read, Write};

  let dir = TempDir::new("fifo");
  dir.mkdir("allowed");
  let fifo_path = dir.join("allowed/pipe.fifo");
  assert!(std::process::Command::new("mkfifo").arg(&fifo_path).status().unwrap().success());
  dir.symlink("pipe.fifo", "allowed/pipe_link.fifo");
  dir.write("allowed/a.txt", "foo");

  let (fs, local) = (local_fs(), LocalFs::new());
  let confined = fs.with_intercept(FsIntercept::allow(dir.url("allowed/").as_str(), FsPermissionSet::ALL)).unwrap();
  let (fifo_url, link_url) = (dir.url("allowed/pipe.fifo"), dir.url("allowed/pipe_link.fifo"));
  let ver = fs.stat(dir.url("allowed/a.txt"), StatOptions::default()).await.unwrap().version.unwrap();
  let dl = Duration::from_secs(2);
  let unc = OpContext::unconfined();

  // Unconfined without peer fails immediately without blocking
  for (opts, exp) in [
    (ReadOptions::default(), FsErrorCode::NotSupported),
    (ReadOptions { start: Some(300_000), end: None, if_match: None }, FsErrorCode::NotSupported),
    (ReadOptions { if_match: Some(ver.clone()), ..Default::default() }, FsErrorCode::VersionMismatch),
  ] {
    assert_eq!(tokio::time::timeout(dl, local.read(fifo_url.clone(), opts, &unc)).await.unwrap().err().unwrap().code, exp);
  }
  for (opts, exp) in [(TransferOptions::default(), FsErrorCode::NotSupported), (TransferOptions { if_match: Some(ver.clone()), ..Default::default() }, FsErrorCode::VersionMismatch)] {
    assert_err(tokio::time::timeout(dl, local.write(fifo_url.clone(), bytes_stream(b"abc".to_vec()), opts, &unc)).await.unwrap(), exp);
  }

  // Confined (direct & via in-root symlink) without peer fails immediately
  for target in [&fifo_url, &link_url] {
    assert_err(tokio::time::timeout(dl, confined.read_bytes(target, None)).await.unwrap(), FsErrorCode::NotSupported);
    assert_err(tokio::time::timeout(dl, confined.read_bytes(target, Some(ver.clone()))).await.unwrap(), FsErrorCode::VersionMismatch);
    assert_err(tokio::time::timeout(dl, confined.write_file(target, b"abc".as_slice(), WriteOptions::default())).await.unwrap(), FsErrorCode::NotSupported);
    assert_err(
      tokio::time::timeout(dl, confined.write_file(target, b"abc".as_slice(), WriteOptions { if_match: Some(ver.clone()), ..Default::default() })).await.unwrap(),
      FsErrorCode::VersionMismatch,
    );
  }

  // Active peer with queued bytes: reads/writes reject without consuming or appending bytes
  let mut rw = std::fs::OpenOptions::new().read(true).write(true).open(&fifo_path).unwrap();
  rw.write_all(b"keep").unwrap();
  assert_err(fs.file(fifo_url.clone()).unwrap().slice(Some(0), Some(2)).text(None).await, FsErrorCode::NotSupported);
  assert_err(tokio::time::timeout(dl, confined.read_bytes(&fifo_url, None)).await.unwrap(), FsErrorCode::NotSupported);
  assert_err(tokio::time::timeout(dl, confined.write_file(&fifo_url, b"drop".as_slice(), WriteOptions::default())).await.unwrap(), FsErrorCode::NotSupported);
  let mut buf = [0u8; 4];
  rw.read_exact(&mut buf).unwrap();
  assert_eq!(&buf, b"keep");
}

#[tokio::test]
async fn realpath_and_resolve_and_stat_edge_cases() {
  let dir = TempDir::new("realpath-rs");
  dir.mkdir("sub");
  dir.write("sub/hello.txt", "hello world");
  let (fs, local) = (local_fs(), LocalFs::new());
  let unc = OpContext::unconfined();
  let (file_url, dir_url) = (dir.url("sub/hello.txt"), dir.url("sub/"));
  let canon_file = std::fs::canonicalize(dir.join("sub/hello.txt")).unwrap();
  let canon_sub = std::fs::canonicalize(dir.join("sub")).unwrap();

  assert_eq!(local.realpath(file_url.clone(), &unc).await.unwrap().url.to_file_path().unwrap(), canon_file);
  assert_eq!(local.realpath(dir_url.clone(), &unc).await.unwrap().url.to_file_path().unwrap(), canon_sub);
  assert_err(local.realpath(u(&format!("{file_url}/")), &unc).await, FsErrorCode::NotADirectory);

  let r = local.resolve_and_stat(file_url.clone(), true, &unc).await.unwrap();
  assert_eq!((r.url.to_file_path().unwrap(), r.stats.entry_type, r.stats.size, r.stats.version.is_some()), (canon_file.clone(), EntryType::File, 11, true));
  let dr = local.resolve_and_stat(dir_url, true, &unc).await.unwrap();
  assert_eq!((dr.url.to_file_path().unwrap(), dr.stats.entry_type), (canon_sub.clone(), EntryType::Directory));
  assert_err(local.resolve_and_stat(u(&format!("{file_url}/")), true, &unc).await, FsErrorCode::NotADirectory);

  let miss_err = assert_err(local.resolve_and_stat(dir.url("sub/missing.txt"), true, &unc).await, FsErrorCode::NotFound);
  assert_eq!(miss_err.url.unwrap().to_file_path().unwrap(), canon_sub.join("missing.txt"));

  #[cfg(unix)]
  {
    let canon_dir = std::fs::canonicalize(dir.path()).unwrap();
    dir.symlink("missing/", "slash");
    assert!(fs.realpath(dir.url("slash")).await.unwrap().as_str().ends_with("/missing/"));

    dir.symlink("loop_b", "loop_a");
    dir.symlink("loop_a", "loop_b");
    let loop_url = dir.url("loop_a");
    assert_err(fs.realpath(loop_url.clone()).await, FsErrorCode::InvalidPath);
    assert_err(local.stat(loop_url.clone(), true, &unc).await, FsErrorCode::InvalidPath);
    assert_eq!(local.read(loop_url.clone(), ReadOptions::default(), &unc).await.err().unwrap().code, FsErrorCode::InvalidPath);
    assert_eq!(local.stat(loop_url, false, &unc).await.unwrap().entry_type, EntryType::Symlink);

    dir.symlink("sub/hello.txt", "alias.txt");
    let alias_url = dir.url("alias.txt");
    let lr = local.resolve_and_stat(alias_url.clone(), true, &unc).await.unwrap();
    assert_eq!((lr.url.to_file_path().unwrap(), lr.stats.size), (canon_file, 11));
    let lnf = local.resolve_and_stat(alias_url.clone(), false, &unc).await.unwrap();
    assert_eq!((lnf.url.to_file_path().unwrap(), lnf.stats.entry_type), (canon_dir.join("alias.txt"), EntryType::Symlink));
    assert_err(local.resolve_and_stat(u(&format!("{alias_url}/")), false, &unc).await, FsErrorCode::NotADirectory);

    dir.symlink("sub", "sub-link");
    let dlnf = local.resolve_and_stat(dir.url("sub-link"), false, &unc).await.unwrap();
    assert_eq!((dlnf.url.to_file_path().unwrap(), dlnf.stats.entry_type), (canon_dir.join("sub-link"), EntryType::Symlink));

    dir.symlink("sub/does-not-exist.txt", "dangling.txt");
    let dnf = local.resolve_and_stat(dir.url("dangling.txt"), false, &unc).await.unwrap();
    assert_eq!((dnf.url.to_file_path().unwrap(), dnf.stats.entry_type), (canon_dir.join("dangling.txt"), EntryType::Symlink));

    dir.symlink("hello.txt", "sub/nested-link");
    let nr = local.resolve_and_stat(dir.url("sub-link/nested-link"), false, &unc).await.unwrap();
    assert_eq!((nr.url.to_file_path().unwrap(), nr.stats.entry_type), (canon_sub.join("nested-link"), EntryType::Symlink));

    let me1 = assert_err(local.resolve_and_stat(dir.url("sub-link/nope.txt"), true, &unc).await, FsErrorCode::NotFound);
    assert_eq!(me1.url.unwrap().to_file_path().unwrap(), canon_sub.join("nope.txt"));
    let me2 = assert_err(local.resolve_and_stat(dir.url("sub-link/missing_parent/leaf.txt"), false, &unc).await, FsErrorCode::NotFound);
    assert_eq!(me2.url.unwrap().to_file_path().unwrap(), canon_sub.join("missing_parent/leaf.txt"));
  }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn local_invalid_utf8_symlink_and_readdir_mid_batch_error() {
  use std::ffi::OsStr;
  use std::os::unix::ffi::OsStrExt;
  use std::os::unix::fs::symlink;

  let dir = TempDir::new("utf8");
  let (fs, local) = (local_fs(), LocalFs::new());
  symlink(OsStr::from_bytes(&[0x61, 0xff, 0x62]), dir.join("bad_link")).unwrap();
  assert_err(fs.realpath(dir.url("bad_link")).await, FsErrorCode::InvalidPath);

  let dir2 = TempDir::new("readdir-mid-err");
  for i in 0..20 {
    dir2.write(format!("valid-{i:02}.txt"), "ok");
  }
  std::fs::write(dir2.join(OsStr::from_bytes(&[b'b', b'a', b'd', b'-', 0x80, 0xfe])), b"bad").unwrap();
  assert_err(fs.readdir(dir2.url("")).await, FsErrorCode::InvalidPath);

  let mut stream = local.readdir(dir2.url(""), &OpContext::unconfined()).await.unwrap();
  let mut saw_error = false;
  while let Some(item) = stream.next().await {
    match item {
      Ok(entry) => assert!(entry.name.starts_with("valid-")),
      Err(err) => {
        assert_eq!(err.code, FsErrorCode::InvalidPath);
        saw_error = true;
        break;
      }
    }
  }
  assert!(saw_error);
  assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn local_single_file_watch_atomic_rename_and_permissions_host_rejection() {
  let dir = TempDir::new("watch-perms");
  dir.write("a.txt", "initial");
  let fs = local_fs();

  let (tx, rx) = tokio::sync::oneshot::channel::<Url>();
  let cell = Arc::new(Mutex::new(Some(tx)));
  let w = fs.watch(dir.url("a.txt"), WatchOptions::default()).unwrap();
  assert!(w.is_ready());
  let _u = w.on_change(move |url| {
    if let Some(tx) = cell.lock().unwrap().take() {
      let _ = tx.send(url);
    }
  });
  fs.file(dir.url("a.txt")).unwrap().write("replaced", WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
  assert!(tokio::time::timeout(Duration::from_secs(3), rx).await.unwrap().unwrap().as_str().ends_with("/a.txt"));
  w.dispose();

  #[cfg(unix)]
  {
    dir.mkdir("a");
    let fs_sub = Fs::new();
    fs_sub.mount(dir.url("a/").as_str(), Arc::new(LocalFs::new())).unwrap().detach();
    fs_sub.file(dir.url("a/script.sh")).unwrap().write("#!/bin/sh\n", WriteOptions { mode: Some(0o751), ..Default::default() }).await.unwrap();
    let st = fs_sub.stat(dir.url("a/script.sh"), StatOptions::default()).await.unwrap();
    assert_eq!((st.mode, st.ino.is_some(), st.dev.is_some()), (Some(0o751), true, true));
    assert_err(fs.file("file://host/a.txt").unwrap().text(None).await, FsErrorCode::InvalidPath);
  }
}

#[tokio::test]
async fn local_readdir_eager_errors_before_polling() {
  let provider = LocalFs::new();
  let unc = OpContext::unconfined();

  #[cfg(unix)]
  if let Some(unreadable_dir) = std::env::var_os("CORDIS_FS_TEST_UNREADABLE_DIR") {
    let url = Url::from_directory_path(std::path::PathBuf::from(unreadable_dir)).unwrap();
    assert_eq!(provider.readdir(url, &unc).await.err().unwrap().code, FsErrorCode::PermissionDenied);
    return;
  }

  let dir = TempDir::new("readdir-eager-err");
  dir.write("file.txt", "hello");
  assert_eq!(provider.readdir(dir.url("does-not-exist/"), &unc).await.err().unwrap().code, FsErrorCode::NotFound);
  assert_eq!(provider.readdir(dir.url("file.txt"), &unc).await.err().unwrap().code, FsErrorCode::NotADirectory);
  assert_eq!(provider.readdir(u("memory:///tmp/"), &unc).await.err().unwrap().code, FsErrorCode::InvalidPath);

  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;

    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let secret = dir.mkdir("no-read");
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
    let _restore = crate::common::ModeRestore(secret.clone(), 0o755);

    if provider.readdir(dir.url("no-read/"), &unc).await.is_ok() {
      let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "local_ops_tests::local_readdir_eager_errors_before_polling", "--nocapture"])
        .env("CORDIS_FS_TEST_UNREADABLE_DIR", &secret)
        .uid(65534)
        .gid(65534)
        .output()
        .unwrap();
      assert!(out.status.success(), "re-exec failed: {}", String::from_utf8_lossy(&out.stderr));
    }
  }
}

#[tokio::test]
async fn local_readdir_lazy_batched_streaming_and_early_drop() {
  let dir = TempDir::new("readdir-batched");
  for i in 0..300usize {
    dir.write(format!("file-{i:04}.txt"), b"");
  }
  dir.mkdir("subdir");
  #[cfg(unix)]
  dir.symlink("file-0000.txt", "link.txt");

  let provider = LocalFs::new();
  let unc = OpContext::unconfined();
  let mut stream = provider.readdir(dir.url(""), &unc).await.unwrap();
  let mut seen = HashMap::new();
  while let Some(item) = stream.next().await {
    let e = item.unwrap();
    seen.insert(e.name, e.entry_type);
  }
  assert_eq!(seen.len(), if cfg!(unix) { 302 } else { 301 });
  assert_eq!(seen.get("subdir"), Some(&EntryType::Directory));
  assert_eq!(seen.get("file-0000.txt"), Some(&EntryType::File));
  assert_eq!(seen.get("file-0299.txt"), Some(&EntryType::File));
  #[cfg(unix)]
  assert_eq!(seen.get("link.txt"), Some(&EntryType::Symlink));

  drop(provider.readdir(dir.url(""), &unc).await.unwrap());
  let mut early = provider.readdir(dir.url(""), &unc).await.unwrap();
  assert!(!early.next().await.unwrap().unwrap().name.is_empty());
  drop(early);
}

#[tokio::test]
async fn local_read_streaming_chunking_bounds_ranges_and_early_drop() {
  let dir = TempDir::new("local-read-all");
  let local = LocalFs::new();
  let unc = OpContext::unconfined();

  // 1. Bounded buffer capacity, empty EOF, range clamp, start >= len, if_match
  let tiny = b"hello bounded read";
  dir.write("tiny.txt", tiny);
  dir.write("empty.txt", b"");
  let tiny_url = dir.url("tiny.txt");
  let res = local.read(tiny_url.clone(), ReadOptions::default(), &unc).await.unwrap();
  let ver = res.version.clone().unwrap();
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect().await;
  assert_eq!((chunks.len(), chunks[0].as_slice(), chunks[0].capacity()), (1, tiny.as_slice(), tiny.len()));

  let empty_res = local.read(dir.url("empty.txt"), ReadOptions::default(), &unc).await.unwrap();
  assert!(empty_res.version.is_some() && empty_res.stream.collect::<Vec<_>>().await.is_empty());

  let clamped: Vec<Vec<u8>> = local.read(tiny_url.clone(), ReadOptions { start: Some(6), end: Some(10_000), if_match: None }, &unc).await.unwrap().stream.map(|r| r.unwrap()).collect().await;
  assert_eq!((clamped.len(), clamped[0].as_slice(), clamped[0].capacity()), (1, &tiny[6..], tiny.len() - 6));

  let past = local.read(tiny_url.clone(), ReadOptions { start: Some(100), end: Some(200), if_match: None }, &unc).await.unwrap();
  assert_eq!(past.version.as_deref(), Some(ver.as_str()));
  assert!(past.stream.collect::<Vec<_>>().await.is_empty());

  assert_eq!(collect_stream(local.read(tiny_url.clone(), ReadOptions { if_match: Some(ver), ..Default::default() }, &unc).await.unwrap().stream).await.unwrap(), tiny);
  assert_eq!(local.read(tiny_url, ReadOptions { if_match: Some("stale".into()), ..Default::default() }, &unc).await.err().unwrap().code, FsErrorCode::VersionMismatch);

  // 2. Small, exact CHUNK_SIZE, 2*CHUNK_SIZE+tail, and 6*CHUNK_SIZE+tail chunking
  for (name, len, exp_chunks) in [
    ("small.bin", 4096, vec![4096]),
    ("exact.bin", CHUNK_SIZE, vec![CHUNK_SIZE]),
    ("med.bin", CHUNK_SIZE * 2 + 12_345, vec![CHUNK_SIZE, CHUNK_SIZE, 12_345]),
    ("batched.bin", CHUNK_SIZE * 6 + 1234, vec![CHUNK_SIZE, CHUNK_SIZE, CHUNK_SIZE, CHUNK_SIZE, CHUNK_SIZE, CHUNK_SIZE, 1234]),
  ] {
    let data: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    dir.write(name, &data);
    let chunks: Vec<Vec<u8>> = local.read(dir.url(name), ReadOptions::default(), &unc).await.unwrap().stream.map(|r| r.unwrap()).collect().await;
    assert_eq!(chunks.iter().map(Vec::len).collect::<Vec<_>>(), exp_chunks);
    assert_eq!(chunks.into_iter().flatten().collect::<Vec<_>>(), data);
  }

  // 3. Ranged reads across 1, 2, 3, and 6 chunks + early drops
  let big_len = CHUNK_SIZE * 6 + 1234;
  let big_data: Vec<u8> = (0..big_len).map(|i| ((i * 31 + 7) % 251) as u8).collect();
  let big_url = dir.url("batched.bin");
  for (start, end, exp_chunks) in [
    (100usize, 8292usize, vec![8192]),
    (1000, CHUNK_SIZE + 5000, vec![CHUNK_SIZE, 4000]),
    (200_000, 900_000, vec![CHUNK_SIZE, CHUNK_SIZE, 700_000 - 2 * CHUNK_SIZE]),
    (500, 500 + CHUNK_SIZE * 5 + 1000, vec![CHUNK_SIZE, CHUNK_SIZE, CHUNK_SIZE, CHUNK_SIZE, CHUNK_SIZE, 1000]),
  ] {
    let chunks: Vec<Vec<u8>> =
      local.read(big_url.clone(), ReadOptions { start: Some(start as i64), end: Some(end as i64), if_match: None }, &unc).await.unwrap().stream.map(|r| r.unwrap()).collect().await;
    assert_eq!(chunks.iter().map(Vec::len).collect::<Vec<_>>(), exp_chunks);
    assert_eq!(chunks.into_iter().flatten().collect::<Vec<_>>(), big_data[start..end]);
  }

  for _ in 0..4 {
    drop(local.read(big_url.clone(), ReadOptions::default(), &unc).await.unwrap());
    let mut s = local.read(big_url.clone(), ReadOptions::default(), &unc).await.unwrap().stream;
    assert_eq!(s.next().await.unwrap().unwrap(), big_data[..CHUNK_SIZE]);
    assert_eq!(s.next().await.unwrap().unwrap(), big_data[CHUNK_SIZE..CHUNK_SIZE * 2]);
    drop(s);
  }
}

#[tokio::test]
async fn local_write_sync_batched_and_native_atomic() {
  let dir = TempDir::new("local-write-all");
  let allowed = dir.mkdir("allowed");
  dir.mkdir("outside");
  dir.write("outside/secret.txt", b"untouched");

  let (fs, local) = (local_fs(), LocalFs::new());
  let unc = OpContext::unconfined();
  assert!(local.capabilities().atomic);

  // 1. Direct, append, and provider writes with sync: true/false
  for (name, sync) in [("ds.txt", true), ("dn.txt", false)] {
    fs.write_file(dir.url(name), "base", WriteOptions { sync, ..Default::default() }).await.unwrap();
    fs.append_file(dir.url(name), "+tail", WriteOptions { sync, ..Default::default() }).await.unwrap();
    assert_eq!(dir.read(name), b"base+tail");
  }
  local.write(dir.url("prov.txt"), bytes_stream(b"prov".to_vec()), TransferOptions { sync: true, ..Default::default() }, &unc).await.unwrap();
  assert_eq!(dir.read("prov.txt"), b"prov");

  // 2. Batched multi-chunk writes (512 KiB small chunks, 10 KiB tail, mixed) + exclusive mid-stream error cleanup
  let small_chunks: Vec<Vec<u8>> = (0..128usize).map(|i| vec![(i % 251) as u8; 4096]).collect();
  let exp_512k: Vec<u8> = small_chunks.iter().flatten().copied().collect();
  for (name, sync) in [("b-nosync.bin", false), ("b-sync.bin", true)] {
    let stream: ByteStream = Box::pin(futures_util::stream::iter(small_chunks.clone().into_iter().map(Ok)));
    local.write(dir.url(name), stream, TransferOptions { sync, ..Default::default() }, &unc).await.unwrap();
    assert_eq!(dir.read(name), exp_512k);
  }
  let tail_chunks: Vec<Vec<u8>> = (0..10usize).map(|i| vec![(i + 1) as u8; 1024]).collect();
  let exp_tail: Vec<u8> = tail_chunks.iter().flatten().copied().collect();
  local.write(dir.url("tail.bin"), Box::pin(futures_util::stream::iter(tail_chunks.into_iter().map(Ok))), TransferOptions { sync: true, ..Default::default() }, &unc).await.unwrap();
  assert_eq!(dir.read("tail.bin"), exp_tail);

  let mixed = vec![vec![0xAAu8; CHUNK_SIZE + 17], vec![0xBBu8; 3000], vec![0xCCu8; CHUNK_SIZE], vec![0xDDu8; 512]];
  let exp_mixed: Vec<u8> = mixed.iter().flatten().copied().collect();
  local.write(dir.url("mixed.bin"), Box::pin(futures_util::stream::iter(mixed.into_iter().map(Ok))), TransferOptions::default(), &unc).await.unwrap();
  assert_eq!(dir.read("mixed.bin"), exp_mixed);

  let fail_stream: ByteStream = Box::pin(futures_util::stream::iter(vec![Ok(vec![0x11; 4096]), Ok(vec![0x22; CHUNK_SIZE]), Err(FsError::new(FsErrorCode::Unknown, None, "injected"))]));
  assert_err(local.write(dir.url("excl-fail.bin"), fail_stream, TransferOptions { exclusive: true, ..Default::default() }, &unc).await, FsErrorCode::Unknown);
  assert!(!dir.join("excl-fail.bin").exists());

  // 3. Native atomic create, exclusive, if_match, mode preservation, dir/trailing-slash rejection
  let target_url = dir.url("allowed/atomic.bin");
  fs.write_file(&target_url, b"v1".as_slice(), WriteOptions { atomic: true, exclusive: true, sync: true, mode: Some(0o640), ..Default::default() }).await.unwrap();
  let ver1 = fs.stat(&target_url, StatOptions::default()).await.unwrap().version.unwrap();
  assert_eq!(dir.read("allowed/atomic.bin"), b"v1");
  #[cfg(unix)]
  assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(dir.join("allowed/atomic.bin")).unwrap().permissions()) & 0o777, 0o640);

  assert_err(fs.write_file(&target_url, b"clobber".as_slice(), WriteOptions { atomic: true, exclusive: true, ..Default::default() }).await, FsErrorCode::AlreadyExists);
  assert_err(fs.write_file(&target_url, b"stale".as_slice(), WriteOptions { atomic: true, if_match: Some("bad".into()), ..Default::default() }).await, FsErrorCode::VersionMismatch);
  assert_eq!(dir.read("allowed/atomic.bin"), b"v1");

  let big: Vec<u8> = (0..(CHUNK_SIZE + 4096)).map(|i| (i % 251) as u8).collect();
  fs.write_file(&target_url, big.as_slice(), WriteOptions { atomic: true, if_match: Some(ver1), ..Default::default() }).await.unwrap();
  assert_eq!(dir.read("allowed/atomic.bin"), big);
  #[cfg(unix)]
  assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(dir.join("allowed/atomic.bin")).unwrap().permissions()) & 0o777, 0o640);

  assert_err(local.write(u(&format!("{target_url}/")), bytes_stream(b"x".to_vec()), WriteOptions { atomic: true, ..Default::default() }, &unc).await, FsErrorCode::IsADirectory);
  assert_err(fs.write_file(dir.url("allowed/"), b"x".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::IsADirectory);

  #[cfg(unix)]
  {
    let confined = fs.with_intercept(FsIntercept::allow(dir.url("allowed/").as_str(), FsPermissionSet::ALL)).unwrap();
    dir.symlink("atomic.bin", "allowed/in_root.bin");
    confined.write_file(dir.url("allowed/in_root.bin"), b"via-link".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
    assert_eq!(dir.read("allowed/atomic.bin"), b"via-link");

    dir.symlink(dir.join("outside/secret.txt"), "allowed/escape.bin");
    assert_err(confined.write_file(dir.url("allowed/escape.bin"), b"pwned".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
    assert_eq!(dir.read("outside/secret.txt"), b"untouched");

    let single = fs.with_intercept(FsIntercept::allow(target_url.as_str(), FsPermissionSet::WRITE)).unwrap();
    assert_err(single.write_file(&target_url, b"denied".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
    assert_eq!(dir.read("allowed/atomic.bin"), b"via-link");
  }

  assert_no_temp_files(dir.path());
  assert_no_temp_files(&allowed);
}

#[tokio::test]
async fn mkdir_recursive_under_missing_writable_policy_root_and_non_recursive_not_found() {
  let dir = TempDir::new("mkdir-missing-root");
  let base_canon = std::fs::canonicalize(dir.path()).unwrap();
  let base_fs = local_fs();

  let missing_root = base_canon.join("workspace");
  let fs = base_fs.with_intercept(FsIntercept::allow(Url::from_directory_path(&missing_root).unwrap().as_str(), FsPermissionSet::ALL)).unwrap();

  assert_err(fs.mkdir(Url::from_file_path(missing_root.join("child")).unwrap(), MkdirOptions { recursive: false }).await, FsErrorCode::NotFound);
  assert!(!missing_root.exists());

  let deep = missing_root.join("a/b/c");
  fs.mkdir(Url::from_file_path(&deep).unwrap(), MkdirOptions { recursive: true }).await.unwrap();
  assert!(deep.is_dir());
  assert_err(fs.mkdir(Url::from_file_path(missing_root.join("no_parent/leaf")).unwrap(), MkdirOptions { recursive: false }).await, FsErrorCode::NotFound);

  // Recursive mkdir creating policy root itself + idempotency + non-recursive AlreadyExists
  let self_root = base_canon.join("self-root");
  let self_url = Url::from_directory_path(&self_root).unwrap();
  let self_fs = base_fs.with_intercept(FsIntercept::allow(self_url.as_str(), FsPermissionSet::ALL)).unwrap();
  self_fs.mkdir(self_url.clone(), MkdirOptions { recursive: true }).await.unwrap();
  self_fs.mkdir(self_url.clone(), MkdirOptions { recursive: true }).await.unwrap();
  assert_err(self_fs.mkdir(self_url, MkdirOptions { recursive: false }).await, FsErrorCode::AlreadyExists);

  // Concurrent recursive mkdir on missing policy root
  let race_root = base_canon.join("race-root");
  let race_url = Url::from_directory_path(&race_root).unwrap();
  let race_fs = Arc::new(base_fs.with_intercept(FsIntercept::allow(race_url.as_str(), FsPermissionSet::ALL)).unwrap());
  let handles: Vec<_> = (0..8usize)
    .map(|i| {
      let f = Arc::clone(&race_fs);
      let url = if i % 2 == 0 { race_url.clone() } else { Url::from_file_path(race_root.join(format!("b_{i}/leaf"))).unwrap() };
      tokio::spawn(async move { f.mkdir(url, MkdirOptions { recursive: true }).await })
    })
    .collect();
  for h in handles {
    h.await.unwrap().unwrap();
  }
  assert!((1..8).step_by(2).all(|i| race_root.join(format!("b_{i}/leaf")).is_dir()));
}

#[tokio::test]
async fn resolve_and_stat_batch_local_depth5_and_custom_provider() {
  let dir = TempDir::new("batch-stat");
  dir.mkdir("root/docs");
  dir.mkdir("root/d1/d2/d3/d4/d5/sub");
  dir.write("outside.txt", b"secret");
  dir.write("root/app.js", b"console.log(1);");
  dir.write("root/docs/index.html", b"<h1>docs</h1>");
  dir.write("root/d1/d2/d3/d4/d5/leaf.txt", b"depth-five-data");
  #[cfg(unix)]
  {
    dir.symlink(dir.join("outside.txt"), "root/escape.txt");
    dir.symlink("leaf.txt", "root/d1/d2/d3/d4/d5/leaf_link.txt");
  }

  let base_fs = local_fs();
  let root_url = dir.url("root/");
  let confined = base_fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::READ)).unwrap();

  let (missing, app, docs_idx) = (dir.url("root/missing.br"), dir.url("root/app.js"), dir.url("root/docs/index.html"));
  let r = confined.resolve_and_stat_batch(&[missing.clone(), app.clone(), docs_idx.clone()], StatOptions::default()).await.unwrap();
  assert_eq!(
    (r.len(), r[0].as_ref().unwrap_err().code, r[1].as_ref().unwrap().stats.entry_type, r[2].as_ref().unwrap().stats.entry_type),
    (3, FsErrorCode::NotFound, EntryType::File, EntryType::File)
  );

  let r2 = confined.resolve_and_stat_batch(&[dir.url("root/docs"), docs_idx], StatOptions::default()).await.unwrap();
  assert_eq!((r2[0].as_ref().unwrap().stats.entry_type, r2[1].as_ref().unwrap().stats.entry_type), (EntryType::Directory, EntryType::File));
  assert_err(confined.resolve_and_stat_batch(&[app.clone(), dir.url("outside.txt")], StatOptions::default()).await, FsErrorCode::InterceptDenied);

  #[cfg(unix)]
  {
    let r_esc = confined.resolve_and_stat_batch(&[missing.clone(), dir.url("root/escape.txt"), app], StatOptions::default()).await.unwrap();
    assert_eq!(
      (r_esc[0].as_ref().unwrap_err().code, r_esc[1].as_ref().unwrap_err().code, r_esc[2].as_ref().unwrap().stats.entry_type),
      (FsErrorCode::NotFound, FsErrorCode::InterceptDenied, EntryType::File)
    );
  }

  // Depth-5 confined batch (follow: true & follow: false)
  let mut d5_urls = vec![root_url, dir.url("root/d1/d2/d3/d4/d5/leaf.txt"), dir.url("root/d1/d2/d3/d4/d5/sub/"), dir.url("root/d1/d2/d3/d4/d5/missing.txt")];
  #[cfg(unix)]
  d5_urls.push(dir.url("root/d1/d2/d3/d4/d5/leaf_link.txt"));
  let canon_leaf = std::fs::canonicalize(dir.join("root/d1/d2/d3/d4/d5/leaf.txt")).unwrap();

  let fr = confined.resolve_and_stat_batch(&d5_urls, StatOptions { follow: true }).await.unwrap();
  assert_eq!(
    (fr[0].as_ref().unwrap().stats.entry_type, fr[1].as_ref().unwrap().stats.size, fr[2].as_ref().unwrap().stats.entry_type, fr[3].as_ref().unwrap_err().code),
    (EntryType::Directory, 15, EntryType::Directory, FsErrorCode::NotFound)
  );
  assert_eq!(fr[1].as_ref().unwrap().url.to_file_path().unwrap(), canon_leaf);
  #[cfg(unix)]
  assert_eq!((fr[4].as_ref().unwrap().url.to_file_path().unwrap(), fr[4].as_ref().unwrap().stats.size), (canon_leaf, 15));

  let nfr = confined.resolve_and_stat_batch(&d5_urls, StatOptions { follow: false }).await.unwrap();
  assert_eq!(
    (nfr[0].as_ref().unwrap().stats.entry_type, nfr[1].as_ref().unwrap().stats.size, nfr[2].as_ref().unwrap().stats.entry_type, nfr[3].as_ref().unwrap_err().code),
    (EntryType::Directory, 15, EntryType::Directory, FsErrorCode::NotFound)
  );
  #[cfg(unix)]
  assert_eq!(nfr[4].as_ref().unwrap().stats.entry_type, EntryType::Symlink);

  // Custom remote provider concurrent join_all + post-dispatch policy check
  let (ra, rb, rdir, rden, resc, rsec) = (
    u("remote://bucket/pub/a.txt"),
    u("remote://bucket/pub/b.txt"),
    u("remote://bucket/pub/dir/"),
    u("remote://bucket/pub/denied.txt"),
    u("remote://bucket/pub/link.txt"),
    u("remote://bucket/private/secret.txt"),
  );
  let fstat = Stats { entry_type: EntryType::File, size: 5, mtime_ms: 0, mode: None, ino: None, dev: None, version: None };
  let dstat = Stats { entry_type: EntryType::Directory, size: 0, mtime_ms: 0, mode: None, ino: None, dev: None, version: None };
  let entries = HashMap::from([
    (rb.clone(), Ok(ResolveAndStatResult { url: rb.clone(), stats: fstat.clone() })),
    (rdir.clone(), Ok(ResolveAndStatResult { url: rdir.clone(), stats: dstat })),
    (rden.clone(), Err(FsError::new(FsErrorCode::PermissionDenied, Some(rden.clone()), "denied"))),
    (resc.clone(), Ok(ResolveAndStatResult { url: rsec, stats: fstat })),
  ]);
  let calls = Arc::new(AtomicUsize::new(0));
  let rfs = Fs::new();
  let _rg = rfs.mount("remote:", ResolveStatProvider::new(entries, Arc::clone(&calls))).unwrap();
  let rconf = rfs.with_intercept(FsIntercept::allow("remote://bucket/pub/", FsPermissionSet::READ)).unwrap();
  let batch = rconf.resolve_and_stat_batch(&[ra, rb.clone(), rdir, rden, resc], StatOptions::default()).await.unwrap();
  assert_eq!((calls.load(Ordering::Relaxed), batch.len()), (5, 5));
  assert_eq!(batch[0].as_ref().unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(batch[1].as_ref().unwrap().url, rb);
  assert_eq!(batch[2].as_ref().unwrap().stats.entry_type, EntryType::Directory);
  assert_eq!(batch[3].as_ref().unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(batch[4].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[tokio::test]
async fn local_fs_copy_symlink_read_link_and_confinement() {
  let dir = TempDir::new("local-copy-symlink");
  dir.mkdir("allowed/sub");
  dir.mkdir("secret");
  dir.write("allowed/src.txt", b"hello local copy");
  dir.write("secret/top.txt", b"classified");

  let fs = local_fs();
  let (src_url, dst_url) = (dir.url("allowed/src.txt"), dir.url("allowed/dst.txt"));
  assert_eq!(fs.copy(&src_url, &dst_url).await.unwrap(), 16);
  assert_eq!(fs.read_bytes(&dst_url, None).await.unwrap(), b"hello local copy");
  assert_err(fs.copy(dir.url("allowed/"), &dst_url).await, FsErrorCode::IsADirectory);

  #[cfg(unix)]
  {
    let confined = fs.with_intercept(FsIntercept::allow(dir.url("allowed/").as_str(), FsPermissionSet::ALL)).unwrap();
    let link_url = dir.url("allowed/sub/rel_link.txt");
    confined.symlink("../src.txt", &link_url).await.unwrap();
    assert_eq!(confined.read_link(&link_url).await.unwrap(), "../src.txt");
    assert_eq!(confined.stat(&link_url, StatOptions { follow: false }).await.unwrap().entry_type, EntryType::Symlink);
    assert_eq!(confined.stat(&link_url, StatOptions { follow: true }).await.unwrap().entry_type, EntryType::File);
    assert_eq!(confined.read_bytes(&link_url, None).await.unwrap(), b"hello local copy");

    let via_link = dir.url("allowed/copied_via_link.txt");
    assert_eq!(confined.copy(&link_url, &via_link).await.unwrap(), 16);
    assert_eq!(confined.read_bytes(&via_link, None).await.unwrap(), b"hello local copy");

    assert_err(confined.symlink("../secret/top.txt", dir.url("allowed/escape_rel.txt")).await, FsErrorCode::InterceptDenied);
    assert!(!dir.join("allowed/escape_rel.txt").exists());
    assert_err(confined.symlink(dir.join("secret/top.txt").to_string_lossy().into_owned(), dir.url("allowed/escape_abs.txt")).await, FsErrorCode::InterceptDenied);
    assert!(!dir.join("allowed/escape_abs.txt").exists());

    dir.symlink("../secret/top.txt", "allowed/planted.txt");
    let planted = dir.url("allowed/planted.txt");
    assert_err(confined.read_link(&planted).await, FsErrorCode::InterceptDenied);
    assert_err(confined.copy(&planted, &via_link).await, FsErrorCode::InterceptDenied);
    assert_err(confined.copy(&src_url, &planted).await, FsErrorCode::InterceptDenied);
    assert_eq!(dir.read("secret/top.txt"), b"classified");
  }
}

#[tokio::test]
async fn local_fs_root_cache_invalidation_and_clock_eviction() {
  let dir = TempDir::new("root-cache");
  let fs = local_fs();

  // 1. Direct root replacement invalidates cached root immediately
  #[cfg(unix)]
  {
    let allowed = dir.mkdir("allowed");
    let outside = dir.mkdir("outside");
    dir.write("allowed/a.txt", b"initial");
    dir.write("outside/a.txt", b"secret-outside");
    let allowed_url = dir.url("allowed/");
    let confined = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();
    let file_url = dir.url("allowed/a.txt");

    assert_eq!(confined.read_bytes(&file_url, None).await.unwrap(), b"initial");
    assert_eq!(confined.stat(&file_url, StatOptions::default()).await.unwrap().size, 7);
    assert_eq!(confined.resolve_and_stat(&file_url, StatOptions::default()).await.unwrap().stats.size, 7);
    confined.write_file(&file_url, b"updated".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
    assert_eq!(confined.read_bytes(&file_url, None).await.unwrap(), b"updated");

    std::fs::remove_dir_all(&allowed).unwrap();
    dir.symlink(&outside, "allowed");
    assert_err(confined.read_bytes(&file_url, None).await, FsErrorCode::InterceptDenied);
    assert_err(confined.stat(&file_url, StatOptions::default()).await, FsErrorCode::InterceptDenied);
    assert_err(confined.resolve_and_stat(&file_url, StatOptions::default()).await, FsErrorCode::InterceptDenied);
    assert_err(confined.readdir(&allowed_url).await, FsErrorCode::InterceptDenied);
    assert_err(confined.write_file(&file_url, b"pwned".as_slice(), WriteOptions::default()).await, FsErrorCode::InterceptDenied);
    assert_err(confined.write_file(&file_url, b"pwned".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
    assert_eq!(dir.read("outside/a.txt"), b"secret-outside");
  }

  // 2. >64 and >256 roots with CLOCK eviction
  let (total, mut root_dirs, mut scoped, mut urls) = (270usize, Vec::with_capacity(270), Vec::with_capacity(270), Vec::with_capacity(270));
  for i in 0..total {
    let name = format!("root-{i:03}");
    let r = dir.mkdir(&name);
    dir.write(format!("{name}/item.txt"), format!("root-payload-{i:03}"));
    scoped.push(fs.with_intercept(FsIntercept::allow(dir.url(&format!("{name}/")).as_str(), FsPermissionSet::ALL)).unwrap());
    urls.push(dir.url(&format!("{name}/item.txt")));
    root_dirs.push(r);
  }
  for _ in 0..3 {
    for i in 0..4 {
      assert_eq!(scoped[i].read_bytes(&urls[i], None).await.unwrap(), format!("root-payload-{i:03}").as_bytes());
    }
  }
  for i in 0..total {
    assert_eq!(scoped[i].stat(&urls[i], StatOptions::default()).await.unwrap().size, 16);
    if i % 32 == 0 {
      for h in 0..4 {
        assert_eq!(scoped[h].stat(&urls[h], StatOptions::default()).await.unwrap().size, 16);
      }
    }
  }
  for i in [0, 1, 2, 3, 64, 128, 255, 269] {
    assert_eq!(scoped[i].read_bytes(&urls[i], None).await.unwrap(), format!("root-payload-{i:03}").as_bytes());
  }
  #[cfg(unix)]
  {
    let out2 = dir.mkdir("outside2");
    dir.write("outside2/item.txt", b"outside-secret");
    std::fs::remove_dir_all(&root_dirs[0]).unwrap();
    dir.symlink(&out2, "root-000");
    assert_err(scoped[0].read_bytes(&urls[0], None).await, FsErrorCode::InterceptDenied);
    assert_err(scoped[0].stat(&urls[0], StatOptions::default()).await, FsErrorCode::InterceptDenied);
  }
}

#[cfg(unix)]
#[tokio::test]
async fn local_fs_exclusive_atomic_write_does_not_follow_leaf_symlinks() {
  let dir = TempDir::new("excl-atomic-symlinks");
  let allowed = dir.mkdir("allowed");
  let sub = dir.mkdir("allowed/sub");
  let outside = dir.mkdir("outside");
  dir.write("allowed/existing.txt", b"keep-existing");
  dir.symlink("missing_target.txt", "allowed/dangling_link");
  dir.symlink("existing.txt", "allowed/live_link");
  dir.symlink("sub", "allowed/dir_link");
  dir.symlink("nested_missing.txt", "allowed/sub/nested_dangling");
  dir.symlink(&outside, "allowed/dir_escape");

  let (fs, local) = (local_fs(), LocalFs::new());
  let unc = OpContext::unconfined();
  let confined = fs.with_intercept(FsIntercept::allow(dir.url("allowed/").as_str(), FsPermissionSet::ALL)).unwrap();
  let opts = WriteOptions { atomic: true, exclusive: true, ..Default::default() };

  for target in [dir.url("allowed/dangling_link"), dir.url("allowed/live_link"), dir.url("allowed/dir_link")] {
    assert_err(local.write(target.clone(), bytes_stream(b"nope".to_vec()), opts.clone(), &unc).await, FsErrorCode::AlreadyExists);
    assert_err(fs.write_file(&target, b"nope".as_slice(), opts.clone()).await, FsErrorCode::AlreadyExists);
    assert_err(confined.write_file(&target, b"nope".as_slice(), opts.clone()).await, FsErrorCode::AlreadyExists);
  }
  assert!(!dir.join("allowed/missing_target.txt").exists());
  assert_eq!(dir.read("allowed/existing.txt"), b"keep-existing");

  assert_err(confined.write_file(dir.url("allowed/dir_link/nested_dangling"), b"nope".as_slice(), opts.clone()).await, FsErrorCode::AlreadyExists);
  assert!(!dir.join("allowed/sub/nested_missing.txt").exists());

  fs.write_file(dir.url("allowed/dir_link/unconf_new.txt"), b"u-ok".as_slice(), opts.clone()).await.unwrap();
  confined.write_file(dir.url("allowed/dir_link/conf_new.txt"), b"c-ok".as_slice(), opts.clone()).await.unwrap();
  assert_eq!((dir.read("allowed/sub/unconf_new.txt"), dir.read("allowed/sub/conf_new.txt")), (b"u-ok".to_vec(), b"c-ok".to_vec()));

  assert_err(confined.write_file(dir.url("allowed/dir_escape/escaped.txt"), b"nope".as_slice(), opts).await, FsErrorCode::InterceptDenied);
  assert!(!outside.join("escaped.txt").exists());
  assert_no_temp_files(&allowed);
  assert_no_temp_files(&sub);
}

#[tokio::test]
async fn local_fs_truncate_and_set_times() {
  let dir = TempDir::new("truncate-set-times");
  dir.mkdir("subdir");
  dir.write("sample.bin", b"hello world!");
  let fs = local_fs();
  let (file_url, missing_url) = (dir.url("sample.bin"), dir.url("missing.bin"));

  fs.truncate(&file_url, 5).await.unwrap();
  assert_eq!(dir.read("sample.bin"), b"hello");
  fs.file(&file_url).unwrap().truncate(9).await.unwrap();
  assert_eq!(dir.read("sample.bin"), b"hello\0\0\0\0");
  fs.truncate(&file_url, 0).await.unwrap();
  assert_eq!(dir.read("sample.bin"), b"");

  assert_err(fs.truncate(dir.url("subdir/"), 0).await, FsErrorCode::IsADirectory);
  assert_err(fs.truncate(dir.url("subdir"), 0).await, FsErrorCode::IsADirectory);
  assert_err(fs.truncate(&missing_url, 0).await, FsErrorCode::NotFound);

  fs.set_times(&file_url, FileTimes { accessed_ms: Some(1_700_000_000_000), modified_ms: Some(1_700_000_123_000) }).await.unwrap();
  assert_eq!(fs.stat(&file_url, StatOptions::default()).await.unwrap().mtime_ms, 1_700_000_123_000);
  fs.file(&file_url).unwrap().set_times(FileTimes { accessed_ms: Some(-60_000), modified_ms: Some(-86_400_000) }).await.unwrap();
  assert_eq!(fs.stat(&file_url, StatOptions::default()).await.unwrap().mtime_ms, -86_400_000);
  assert_err(fs.set_times(&missing_url, FileTimes { accessed_ms: None, modified_ms: Some(1_000) }).await, FsErrorCode::NotFound);
}
