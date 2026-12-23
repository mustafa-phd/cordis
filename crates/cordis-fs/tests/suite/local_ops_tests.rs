use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_fs::local::LocalFs;
use cordis_fs::{BoxFuture, EntryType, Fs, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, ReadOptions, StatOptions, WatchOptions, WriteOptions};
use futures_util::StreamExt;
use url::Url;

use crate::common::TempDir;
use crate::conformance::{ConformanceCapabilities, ConformanceConditional, ConformanceFixture, ConformanceHarness};

struct LocalFsHarness;

impl ConformanceHarness for LocalFsHarness {
  fn setup(&self) -> BoxFuture<'_, ConformanceFixture> {
    Box::pin(async {
      let dir = TempDir::new("conf");
      let base = Url::from_directory_path(dir.path()).expect("base dir URL");
      let fs = Fs::new();
      fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();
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
      .with_teardown(move || {
        drop(dir);
      })
    })
  }
}

define_conformance_tests!(local_fs, LocalFsHarness);

#[cfg(unix)]
#[tokio::test]
async fn local_fifo_nonblock_and_bounded_range_reads() {
  use std::io::{Read, Write};

  let dir = TempDir::new("fifo");
  let fifo_path = dir.path().join("fifo");
  let status = std::process::Command::new("mkfifo").arg(&fifo_path).status().expect("run mkfifo");
  assert!(status.success());

  let fs = Fs::new();
  fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();
  let fifo_url = dir.url("fifo");

  // Conditional read/write on FIFO without other end must fail immediately with VersionMismatch
  std::fs::write(dir.path().join("a.txt"), "foo").unwrap();
  let ver = fs.stat(dir.url("a.txt"), StatOptions::default()).await.unwrap().version.unwrap();
  assert_eq!(fs.file(fifo_url.clone()).unwrap().text(Some(ver.clone())).await.unwrap_err().code, FsErrorCode::VersionMismatch);
  assert_eq!(fs.file(fifo_url.clone()).unwrap().write("bar", WriteOptions { if_match: Some(ver), ..Default::default() },).await.unwrap_err().code, FsErrorCode::VersionMismatch);

  // Unconditional reads on a FIFO fail immediately with NotSupported without consuming bytes.
  let mut rw = std::fs::OpenOptions::new().read(true).write(true).open(&fifo_path).unwrap();
  rw.write_all(b"abcdef").unwrap();

  assert_eq!(fs.file(fifo_url.clone()).unwrap().slice(Some(0), Some(2)).text(None).await.unwrap_err().code, FsErrorCode::NotSupported);
  let mut rem = [0u8; 8];
  let n = rw.read(&mut rem).unwrap();
  assert_eq!(&rem[..n], b"abcdef");
}

#[cfg(unix)]
#[tokio::test]
async fn local_dangling_symlink_realpath_and_max_links_loop() {
  use std::os::unix::fs::symlink;

  let dir = TempDir::new("realpath");
  let fs = Fs::new();
  fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();

  // Dangling symlink with trailing separator
  symlink("missing/", dir.path().join("slash")).unwrap();
  let resolved = fs.realpath(dir.url("slash")).await.unwrap();
  assert!(resolved.as_str().ends_with("/missing/"));

  // Symlink loop exceeds MAX_LINKS and fails with InvalidPath
  symlink("loop", dir.path().join("loop")).unwrap();
  let err = fs.realpath(dir.url("loop")).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InvalidPath);

  // Trailing separator on existing regular file fails with NotADirectory
  std::fs::write(dir.path().join("file.txt"), "hi").unwrap();
  let err = fs.realpath(dir.url("file.txt/")).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn local_invalid_utf8_filename_and_symlink_target_fail_with_invalid_path() {
  use std::ffi::OsStr;
  use std::os::unix::ffi::OsStrExt;
  use std::os::unix::fs::symlink;

  let dir = TempDir::new("utf8");
  let fs = Fs::new();
  fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();

  // Invalid UTF-8 symlink target
  let bad_target = OsStr::from_bytes(&[0x61, 0xff, 0x62]);
  symlink(bad_target, dir.path().join("bad_link")).unwrap();
  assert_eq!(fs.realpath(dir.url("bad_link")).await.unwrap_err().code, FsErrorCode::InvalidPath);

  // Invalid UTF-8 directory entry name
  let bad_name = OsStr::from_bytes(&[b'b', b'a', b'd', b'-', 0x80, 0xfe]);
  std::fs::write(dir.path().join(bad_name), b"secret").unwrap();
  assert_eq!(fs.readdir(dir.url("")).await.unwrap_err().code, FsErrorCode::InvalidPath);
}

#[tokio::test]
async fn local_single_file_watch_reports_atomic_rename_replace() {
  let dir = TempDir::new("watch");
  let file_path = dir.path().join("a.txt");
  std::fs::write(&file_path, "initial").unwrap();

  let fs = Fs::new();
  fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();

  let (tx, rx) = tokio::sync::oneshot::channel::<Url>();
  let tx_cell = Arc::new(Mutex::new(Some(tx)));
  let watcher = fs.watch(dir.url("a.txt"), WatchOptions::default()).unwrap();
  assert!(watcher.is_ready());
  let _unsub = watcher.on_change(move |url| {
    if let Some(tx) = tx_cell.lock().unwrap().take() {
      let _ = tx.send(url);
    }
  });

  fs.file(dir.url("a.txt")).unwrap().write("replaced", WriteOptions { atomic: true, ..Default::default() }).await.unwrap();

  let changed = tokio::time::timeout(Duration::from_secs(3), rx).await.expect("timed out waiting for single-file rename watch event").expect("watcher channel");
  assert!(changed.as_str().ends_with("/a.txt"));
  watcher.dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn local_permissions_and_host_rejection() {
  let dir = TempDir::new("perms");
  std::fs::create_dir_all(dir.path().join("a")).unwrap();

  let fs = Fs::new();
  fs.mount(dir.url("a/").as_str(), Arc::new(LocalFs::new())).unwrap().detach();

  fs.file(dir.url("a/script.sh")).unwrap().write("#!/bin/sh\n", WriteOptions { mode: Some(0o751), ..Default::default() }).await.unwrap();

  let stats = fs.stat(dir.url("a/script.sh"), StatOptions::default()).await.unwrap();
  assert_eq!(stats.mode, Some(0o751));
  assert!(stats.ino.is_some());
  assert!(stats.dev.is_some());

  // Reject file://host/a.txt on Unix
  let fs2 = Fs::new();
  fs2.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();
  assert_eq!(fs2.file("file://host/a.txt").unwrap().text(None).await.unwrap_err().code, FsErrorCode::InvalidPath);
}

#[tokio::test]
async fn local_readdir_eager_errors_before_polling() {
  use cordis_fs::FsProvider;

  let provider = LocalFs::new();

  #[cfg(unix)]
  if let Some(unreadable_dir) = std::env::var_os("CORDIS_FS_TEST_UNREADABLE_DIR") {
    let path = std::path::PathBuf::from(unreadable_dir);
    let url = Url::from_directory_path(&path).expect("unreadable dir url");
    let err = provider.readdir(url, &cordis_fs::OpContext::unconfined()).await.err().expect("unreadable dir should fail eagerly as unprivileged user");
    assert_eq!(err.code, FsErrorCode::PermissionDenied);
    return;
  }

  let dir = TempDir::new("readdir-eager-err");
  std::fs::write(dir.path().join("file.txt"), "hello").unwrap();

  // Missing directory fails eagerly before returning a stream
  let err = provider.readdir(dir.url("does-not-exist/"), &cordis_fs::OpContext::unconfined()).await.err().expect("missing dir should fail eagerly");
  assert_eq!(err.code, FsErrorCode::NotFound);

  // Regular file fails eagerly with NotADirectory
  let err = provider.readdir(dir.url("file.txt"), &cordis_fs::OpContext::unconfined()).await.err().expect("file path should fail eagerly");
  assert_eq!(err.code, FsErrorCode::NotADirectory);

  // Invalid URL scheme fails eagerly with InvalidPath
  let err = provider.readdir(Url::parse("memory:///tmp/").unwrap(), &cordis_fs::OpContext::unconfined()).await.err().expect("non-file URL should fail eagerly");
  assert_eq!(err.code, FsErrorCode::InvalidPath);

  // Unreadable directory fails eagerly with PermissionDenied on Unix (both non-root and root)
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;

    // Ensure parent temp dir is traversable if we drop privileges to uid 65534.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let secret = dir.path().join("no-read");
    std::fs::create_dir(&secret).unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
    let _restore = crate::common::ModeRestore(secret.clone(), 0o755);

    match provider.readdir(dir.url("no-read/"), &cordis_fs::OpContext::unconfined()).await {
      Err(err) => assert_eq!(err.code, FsErrorCode::PermissionDenied),
      Ok(_) => {
        // Running with DAC bypass (e.g. uid 0 / CAP_DAC_OVERRIDE): re-exec this test
        // as unprivileged `nobody` (65534:65534) so the OS permission check is exercised
        // instead of silently skipping the assertion.
        let exe = std::env::current_exe().expect("locate test binary");
        let output = std::process::Command::new(exe)
          .args(["--exact", "local_ops_tests::local_readdir_eager_errors_before_polling", "--nocapture"])
          .env("CORDIS_FS_TEST_UNREADABLE_DIR", &secret)
          .uid(65534)
          .gid(65534)
          .output()
          .expect("re-exec unreadable directory permission check as uid 65534");
        assert!(
          output.status.success(),
          "unprivileged re-exec failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
          output.status,
          String::from_utf8_lossy(&output.stdout),
          String::from_utf8_lossy(&output.stderr),
        );
      }
    }
  }
}

#[tokio::test]
async fn local_readdir_lazy_batched_streaming_and_early_drop() {
  use std::collections::HashMap;

  use cordis_fs::{EntryType, FsProvider};
  use futures_util::StreamExt;

  let dir = TempDir::new("readdir-batched");
  let total_files = 300usize;
  for i in 0..total_files {
    std::fs::write(dir.path().join(format!("file-{i:04}.txt")), b"").unwrap();
  }
  std::fs::create_dir(dir.path().join("subdir")).unwrap();
  #[cfg(unix)]
  std::os::unix::fs::symlink("file-0000.txt", dir.path().join("link.txt")).unwrap();

  let provider = LocalFs::new();

  // 1. Full batched scan spans multiple 128-entry batches and preserves entry types.
  let mut stream = provider.readdir(dir.url(""), &cordis_fs::OpContext::unconfined()).await.unwrap();
  let mut seen = HashMap::new();
  while let Some(item) = stream.next().await {
    let entry = item.unwrap();
    seen.insert(entry.name, entry.entry_type);
  }
  #[cfg(unix)]
  let expected_total = total_files + 2;
  #[cfg(not(unix))]
  let expected_total = total_files + 1;
  assert_eq!(seen.len(), expected_total);
  assert_eq!(seen.get("subdir"), Some(&EntryType::Directory));
  assert_eq!(seen.get("file-0000.txt"), Some(&EntryType::File));
  assert_eq!(seen.get("file-0299.txt"), Some(&EntryType::File));
  #[cfg(unix)]
  assert_eq!(seen.get("link.txt"), Some(&EntryType::Symlink));

  // 2. Dropping the stream before polling and after polling 1 entry works cleanly.
  let unpolled = provider.readdir(dir.url(""), &cordis_fs::OpContext::unconfined()).await.unwrap();
  drop(unpolled);

  let mut early = provider.readdir(dir.url(""), &cordis_fs::OpContext::unconfined()).await.unwrap();
  let first = early.next().await.expect("first entry").unwrap();
  assert!(!first.name.is_empty());
  drop(early);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn local_readdir_mid_batch_error_yields_preceding_entries_then_terminates() {
  use std::ffi::OsStr;
  use std::os::unix::ffi::OsStrExt;

  use cordis_fs::FsProvider;
  use futures_util::StreamExt;

  let dir = TempDir::new("readdir-mid-err");
  for i in 0..20 {
    std::fs::write(dir.path().join(format!("valid-{i:02}.txt")), b"ok").unwrap();
  }
  let bad_name = OsStr::from_bytes(&[b'b', b'a', b'd', b'-', 0x80, 0xfe]);
  std::fs::write(dir.path().join(bad_name), b"bad").unwrap();

  let provider = LocalFs::new();
  let mut stream = provider.readdir(dir.url(""), &cordis_fs::OpContext::unconfined()).await.unwrap();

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
  assert!(saw_error, "stream must yield the invalid UTF-8 error");
  assert!(stream.next().await.is_none(), "stream must terminate cleanly after yielding an error");
}

#[tokio::test]
async fn local_regular_file_persistent_streaming_range_and_early_drop() {
  use cordis_fs::{FsProvider, ReadOptions};
  use futures_util::StreamExt;

  let dir = TempDir::new("persistent-read");
  let file_path = dir.path().join("large.bin");
  let total_len = 1_536 * 1024 + 137; // > 1 MiB, spans 7 chunks of 256 KiB
  let expected: Vec<u8> = (0..total_len).map(|i: usize| ((i.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8).collect();
  std::fs::write(&file_path, &expected).unwrap();

  let provider = LocalFs::new();
  let url = dir.url("large.bin");

  // 1. Full multi-chunk async streaming read
  let res = provider.read(url.clone(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert!(res.version.is_some());
  let mut stream = res.stream;
  let mut collected = Vec::with_capacity(total_len);
  let mut chunks = 0usize;
  while let Some(chunk) = stream.next().await {
    let bytes = chunk.unwrap();
    assert!(!bytes.is_empty());
    chunks += 1;
    collected.extend_from_slice(&bytes);
  }
  assert!(chunks > 4, "expected > 4 chunks, got {chunks}");
  assert_eq!(collected, expected);

  // 2. Ranged read spanning multiple 256 KiB chunk boundaries
  let range_start = 200_000usize;
  let range_end = 900_000usize;
  let res = provider.read(url.clone(), ReadOptions { start: Some(range_start as i64), end: Some(range_end as i64), if_match: None }, &cordis_fs::OpContext::unconfined()).await.unwrap();
  let mut stream = res.stream;
  let mut ranged = Vec::with_capacity(range_end - range_start);
  let mut range_chunks = 0usize;
  while let Some(chunk) = stream.next().await {
    range_chunks += 1;
    ranged.extend_from_slice(&chunk.unwrap());
  }
  assert!(range_chunks >= 3, "expected >= 3 chunks across boundaries, got {range_chunks}");
  assert_eq!(ranged, &expected[range_start..range_end]);

  // 3. Early drop before polling and after first chunk cancels persistent reader cleanly
  for _ in 0..8 {
    let unpolled = provider.read(url.clone(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
    drop(unpolled);

    let mut early = provider.read(url.clone(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap().stream;
    let first = early.next().await.expect("first chunk must be present").unwrap();
    assert_eq!(first, &expected[..first.len()]);
    drop(early);
  }
}

#[cfg(unix)]
#[tokio::test]
async fn local_fifo_rejects_unbounded_reads_without_blocking() {
  use cordis_fs::{FsProvider, ReadOptions};

  let dir = TempDir::new("fifo-unbounded");
  let fifo_path = dir.path().join("stream.fifo");
  let status = std::process::Command::new("mkfifo").arg(&fifo_path).status().expect("run mkfifo");
  assert!(status.success());

  let provider = LocalFs::new();
  let fifo_url = dir.url("stream.fifo");

  // Without any writer peer open, LocalFs::read fails immediately with NotSupported.
  let err = tokio::time::timeout(Duration::from_secs(2), provider.read(fifo_url.clone(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()))
    .await
    .expect("FIFO read must not block")
    .err()
    .expect("FIFO read must fail");
  assert_eq!(err.code, FsErrorCode::NotSupported);

  let err2 = tokio::time::timeout(Duration::from_secs(2), provider.read(fifo_url, ReadOptions { start: Some(300_000), end: None, if_match: None }, &cordis_fs::OpContext::unconfined()))
    .await
    .expect("FIFO range read must not block")
    .err()
    .expect("FIFO range read must fail");
  assert_eq!(err2.code, FsErrorCode::NotSupported);
}

const CHUNK_SIZE: usize = 256 * 1024;

#[tokio::test]
async fn read_small_exact_and_multi_chunk_files_with_ranges() {
  let dir = TempDir::new("ops-unit-read-chunks");
  let fs = LocalFs::new();

  // 1. Small file (<= CHUNK_SIZE) yields a single chunk with exact length.
  let small_path = dir.path().join("small.bin");
  let small_data: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
  std::fs::write(&small_path, &small_data).unwrap();
  let small_url = Url::from_file_path(&small_path).unwrap();

  let res = fs.read(small_url.clone(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
  assert_eq!(chunks.len(), 1);
  assert_eq!(chunks[0], small_data);

  // 2. Exact CHUNK_SIZE file yields a single 256 KiB chunk.
  let exact_path = dir.path().join("exact.bin");
  let exact_data: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 241) as u8).collect();
  std::fs::write(&exact_path, &exact_data).unwrap();
  let exact_url = Url::from_file_path(&exact_path).unwrap();

  let res = fs.read(exact_url, ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
  assert_eq!(chunks.len(), 1);
  assert_eq!(chunks[0].len(), CHUNK_SIZE);
  assert_eq!(chunks[0], exact_data);

  // 3. Multi-chunk file (> 2 * CHUNK_SIZE) streams in 256 KiB chunks with exact final tail.
  let large_len = CHUNK_SIZE * 2 + 12_345;
  let large_path = dir.path().join("large.bin");
  let large_data: Vec<u8> = (0..large_len).map(|i| (i % 239) as u8).collect();
  std::fs::write(&large_path, &large_data).unwrap();
  let large_url = Url::from_file_path(&large_path).unwrap();

  let res = fs.read(large_url.clone(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
  assert_eq!(chunks.len(), 3);
  assert_eq!(chunks[0].len(), CHUNK_SIZE);
  assert_eq!(chunks[1].len(), CHUNK_SIZE);
  assert_eq!(chunks[2].len(), 12_345);
  let combined: Vec<u8> = chunks.into_iter().flatten().collect();
  assert_eq!(combined, large_data);

  // 4. Range read fitting in one chunk on a large file yields a single chunk.
  let res = fs.read(large_url.clone(), ReadOptions { start: Some(100), end: Some(100 + 8192), if_match: None }, &cordis_fs::OpContext::unconfined()).await.unwrap();
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
  assert_eq!(chunks.len(), 1);
  assert_eq!(chunks[0], large_data[100..8292]);

  // 5. Range read spanning multiple chunks on a large file.
  let res = fs.read(large_url, ReadOptions { start: Some(1000), end: Some((CHUNK_SIZE + 5000) as i64), if_match: None }, &cordis_fs::OpContext::unconfined()).await.unwrap();
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
  assert_eq!(chunks.len(), 2);
  assert_eq!(chunks[0].len(), CHUNK_SIZE);
  assert_eq!(chunks[1].len(), 4000);
  let combined: Vec<u8> = chunks.into_iter().flatten().collect();
  assert_eq!(combined, large_data[1000..CHUNK_SIZE + 5000]);
}

#[tokio::test]
async fn realpath_existing_file_dir_and_trailing_sep() {
  let dir = TempDir::new("ops-unit-realpath-unit");
  let sub_dir = dir.path().join("sub");
  std::fs::create_dir(&sub_dir).unwrap();
  let file_path = sub_dir.join("hello.txt");
  std::fs::write(&file_path, b"hello").unwrap();

  let fs = LocalFs::new();
  let file_url = Url::from_file_path(&file_path).unwrap();
  let res = fs.realpath(file_url, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(res.url.to_file_path().unwrap(), std::fs::canonicalize(&file_path).unwrap());

  let dir_url = Url::from_directory_path(&sub_dir).unwrap();
  let res = fs.realpath(dir_url, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(res.url.to_file_path().unwrap(), std::fs::canonicalize(&sub_dir).unwrap());

  let file_with_slash = Url::parse(&format!("{}/", Url::from_file_path(&file_path).unwrap())).unwrap();
  let err = fs.realpath(file_with_slash, &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
}

#[tokio::test]
async fn resolve_and_stat_fuses_canonicalize_and_metadata() {
  let dir = TempDir::new("ops-unit-resolve-and-stat");
  let sub_dir = dir.path().join("sub");
  std::fs::create_dir(&sub_dir).unwrap();
  let file_path = sub_dir.join("hello.txt");
  std::fs::write(&file_path, b"hello world").unwrap();

  let fs = LocalFs::new();
  let file_url = Url::from_file_path(&file_path).unwrap();
  let res = fs.resolve_and_stat(file_url.clone(), true, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(res.url.to_file_path().unwrap(), std::fs::canonicalize(&file_path).unwrap());
  assert_eq!(res.stats.entry_type, EntryType::File);
  assert_eq!(res.stats.size, 11);
  assert!(res.stats.version.is_some());

  // Directory with trailing slash succeeds
  let dir_url = Url::from_directory_path(&sub_dir).unwrap();
  let dir_res = fs.resolve_and_stat(dir_url, true, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(dir_res.url.to_file_path().unwrap(), std::fs::canonicalize(&sub_dir).unwrap());
  assert_eq!(dir_res.stats.entry_type, EntryType::Directory);

  // File with trailing slash fails with NotADirectory
  let file_with_slash = Url::parse(&format!("{file_url}/")).unwrap();
  let err = fs.resolve_and_stat(file_with_slash, true, &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);

  // Missing file returns NotFound with canonical parent in error URL
  let missing_path = sub_dir.join("missing.txt");
  let missing_url = Url::from_file_path(&missing_path).unwrap();
  let err = fs.resolve_and_stat(missing_url, true, &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotFound);
  assert_eq!(err.url.unwrap().to_file_path().unwrap(), std::fs::canonicalize(&sub_dir).unwrap().join("missing.txt"));

  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let canon_dir = std::fs::canonicalize(dir.path()).unwrap();
    let canon_sub = std::fs::canonicalize(&sub_dir).unwrap();

    let link_path = dir.path().join("alias.txt");
    symlink("sub/hello.txt", &link_path).unwrap();
    let link_url = Url::from_file_path(&link_path).unwrap();
    let link_res = fs.resolve_and_stat(link_url.clone(), true, &cordis_fs::OpContext::unconfined()).await.unwrap();
    assert_eq!(link_res.url.to_file_path().unwrap(), std::fs::canonicalize(&file_path).unwrap());
    assert_eq!(link_res.stats.size, 11);

    // follow: false on symlink to file returns EntryType::Symlink at canonical parent + leaf
    let link_nofollow = fs.resolve_and_stat(link_url.clone(), false, &cordis_fs::OpContext::unconfined()).await.unwrap();
    assert_eq!(link_nofollow.url.to_file_path().unwrap(), canon_dir.join("alias.txt"));
    assert_eq!(link_nofollow.stats.entry_type, EntryType::Symlink);

    // Trailing slash on symlink to file fails with NotADirectory even when follow is false
    let link_with_slash = Url::parse(&format!("{link_url}/")).unwrap();
    let err = fs.resolve_and_stat(link_with_slash, false, &cordis_fs::OpContext::unconfined()).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotADirectory);

    let dir_link = dir.path().join("sub-link");
    symlink("sub", &dir_link).unwrap();
    let dir_link_url = Url::from_file_path(&dir_link).unwrap();
    // follow: false on symlink to directory returns EntryType::Symlink
    let dir_link_nofollow = fs.resolve_and_stat(dir_link_url, false, &cordis_fs::OpContext::unconfined()).await.unwrap();
    assert_eq!(dir_link_nofollow.url.to_file_path().unwrap(), canon_dir.join("sub-link"));
    assert_eq!(dir_link_nofollow.stats.entry_type, EntryType::Symlink);

    // follow: false on dangling symlink returns EntryType::Symlink without reading target
    let dangling_link = dir.path().join("dangling.txt");
    symlink("sub/does-not-exist.txt", &dangling_link).unwrap();
    let dangling_url = Url::from_file_path(&dangling_link).unwrap();
    let dangling_nofollow = fs.resolve_and_stat(dangling_url, false, &cordis_fs::OpContext::unconfined()).await.unwrap();
    assert_eq!(dangling_nofollow.url.to_file_path().unwrap(), canon_dir.join("dangling.txt"));
    assert_eq!(dangling_nofollow.stats.entry_type, EntryType::Symlink);

    // follow: false on symlink under a symlinked parent canonicalizes only the parent
    let nested_link = sub_dir.join("nested-link");
    symlink("hello.txt", &nested_link).unwrap();
    let nested_via_dir_link = Url::from_file_path(dir_link.join("nested-link")).unwrap();
    let nested_res = fs.resolve_and_stat(nested_via_dir_link, false, &cordis_fs::OpContext::unconfined()).await.unwrap();
    assert_eq!(nested_res.url.to_file_path().unwrap(), canon_sub.join("nested-link"));
    assert_eq!(nested_res.stats.entry_type, EntryType::Symlink);

    let missing_in_link = Url::from_file_path(dir_link.join("nope.txt")).unwrap();
    let err = fs.resolve_and_stat(missing_in_link.clone(), true, &cordis_fs::OpContext::unconfined()).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotFound);
    assert_eq!(err.url.unwrap().to_file_path().unwrap(), canon_sub.join("nope.txt"));

    // follow: false on missing entry under missing parent resolves missing parent only
    let missing_deep = Url::from_file_path(dir_link.join("missing_parent").join("leaf.txt")).unwrap();
    let err = fs.resolve_and_stat(missing_deep, false, &cordis_fs::OpContext::unconfined()).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotFound);
    assert_eq!(err.url.unwrap().to_file_path().unwrap(), canon_sub.join("missing_parent").join("leaf.txt"));
  }
}

#[tokio::test]
async fn local_fs_direct_append_and_atomic_writes_with_sync_flag() {
  use std::sync::Arc;

  use cordis_fs::{Fs, TransferOptions, WriteOptions, bytes_stream, is_temporary_file};

  let dir = TempDir::new("ops-unit-sync-writes");
  let local = Arc::new(LocalFs::new());
  let fs = Fs::new();
  let _g = fs.mount("file:", Arc::clone(&local) as Arc<dyn FsProvider>).unwrap();

  // Direct write via Fs with sync: true and sync: false
  let direct_sync = dir.path().join("direct-sync.txt");
  let direct_sync_url = Url::from_file_path(&direct_sync).unwrap();
  fs.write_file(direct_sync_url.clone(), "durable-direct", WriteOptions { sync: true, ..Default::default() }).await.unwrap();
  assert_eq!(std::fs::read_to_string(&direct_sync).unwrap(), "durable-direct");

  let direct_nosync = dir.path().join("direct-nosync.txt");
  let direct_nosync_url = Url::from_file_path(&direct_nosync).unwrap();
  fs.write_file(direct_nosync_url.clone(), "fast-direct", WriteOptions { sync: false, ..Default::default() }).await.unwrap();
  assert_eq!(std::fs::read_to_string(&direct_nosync).unwrap(), "fast-direct");

  // Append with sync: true and sync: false
  fs.append_file(direct_sync_url.clone(), "+synced-tail", WriteOptions { sync: true, ..Default::default() }).await.unwrap();
  assert_eq!(std::fs::read_to_string(&direct_sync).unwrap(), "durable-direct+synced-tail");

  fs.append_file(direct_nosync_url.clone(), "+fast-tail", WriteOptions { sync: false, ..Default::default() }).await.unwrap();
  assert_eq!(std::fs::read_to_string(&direct_nosync).unwrap(), "fast-direct+fast-tail");

  // Staged atomic write (create + overwrite) with sync: true and sync: false
  let atomic_path = dir.path().join("manifest.json");
  let atomic_url = Url::from_file_path(&atomic_path).unwrap();
  fs.write_file(atomic_url.clone(), "{\"v\":1}", WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();
  assert_eq!(std::fs::read_to_string(&atomic_path).unwrap(), "{\"v\":1}");

  fs.write_file(atomic_url.clone(), "{\"v\":2}", WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();
  assert_eq!(std::fs::read_to_string(&atomic_path).unwrap(), "{\"v\":2}");

  fs.write_file(atomic_url, "{\"v\":3}", WriteOptions { atomic: true, sync: false, ..Default::default() }).await.unwrap();
  assert_eq!(std::fs::read_to_string(&atomic_path).unwrap(), "{\"v\":3}");

  // Direct provider call with TransferOptions { sync: true, .. }
  let prov_path = dir.path().join("provider-sync.txt");
  let prov_url = Url::from_file_path(&prov_path).unwrap();
  local.write(prov_url, bytes_stream(b"provider-synced".to_vec()), TransferOptions { sync: true, ..Default::default() }, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(std::fs::read_to_string(&prov_path).unwrap(), "provider-synced");

  // Ensure no leftover temporary staging files exist in the directory.
  for entry in std::fs::read_dir(dir.path()).unwrap() {
    let name = entry.unwrap().file_name().to_string_lossy().into_owned();
    assert!(!is_temporary_file(&name), "unexpected temp file: {name}");
  }
}

#[tokio::test]
async fn mkdir_recursive_under_missing_writable_policy_root_and_non_recursive_not_found() {
  use std::sync::Arc;

  use cordis_fs::{Fs, FsIntercept, FsPermissionSet, MkdirOptions};

  let dir = TempDir::new("ops-unit-mkdir-missing-root");
  let base_canon = std::fs::canonicalize(dir.path()).expect("canonicalize base dir");
  let missing_root = base_canon.join("workspace");
  let missing_root_url = Url::from_directory_path(&missing_root).unwrap();

  let base_fs = Fs::new();
  let _guard = base_fs.mount("file:", Arc::new(LocalFs::new())).expect("mount LocalFs");
  let fs = base_fs.with_intercept(FsIntercept::allow(missing_root_url.as_str(), FsPermissionSet::ALL)).expect("apply FsIntercept");

  // 1. Non-recursive mkdir beneath a missing policy root must fail with NotFound and not create root.
  let nested_child = missing_root.join("child");
  let err = fs.mkdir(Url::from_file_path(&nested_child).unwrap(), MkdirOptions { recursive: false }).await.expect_err("non-recursive mkdir under missing root must fail with NotFound");
  assert_eq!(err.code, FsErrorCode::NotFound);
  assert!(!missing_root.exists());

  // 2. Recursive mkdir beneath a missing policy root creates both root and nested descendants.
  let deep_dir = missing_root.join("a").join("b").join("c");
  fs.mkdir(Url::from_file_path(&deep_dir).unwrap(), MkdirOptions { recursive: true }).await.expect("recursive mkdir under missing writable policy root must succeed");
  assert!(deep_dir.is_dir());

  // 3. Non-recursive mkdir with a missing intermediate parent beneath an existing root still fails with NotFound.
  let missing_parent_child = missing_root.join("no_parent").join("leaf");
  let err =
    fs.mkdir(Url::from_file_path(&missing_parent_child).unwrap(), MkdirOptions { recursive: false }).await.expect_err("non-recursive mkdir with missing intermediate parent must fail with NotFound");
  assert_eq!(err.code, FsErrorCode::NotFound);

  // 4. Recursive mkdir on a missing policy root itself creates the root and is idempotent.
  let self_root = base_canon.join("self-root");
  let self_root_url = Url::from_directory_path(&self_root).unwrap();
  let self_fs = base_fs.with_intercept(FsIntercept::allow(self_root_url.as_str(), FsPermissionSet::ALL)).expect("apply self-root FsIntercept");

  self_fs.mkdir(self_root_url.clone(), MkdirOptions { recursive: true }).await.expect("recursive mkdir creating policy root itself must succeed");
  assert!(self_root.is_dir());

  self_fs.mkdir(self_root_url.clone(), MkdirOptions { recursive: true }).await.expect("repeat recursive mkdir on existing policy root must succeed");

  let err = self_fs.mkdir(self_root_url, MkdirOptions { recursive: false }).await.expect_err("non-recursive mkdir on existing policy root must fail with AlreadyExists");
  assert_eq!(err.code, FsErrorCode::AlreadyExists);

  // 5. Concurrent recursive mkdir calls on a missing policy root (both root and nested children) succeed cleanly.
  let race_root = base_canon.join("race-root");
  let race_root_url = Url::from_directory_path(&race_root).unwrap();
  let race_fs = Arc::new(base_fs.with_intercept(FsIntercept::allow(race_root_url.as_str(), FsPermissionSet::ALL)).expect("apply race-root FsIntercept"));

  let mut handles = Vec::new();
  for i in 0..8usize {
    let fs_clone = Arc::clone(&race_fs);
    let url = if i % 2 == 0 { race_root_url.clone() } else { Url::from_file_path(race_root.join(format!("branch_{i}")).join("leaf")).unwrap() };
    handles.push(tokio::spawn(async move { fs_clone.mkdir(url, MkdirOptions { recursive: true }).await }));
  }
  for h in handles {
    h.await.expect("concurrent mkdir task panicked").expect("concurrent recursive mkdir under missing root must succeed");
  }
  assert!(race_root.is_dir());
  for i in (1..8usize).step_by(2) {
    assert!(race_root.join(format!("branch_{i}")).join("leaf").is_dir());
  }
}

#[tokio::test]
async fn local_read_bounds_buffer_to_file_len_and_handles_empty_eof_and_if_match() {
  let dir = TempDir::new("ops-unit-bounded-read");
  let fs = LocalFs::new();

  // 1. Small unbounded read allocates exact remaining size (not 256 KiB).
  let small_path = dir.path().join("tiny.txt");
  let small_data = b"hello bounded read";
  std::fs::write(&small_path, small_data).unwrap();
  let small_url = Url::from_file_path(&small_path).unwrap();

  let res = fs.read(small_url.clone(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  let ver = res.version.clone().expect("small file version");
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect().await;
  assert_eq!(chunks.len(), 1);
  assert_eq!(chunks[0], small_data);
  assert_eq!(chunks[0].capacity(), small_data.len(), "small unbounded read must size buffer to meta.len(), not 256 KiB");

  // 2. Empty file returns empty stream with version populated.
  let empty_path = dir.path().join("empty.txt");
  std::fs::write(&empty_path, b"").unwrap();
  let empty_url = Url::from_file_path(&empty_path).unwrap();
  let res = fs.read(empty_url, ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert!(res.version.is_some());
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect().await;
  assert!(chunks.is_empty());

  // 3. Ranged read with end past EOF clamps to meta.len() and allocates exact remaining size.
  let res = fs.read(small_url.clone(), ReadOptions { start: Some(6), end: Some(10_000), if_match: None }, &cordis_fs::OpContext::unconfined()).await.unwrap();
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect().await;
  assert_eq!(chunks.len(), 1);
  assert_eq!(chunks[0], &small_data[6..]);
  assert_eq!(chunks[0].capacity(), small_data.len() - 6);

  // 4. Ranged read with start >= meta.len() returns empty stream with version.
  let res = fs.read(small_url.clone(), ReadOptions { start: Some(100), end: Some(200), if_match: None }, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(res.version.as_deref(), Some(ver.as_str()));
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect().await;
  assert!(chunks.is_empty());

  // 5. Conditional if_match succeeds on matching version and fails on mismatch.
  let res = fs.read(small_url.clone(), ReadOptions { start: None, end: None, if_match: Some(ver) }, &cordis_fs::OpContext::unconfined()).await.unwrap();
  let data = cordis_fs::collect_stream(res.stream).await.unwrap();
  assert_eq!(data, small_data);

  let err = fs.read(small_url, ReadOptions { start: None, end: None, if_match: Some("stale-version".into()) }, &cordis_fs::OpContext::unconfined()).await.err().expect("expected VersionMismatch");
  assert_eq!(err.code, FsErrorCode::VersionMismatch);
}

#[tokio::test]
async fn resolve_and_stat_batch_local_and_custom_provider_with_policy() {
  use cordis_fs::{Fs, FsError, FsIntercept, FsPermissionSet, ResolveAndStatResult, StatOptions, Stats};
  use std::collections::HashMap;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  let dir = TempDir::new("ops-unit-batch-stat");
  let base = std::fs::canonicalize(dir.path()).unwrap();
  let root = base.join("root");
  let docs = root.join("docs");
  let outside = base.join("outside.txt");
  std::fs::create_dir_all(&docs).unwrap();
  std::fs::write(&outside, b"secret").unwrap();
  std::fs::write(root.join("app.js"), b"console.log(1);").unwrap();
  std::fs::write(docs.join("index.html"), b"<h1>docs</h1>").unwrap();

  #[cfg(unix)]
  std::os::unix::fs::symlink(&outside, root.join("escape.txt")).unwrap();

  let root_url = Url::from_directory_path(&root).unwrap();
  let base_fs = Fs::new();
  let _g = base_fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let confined = base_fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::READ)).unwrap();

  // 1. LocalFs batch resolves all candidates 1-to-1 in order (missing, file, file).
  let missing = Url::from_file_path(root.join("missing.br")).unwrap();
  let app = Url::from_file_path(root.join("app.js")).unwrap();
  let docs_idx = Url::from_file_path(docs.join("index.html")).unwrap();
  let urls = [missing.clone(), app.clone(), docs_idx.clone()];
  let res = confined.resolve_and_stat_batch(&urls, StatOptions::default()).await.unwrap();
  assert_eq!(res.len(), urls.len(), "LocalFs batch must map 1-to-1 to input URLs");
  assert_eq!(res[0].as_ref().unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(res[1].as_ref().unwrap().stats.entry_type, EntryType::File);
  assert_eq!(res[2].as_ref().unwrap().stats.entry_type, EntryType::File);

  // 2. LocalFs batch resolves Directory and subsequent File candidates 1-to-1.
  let docs_url = Url::from_file_path(&docs).unwrap();
  let dir_urls = [docs_url, docs_idx.clone()];
  let res = confined.resolve_and_stat_batch(&dir_urls, StatOptions::default()).await.unwrap();
  assert_eq!(res.len(), dir_urls.len());
  assert_eq!(res[0].as_ref().unwrap().stats.entry_type, EntryType::Directory);
  assert_eq!(res[1].as_ref().unwrap().stats.entry_type, EntryType::File);

  // 3. Pre-dispatch policy check rejects out-of-policy candidate URL immediately.
  let outside_url = Url::from_file_path(&outside).unwrap();
  let err = confined.resolve_and_stat_batch(&[app.clone(), outside_url], StatOptions::default()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);

  // 4. Symlink escape reports InterceptDenied in-place without truncating remaining candidates.
  #[cfg(unix)]
  {
    let escape_url = Url::from_file_path(root.join("escape.txt")).unwrap();
    let esc_urls = [missing.clone(), escape_url, app.clone()];
    let res = confined.resolve_and_stat_batch(&esc_urls, StatOptions::default()).await.unwrap();
    assert_eq!(res.len(), esc_urls.len(), "LocalFs batch must preserve 1-to-1 length on security errors");
    assert_eq!(res[0].as_ref().unwrap_err().code, FsErrorCode::NotFound);
    assert_eq!(res[1].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(res[2].as_ref().unwrap().stats.entry_type, EntryType::File);
  }

  // 5. Custom/remote provider uses default concurrent join_all and enforces post-dispatch policy.

  let rem_a = Url::parse("remote://bucket/pub/a.txt").unwrap();
  let rem_b = Url::parse("remote://bucket/pub/b.txt").unwrap();
  let rem_dir = Url::parse("remote://bucket/pub/dir/").unwrap();
  let rem_denied = Url::parse("remote://bucket/pub/denied.txt").unwrap();
  let rem_esc = Url::parse("remote://bucket/pub/link.txt").unwrap();
  let rem_secret = Url::parse("remote://bucket/private/secret.txt").unwrap();
  let file_stats = Stats { entry_type: EntryType::File, size: 5, mtime_ms: 0, mode: None, ino: None, dev: None, version: None };
  let dir_stats = Stats { entry_type: EntryType::Directory, size: 0, mtime_ms: 0, mode: None, ino: None, dev: None, version: None };
  let mut entries = HashMap::new();
  entries.insert(rem_b.clone(), Ok(ResolveAndStatResult { url: rem_b.clone(), stats: file_stats.clone() }));
  entries.insert(rem_dir.clone(), Ok(ResolveAndStatResult { url: rem_dir.clone(), stats: dir_stats }));
  entries.insert(rem_denied.clone(), Err(FsError::new(FsErrorCode::PermissionDenied, Some(rem_denied.clone()), "denied")));
  entries.insert(rem_esc.clone(), Ok(ResolveAndStatResult { url: rem_secret, stats: file_stats }));

  let calls = Arc::new(AtomicUsize::new(0));
  let remote_fs = Fs::new();
  let _rg = remote_fs.mount("remote:", crate::common::ResolveStatProvider::new(entries, Arc::clone(&calls))).unwrap();
  let remote_confined = remote_fs.with_intercept(FsIntercept::allow("remote://bucket/pub/", FsPermissionSet::READ)).unwrap();

  let remote_urls = [rem_a, rem_b.clone(), rem_dir.clone(), rem_denied, rem_esc];
  let batch = remote_confined.resolve_and_stat_batch(&remote_urls, StatOptions::default()).await.unwrap();
  assert_eq!(calls.load(Ordering::Relaxed), remote_urls.len());
  assert_eq!(batch.len(), remote_urls.len());
  assert_eq!(batch[0].as_ref().unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(batch[1].as_ref().unwrap().url, rem_b);
  assert_eq!(batch[2].as_ref().unwrap().stats.entry_type, EntryType::Directory);
  assert_eq!(batch[3].as_ref().unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(batch[4].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied, "canonical URL outside policy must be denied");
}

#[tokio::test]
async fn local_fs_copy_symlink_read_link_and_confinement() {
  let tmp = TempDir::new("local-copy-symlink");
  let root = tmp.path();
  let allowed = root.join("allowed");
  let secret = root.join("secret");
  std::fs::create_dir_all(allowed.join("sub")).unwrap();
  std::fs::create_dir_all(&secret).unwrap();
  std::fs::write(allowed.join("src.txt"), b"hello local copy").unwrap();
  std::fs::write(secret.join("top.txt"), b"classified").unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();

  let src_url = Url::from_file_path(allowed.join("src.txt")).unwrap();
  let dst_url = Url::from_file_path(allowed.join("dst.txt")).unwrap();
  let copied = fs.copy(&src_url, &dst_url).await.unwrap();
  assert_eq!(copied, 16);
  assert_eq!(fs.read_bytes(&dst_url, None).await.unwrap(), b"hello local copy");
  // Copying a directory fails with IsADirectory.
  assert_eq!(fs.copy(Url::from_directory_path(&allowed).unwrap(), &dst_url).await.unwrap_err().code, FsErrorCode::IsADirectory);

  #[cfg(unix)]
  {
    let allowed_url = Url::from_directory_path(&allowed).unwrap();
    let confined = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

    // Valid in-root symlink, read_link, stat, and copy succeed under confinement.
    let link_url = Url::from_file_path(allowed.join("sub/rel_link.txt")).unwrap();
    confined.symlink("../src.txt", &link_url).await.unwrap();
    assert_eq!(confined.read_link(&link_url).await.unwrap(), "../src.txt");
    assert_eq!(confined.stat(&link_url, StatOptions { follow: false }).await.unwrap().entry_type, EntryType::Symlink);
    assert_eq!(confined.stat(&link_url, StatOptions { follow: true }).await.unwrap().entry_type, EntryType::File);
    assert_eq!(confined.read_bytes(&link_url, None).await.unwrap(), b"hello local copy");

    let copied_via_link = Url::from_file_path(allowed.join("copied_via_link.txt")).unwrap();
    assert_eq!(confined.copy(&link_url, &copied_via_link).await.unwrap(), 16);
    assert_eq!(confined.read_bytes(&copied_via_link, None).await.unwrap(), b"hello local copy");

    // Confined symlink creation escaping root (relative and absolute) is denied.
    let bad_rel = Url::from_file_path(allowed.join("escape_rel.txt")).unwrap();
    assert_eq!(confined.symlink("../secret/top.txt", &bad_rel).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert!(!allowed.join("escape_rel.txt").exists());

    let bad_abs = Url::from_file_path(allowed.join("escape_abs.txt")).unwrap();
    assert_eq!(confined.symlink(secret.join("top.txt").to_string_lossy().into_owned(), &bad_abs).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert!(!allowed.join("escape_abs.txt").exists());

    // Pre-existing escaping symlink is blocked on read_link and copy.
    std::os::unix::fs::symlink("../secret/top.txt", allowed.join("planted.txt")).unwrap();
    let planted_url = Url::from_file_path(allowed.join("planted.txt")).unwrap();
    assert_eq!(confined.read_link(&planted_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(confined.copy(&planted_url, &copied_via_link).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(confined.copy(&src_url, &planted_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(std::fs::read_to_string(secret.join("top.txt")).unwrap(), "classified");
  }
}

#[cfg(unix)]
#[tokio::test]
async fn local_fs_unix_eloop_maps_to_invalid_path() {
  use std::os::unix::fs::symlink;

  let dir = TempDir::new("ops-unit-eloop");
  let loop_a = dir.path().join("loop_a");
  let loop_b = dir.path().join("loop_b");
  symlink("loop_b", &loop_a).unwrap();
  symlink("loop_a", &loop_b).unwrap();

  let loop_url = Url::from_file_path(&loop_a).unwrap();
  let fs = LocalFs::new();

  // Following a symlink loop triggers kernel ELOOP -> FsErrorCode::InvalidPath.
  let stat_err = fs.stat(loop_url.clone(), true, &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(stat_err.code, FsErrorCode::InvalidPath);

  let read_err = fs.read(loop_url.clone(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.err().expect("reading symlink loop must fail");
  assert_eq!(read_err.code, FsErrorCode::InvalidPath);

  // Non-following stat still inspects the symlink entry itself.
  let nofollow = fs.stat(loop_url, false, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(nofollow.entry_type, EntryType::Symlink);
}

#[tokio::test]
async fn local_fs_advertises_and_executes_native_atomic_writes() {
  use cordis_fs::{WriteOptions, bytes_stream, is_temporary_file};

  let local = Arc::new(LocalFs::new());
  assert!(local.capabilities().atomic);

  let dir = TempDir::new("ops-unit-native-atomic");
  let allowed = dir.path().join("allowed");
  let outside = dir.path().join("outside");
  std::fs::create_dir_all(&allowed).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  std::fs::write(outside.join("secret.txt"), b"untouched").unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::clone(&local) as Arc<dyn FsProvider>).unwrap();

  // 1. Atomic create, overwrite, exclusive, if_match, sync, and multi-chunk payload.
  let target = allowed.join("atomic.bin");
  let target_url = Url::from_file_path(&target).unwrap();

  fs.write_file(&target_url, b"v1".as_slice(), WriteOptions { atomic: true, exclusive: true, sync: true, mode: Some(0o640), ..WriteOptions::default() }).await.unwrap();
  let ver1 = fs.stat(&target_url, StatOptions::default()).await.unwrap().version.expect("stat returns version");
  assert_eq!(std::fs::read(&target).unwrap(), b"v1");
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o640);
  }

  // Exclusive atomic write on existing target fails without clobbering.
  let ex_err = fs.write_file(&target_url, b"clobber".as_slice(), WriteOptions { atomic: true, exclusive: true, ..WriteOptions::default() }).await.unwrap_err();
  assert_eq!(ex_err.code, FsErrorCode::AlreadyExists);
  assert_eq!(std::fs::read(&target).unwrap(), b"v1");

  // Stale if_match fails with VersionMismatch without clobbering.
  let mm_err = fs.write_file(&target_url, b"stale".as_slice(), WriteOptions { atomic: true, if_match: Some("bad-version".to_owned()), ..WriteOptions::default() }).await.unwrap_err();
  assert_eq!(mm_err.code, FsErrorCode::VersionMismatch);
  assert_eq!(std::fs::read(&target).unwrap(), b"v1");

  // Matching if_match overwrites and preserves mode when mode is None.
  let big_payload: Vec<u8> = (0..(CHUNK_SIZE + 4096)).map(|i| (i % 251) as u8).collect();
  fs.write_file(&target_url, big_payload.as_slice(), WriteOptions { atomic: true, if_match: Some(ver1), ..WriteOptions::default() }).await.unwrap();
  assert_eq!(std::fs::read(&target).unwrap(), big_payload);
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o640);
  }

  // Trailing slash and existing directory are rejected with IsADirectory.
  let trailing = Url::parse(&format!("{target_url}/")).unwrap();
  assert_eq!(
    local.write(trailing, bytes_stream(b"x".to_vec()), WriteOptions { atomic: true, ..WriteOptions::default() }, &cordis_fs::OpContext::unconfined()).await.unwrap_err().code,
    FsErrorCode::IsADirectory
  );
  let dir_url = Url::from_directory_path(&allowed).unwrap();
  assert_eq!(fs.write_file(&dir_url, b"x".as_slice(), WriteOptions { atomic: true, ..WriteOptions::default() }).await.unwrap_err().code, FsErrorCode::IsADirectory);

  // Confined atomic writes: in-root symlink succeeds, escaping symlink fails closed, single-file rule fails closed.
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;

    let allowed_url = Url::from_directory_path(&allowed).unwrap();
    let confined = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

    symlink("atomic.bin", allowed.join("in_root.bin")).unwrap();
    let in_root_url = Url::from_file_path(allowed.join("in_root.bin")).unwrap();
    confined.write_file(&in_root_url, b"via-link".as_slice(), WriteOptions { atomic: true, ..WriteOptions::default() }).await.unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"via-link");

    symlink(outside.join("secret.txt"), allowed.join("escape.bin")).unwrap();
    let escape_url = Url::from_file_path(allowed.join("escape.bin")).unwrap();
    let esc_err = confined.write_file(&escape_url, b"pwned".as_slice(), WriteOptions { atomic: true, ..WriteOptions::default() }).await.unwrap_err();
    assert_eq!(esc_err.code, FsErrorCode::InterceptDenied);
    assert_eq!(std::fs::read(outside.join("secret.txt")).unwrap(), b"untouched");

    // Single-file-only write policy denies atomic write because sibling temp files are outside the rule.
    let single_file_only = fs.with_intercept(FsIntercept::allow(target_url.as_str(), FsPermissionSet::WRITE)).unwrap();
    let sf_err = single_file_only.write_file(&target_url, b"denied".as_slice(), WriteOptions { atomic: true, ..WriteOptions::default() }).await.unwrap_err();
    assert_eq!(sf_err.code, FsErrorCode::InterceptDenied);
    assert_eq!(std::fs::read(&target).unwrap(), b"via-link");
  }

  // No leftover temporary files remain in the directory.
  for entry in std::fs::read_dir(&allowed).unwrap() {
    let name = entry.unwrap().file_name().to_string_lossy().into_owned();
    assert!(!is_temporary_file(&name), "unexpected leftover temp file: {name}");
  }
}

#[cfg(unix)]
#[tokio::test]
async fn local_fs_root_cache_invalidates_when_confinement_root_is_replaced() {
  use std::os::unix::fs::symlink;

  use cordis_fs::WriteOptions;

  let dir = TempDir::new("ops-unit-root-cache-invalidation");
  let allowed = dir.path().join("allowed");
  let outside = dir.path().join("outside");
  std::fs::create_dir_all(&allowed).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  std::fs::write(allowed.join("a.txt"), b"initial").unwrap();
  std::fs::write(outside.join("a.txt"), b"secret-outside").unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let allowed_url = Url::from_directory_path(&allowed).unwrap();
  let confined = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

  let file_url = Url::from_file_path(allowed.join("a.txt")).unwrap();

  // Warm the LocalFs RootCache with multiple confined operations.
  assert_eq!(confined.read_bytes(&file_url, None).await.unwrap(), b"initial");
  assert_eq!(confined.stat(&file_url, StatOptions::default()).await.unwrap().size, 7);
  assert_eq!(confined.resolve_and_stat(&file_url, StatOptions::default()).await.unwrap().stats.size, 7);
  confined.write_file(&file_url, b"updated".as_slice(), WriteOptions { atomic: true, ..WriteOptions::default() }).await.unwrap();
  assert_eq!(confined.read_bytes(&file_url, None).await.unwrap(), b"updated");

  // Replace the confinement root directory with an escaping symlink pointing to `outside`.
  std::fs::remove_dir_all(&allowed).unwrap();
  symlink(&outside, &allowed).unwrap();

  // Every confined operation must detect the replaced root and fail closed with InterceptDenied.
  assert_eq!(confined.read_bytes(&file_url, None).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.stat(&file_url, StatOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.resolve_and_stat(&file_url, StatOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.readdir(&allowed_url).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.write_file(&file_url, b"pwned".as_slice(), WriteOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(confined.write_file(&file_url, b"pwned".as_slice(), WriteOptions { atomic: true, ..WriteOptions::default() }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read(outside.join("a.txt")).unwrap(), b"secret-outside");
}

#[cfg(unix)]
#[tokio::test]
async fn local_fs_exclusive_atomic_write_does_not_follow_leaf_symlinks() {
  use std::os::unix::fs::symlink;

  use cordis_fs::is_temporary_file;

  let dir = TempDir::new("ops-unit-exclusive-atomic-symlinks");
  let allowed = dir.path().join("allowed");
  let outside = dir.path().join("outside");
  let sub = allowed.join("sub");
  std::fs::create_dir_all(&sub).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let existing = allowed.join("existing.txt");
  std::fs::write(&existing, b"keep-existing").unwrap();

  let dangling_target = allowed.join("missing_target.txt");
  let dangling_link = allowed.join("dangling_link");
  symlink("missing_target.txt", &dangling_link).unwrap();

  let live_link = allowed.join("live_link");
  symlink("existing.txt", &live_link).unwrap();

  let dir_link = allowed.join("dir_link");
  symlink("sub", &dir_link).unwrap();

  let nested_dangling_target = sub.join("nested_missing.txt");
  let nested_dangling_link = sub.join("nested_dangling");
  symlink("nested_missing.txt", &nested_dangling_link).unwrap();

  let dir_escape = allowed.join("dir_escape");
  symlink(&outside, &dir_escape).unwrap();

  let local = Arc::new(LocalFs::new());
  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::clone(&local) as Arc<dyn FsProvider>).unwrap();
  let allowed_url = Url::from_directory_path(&allowed).unwrap();
  let confined = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

  let excl_atomic = WriteOptions { atomic: true, exclusive: true, ..WriteOptions::default() };

  // 1. Unconfined (both direct LocalFs::write and Fs::write_file): dangling leaf symlink, live file symlink, and dir symlink fail with AlreadyExists.
  let dangling_url = Url::from_file_path(&dangling_link).unwrap();
  let live_url = Url::from_file_path(&live_link).unwrap();
  let dir_link_url = Url::from_file_path(&dir_link).unwrap();

  assert_eq!(
    local.write(dangling_url.clone(), cordis_fs::bytes_stream(b"nope".to_vec()), excl_atomic.clone(), &cordis_fs::OpContext::unconfined()).await.unwrap_err().code,
    FsErrorCode::AlreadyExists
  );
  assert!(!dangling_target.exists(), "direct LocalFs exclusive atomic write must not create dangling symlink target");
  assert_eq!(local.write(live_url.clone(), cordis_fs::bytes_stream(b"nope".to_vec()), excl_atomic.clone(), &cordis_fs::OpContext::unconfined()).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(
    local.write(dir_link_url.clone(), cordis_fs::bytes_stream(b"nope".to_vec()), excl_atomic.clone(), &cordis_fs::OpContext::unconfined()).await.unwrap_err().code,
    FsErrorCode::AlreadyExists
  );

  assert_eq!(fs.write_file(&dangling_url, b"nope".as_slice(), excl_atomic.clone()).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert!(!dangling_target.exists(), "unconfined exclusive atomic write must not create dangling symlink target");

  assert_eq!(fs.write_file(&live_url, b"nope".as_slice(), excl_atomic.clone()).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(std::fs::read(&existing).unwrap(), b"keep-existing");

  assert_eq!(fs.write_file(&dir_link_url, b"nope".as_slice(), excl_atomic.clone()).await.unwrap_err().code, FsErrorCode::AlreadyExists);

  // Unconfined parent directory symlink resolves cleanly for a new leaf.
  let unconf_via_parent = Url::from_file_path(dir_link.join("unconfined_new.txt")).unwrap();
  fs.write_file(&unconf_via_parent, b"unconfined-ok".as_slice(), excl_atomic.clone()).await.unwrap();
  assert_eq!(std::fs::read(sub.join("unconfined_new.txt")).unwrap(), b"unconfined-ok");

  // 2. Confined: dangling leaf symlink, live file symlink, dir symlink, and nested dangling symlink fail with AlreadyExists.
  assert_eq!(confined.write_file(&dangling_url, b"nope".as_slice(), excl_atomic.clone()).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert!(!dangling_target.exists(), "confined exclusive atomic write must not create dangling symlink target");

  assert_eq!(confined.write_file(&live_url, b"nope".as_slice(), excl_atomic.clone()).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert_eq!(std::fs::read(&existing).unwrap(), b"keep-existing");

  assert_eq!(confined.write_file(&dir_link_url, b"nope".as_slice(), excl_atomic.clone()).await.unwrap_err().code, FsErrorCode::AlreadyExists);

  let nested_dangling_url = Url::from_file_path(dir_link.join("nested_dangling")).unwrap();
  assert_eq!(confined.write_file(&nested_dangling_url, b"nope".as_slice(), excl_atomic.clone()).await.unwrap_err().code, FsErrorCode::AlreadyExists);
  assert!(!nested_dangling_target.exists(), "confined exclusive atomic write via parent symlink must not create dangling leaf target");

  // Confined in-root parent directory symlink resolves cleanly for a new leaf.
  let conf_via_parent = Url::from_file_path(dir_link.join("confined_new.txt")).unwrap();
  confined.write_file(&conf_via_parent, b"confined-ok".as_slice(), excl_atomic.clone()).await.unwrap();
  assert_eq!(std::fs::read(sub.join("confined_new.txt")).unwrap(), b"confined-ok");

  // Confined escaping parent directory symlink fails closed with InterceptDenied.
  let escape_via_parent = Url::from_file_path(dir_escape.join("escaped.txt")).unwrap();
  assert_eq!(confined.write_file(&escape_via_parent, b"nope".as_slice(), excl_atomic).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert!(!outside.join("escaped.txt").exists());

  // No leftover temporary files remain in allowed or sub.
  for check_dir in [&allowed, &sub] {
    for entry in std::fs::read_dir(check_dir).unwrap() {
      let name = entry.unwrap().file_name().to_string_lossy().into_owned();
      assert!(!is_temporary_file(&name), "unexpected leftover temp file: {name}");
    }
  }
}

#[tokio::test]
async fn local_fs_root_cache_handles_over_64_and_256_roots_with_clock_eviction() {
  let dir = TempDir::new("ops-unit-root-cache-clock");
  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();

  let total_roots = 270usize;
  let mut root_dirs = Vec::with_capacity(total_roots);
  let mut scoped = Vec::with_capacity(total_roots);
  let mut file_urls = Vec::with_capacity(total_roots);

  for i in 0..total_roots {
    let root = dir.path().join(format!("root-{i:03}"));
    std::fs::create_dir_all(&root).unwrap();
    let payload = format!("root-payload-{i:03}");
    let file_path = root.join("item.txt");
    std::fs::write(&file_path, payload.as_bytes()).unwrap();

    let root_url = Url::from_directory_path(&root).unwrap();
    scoped.push(fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).unwrap());
    file_urls.push(Url::from_file_path(&file_path).unwrap());
    root_dirs.push(root);
  }

  // Warm hot roots (indices 0..4) multiple times so their clock reference bits are set.
  for _ in 0..3 {
    for i in 0..4 {
      assert_eq!(scoped[i].read_bytes(&file_urls[i], None).await.unwrap(), format!("root-payload-{i:03}").as_bytes());
    }
  }

  // Access >64 and >256 distinct confinement roots while periodically touching hot roots.
  for i in 0..total_roots {
    let st = scoped[i].stat(&file_urls[i], StatOptions::default()).await.unwrap();
    assert_eq!(st.entry_type, EntryType::File);
    assert_eq!(st.size, 16);
    if i % 32 == 0 {
      for h in 0..4 {
        assert_eq!(scoped[h].stat(&file_urls[h], StatOptions::default()).await.unwrap().size, 16);
      }
    }
  }

  // Verify hot roots and sampled cold roots remain fully functional after clock evictions.
  for i in [0, 1, 2, 3, 64, 128, 255, 269] {
    assert_eq!(scoped[i].read_bytes(&file_urls[i], None).await.unwrap(), format!("root-payload-{i:03}").as_bytes());
  }

  // Replacing a hot cached root with an escaping symlink must still fail closed immediately.
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;

    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("item.txt"), b"outside-secret").unwrap();

    std::fs::remove_dir_all(&root_dirs[0]).unwrap();
    symlink(&outside, &root_dirs[0]).unwrap();

    assert_eq!(scoped[0].read_bytes(&file_urls[0], None).await.unwrap_err().code, FsErrorCode::InterceptDenied);
    assert_eq!(scoped[0].stat(&file_urls[0], StatOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  }
}

#[cfg(unix)]
#[tokio::test]
async fn local_fs_fifo_reads_and_writes_nonblocking_and_version_mismatch() {
  use std::io::{Read, Write};
  use std::os::unix::fs::symlink;

  use cordis_fs::{TransferOptions, WriteOptions, bytes_stream};

  let dir = TempDir::new("ops-unit-fifo-open-local");
  let allowed = dir.path().join("allowed");
  std::fs::create_dir_all(&allowed).unwrap();
  let fifo_path = allowed.join("pipe.fifo");
  let status = std::process::Command::new("mkfifo").arg(&fifo_path).status().expect("run mkfifo");
  assert!(status.success());

  let link_path = allowed.join("pipe_link.fifo");
  symlink("pipe.fifo", &link_path).unwrap();

  let local = Arc::new(LocalFs::new());
  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::clone(&local) as Arc<dyn FsProvider>).unwrap();
  let allowed_url = Url::from_directory_path(&allowed).unwrap();
  let confined = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

  let fifo_url = Url::from_file_path(&fifo_path).unwrap();
  let link_url = Url::from_file_path(&link_path).unwrap();
  let deadline = Duration::from_secs(2);

  // 1. Unconfined direct LocalFs reads and writes without a peer must never block.
  let err = tokio::time::timeout(deadline, local.read(fifo_url.clone(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()))
    .await
    .expect("unconfined FIFO read timed out")
    .err()
    .expect("FIFO read must fail");
  assert_eq!(err.code, FsErrorCode::NotSupported);

  let err = tokio::time::timeout(deadline, local.read(fifo_url.clone(), ReadOptions { if_match: Some("v1".into()), ..Default::default() }, &cordis_fs::OpContext::unconfined()))
    .await
    .expect("unconfined FIFO conditional read timed out")
    .err()
    .expect("FIFO conditional read must fail");
  assert_eq!(err.code, FsErrorCode::VersionMismatch);

  let err = tokio::time::timeout(deadline, local.write(fifo_url.clone(), bytes_stream(b"abc".to_vec()), TransferOptions::default(), &cordis_fs::OpContext::unconfined()))
    .await
    .expect("unconfined FIFO write timed out")
    .unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotSupported);

  let err = tokio::time::timeout(
    deadline,
    local.write(fifo_url.clone(), bytes_stream(b"abc".to_vec()), TransferOptions { if_match: Some("v1".into()), ..Default::default() }, &cordis_fs::OpContext::unconfined()),
  )
  .await
  .expect("unconfined FIFO conditional write timed out")
  .unwrap_err();
  assert_eq!(err.code, FsErrorCode::VersionMismatch);

  // 2. Confined FIFO reads and writes (direct and via in-root symlink) must not block.
  for target in [&fifo_url, &link_url] {
    let err = tokio::time::timeout(deadline, confined.read_bytes(target, None)).await.expect("confined FIFO read timed out").unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotSupported);

    let err = tokio::time::timeout(deadline, confined.read_bytes(target, Some("v1".into()))).await.expect("confined FIFO conditional read timed out").unwrap_err();
    assert_eq!(err.code, FsErrorCode::VersionMismatch);

    let err = tokio::time::timeout(deadline, confined.write_file(target, b"abc".as_slice(), WriteOptions::default())).await.expect("confined FIFO write timed out").unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotSupported);

    let err = tokio::time::timeout(deadline, confined.write_file(target, b"abc".as_slice(), WriteOptions { if_match: Some("v1".into()), ..Default::default() }))
      .await
      .expect("confined FIFO conditional write timed out")
      .unwrap_err();
    assert_eq!(err.code, FsErrorCode::VersionMismatch);
  }

  // 3. With an active peer holding queued bytes, reads and writes still reject without consuming or appending bytes.
  let mut rw = std::fs::OpenOptions::new().read(true).write(true).open(&fifo_path).unwrap();
  rw.write_all(b"keep").unwrap();

  let err = tokio::time::timeout(deadline, confined.read_bytes(&fifo_url, None)).await.expect("active FIFO read timed out").unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotSupported);

  let err = tokio::time::timeout(deadline, confined.write_file(&fifo_url, b"drop".as_slice(), WriteOptions::default())).await.expect("active FIFO write timed out").unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotSupported);

  let mut buf = [0u8; 4];
  rw.read_exact(&mut buf).unwrap();
  assert_eq!(&buf, b"keep");
}

#[tokio::test]
async fn local_fs_resolve_and_stat_batch_depth_five_confined() {
  let dir = TempDir::new("ops-unit-batch-depth5");
  let allowed = dir.path().join("allowed");
  let deep_dir = allowed.join("d1").join("d2").join("d3").join("d4").join("d5");
  std::fs::create_dir_all(&deep_dir).unwrap();

  let leaf_file = deep_dir.join("leaf.txt");
  std::fs::write(&leaf_file, b"depth-five-data").unwrap();
  let leaf_sub = deep_dir.join("sub");
  std::fs::create_dir(&leaf_sub).unwrap();
  let missing_leaf = deep_dir.join("missing.txt");

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let allowed_url = Url::from_directory_path(&allowed).unwrap();
  let confined = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

  let leaf_url = Url::from_file_path(&leaf_file).unwrap();
  let sub_url = Url::from_directory_path(&leaf_sub).unwrap();
  let missing_url = Url::from_file_path(&missing_leaf).unwrap();

  let canon_leaf = std::fs::canonicalize(&leaf_file).unwrap();
  let canon_sub = std::fs::canonicalize(&leaf_sub).unwrap();
  let canon_allowed = std::fs::canonicalize(&allowed).unwrap();

  #[cfg(unix)]
  let (link_url, canon_link_path) = {
    use std::os::unix::fs::symlink;
    let link_path = deep_dir.join("leaf_link.txt");
    symlink("leaf.txt", &link_path).unwrap();
    (Url::from_file_path(&link_path).unwrap(), std::fs::canonicalize(&deep_dir).unwrap().join("leaf_link.txt"))
  };

  let mut urls = vec![allowed_url.clone(), leaf_url.clone(), sub_url.clone(), missing_url.clone()];
  #[cfg(unix)]
  urls.push(link_url.clone());

  // follow: true reuses leaf CapMetadata for non-symlink depth-5 targets and still stats root / missing.
  let follow_res = confined.resolve_and_stat_batch(&urls, StatOptions { follow: true }).await.unwrap();
  assert_eq!(follow_res.len(), urls.len());

  let root_r = follow_res[0].as_ref().unwrap();
  assert_eq!(root_r.url.to_file_path().unwrap(), canon_allowed);
  assert_eq!(root_r.stats.entry_type, EntryType::Directory);

  let leaf_r = follow_res[1].as_ref().unwrap();
  assert_eq!(leaf_r.url.to_file_path().unwrap(), canon_leaf);
  assert_eq!(leaf_r.stats.entry_type, EntryType::File);
  assert_eq!(leaf_r.stats.size, 15);
  assert!(leaf_r.stats.version.is_some());

  let sub_r = follow_res[2].as_ref().unwrap();
  assert_eq!(sub_r.url.to_file_path().unwrap(), canon_sub);
  assert_eq!(sub_r.stats.entry_type, EntryType::Directory);

  let miss_err = follow_res[3].as_ref().unwrap_err();
  assert_eq!(miss_err.code, FsErrorCode::NotFound);

  #[cfg(unix)]
  {
    let link_r = follow_res[4].as_ref().unwrap();
    assert_eq!(link_r.url.to_file_path().unwrap(), canon_leaf);
    assert_eq!(link_r.stats.entry_type, EntryType::File);
    assert_eq!(link_r.stats.size, 15);
  }

  // follow: false inspects symlink entry itself and still stats regular files/dirs accurately.
  let nofollow_res = confined.resolve_and_stat_batch(&urls, StatOptions { follow: false }).await.unwrap();
  assert_eq!(nofollow_res[0].as_ref().unwrap().stats.entry_type, EntryType::Directory);
  assert_eq!(nofollow_res[1].as_ref().unwrap().stats.entry_type, EntryType::File);
  assert_eq!(nofollow_res[1].as_ref().unwrap().stats.size, 15);
  assert_eq!(nofollow_res[2].as_ref().unwrap().stats.entry_type, EntryType::Directory);
  assert_eq!(nofollow_res[3].as_ref().unwrap_err().code, FsErrorCode::NotFound);
  #[cfg(unix)]
  {
    let link_nf = nofollow_res[4].as_ref().unwrap();
    assert_eq!(link_nf.url.to_file_path().unwrap(), canon_link_path);
    assert_eq!(link_nf.stats.entry_type, EntryType::Symlink);
  }
}

#[tokio::test]
async fn local_fs_read_batched_256k_chunks_and_early_drop() {
  let dir = TempDir::new("ops-unit-read-batched-256k");
  let fs = LocalFs::new();

  // 6 * 256 KiB + 1234 bytes spans initial chunk + full 4-chunk batch + final partial batch.
  let total_len = CHUNK_SIZE * 6 + 1234;
  let data: Vec<u8> = (0..total_len).map(|i| ((i * 31 + 7) % 251) as u8).collect();
  let file_path = dir.path().join("batched.bin");
  std::fs::write(&file_path, &data).unwrap();
  let file_url = Url::from_file_path(&file_path).unwrap();

  let res = fs.read(file_url.clone(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect().await;
  assert_eq!(chunks.len(), 7);
  for c in &chunks[..6] {
    assert_eq!(c.len(), CHUNK_SIZE);
  }
  assert_eq!(chunks[6].len(), 1234);
  let combined: Vec<u8> = chunks.into_iter().flatten().collect();
  assert_eq!(combined, data);

  // Ranged read across > 4 chunks preserves 256 KiB chunk contract.
  let start = 500usize;
  let end = start + CHUNK_SIZE * 5 + 1000;
  let res = fs.read(file_url.clone(), ReadOptions { start: Some(start as i64), end: Some(end as i64), if_match: None }, &cordis_fs::OpContext::unconfined()).await.unwrap();
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect().await;
  assert_eq!(chunks.len(), 6);
  for c in &chunks[..5] {
    assert_eq!(c.len(), CHUNK_SIZE);
  }
  assert_eq!(chunks[5].len(), 1000);
  let combined: Vec<u8> = chunks.into_iter().flatten().collect();
  assert_eq!(combined, data[start..end]);

  // Early drop after 1 chunk and after 2 chunks cancels cleanly.
  let mut s1 = fs.read(file_url.clone(), ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap().stream;
  let c0 = s1.next().await.unwrap().unwrap();
  assert_eq!(c0.len(), CHUNK_SIZE);
  assert_eq!(c0, data[..CHUNK_SIZE]);
  drop(s1);

  let mut s2 = fs.read(file_url, ReadOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap().stream;
  assert_eq!(s2.next().await.unwrap().unwrap(), data[..CHUNK_SIZE]);
  assert_eq!(s2.next().await.unwrap().unwrap(), data[CHUNK_SIZE..CHUNK_SIZE * 2]);
  drop(s2);
}

#[tokio::test]
async fn local_fs_write_batched_multi_chunk_and_exclusive_error_cleanup() {
  use cordis_fs::{ByteStream, FsError, TransferOptions};

  let dir = TempDir::new("ops-unit-write-batched");
  let local = LocalFs::new();

  // 1. Many small chunks (128 * 4 KiB = 512 KiB = 2 * CHUNK_SIZE) with sync: false and sync: true.
  let small_chunks: Vec<Vec<u8>> = (0..128usize).map(|i| vec![(i % 251) as u8; 4096]).collect();
  let expected_512k: Vec<u8> = small_chunks.iter().flatten().copied().collect();

  for (name, sync) in [("batched-nosync.bin", false), ("batched-sync.bin", true)] {
    let target = dir.path().join(name);
    let url = Url::from_file_path(&target).unwrap();
    let stream: ByteStream = Box::pin(futures_util::stream::iter(small_chunks.clone().into_iter().map(Ok)));
    local.write(url, stream, TransferOptions { sync, ..Default::default() }, &cordis_fs::OpContext::unconfined()).await.unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), expected_512k);
  }

  // 2. Small multi-chunk write (< CHUNK_SIZE) combines tail + flush + sync in one dispatch.
  let tail_chunks: Vec<Vec<u8>> = (0..10usize).map(|i| vec![(i + 1) as u8; 1024]).collect();
  let expected_tail: Vec<u8> = tail_chunks.iter().flatten().copied().collect();
  let tail_path = dir.path().join("small-tail.bin");
  let tail_stream: ByteStream = Box::pin(futures_util::stream::iter(tail_chunks.into_iter().map(Ok)));
  local.write(Url::from_file_path(&tail_path).unwrap(), tail_stream, TransferOptions { sync: true, ..Default::default() }, &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(std::fs::read(&tail_path).unwrap(), expected_tail);

  // 3. Mixed large (>= CHUNK_SIZE) and small chunks preserve exact byte order.
  let mixed_chunks = vec![vec![0xAAu8; CHUNK_SIZE + 17], vec![0xBBu8; 3000], vec![0xCCu8; CHUNK_SIZE], vec![0xDDu8; 512]];
  let expected_mixed: Vec<u8> = mixed_chunks.iter().flatten().copied().collect();
  let mixed_path = dir.path().join("mixed-chunks.bin");
  let mixed_stream: ByteStream = Box::pin(futures_util::stream::iter(mixed_chunks.into_iter().map(Ok)));
  local.write(Url::from_file_path(&mixed_path).unwrap(), mixed_stream, TransferOptions::default(), &cordis_fs::OpContext::unconfined()).await.unwrap();
  assert_eq!(std::fs::read(&mixed_path).unwrap(), expected_mixed);

  // 4. Exclusive multi-chunk write that fails mid-stream cleans up the partial file via unlink_if_inode.
  let excl_path = dir.path().join("exclusive-fail.bin");
  let fail_stream: ByteStream =
    Box::pin(futures_util::stream::iter(vec![Ok(vec![0x11u8; 4096]), Ok(vec![0x22u8; CHUNK_SIZE]), Err(FsError::new(FsErrorCode::Unknown, None, "injected stream failure"))]));
  let err = local.write(Url::from_file_path(&excl_path).unwrap(), fail_stream, TransferOptions { exclusive: true, ..Default::default() }, &cordis_fs::OpContext::unconfined()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  assert!(!excl_path.exists(), "failed exclusive multi-chunk write must unlink partial file");
}

#[tokio::test]
async fn local_fs_truncate_and_set_times() {
  use cordis_fs::FileTimes;

  let dir = TempDir::new("ops-unit-truncate-set-times");
  let file_path = dir.path().join("sample.bin");
  let sub_dir = dir.path().join("subdir");
  std::fs::create_dir_all(&sub_dir).unwrap();
  std::fs::write(&file_path, b"hello world!").unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();

  let file_url = Url::from_file_path(&file_path).unwrap();
  let dir_url = Url::from_directory_path(&sub_dir).unwrap();
  let dir_no_slash = Url::from_file_path(&sub_dir).unwrap();
  let missing_url = Url::from_file_path(dir.path().join("missing.bin")).unwrap();

  // Shrink via Fs::truncate.
  fs.truncate(&file_url, 5).await.unwrap();
  assert_eq!(std::fs::read(&file_path).unwrap(), b"hello");

  // Zero-extend via FileRef::truncate.
  fs.file(&file_url).unwrap().truncate(9).await.unwrap();
  assert_eq!(std::fs::read(&file_path).unwrap(), b"hello\0\0\0\0");

  // Truncate to zero.
  fs.truncate(&file_url, 0).await.unwrap();
  assert_eq!(std::fs::read(&file_path).unwrap(), b"");

  // Directory and missing path errors.
  assert_eq!(fs.truncate(&dir_url, 0).await.unwrap_err().code, FsErrorCode::IsADirectory);
  assert_eq!(fs.truncate(&dir_no_slash, 0).await.unwrap_err().code, FsErrorCode::IsADirectory);
  assert_eq!(fs.truncate(&missing_url, 0).await.unwrap_err().code, FsErrorCode::NotFound);

  // set_times positive timestamp observable via stat.
  fs.set_times(&file_url, FileTimes { accessed_ms: Some(1_700_000_000_000), modified_ms: Some(1_700_000_123_000) }).await.unwrap();
  assert_eq!(fs.stat(&file_url, StatOptions::default()).await.unwrap().mtime_ms, 1_700_000_123_000);

  // set_times pre-epoch negative timestamp handled safely without panicking and observable via stat.
  fs.file(&file_url).unwrap().set_times(FileTimes { accessed_ms: Some(-60_000), modified_ms: Some(-86_400_000) }).await.unwrap();
  assert_eq!(fs.stat(&file_url, StatOptions::default()).await.unwrap().mtime_ms, -86_400_000);

  // set_times with missing path returns NotFound.
  assert_eq!(fs.set_times(&missing_url, FileTimes { accessed_ms: None, modified_ms: Some(1_000) }).await.unwrap_err().code, FsErrorCode::NotFound);
}
