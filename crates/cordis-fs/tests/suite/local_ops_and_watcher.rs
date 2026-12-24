mod ops {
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

  use crate::common::conformance::{ConformanceCapabilities, ConformanceConditional, ConformanceFixture, ConformanceHarness};
  use crate::common::{ResolveStatProvider, TempDir, assert_err, local_fs, u};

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
    let ver = fs.stat(dir.url("allowed/a.txt")).await.unwrap().version.unwrap();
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
      assert_err(tokio::time::timeout(dl, confined.read_bytes(target)).await.unwrap(), FsErrorCode::NotSupported);
      assert_err(tokio::time::timeout(dl, confined.read_bytes_with(target, Some(ver.clone()))).await.unwrap(), FsErrorCode::VersionMismatch);
      assert_err(tokio::time::timeout(dl, confined.write_file(target, b"abc".as_slice())).await.unwrap(), FsErrorCode::NotSupported);
      assert_err(
        tokio::time::timeout(dl, confined.write_file_with(target, b"abc".as_slice(), WriteOptions { if_match: Some(ver.clone()), ..Default::default() })).await.unwrap(),
        FsErrorCode::VersionMismatch,
      );
    }

    // Active peer with queued bytes: reads/writes reject without consuming or appending bytes
    let mut rw = std::fs::OpenOptions::new().read(true).write(true).open(&fifo_path).unwrap();
    rw.write_all(b"keep").unwrap();
    assert_err(fs.file(fifo_url.clone()).unwrap().slice(Some(0), Some(2)).text().await, FsErrorCode::NotSupported);
    assert_err(tokio::time::timeout(dl, confined.read_bytes(&fifo_url)).await.unwrap(), FsErrorCode::NotSupported);
    assert_err(tokio::time::timeout(dl, confined.write_file(&fifo_url, b"drop".as_slice())).await.unwrap(), FsErrorCode::NotSupported);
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
    let w = fs.watch(dir.url("a.txt")).unwrap();
    assert!(w.is_ready());
    let _u = w.on_change(move |url| {
      if let Some(tx) = cell.lock().unwrap().take() {
        let _ = tx.send(url);
      }
    });
    fs.file(dir.url("a.txt")).unwrap().write_with("replaced", WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(3), rx).await.unwrap().unwrap().as_str().ends_with("/a.txt"));
    w.dispose();

    #[cfg(unix)]
    {
      dir.mkdir("a");
      let fs_sub = Fs::new();
      fs_sub.mount(dir.url("a/").as_str(), Arc::new(LocalFs::new())).unwrap().detach();
      fs_sub.file(dir.url("a/script.sh")).unwrap().write_with("#!/bin/sh\n", WriteOptions { mode: Some(0o751), ..Default::default() }).await.unwrap();
      let st = fs_sub.stat(dir.url("a/script.sh")).await.unwrap();
      assert_eq!((st.mode, st.ino.is_some(), st.dev.is_some()), (Some(0o751), true, true));
      assert_err(fs.file("file://host/a.txt").unwrap().text().await, FsErrorCode::InvalidPath);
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

      match provider.readdir(dir.url("no-read/"), &unc).await {
        Ok(_) => {
          let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "local_ops_tests::local_readdir_eager_errors_before_polling", "--nocapture"])
            .env("CORDIS_FS_TEST_UNREADABLE_DIR", &secret)
            .uid(65534)
            .gid(65534)
            .output()
            .unwrap();
          assert!(out.status.success(), "re-exec failed: {}", String::from_utf8_lossy(&out.stderr));
        }
        Err(err) => assert_eq!(err.code, FsErrorCode::PermissionDenied),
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
      fs.write_file_with(dir.url(name), "base", WriteOptions { sync, ..Default::default() }).await.unwrap();
      fs.append_file_with(dir.url(name), "+tail", WriteOptions { sync, ..Default::default() }).await.unwrap();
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
    fs.write_file_with(&target_url, b"v1".as_slice(), WriteOptions { atomic: true, exclusive: true, sync: true, mode: Some(0o640), ..Default::default() }).await.unwrap();
    let ver1 = fs.stat(&target_url).await.unwrap().version.unwrap();
    assert_eq!(dir.read("allowed/atomic.bin"), b"v1");
    #[cfg(unix)]
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(dir.join("allowed/atomic.bin")).unwrap().permissions()) & 0o777, 0o640);

    assert_err(fs.write_file_with(&target_url, b"clobber".as_slice(), WriteOptions { atomic: true, exclusive: true, ..Default::default() }).await, FsErrorCode::AlreadyExists);
    assert_err(fs.write_file_with(&target_url, b"stale".as_slice(), WriteOptions { atomic: true, if_match: Some("bad".into()), ..Default::default() }).await, FsErrorCode::VersionMismatch);
    assert_eq!(dir.read("allowed/atomic.bin"), b"v1");

    let big: Vec<u8> = (0..(CHUNK_SIZE + 4096)).map(|i| (i % 251) as u8).collect();
    fs.write_file_with(&target_url, big.as_slice(), WriteOptions { atomic: true, if_match: Some(ver1), ..Default::default() }).await.unwrap();
    assert_eq!(dir.read("allowed/atomic.bin"), big);
    #[cfg(unix)]
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(dir.join("allowed/atomic.bin")).unwrap().permissions()) & 0o777, 0o640);

    assert_err(local.write(u(&format!("{target_url}/")), bytes_stream(b"x".to_vec()), WriteOptions { atomic: true, ..Default::default() }, &unc).await, FsErrorCode::IsADirectory);
    assert_err(fs.write_file_with(dir.url("allowed/"), b"x".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::IsADirectory);

    #[cfg(unix)]
    {
      let confined = fs.with_intercept(FsIntercept::allow(dir.url("allowed/").as_str(), FsPermissionSet::ALL)).unwrap();
      dir.symlink("atomic.bin", "allowed/in_root.bin");
      confined.write_file_with(dir.url("allowed/in_root.bin"), b"via-link".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
      assert_eq!(dir.read("allowed/atomic.bin"), b"via-link");

      dir.symlink(dir.join("outside/secret.txt"), "allowed/escape.bin");
      assert_err(confined.write_file_with(dir.url("allowed/escape.bin"), b"pwned".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
      assert_eq!(dir.read("outside/secret.txt"), b"untouched");

      let single = fs.with_intercept(FsIntercept::allow(target_url.as_str(), FsPermissionSet::WRITE)).unwrap();
      assert_err(single.write_file_with(&target_url, b"denied".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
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

    assert_err(fs.mkdir(Url::from_file_path(missing_root.join("child")).unwrap()).await, FsErrorCode::NotFound);
    assert!(!missing_root.exists());

    let deep = missing_root.join("a/b/c");
    fs.mkdir_all(Url::from_file_path(&deep).unwrap()).await.unwrap();
    assert!(deep.is_dir());
    assert_err(fs.mkdir(Url::from_file_path(missing_root.join("no_parent/leaf")).unwrap()).await, FsErrorCode::NotFound);

    // Recursive mkdir creating policy root itself + idempotency + non-recursive AlreadyExists
    let self_root = base_canon.join("self-root");
    let self_url = Url::from_directory_path(&self_root).unwrap();
    let self_fs = base_fs.with_intercept(FsIntercept::allow(self_url.as_str(), FsPermissionSet::ALL)).unwrap();
    self_fs.mkdir_all(self_url.clone()).await.unwrap();
    self_fs.mkdir_all(self_url.clone()).await.unwrap();
    assert_err(self_fs.mkdir(self_url).await, FsErrorCode::AlreadyExists);

    // Concurrent recursive mkdir on missing policy root
    let race_root = base_canon.join("race-root");
    let race_url = Url::from_directory_path(&race_root).unwrap();
    let race_fs = Arc::new(base_fs.with_intercept(FsIntercept::allow(race_url.as_str(), FsPermissionSet::ALL)).unwrap());
    let handles: Vec<_> = (0..8usize)
      .map(|i| {
        let f = Arc::clone(&race_fs);
        let url = if i % 2 == 0 { race_url.clone() } else { Url::from_file_path(race_root.join(format!("b_{i}/leaf"))).unwrap() };
        tokio::spawn(async move { f.mkdir_all(url).await })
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
    assert_eq!(fs.read_bytes(&dst_url).await.unwrap(), b"hello local copy");
    assert_err(fs.copy(dir.url("allowed/"), &dst_url).await, FsErrorCode::IsADirectory);

    #[cfg(unix)]
    {
      let confined = fs.with_intercept(FsIntercept::allow(dir.url("allowed/").as_str(), FsPermissionSet::ALL)).unwrap();
      let link_url = dir.url("allowed/sub/rel_link.txt");
      confined.symlink("../src.txt", &link_url).await.unwrap();
      assert_eq!(confined.read_link(&link_url).await.unwrap(), "../src.txt");
      assert_eq!(confined.lstat(&link_url).await.unwrap().entry_type, EntryType::Symlink);
      assert_eq!(confined.stat(&link_url).await.unwrap().entry_type, EntryType::File);
      assert_eq!(confined.read_bytes(&link_url).await.unwrap(), b"hello local copy");

      let via_link = dir.url("allowed/copied_via_link.txt");
      assert_eq!(confined.copy(&link_url, &via_link).await.unwrap(), 16);
      assert_eq!(confined.read_bytes(&via_link).await.unwrap(), b"hello local copy");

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
  async fn local_fs_same_file_copy_short_circuits_without_truncating() {
    let dir = TempDir::new("local-self-copy");
    dir.mkdir("allowed/sub");
    let payload = b"preserve every byte on self-copy";
    dir.write("allowed/src.txt", payload);
    let len = payload.len() as u64;

    let fs = local_fs();
    let src_url = dir.url("allowed/src.txt");

    // Direct self-copy (ambient)
    assert_eq!(fs.copy(&src_url, &src_url).await.unwrap(), len);
    assert_eq!(dir.read("allowed/src.txt"), payload);

    // Hardlink-alias self-copy (ambient)
    std::fs::hard_link(dir.join("allowed/src.txt"), dir.join("allowed/hard.txt")).unwrap();
    let hard_url = dir.url("allowed/hard.txt");
    assert_eq!(fs.copy(&src_url, &hard_url).await.unwrap(), len);
    assert_eq!(fs.copy(&hard_url, &src_url).await.unwrap(), len);
    assert_eq!(dir.read("allowed/src.txt"), payload);

    #[cfg(unix)]
    {
      // Symlink-alias self-copy (ambient)
      dir.symlink("src.txt", "allowed/sym.txt");
      let sym_url = dir.url("allowed/sym.txt");
      assert_eq!(fs.copy(&src_url, &sym_url).await.unwrap(), len);
      assert_eq!(fs.copy(&sym_url, &src_url).await.unwrap(), len);
      assert_eq!(dir.read("allowed/src.txt"), payload);

      // Confined self-copy (direct, symlink-alias, hardlink-alias)
      let confined = fs.with_intercept(FsIntercept::allow(dir.url("allowed/").as_str(), FsPermissionSet::ALL)).unwrap();
      assert_eq!(confined.copy(&src_url, &src_url).await.unwrap(), len);
      assert_eq!(confined.copy(&src_url, &sym_url).await.unwrap(), len);
      assert_eq!(confined.copy(&sym_url, &src_url).await.unwrap(), len);
      assert_eq!(confined.copy(&src_url, &hard_url).await.unwrap(), len);
      assert_eq!(confined.copy(&hard_url, &src_url).await.unwrap(), len);
      assert_eq!(dir.read("allowed/src.txt"), payload);

      // Cross-mount copy_stream self-copy (two distinct sibling LocalFs mounts pointing to the same file)
      dir.mkdir("m1");
      dir.mkdir("m2");
      dir.write("m1/src.txt", payload);
      dir.symlink("../m1/src.txt", "m2/cross_sym.txt");
      std::fs::hard_link(dir.join("m1/src.txt"), dir.join("m2/cross_hard.txt")).unwrap();
      let cross = Fs::new();
      cross.mount(dir.url("m1/").as_str(), Arc::new(LocalFs::new())).unwrap().detach();
      cross.mount(dir.url("m2/").as_str(), Arc::new(LocalFs::new())).unwrap().detach();
      let m1_src = dir.url("m1/src.txt");
      let cross_sym = dir.url("m2/cross_sym.txt");
      let cross_hard = dir.url("m2/cross_hard.txt");
      assert_eq!(cross.copy(&m1_src, &cross_sym).await.unwrap(), len);
      assert_eq!(cross.copy(&cross_sym, &m1_src).await.unwrap(), len);
      assert_eq!(cross.copy(&m1_src, &cross_hard).await.unwrap(), len);
      assert_eq!(cross.copy(&cross_hard, &m1_src).await.unwrap(), len);
      assert_eq!(dir.read("m1/src.txt"), payload);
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

      assert_eq!(confined.read_bytes(&file_url).await.unwrap(), b"initial");
      assert_eq!(confined.stat(&file_url).await.unwrap().size, 7);
      assert_eq!(confined.resolve_and_stat(&file_url).await.unwrap().stats.size, 7);
      confined.write_file_with(&file_url, b"updated".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap();
      assert_eq!(confined.read_bytes(&file_url).await.unwrap(), b"updated");

      std::fs::remove_dir_all(&allowed).unwrap();
      dir.symlink(&outside, "allowed");
      assert_err(confined.read_bytes(&file_url).await, FsErrorCode::InterceptDenied);
      assert_err(confined.stat(&file_url).await, FsErrorCode::InterceptDenied);
      assert_err(confined.resolve_and_stat(&file_url).await, FsErrorCode::InterceptDenied);
      assert_err(confined.readdir(&allowed_url).await, FsErrorCode::InterceptDenied);
      assert_err(confined.write_file(&file_url, b"pwned".as_slice()).await, FsErrorCode::InterceptDenied);
      assert_err(confined.write_file_with(&file_url, b"pwned".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await, FsErrorCode::InterceptDenied);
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
        assert_eq!(scoped[i].read_bytes(&urls[i]).await.unwrap(), format!("root-payload-{i:03}").as_bytes());
      }
    }
    for i in 0..total {
      assert_eq!(scoped[i].stat(&urls[i]).await.unwrap().size, 16);
      if i % 32 == 0 {
        for h in 0..4 {
          assert_eq!(scoped[h].stat(&urls[h]).await.unwrap().size, 16);
        }
      }
    }
    for i in [0, 1, 2, 3, 64, 128, 255, 269] {
      assert_eq!(scoped[i].read_bytes(&urls[i]).await.unwrap(), format!("root-payload-{i:03}").as_bytes());
    }
    #[cfg(unix)]
    {
      let out2 = dir.mkdir("outside2");
      dir.write("outside2/item.txt", b"outside-secret");
      std::fs::remove_dir_all(&root_dirs[0]).unwrap();
      dir.symlink(&out2, "root-000");
      assert_err(scoped[0].read_bytes(&urls[0]).await, FsErrorCode::InterceptDenied);
      assert_err(scoped[0].stat(&urls[0]).await, FsErrorCode::InterceptDenied);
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
      assert_err(fs.write_file_with(&target, b"nope".as_slice(), opts.clone()).await, FsErrorCode::AlreadyExists);
      assert_err(confined.write_file_with(&target, b"nope".as_slice(), opts.clone()).await, FsErrorCode::AlreadyExists);
    }
    assert!(!dir.join("allowed/missing_target.txt").exists());
    assert_eq!(dir.read("allowed/existing.txt"), b"keep-existing");

    assert_err(confined.write_file_with(dir.url("allowed/dir_link/nested_dangling"), b"nope".as_slice(), opts.clone()).await, FsErrorCode::AlreadyExists);
    assert!(!dir.join("allowed/sub/nested_missing.txt").exists());

    fs.write_file_with(dir.url("allowed/dir_link/unconf_new.txt"), b"u-ok".as_slice(), opts.clone()).await.unwrap();
    confined.write_file_with(dir.url("allowed/dir_link/conf_new.txt"), b"c-ok".as_slice(), opts.clone()).await.unwrap();
    assert_eq!((dir.read("allowed/sub/unconf_new.txt"), dir.read("allowed/sub/conf_new.txt")), (b"u-ok".to_vec(), b"c-ok".to_vec()));

    assert_err(confined.write_file_with(dir.url("allowed/dir_escape/escaped.txt"), b"nope".as_slice(), opts).await, FsErrorCode::InterceptDenied);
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
    assert_eq!(fs.stat(&file_url).await.unwrap().mtime_ms, 1_700_000_123_000);
    fs.file(&file_url).unwrap().set_times(FileTimes { accessed_ms: Some(-60_000), modified_ms: Some(-86_400_000) }).await.unwrap();
    assert_eq!(fs.stat(&file_url).await.unwrap().mtime_ms, -86_400_000);
    assert_err(fs.set_times(&missing_url, FileTimes { accessed_ms: None, modified_ms: Some(1_000) }).await, FsErrorCode::NotFound);
  }

  #[tokio::test]
  async fn deep_root_confined_fast_path_symlinks_and_cache_invalidation() {
    let dir = TempDir::new("deep-root-fast-path");
    let deep_rel = (0..18).map(|i| format!("a{i:02}")).collect::<Vec<_>>().join("/") + "/root";
    let root_path = dir.mkdir(&deep_rel);
    let outside = dir.mkdir("outside");
    let outside_secret = dir.write("outside/secret.txt", b"OUTSIDE_SECRET");

    dir.write(format!("{deep_rel}/top.txt"), b"top-payload");
    let deep_file = dir.write(format!("{deep_rel}/sub/d1/d2/d3/deep.txt"), b"deep-payload-bytes");
    let canon_root = std::fs::canonicalize(&root_path).unwrap();
    let canon_top = std::fs::canonicalize(root_path.join("top.txt")).unwrap();
    let canon_deep = std::fs::canonicalize(&deep_file).unwrap();

    #[cfg(unix)]
    {
      dir.symlink("sub/d1/d2/d3/deep.txt", format!("{deep_rel}/rel_file_link"));
      dir.symlink(&canon_deep, format!("{deep_rel}/abs_file_link"));
      dir.symlink("sub/d1/d2/d3", format!("{deep_rel}/rel_dir_link"));
      dir.symlink(canon_root.join("sub/d1/d2/d3"), format!("{deep_rel}/abs_dir_link"));
      dir.symlink(&outside_secret, format!("{deep_rel}/esc_abs_link"));
      dir.symlink(&outside, format!("{deep_rel}/esc_dir_link"));
    }

    let fs = local_fs();
    let root_url = dir.url(&format!("{deep_rel}/"));
    let confined = fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).unwrap();

    let top_u = dir.url(&format!("{deep_rel}/top.txt"));
    let deep_u = dir.url(&format!("{deep_rel}/sub/d1/d2/d3/deep.txt"));
    let sub_dir_u = dir.url(&format!("{deep_rel}/sub/d1/d2/d3/"));
    let bad_trail_u = u(&format!("{deep_u}/"));
    let miss_u = dir.url(&format!("{deep_rel}/missing.txt"));
    let miss_deep_u = dir.url(&format!("{deep_rel}/sub/missing/leaf.txt"));

    // Warm RootCache and exercise repeated O(1) hits + direct capability fast path
    for _ in 0..4 {
      let r_root = confined.resolve_and_stat(&root_url).await.unwrap();
      assert_eq!((r_root.stats.entry_type, r_root.url.to_file_path().unwrap()), (EntryType::Directory, canon_root.clone()));

      let r_top = confined.resolve_and_stat(&top_u).await.unwrap();
      assert_eq!((r_top.stats.size, r_top.url.to_file_path().unwrap()), (11, canon_top.clone()));

      let r_deep = confined.resolve_and_stat(&deep_u).await.unwrap();
      assert_eq!((r_deep.stats.size, r_deep.url.to_file_path().unwrap()), (18, canon_deep.clone()));

      let r_dir = confined.resolve_and_stat(&sub_dir_u).await.unwrap();
      assert_eq!(r_dir.stats.entry_type, EntryType::Directory);

      assert_eq!(confined.read_bytes(&deep_u).await.unwrap(), b"deep-payload-bytes");
    }

    assert_err(confined.resolve_and_stat(&bad_trail_u).await, FsErrorCode::NotADirectory);
    assert_err(confined.resolve_and_stat(&miss_u).await, FsErrorCode::NotFound);
    assert_err(confined.resolve_and_stat(&miss_deep_u).await, FsErrorCode::NotFound);

    #[cfg(unix)]
    {
      let rel_f = dir.url(&format!("{deep_rel}/rel_file_link"));
      let abs_f = dir.url(&format!("{deep_rel}/abs_file_link"));
      let rel_d = dir.url(&format!("{deep_rel}/rel_dir_link/deep.txt"));
      let abs_d = dir.url(&format!("{deep_rel}/abs_dir_link/deep.txt"));
      let esc_f = dir.url(&format!("{deep_rel}/esc_abs_link"));
      let esc_d = dir.url(&format!("{deep_rel}/esc_dir_link/secret.txt"));

      let batch_urls = vec![top_u.clone(), deep_u.clone(), rel_f.clone(), abs_f.clone(), rel_d.clone(), abs_d.clone(), esc_f.clone(), esc_d.clone(), miss_u.clone(), bad_trail_u.clone()];
      let follow_res = confined.resolve_and_stat_batch(&batch_urls, StatOptions { follow: true }).await.unwrap();
      assert_eq!(follow_res[0].as_ref().unwrap().url.to_file_path().unwrap(), canon_top);
      for item in &follow_res[1..=5] {
        let ok = item.as_ref().unwrap();
        assert_eq!((ok.url.to_file_path().unwrap(), ok.stats.size), (canon_deep.clone(), 18));
      }
      assert_eq!(follow_res[6].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);
      assert_eq!(follow_res[7].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);
      assert_eq!(follow_res[8].as_ref().unwrap_err().code, FsErrorCode::NotFound);
      assert_eq!(follow_res[9].as_ref().unwrap_err().code, FsErrorCode::NotADirectory);

      let nofollow_res = confined.resolve_and_stat_batch(&batch_urls, StatOptions { follow: false }).await.unwrap();
      assert_eq!(nofollow_res[0].as_ref().unwrap().stats.entry_type, EntryType::File);
      assert_eq!(nofollow_res[1].as_ref().unwrap().stats.entry_type, EntryType::File);
      assert_eq!(nofollow_res[2].as_ref().unwrap().stats.entry_type, EntryType::Symlink);
      assert_eq!(nofollow_res[3].as_ref().unwrap().stats.entry_type, EntryType::Symlink);
      assert_eq!(nofollow_res[4].as_ref().unwrap().url.to_file_path().unwrap(), canon_deep);
      assert_eq!(nofollow_res[5].as_ref().unwrap().url.to_file_path().unwrap(), canon_deep);
      assert_eq!(nofollow_res[6].as_ref().unwrap().stats.entry_type, EntryType::Symlink);
      assert_eq!(nofollow_res[7].as_ref().unwrap_err().code, FsErrorCode::InterceptDenied);
      assert_eq!(nofollow_res[8].as_ref().unwrap_err().code, FsErrorCode::NotFound);
      assert_eq!(nofollow_res[9].as_ref().unwrap_err().code, FsErrorCode::NotADirectory);

      // 1. Root replacement with a new real directory (new inode) invalidates RootCache
      let root_old = root_path.with_file_name("root_old");
      std::fs::rename(&root_path, &root_old).unwrap();
      std::fs::create_dir(&root_path).unwrap();
      std::fs::write(root_path.join("top.txt"), b"replaced-root").unwrap();
      assert_eq!(confined.read_bytes(&top_u).await.unwrap(), b"replaced-root");
      assert_eq!(confined.resolve_and_stat(&top_u).await.unwrap().stats.size, 13);

      // 2. Ancestor swap mid-way up the depth-18 chain invalidates RootCache in O(1) and fails closed
      let mid_rel = (0..9).map(|i| format!("a{i:02}")).collect::<Vec<_>>().join("/");
      let tail_rel = (9..18).map(|i| format!("a{i:02}")).collect::<Vec<_>>().join("/") + "/root";
      let alt_mid = dir.mkdir("alt_mid");
      dir.mkdir(format!("alt_mid/{tail_rel}"));
      dir.write(format!("alt_mid/{tail_rel}/top.txt"), b"swapped-ancestor-secret");

      let mid_path = dir.join(&mid_rel);
      let mid_old = mid_path.with_file_name("a08_old");
      std::fs::rename(&mid_path, &mid_old).unwrap();
      dir.symlink(&alt_mid, &mid_rel);

      assert_err(confined.read_bytes(&top_u).await, FsErrorCode::InterceptDenied);
      assert_err(confined.stat(&top_u).await, FsErrorCode::InterceptDenied);
      assert_err(confined.resolve_and_stat(&top_u).await, FsErrorCode::InterceptDenied);
      assert_eq!(dir.read("outside/secret.txt"), b"OUTSIDE_SECRET");
    }
  }

  #[tokio::test]
  async fn local_fs_atomic_write_streams_incrementally_and_cleans_up_temp_files() {
    use std::path::Path;

    use cordis_fs::{ByteStream, FsError, FsResult, is_temporary_file};
    use futures_util::stream;
    use tokio::sync::{Notify, mpsc};

    fn channel_stream(rx: mpsc::Receiver<FsResult<Vec<u8>>>, on_next_poll: Arc<Notify>) -> ByteStream {
      Box::pin(stream::unfold((rx, false), move |(mut rx, yielded)| {
        let on_next_poll = Arc::clone(&on_next_poll);
        async move {
          if yielded {
            on_next_poll.notify_one();
          }
          rx.recv().await.map(|item| (item, (rx, true)))
        }
      }))
    }

    fn list_temp_files(dir: &Path) -> Vec<(String, u64)> {
      std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| {
          let name = e.file_name().to_string_lossy().into_owned();
          is_temporary_file(&name).then(|| (name, e.metadata().map(|m| m.len()).unwrap_or(0)))
        })
        .collect()
    }

    async fn wait_for_chunk_flush(on_next_poll: &Notify, dir: &Path, min_bytes: u64) {
      tokio::time::timeout(Duration::from_secs(5), on_next_poll.notified()).await.unwrap_or_else(|_| panic!("timed out waiting for stream repoll after flush; entries: {:?}", list_temp_files(dir)));
      assert!(list_temp_files(dir).iter().any(|(_, sz)| *sz >= min_bytes), "expected temp file >= {min_bytes} bytes after chunk flush; entries: {:?}", list_temp_files(dir));
    }

    let dir = TempDir::new("atomic-stream");
    dir.write("target.bin", b"original-content");
    let fs = local_fs();
    let target_url = dir.url("target.bin");
    let chunk1 = vec![b'A'; 300 * 1024];
    let chunk2 = vec![b'B'; 300 * 1024];

    // 1. Multi-chunk atomic write flushes chunk 1 to temp file before stream finishes, then swaps atomically
    let (tx, rx) = mpsc::channel::<FsResult<Vec<u8>>>(4);
    let on_next_poll = Arc::new(Notify::new());
    let write_task = {
      let (fs, u, on_next_poll) = (fs.clone(), target_url.clone(), Arc::clone(&on_next_poll));
      tokio::spawn(async move { fs.write_file_with(&u, channel_stream(rx, on_next_poll), WriteOptions { atomic: true, sync: true, ..Default::default() }).await })
    };
    tx.send(Ok(chunk1.clone())).await.unwrap();
    wait_for_chunk_flush(&on_next_poll, dir.path(), chunk1.len() as u64).await;
    assert_eq!(dir.read("target.bin"), b"original-content", "destination must stay untouched until atomic swap");
    tx.send(Ok(chunk2.clone())).await.unwrap();
    drop(tx);
    write_task.await.unwrap().unwrap();

    let mut expected = Vec::with_capacity(chunk1.len() + chunk2.len());
    expected.extend_from_slice(&chunk1);
    expected.extend_from_slice(&chunk2);
    assert_eq!(dir.read("target.bin"), expected);
    assert!(list_temp_files(dir.path()).is_empty(), "temp file leaked after commit: {:?}", list_temp_files(dir.path()));

    // 2. Mid-stream error cleans up temp file and preserves prior destination file
    dir.write("target.bin", b"before-error");
    let (tx, rx) = mpsc::channel::<FsResult<Vec<u8>>>(4);
    let on_next_poll = Arc::new(Notify::new());
    let write_task = {
      let (fs, u, on_next_poll) = (fs.clone(), target_url.clone(), Arc::clone(&on_next_poll));
      tokio::spawn(async move { fs.write_file_with(&u, channel_stream(rx, on_next_poll), WriteOptions { atomic: true, ..Default::default() }).await })
    };
    tx.send(Ok(chunk1.clone())).await.unwrap();
    wait_for_chunk_flush(&on_next_poll, dir.path(), chunk1.len() as u64).await;
    tx.send(Err(FsError::new(FsErrorCode::Unknown, None, "stream boom"))).await.unwrap();
    drop(tx);
    assert_err(write_task.await.unwrap(), FsErrorCode::Unknown);
    assert_eq!(dir.read("target.bin"), b"before-error");
    assert!(list_temp_files(dir.path()).is_empty(), "temp file leaked after stream error: {:?}", list_temp_files(dir.path()));

    // 3. Future cancellation / drop mid-stream cleans up temp file and preserves prior destination file
    dir.write("target.bin", b"before-cancel");
    let (tx, rx) = mpsc::channel::<FsResult<Vec<u8>>>(4);
    let on_next_poll = Arc::new(Notify::new());
    let write_task = {
      let (fs, u, on_next_poll) = (fs.clone(), target_url.clone(), Arc::clone(&on_next_poll));
      tokio::spawn(async move { fs.write_file_with(&u, channel_stream(rx, on_next_poll), WriteOptions { atomic: true, ..Default::default() }).await })
    };
    tx.send(Ok(chunk1.clone())).await.unwrap();
    wait_for_chunk_flush(&on_next_poll, dir.path(), chunk1.len() as u64).await;
    write_task.abort();
    let _ = write_task.await;
    drop(tx);
    assert_eq!(dir.read("target.bin"), b"before-cancel");
    assert!(list_temp_files(dir.path()).is_empty(), "temp file leaked after cancel: {:?}", list_temp_files(dir.path()));

    // 4. Confined streaming atomic write succeeds without leaking temp files
    #[cfg(unix)]
    {
      let allowed = dir.mkdir("allowed");
      dir.write("allowed/confined.bin", b"old");
      let confined = fs.with_intercept(FsIntercept::allow(dir.url("allowed/").as_str(), FsPermissionSet::ALL)).unwrap();
      let (tx, rx) = mpsc::channel::<FsResult<Vec<u8>>>(4);
      let on_next_poll = Arc::new(Notify::new());
      let c_url = dir.url("allowed/confined.bin");
      let task = {
        let on_next_poll = Arc::clone(&on_next_poll);
        tokio::spawn(async move { confined.write_file_with(&c_url, channel_stream(rx, on_next_poll), WriteOptions { atomic: true, ..Default::default() }).await })
      };
      tx.send(Ok(chunk1.clone())).await.unwrap();
      wait_for_chunk_flush(&on_next_poll, &allowed, chunk1.len() as u64).await;
      assert_eq!(dir.read("allowed/confined.bin"), b"old");
      tx.send(Ok(chunk2.clone())).await.unwrap();
      drop(tx);
      task.await.unwrap().unwrap();
      assert_eq!(dir.read("allowed/confined.bin"), expected);
      assert!(list_temp_files(&allowed).is_empty());
    }
  }

  #[tokio::test]
  async fn local_zero_options_helpers_and_with_variants_round_trip() {
    use cordis_fs::{RemoveOptions, WalkOptions, WatchFilter};
    use futures_util::TryStreamExt;

    let tmp = TempDir::new("local-zero-opts");
    let fs = Fs::with_base_url(tmp.url("")).unwrap();
    fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();

    // mkdir, mkdir_all, mkdir_with
    fs.mkdir("single").await.unwrap();
    fs.mkdir_all("deep/a/b").await.unwrap();
    fs.mkdir_with("with_dir/nested", MkdirOptions { recursive: true }).await.unwrap();
    assert_eq!(fs.stat("deep/a/b").await.unwrap().entry_type, EntryType::Directory);
    assert_eq!(fs.stat("with_dir/nested").await.unwrap().entry_type, EntryType::Directory);

    // write_file, append_file, read_bytes, read_text (zero-option primaries)
    fs.write_file("deep/a/b/hello.txt", "hello").await.unwrap();
    fs.append_file("deep/a/b/hello.txt", " world").await.unwrap();
    assert_eq!(fs.read_bytes("deep/a/b/hello.txt").await.unwrap(), b"hello world");
    assert_eq!(fs.read_text("deep/a/b/hello.txt").await.unwrap(), "hello world");

    // write_file_with, append_file_with, read_bytes_with, read_text_with
    fs.write_file_with("deep/a/b/cond.txt", "v1", WriteOptions { exclusive: true, ..Default::default() }).await.unwrap();
    let ver = fs.stat("deep/a/b/cond.txt").await.unwrap().version.expect("local stat version");
    assert_eq!(fs.read_bytes_with("deep/a/b/cond.txt", Some(ver.clone())).await.unwrap(), b"v1");
    assert_eq!(fs.read_text_with("deep/a/b/cond.txt", Some(ver.clone())).await.unwrap(), "v1");
    assert_err(fs.read_text_with("deep/a/b/cond.txt", Some("stale-ver".into())).await, FsErrorCode::VersionMismatch);
    fs.append_file_with("deep/a/b/cond.txt", "+v2", WriteOptions { if_match: Some(ver), ..Default::default() }).await.unwrap();
    assert_eq!(fs.read_text("deep/a/b/cond.txt").await.unwrap(), "v1+v2");

    // stat, lstat, stat_with, resolve_and_stat, resolve_and_stat_with on symlink
    #[cfg(unix)]
    {
      fs.symlink("deep/a/b/hello.txt", "link_to_hello").await.unwrap();
      let st_follow = fs.stat("link_to_hello").await.unwrap();
      assert_eq!(st_follow.entry_type, EntryType::File);
      let st_link = fs.lstat("link_to_hello").await.unwrap();
      assert_eq!(st_link.entry_type, EntryType::Symlink);
      let st_with_nof = fs.stat_with("link_to_hello", StatOptions { follow: false }).await.unwrap();
      assert_eq!(st_with_nof.entry_type, EntryType::Symlink);
      let ras = fs.resolve_and_stat("link_to_hello").await.unwrap();
      assert_eq!(ras.stats.entry_type, EntryType::File);
      assert!(ras.url.as_str().ends_with("/deep/a/b/hello.txt"));
      let ras_nof = fs.resolve_and_stat_with("link_to_hello", StatOptions { follow: false }).await.unwrap();
      assert_eq!(ras_nof.stats.entry_type, EntryType::Symlink);
    }

    // walk, walk_with, glob, glob_with
    let walked: Vec<String> = fs.walk("deep").try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
    assert!(walked.contains(&"a/b/hello.txt".to_owned()));
    assert!(walked.contains(&"a/b/cond.txt".to_owned()));
    let walked_limited: Vec<_> = fs.walk_with("deep", WalkOptions { max_depth: Some(1), include_dirs: true, ..Default::default() }).try_collect().await.unwrap();
    assert_eq!(walked_limited.len(), 1);
    let glob_pats = vec!["**/*.txt".to_owned()];
    let globbed: Vec<String> = fs.glob("deep", &glob_pats).try_collect::<Vec<_>>().await.unwrap().into_iter().map(|e| e.relative_path).collect();
    assert_eq!(globbed.len(), 2);
    let globbed_excl: Vec<String> = fs
      .glob_with("deep", &glob_pats, WalkOptions { exclude: vec!["**/cond.txt".to_owned()], ..Default::default() })
      .try_collect::<Vec<_>>()
      .await
      .unwrap()
      .into_iter()
      .map(|e| e.relative_path)
      .collect();
    assert_eq!(globbed_excl, vec!["a/b/hello.txt".to_owned()]);

    // watch, watch_with, watch_async, watch_async_with
    let w_sync = fs.watch("deep").unwrap();
    w_sync.dispose();
    let w_sync_with = fs.watch_with("deep", WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**/*.txt".into()])), debounce_ms: Some(10) }).unwrap();
    w_sync_with.dispose();
    let w_async = fs.watch_async("deep").await.unwrap();
    w_async.dispose();
    let w_async_with = fs.watch_async_with("deep", WatchOptions { filter: None, debounce_ms: Some(10) }).await.unwrap();
    w_async_with.dispose();

    // FileRef zero-option primaries and *_with variants
    let fref = fs.file("deep/a/b/fref.txt").unwrap();
    fref.write("alpha").await.unwrap();
    fref.append("-beta").await.unwrap();
    assert_eq!(collect_stream(fref.stream().unwrap()).await.unwrap(), b"alpha-beta");
    assert_eq!(fref.bytes().await.unwrap(), b"alpha-beta");
    assert_eq!(fref.text().await.unwrap(), "alpha-beta");
    let vt = fref.text_with_version().await.unwrap();
    assert_eq!(vt.text, "alpha-beta");
    let cur_ver = vt.version.expect("local version");
    assert_eq!(collect_stream(fref.stream_with(Some(cur_ver.clone())).unwrap()).await.unwrap(), b"alpha-beta");
    assert_eq!(fref.bytes_with(Some(cur_ver.clone())).await.unwrap(), b"alpha-beta");
    assert_eq!(fref.text_with(Some(cur_ver.clone())).await.unwrap(), "alpha-beta");
    assert_eq!(fref.text_with_version_with(Some(cur_ver.clone())).await.unwrap().text, "alpha-beta");
    assert_err(fref.text_with(Some("bad-ver".into())).await, FsErrorCode::VersionMismatch);
    fref.write_with("gamma", WriteOptions { if_match: Some(cur_ver), ..Default::default() }).await.unwrap();
    let cur_ver2 = fs.stat("deep/a/b/fref.txt").await.unwrap().version;
    fref.append_with("-delta", WriteOptions { if_match: cur_ver2, ..Default::default() }).await.unwrap();
    assert_eq!(fref.text().await.unwrap(), "gamma-delta");

    // remove, remove_all, remove_with
    #[cfg(unix)]
    {
      fs.remove("link_to_hello").await.unwrap();
      assert!(!fs.exists("link_to_hello").await.unwrap());
    }
    fs.remove_all("deep").await.unwrap();
    assert!(!fs.exists("deep").await.unwrap());
    fs.remove_with("nonexistent", RemoveOptions { recursive: false, force: true }).await.unwrap();
    assert_err(fs.remove("nonexistent").await, FsErrorCode::NotFound);
  }
}

mod watcher {
  use std::collections::HashSet;
  use std::path::{Path, PathBuf};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::{Duration, Instant};

  use cordis_fs::local::watcher::{DebounceQueue, classify_event_kind, watch_path};
  use cordis_fs::{FsErrorCode, FsIntercept, FsPermissionSet, FsPolicy, WatchEvent, WatchEventKind, WatchFilter, WatchOptions, Watcher};
  use notify::event::{CreateKind, DataChange, EventKind, MetadataKind, ModifyKind, RemoveKind, RenameMode};
  use url::Url;

  #[cfg(unix)]
  use crate::common::assert_no_event_matching;
  use crate::common::{TempDir, local_fs, sync_watcher_with_sentinel, wait_for_event_suffix, wait_for_ready, wait_for_suffixes, watch_events};

  type Unsub = Box<dyn FnOnce() + Send>;

  fn start_watch(root: &Path, opts: WatchOptions) -> (Arc<Watcher>, tokio::sync::mpsc::UnboundedReceiver<WatchEvent>, Unsub, Unsub) {
    let w = Arc::new(Watcher::new(Url::from_directory_path(root).unwrap(), opts));
    let (rx, unsub) = watch_events(&w);
    let dispose = watch_path(Arc::clone(&w), root.to_path_buf()).unwrap();
    (w, rx, unsub, dispose)
  }

  async fn wait_kind(rx: &mut tokio::sync::mpsc::UnboundedReceiver<WatchEvent>, suffix: &str, kind: WatchEventKind) -> WatchEvent {
    tokio::time::timeout(Duration::from_secs(3), async {
      loop {
        let ev = rx.recv().await.expect("watch channel closed");
        if ev.url.as_str().ends_with(suffix) && ev.kind == kind {
          return ev;
        }
      }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {kind:?} on {suffix}"))
  }

  fn record_changes(w: &Arc<Watcher>) -> (Arc<Mutex<Vec<Url>>>, tokio::sync::mpsc::UnboundedReceiver<Url>, Unsub) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_cb = Arc::clone(&log);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let u = w.on_change(move |url| {
      log_cb.lock().unwrap().push(url.clone());
      let _ = tx.send(url);
    });
    (log, rx, Box::new(u))
  }

  #[test]
  fn watch_path_missing_target_classify_and_debounce_queue() {
    // Missing target -> NotFound with URL
    let dir = TempDir::new("missing-watch");
    let missing = dir.join("nonexistent.txt");
    let url = Url::from_file_path(&missing).unwrap();
    let err = watch_path(Arc::new(Watcher::new(url.clone(), WatchOptions::default())), missing).err().unwrap();
    assert_eq!((err.code, err.url()), (FsErrorCode::NotFound, Some(&url)));

    // classify_event_kind matrix
    for (kind, exists, is_dir, was_dir, exp) in [
      (EventKind::Remove(RemoveKind::Any), false, false, true, Some(WatchEventKind::RemoveDir)),
      (EventKind::Remove(RemoveKind::Any), false, false, false, Some(WatchEventKind::Remove)),
      (EventKind::Remove(RemoveKind::Folder), false, false, false, Some(WatchEventKind::RemoveDir)),
      (EventKind::Modify(ModifyKind::Name(RenameMode::From)), false, false, true, Some(WatchEventKind::RemoveDir)),
      (EventKind::Modify(ModifyKind::Name(RenameMode::From)), false, false, false, Some(WatchEventKind::Modify)),
      (EventKind::Modify(ModifyKind::Name(RenameMode::Any)), false, false, true, Some(WatchEventKind::RemoveDir)),
      (EventKind::Modify(ModifyKind::Name(RenameMode::Any)), true, true, false, Some(WatchEventKind::CreateDir)),
      (EventKind::Modify(ModifyKind::Name(RenameMode::To)), true, true, false, Some(WatchEventKind::CreateDir)),
      (EventKind::Modify(ModifyKind::Name(RenameMode::Both)), false, false, true, Some(WatchEventKind::RemoveDir)),
      (EventKind::Modify(ModifyKind::Name(RenameMode::Both)), false, false, false, Some(WatchEventKind::Modify)),
      (EventKind::Modify(ModifyKind::Name(RenameMode::Both)), true, true, false, Some(WatchEventKind::CreateDir)),
      (EventKind::Modify(ModifyKind::Data(DataChange::Any)), true, true, false, None),
      (EventKind::Modify(ModifyKind::Metadata(MetadataKind::Any)), true, true, false, None),
      (EventKind::Modify(ModifyKind::Any), true, true, false, None),
      (EventKind::Any, true, true, false, None),
      (EventKind::Create(CreateKind::Folder), true, true, false, Some(WatchEventKind::CreateDir)),
    ] {
      assert_eq!(classify_event_kind(&kind, exists, is_dir, was_dir), exp);
    }
    #[cfg(unix)]
    assert_eq!(cordis_fs::local::watcher::classify_notify_error(&notify::ErrorKind::Io(std::io::Error::from_raw_os_error(libc::ELOOP))), FsErrorCode::InvalidPath);

    // DebounceQueue: zero debounce, cap overflow, coalescing, early wakeups, deadline ordering
    let base = Instant::now();
    let mut zero = DebounceQueue::new(Duration::ZERO, 8);
    assert_eq!(zero.push(PathBuf::from("/a"), WatchEventKind::Create, base), Some((PathBuf::from("/a"), WatchEventKind::Create)));
    assert!(zero.is_empty());

    let mut q = DebounceQueue::new(Duration::from_millis(50), 3);
    let mut out = Vec::new();
    assert!(q.push(PathBuf::from("/p1"), WatchEventKind::Create, base).is_none());
    assert!(q.push(PathBuf::from("/p2"), WatchEventKind::Modify, base + Duration::from_millis(10)).is_none());
    assert!(q.push(PathBuf::from("/p3"), WatchEventKind::Create, base + Duration::from_millis(20)).is_none());
    assert_eq!(q.push(PathBuf::from("/p4"), WatchEventKind::Modify, base + Duration::from_millis(25)), Some((PathBuf::from("/p4"), WatchEventKind::Modify)));
    assert!(q.push(PathBuf::from("/p1"), WatchEventKind::Modify, base + Duration::from_millis(30)).is_none());
    assert!(q.push(PathBuf::from("/p3"), WatchEventKind::Remove, base + Duration::from_millis(40)).is_none());
    assert_eq!((q.len(), q.next_due()), (3, Some(base + Duration::from_millis(60))));

    q.drain_due(base + Duration::from_millis(59), &mut out);
    assert!(out.is_empty());
    q.drain_due(base + Duration::from_millis(60), &mut out);
    assert_eq!(out, vec![(PathBuf::from("/p2"), WatchEventKind::Modify)]);
    out.clear();
    q.drain_due(base + Duration::from_millis(90), &mut out);
    assert_eq!(out, vec![(PathBuf::from("/p1"), WatchEventKind::Create), (PathBuf::from("/p3"), WatchEventKind::Remove)]);
    assert!(q.is_empty() && q.next_due().is_none());

    // Scaling under 16k entries, deadline extensions, and 1,000 early wakeups
    let (total, debounce) = (16_384usize, Duration::from_millis(100));
    let mut big = DebounceQueue::new(debounce, total);
    for i in 0..total {
      assert!(big.push(PathBuf::from(format!("/f/{i}")), WatchEventKind::Create, base).is_none());
    }
    let t_ext = base + Duration::from_millis(50);
    for i in (0..total).step_by(2) {
      assert!(big.push(PathBuf::from(format!("/f/{i}")), WatchEventKind::Modify, t_ext).is_none());
    }
    out.clear();
    for _ in 0..1_000 {
      assert_eq!(big.next_due(), Some(base + debounce));
      big.drain_due(t_ext, &mut out);
      assert!(out.is_empty());
    }
    big.drain_due(base + debounce, &mut out);
    assert_eq!((out.len(), &out[0], &out[out.len() - 1]), (total / 2, &(PathBuf::from("/f/1"), WatchEventKind::Create), &(PathBuf::from(format!("/f/{}", total - 1)), WatchEventKind::Create)));
    out.clear();
    big.drain_due(t_ext + debounce, &mut out);
    assert_eq!((out.len(), &out[0], &out[out.len() - 1]), (total / 2, &(PathBuf::from("/f/0"), WatchEventKind::Create), &(PathBuf::from(format!("/f/{}", total - 2)), WatchEventKind::Create)));
    assert!(big.is_empty());
  }

  #[tokio::test]
  async fn watch_path_ready_filters_predicates_pruning_and_removal() {
    let dir = TempDir::new("watch-filters");
    for d in ["src", "ignored/sub", "kept/sub", "node_modules/pkg/deep", ".git/objects"] {
      dir.mkdir(d);
    }
    dir.write("delete_me.txt", "bye");
    let fs = local_fs();

    // 1. Pattern & custom predicate exclusions + file removal on_event/on_change
    let w_pat = fs.watch_with(dir.url(""), WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".into(), "!node_modules".into(), "!.git".into()])), debounce_ms: Some(20) }).unwrap();
    let w_pred = fs.watch_with(dir.url(""), WatchOptions { filter: Some(WatchFilter::Predicate(Arc::new(|rel, is_dir| !(is_dir && rel == "ignored")))), debounce_ms: Some(20) }).unwrap();
    wait_for_ready(&w_pat).await;
    wait_for_ready(&w_pred).await;
    assert!(w_pat.is_ready() && w_pred.is_ready());

    let (mut rx_pat, _up1) = watch_events(&w_pat);
    let (mut rx_pred, _up2) = watch_events(&w_pred);
    let (ch_log, mut ch_rx, _uc) = record_changes(&w_pat);

    fs.write_file(dir.url("node_modules/pkg/index.js"), "skip").await.unwrap();
    fs.write_file(dir.url("ignored/sub/skip.txt"), "skip").await.unwrap();
    fs.write_file(dir.url("src/index.ts"), "kept").await.unwrap();
    fs.write_file(dir.url("kept/sub/ok.txt"), "kept").await.unwrap();
    std::fs::remove_file(dir.join("delete_me.txt")).unwrap();

    wait_for_event_suffix(&mut rx_pat, "/src/index.ts", Duration::from_secs(3)).await;
    wait_for_event_suffix(&mut rx_pred, "/kept/sub/ok.txt", Duration::from_secs(3)).await;
    while let Ok(e) = rx_pat.try_recv() {
      assert!(!e.url.as_str().contains("/node_modules"));
    }
    while let Ok(e) = rx_pred.try_recv() {
      assert!(!e.url.as_str().contains("/ignored"));
    }

    // Dynamic new subdir watched cleanly
    dir.mkdir("src/dynamic");
    wait_kind(&mut rx_pat, "/src/dynamic/", WatchEventKind::CreateDir).await;
    dir.write("src/dynamic/hello.ts", "export const x = 1;");
    wait_for_event_suffix(&mut rx_pat, "/src/dynamic/hello.ts", Duration::from_secs(3)).await;

    // Verify delete_me.txt triggered on_change
    if !ch_log.lock().unwrap().iter().any(|u| u.as_str().ends_with("/delete_me.txt")) {
      tokio::time::timeout(Duration::from_secs(3), async { while !ch_rx.recv().await.unwrap().as_str().ends_with("/delete_me.txt") {} }).await.unwrap();
    }
    w_pat.dispose();
    w_pred.dispose();

    // 2. Startup with 200 subdirs + excluded dir emits ready cleanly
    let big = TempDir::new("watch-bg-scan");
    for i in 0..200usize {
      big.mkdir(format!("sub_{i:03}"));
    }
    big.mkdir("node_modules/ignored_pkg");
    let (wb, _rxb, _ub, db) = start_watch(big.path(), WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".into(), "!node_modules".into()])), debounce_ms: None });
    wait_for_ready(&wb).await;
    assert!(wb.is_ready());
    db();
    wb.dispose();
  }

  #[test]
  fn watch_async_keeps_single_worker_tokio_responsive_with_policy() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
      let root_dir = TempDir::new("watch-async-jitter");
      let denied_dir = TempDir::new("watch-async-denied");
      let dirs: Vec<_> = (0..30usize)
        .map(|i| {
          for j in 0..5usize {
            root_dir.mkdir(format!("proj_{i:02}/nested_{j}"));
          }
          root_dir.join(format!("proj_{i:02}"))
        })
        .collect();

      let fs = local_fs().with_intercept(FsIntercept::allow(root_dir.url("").as_str(), FsPermissionSet::ALL)).unwrap();
      assert_eq!(fs.watch_async(denied_dir.url("")).await.err().unwrap().code, FsErrorCode::InterceptDenied);

      let (ping_tx, mut ping_rx) = tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<usize>>(1);
      let progress = tokio::spawn(async move {
        let mut n = 0;
        while let Some(reply) = ping_rx.recv().await {
          n += 1;
          let _ = reply.send(n);
        }
        n
      });

      let mut watchers = Vec::with_capacity(dirs.len());
      for (idx, d) in dirs.iter().enumerate() {
        let (rtx, rrx) = tokio::sync::oneshot::channel();
        let (w_res, p_res) = tokio::join!(fs.watch_async_with(Url::from_directory_path(d).unwrap(), WatchOptions { filter: None, debounce_ms: Some(20) }), async {
          ping_tx.send(rtx).await.unwrap();
          rrx.await.unwrap()
        });
        let w = w_res.unwrap();
        assert!(w.is_ready() && p_res == idx + 1);
        watchers.push(w);
      }
      drop(ping_tx);
      assert_eq!(progress.await.unwrap(), dirs.len());

      let (mut rx, _u) = watch_events(&watchers[0]);
      std::fs::write(dirs[0].join("hello_async.txt"), b"async-ok").unwrap();
      wait_for_event_suffix(&mut rx, "/hello_async.txt", Duration::from_secs(3)).await;
      for w in watchers {
        w.dispose();
        assert!(w.is_closed());
      }
    });
  }

  #[test]
  fn local_watch_zero_blocking_pool_starvation_above_max_blocking_threads() {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(8).enable_all().build().unwrap();
    rt.block_on(async {
      let dir = TempDir::new("watch-no-starve");
      let fs = local_fs();
      let watchers: Vec<_> = (0..12usize)
        .map(|i| {
          dir.mkdir(format!("w_{i:02}"));
          fs.watch(dir.url(&format!("w_{i:02}"))).unwrap()
        })
        .collect();
      for w in &watchers {
        wait_for_ready(w).await;
      }
      let probes: Vec<_> = (0..8usize).map(|idx| tokio::task::spawn_blocking(move || 42 + idx)).collect();
      for (idx, h) in probes.into_iter().enumerate() {
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), h).await.unwrap().unwrap(), 42 + idx);
      }
      for w in watchers {
        w.dispose();
        assert!(w.is_closed());
      }
    });
  }

  #[tokio::test]
  async fn watch_path_burst_debounce_dispose_and_tokio_responsiveness() {
    // 1. Burst of 200 distinct files + rapid coalesced writes
    let dir = TempDir::new("watch-burst");
    let (w, mut rx, _u, dispose) = start_watch(dir.path(), WatchOptions { filter: None, debounce_ms: Some(30) });
    for i in 0..10usize {
      dir.write("coalesce.txt", format!("rev-{i}"));
    }
    for i in 0..200usize {
      dir.write(format!("burst_{i:03}.txt"), b"x");
    }
    dir.write("sentinel.txt", b"done");

    let (mut unique, mut coalesce, mut sentinel) = (HashSet::new(), 0usize, false);
    tokio::time::timeout(Duration::from_secs(5), async {
      while !(unique.len() == 200 && sentinel && coalesce >= 1) {
        let ev = rx.recv().await.unwrap();
        if ev.url.as_str().ends_with("/sentinel.txt") {
          sentinel = true;
        } else if ev.url.as_str().ends_with("/coalesce.txt") {
          coalesce += 1;
        } else if let Some(n) = ev.url.path().rsplit('/').next()
          && n.starts_with("burst_")
        {
          unique.insert(n.to_owned());
        }
      }
    })
    .await
    .unwrap();
    assert!((1..=3).contains(&coalesce));
    w.dispose();
    dispose();

    // 2. Single-file 150ms debounce coalesces 5 rapid writes into 1 event
    let d_deb = TempDir::new("watch-debounce");
    let fp = d_deb.write("burst.txt", "v0");
    let fs = local_fs();
    let wd = fs.watch_with(d_deb.url("burst.txt"), WatchOptions { filter: None, debounce_ms: Some(150) }).unwrap();
    let (mut rx_d, _ud) = watch_events(&wd);
    let (ch_d, _crx, _ucd) = record_changes(&wd);
    wait_for_ready(&wd).await;
    for i in 1..=5 {
      std::fs::write(&fp, format!("v{i}")).unwrap();
    }
    let first = tokio::time::timeout(Duration::from_secs(3), rx_d.recv()).await.unwrap().unwrap();
    assert!(first.url.as_str().ends_with("/burst.txt"));
    assert!(tokio::time::timeout(Duration::from_millis(220), rx_d.recv()).await.is_err());
    assert_eq!(ch_d.lock().unwrap().len(), 1);
    wd.dispose();

    // 3. Prompt disposal during burst & pending debounce cancels listeners and delivers zero post-dispose events
    let d_disp = TempDir::new("watch-dispose-burst");
    for i in 0..100usize {
      d_disp.mkdir(format!("sub_{i:03}"));
    }
    let (w2, mut rx2, _u2, d2) = start_watch(d_disp.path(), WatchOptions { filter: None, debounce_ms: Some(200) });
    for i in 0..100usize {
      d_disp.write(format!("sub_{i:03}/item.txt"), b"burst");
    }
    let w2c = Arc::clone(&w2);
    tokio::time::timeout(
      Duration::from_secs(5),
      tokio::task::spawn_blocking(move || {
        w2c.dispose();
        d2();
      }),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(w2.is_closed());
    while rx2.try_recv().is_ok() {}
    assert!(rx2.recv().await.is_none());
    let post = Arc::new(AtomicUsize::new(0));
    let pc = Arc::clone(&post);
    let _late = w2.on_event(move |_| {
      pc.fetch_add(1, Ordering::SeqCst);
    });
    d_disp.write("after_dispose.txt", b"ignored");
    w2.emit_change(d_disp.url("after_dispose.txt"));
    assert_eq!(post.load(Ordering::SeqCst), 0);

    // 4. Tokio stays responsive during bulk directory creation
    let d_resp = TempDir::new("watch-tokio-resp");
    let (w3, mut rx3, _u3, d3) = start_watch(d_resp.path(), WatchOptions::default());
    wait_for_ready(&w3).await;
    let (ptx, mut prx) = tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<usize>>(4);
    let prog = tokio::spawn(async move {
      let mut n = 0;
      while let Some(r) = prx.recv().await {
        n += 1;
        let _ = r.send(n);
      }
      n
    });
    let bulk_root = d_resp.join("bulk");
    let burst = tokio::task::spawn_blocking(move || {
      for i in 0..40 {
        let s = bulk_root.join(format!("dir_{i:03}/nested"));
        std::fs::create_dir_all(&s).unwrap();
        std::fs::write(s.join("file.txt"), "payload").unwrap();
      }
      std::fs::write(bulk_root.join("sentinel.txt"), "done").unwrap();
    });
    let (bres, pings) = tokio::join!(burst, async {
      for exp in 1..=16 {
        let (tx, rx) = tokio::sync::oneshot::channel();
        ptx.send(tx).await.unwrap();
        assert_eq!(rx.await.unwrap(), exp);
      }
      16usize
    });
    bres.unwrap();
    drop(ptx);
    assert_eq!((pings, prog.await.unwrap()), (16, 16));
    wait_for_event_suffix(&mut rx3, "/sentinel.txt", Duration::from_secs(5)).await;
    d3();
    w3.dispose();
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn watch_path_symlink_containment_retarget_rename_overlap_and_recreate() {
    use std::os::unix::fs::symlink;

    // 1. Root containment for nested external symlinks
    let (r1, ext1, ext_nested) = (TempDir::new("sym-c-root"), TempDir::new("sym-c-ext"), TempDir::new("sym-c-nested"));
    r1.symlink(ext1.path(), "link_ext");
    let (w1, mut rx1, _u1, d1) = start_watch(r1.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
    ext1.symlink(ext_nested.path(), "inner_link");
    sync_watcher_with_sentinel(ext1.path(), &mut rx1, "sync_inner.txt", "/link_ext/sync_inner.txt").await;
    ext_nested.write("secret.txt", b"hidden");
    ext1.write("visible.txt", b"ok");
    let ev = wait_for_event_suffix(&mut rx1, "/link_ext/visible.txt", Duration::from_secs(3)).await;
    assert!(ev.url.as_str().starts_with(r1.url("").as_str()));
    assert_no_event_matching(&mut rx1, |e| !e.url.as_str().starts_with(r1.url("").as_str()) || e.url.as_str().starts_with(ext1.url("").as_str()), Duration::from_millis(200)).await;
    w1.dispose();
    d1();

    // 2. Retarget symlink to ancestor cleans up old external watch
    let (r2, ext2) = (TempDir::new("sym-ret-root"), TempDir::new("sym-ret-ext"));
    let alias = r2.symlink(ext2.path(), "alias");
    let (w2, mut rx2, _u2, d2) = start_watch(r2.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
    ext2.write("before.txt", b"1");
    wait_for_event_suffix(&mut rx2, "/alias/before.txt", Duration::from_secs(3)).await;
    let tmp = r2.symlink(r2.path(), "alias_tmp");
    std::fs::rename(&tmp, &alias).unwrap();
    sync_watcher_with_sentinel(r2.path(), &mut rx2, "sync_ret.txt", "/sync_ret.txt").await;
    while rx2.try_recv().is_ok() {}
    ext2.write("after_retarget.txt", b"2");
    assert_no_event_matching(&mut rx2, |e| e.url.as_str().contains("after_retarget.txt"), Duration::from_millis(200)).await;
    w2.dispose();
    d2();

    // 3. Directory rename out cleans up nested symlink watches
    let (r3, out3, ext3) = (TempDir::new("sym-mv-root"), TempDir::new("sym-mv-out"), TempDir::new("sym-mv-ext"));
    let container = r3.mkdir("container");
    r3.symlink(ext3.path(), "container/ext_link");
    let (w3, mut rx3, _u3, d3) = start_watch(r3.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
    ext3.write("before_move.txt", b"1");
    wait_for_event_suffix(&mut rx3, "/container/ext_link/before_move.txt", Duration::from_secs(3)).await;
    std::fs::rename(&container, out3.join("container_moved")).unwrap();
    sync_watcher_with_sentinel(r3.path(), &mut rx3, "sync_mv.txt", "/sync_mv.txt").await;
    while rx3.try_recv().is_ok() {}
    ext3.write("after_move.txt", b"2");
    assert_no_event_matching(&mut rx3, |e| e.url.as_str().contains("after_move.txt"), Duration::from_millis(200)).await;
    w3.dispose();
    d3();

    // 4. Overlapping external targets preserve remaining watches
    let (r4, ext4) = (TempDir::new("sym-ov-root"), TempDir::new("sym-ov-ext"));
    let ext_child = ext4.mkdir("child");
    let pl = r4.symlink(ext4.path(), "link_parent");
    let cl = r4.symlink(&ext_child, "link_child");
    let (w4, mut rx4, _u4, d4) = start_watch(r4.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
    std::fs::remove_file(&pl).unwrap();
    sync_watcher_with_sentinel(r4.path(), &mut rx4, "s1.txt", "/s1.txt").await;
    while rx4.try_recv().is_ok() {}
    ext4.write("child/still_watched.txt", b"ok");
    wait_for_event_suffix(&mut rx4, "/link_child/still_watched.txt", Duration::from_secs(3)).await;
    symlink(ext4.path(), &pl).unwrap();
    sync_watcher_with_sentinel(r4.path(), &mut rx4, "s2.txt", "/s2.txt").await;
    std::fs::remove_file(&cl).unwrap();
    sync_watcher_with_sentinel(r4.path(), &mut rx4, "s3.txt", "/s3.txt").await;
    while rx4.try_recv().is_ok() {}
    ext4.write("child/via_parent.txt", b"ok");
    wait_for_event_suffix(&mut rx4, "/link_parent/child/via_parent.txt", Duration::from_secs(3)).await;
    w4.dispose();
    d4();

    // 5. Deleted and recreated external target rewatches cleanly
    let (r5, ext5) = (TempDir::new("sym-rec-root"), TempDir::new("sym-rec-ext"));
    let target5 = ext5.mkdir("target");
    let link5 = r5.symlink(&target5, "ext_link");
    let (w5, mut rx5, _u5, d5) = start_watch(r5.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
    ext5.write("target/v1.txt", b"v1");
    wait_for_event_suffix(&mut rx5, "/ext_link/v1.txt", Duration::from_secs(3)).await;
    std::fs::remove_dir_all(&target5).unwrap();
    sync_watcher_with_sentinel(r5.path(), &mut rx5, "sd.txt", "/sd.txt").await;
    std::fs::create_dir_all(&target5).unwrap();
    std::fs::remove_file(&link5).unwrap();
    symlink(&target5, &link5).unwrap();
    sync_watcher_with_sentinel(r5.path(), &mut rx5, "sr.txt", "/sr.txt").await;
    while rx5.try_recv().is_ok() {}
    ext5.write("target/v2.txt", b"v2");
    wait_for_event_suffix(&mut rx5, "/ext_link/v2.txt", Duration::from_secs(3)).await;
    w5.dispose();
    d5();
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn watch_path_symlink_alias_pruning_preserves_prefix_siblings_and_rewatches_descendants() {
    let (r, ext_base) = (TempDir::new("sym-sib-root"), TempDir::new("sym-sib-ext"));
    let ext = ext_base.join("ext");
    let ext_child = ext_base.mkdir("ext/child");
    let ext_grand = ext_base.mkdir("ext/child/grandchild");
    let (ext_bang, ext_other, ext_two) = (ext_base.mkdir("ext!"), ext_base.mkdir("ext-other"), ext_base.mkdir("ext2"));

    let link_ext = r.symlink(&ext, "link_ext");
    let link_child = r.symlink(&ext_child, "link_child");
    r.symlink(&ext_grand, "link_grandchild");
    r.symlink(&ext_bang, "link_bang");
    r.symlink(&ext_other, "link_other");
    r.symlink(&ext_two, "link_two");

    let (w, mut rx, _u, dispose) = start_watch(r.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
    std::fs::remove_file(&link_ext).unwrap();
    sync_watcher_with_sentinel(r.path(), &mut rx, "sync_step1.txt", "/sync_step1.txt").await;
    while rx.try_recv().is_ok() {}

    for (p, data) in [
      (ext.join("ignored_top.txt"), b"gone".as_slice()),
      (ext_child.join("c1.txt"), b"c"),
      (ext_grand.join("g1.txt"), b"g"),
      (ext_bang.join("s1.txt"), b"1"),
      (ext_other.join("s2.txt"), b"2"),
      (ext_two.join("s3.txt"), b"3"),
    ] {
      std::fs::write(p, data).unwrap();
    }
    let s1 = wait_for_suffixes(&mut rx, &["/link_child/c1.txt", "/link_grandchild/g1.txt", "/link_bang/s1.txt", "/link_other/s2.txt", "/link_two/s3.txt"], Duration::from_secs(5)).await;
    assert!(!s1.iter().any(|e| e.url.as_str().contains("ignored_top.txt")));

    std::fs::remove_file(&link_child).unwrap();
    sync_watcher_with_sentinel(r.path(), &mut rx, "sync_step2.txt", "/sync_step2.txt").await;
    while rx.try_recv().is_ok() {}
    std::fs::write(ext_grand.join("g2.txt"), b"g2").unwrap();
    wait_for_event_suffix(&mut rx, "/link_grandchild/g2.txt", Duration::from_secs(3)).await;

    std::fs::remove_dir_all(&ext).unwrap();
    sync_watcher_with_sentinel(r.path(), &mut rx, "sync_step3.txt", "/sync_step3.txt").await;
    while rx.try_recv().is_ok() {}
    std::fs::write(ext_bang.join("a1.txt"), b"1").unwrap();
    std::fs::write(ext_other.join("a2.txt"), b"2").unwrap();
    std::fs::write(ext_two.join("a3.txt"), b"3").unwrap();
    wait_for_suffixes(&mut rx, &["/link_bang/a1.txt", "/link_other/a2.txt", "/link_two/a3.txt"], Duration::from_secs(5)).await;

    w.dispose();
    dispose();
  }

  #[tokio::test]
  async fn watch_path_dir_move_remove_rename_nested_and_dir_modify_filtering() {
    let (r, out) = (TempDir::new("dir-events-root"), TempDir::new("dir-events-out"));
    let pre = r.mkdir("pre_existing");
    let tree = r.mkdir("tree");
    r.mkdir("tree/nested");
    let old_dir = r.mkdir("old_dir");
    r.write("old_dir/nested.txt", b"inside");
    let sub_meta = r.mkdir("subdir");

    // Stage nested tree outside with unix symlink loop
    let staged = out.mkdir("moved_in/sub/deep");
    #[cfg(unix)]
    out.symlink(out.join("moved_in"), "moved_in/sub/loop_to_parent");
    let _ = staged;

    let (w, mut rx, _u, dispose) = start_watch(r.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
    let (changes, mut ch_rx, _uc) = record_changes(&w);
    let all_evs = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
    let all_cb = Arc::clone(&all_evs);
    let _u_all = w.on_event(move |e| all_cb.lock().unwrap().push(e));

    // 1. Move pre-existing dir out + dynamic dir create/remove + dir metadata touch
    std::fs::rename(&pre, out.join("pre_moved")).unwrap();
    wait_kind(&mut rx, "/pre_existing/", WatchEventKind::RemoveDir).await;
    let dyn_dir = r.mkdir("dynamic_dir");
    #[cfg(unix)]
    std::fs::set_permissions(&sub_meta, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    wait_kind(&mut rx, "/dynamic_dir/", WatchEventKind::CreateDir).await;
    std::fs::remove_dir(&dyn_dir).unwrap();
    wait_kind(&mut rx, "/dynamic_dir/", WatchEventKind::RemoveDir).await;

    // 2. Move nested tree in -> move deep & sub out -> RemoveDir
    std::fs::rename(out.join("moved_in"), r.join("moved_in")).unwrap();
    sync_watcher_with_sentinel(r.path(), &mut rx, "sync_in.txt", "/sync_in.txt").await;
    std::fs::rename(r.join("moved_in/sub/deep"), out.join("deep_out")).unwrap();
    wait_kind(&mut rx, "/moved_in/sub/deep/", WatchEventKind::RemoveDir).await;
    std::fs::rename(r.join("moved_in/sub"), out.join("sub_out")).unwrap();
    wait_kind(&mut rx, "/moved_in/sub/", WatchEventKind::RemoveDir).await;

    // 3. Move `tree` out -> recreate `tree` -> create/remove regular file at `tree/nested` -> Remove (not RemoveDir) + on_change
    std::fs::rename(&tree, out.join("tree_out")).unwrap();
    wait_kind(&mut rx, "/tree/", WatchEventKind::RemoveDir).await;
    std::fs::create_dir(&tree).unwrap();
    wait_kind(&mut rx, "/tree/", WatchEventKind::CreateDir).await;
    let nf = r.write("tree/nested", b"now-a-file");
    tokio::time::timeout(Duration::from_secs(3), async {
      loop {
        let ev = rx.recv().await.unwrap();
        if ev.url.as_str().ends_with("/tree/nested") && matches!(ev.kind, WatchEventKind::Create | WatchEventKind::Modify) {
          return;
        }
      }
    })
    .await
    .unwrap();
    while ch_rx.try_recv().is_ok() {}
    std::fs::remove_file(&nf).unwrap();
    let rem = tokio::time::timeout(Duration::from_secs(3), async {
      loop {
        let ev = rx.recv().await.unwrap();
        if ev.url.as_str().ends_with("/tree/nested") || ev.url.as_str().ends_with("/tree/nested/") {
          return ev;
        }
      }
    })
    .await
    .unwrap();
    assert_eq!(rem.kind, WatchEventKind::Remove);
    tokio::time::timeout(Duration::from_secs(3), async { while !ch_rx.recv().await.unwrap().as_str().ends_with("/tree/nested") {} }).await.unwrap();

    // 4. Intra-root dir rename -> RemoveDir on old_dir and CreateDir on new_dir, then RemoveDir on new_dir
    let new_dir = r.join("new_dir");
    std::fs::rename(&old_dir, &new_dir).unwrap();
    let ren_evs = wait_for_suffixes(&mut rx, &["/old_dir/", "/new_dir/"], Duration::from_secs(3)).await;
    assert!(ren_evs.iter().any(|e| e.url.as_str().ends_with("/old_dir/") && e.kind == WatchEventKind::RemoveDir), "expected RemoveDir on /old_dir/: {ren_evs:?}");
    assert!(ren_evs.iter().any(|e| e.url.as_str().ends_with("/new_dir/") && e.kind == WatchEventKind::CreateDir), "expected CreateDir on /new_dir/: {ren_evs:?}");
    sync_watcher_with_sentinel(r.path(), &mut rx, "sync_ren.txt", "/sync_ren.txt").await;
    std::fs::remove_dir_all(&new_dir).unwrap();
    wait_kind(&mut rx, "/new_dir/", WatchEventKind::RemoveDir).await;

    // 5. Moving an empty directory into a watched root emits CreateDir (without firing on_change)
    let empty_staged = out.mkdir("empty_moved_in");
    std::fs::rename(&empty_staged, r.join("empty_moved_in")).unwrap();
    wait_kind(&mut rx, "/empty_moved_in/", WatchEventKind::CreateDir).await;
    sync_watcher_with_sentinel(r.path(), &mut rx, "sync_end.txt", "/sync_end.txt").await;

    let ch = changes.lock().unwrap().clone();
    for dir_name in ["/pre_existing", "/dynamic_dir", "/moved_in", "/moved_in/sub", "/moved_in/sub/deep", "/old_dir", "/new_dir", "/empty_moved_in", "/subdir"] {
      assert!(!ch.iter().any(|u| u.as_str().trim_end_matches('/').ends_with(dir_name)), "on_change must not fire for dir {dir_name}: {ch:?}");
    }
    assert!(!all_evs.lock().unwrap().iter().any(|e| (e.url.as_str().ends_with("/subdir") || e.url.as_str().ends_with("/dynamic_dir")) && e.kind == WatchEventKind::Modify));

    w.dispose();
    dispose();
  }

  #[tokio::test]
  async fn watch_path_dir_eviction_preserves_prefix_siblings_and_handles_many_dirs() {
    let dir = TempDir::new("dir-eviction-siblings");
    for d in ["dir/sub_a/leaf", "dir/sub_b", "dir!/nested", "dir-other/nested", "dir2/nested"] {
      dir.mkdir(d);
    }
    for i in 0..300usize {
      dir.mkdir(format!("pool_{i:03}/child"));
    }
    let (w, mut rx, _u, dispose) = start_watch(dir.path(), WatchOptions { filter: None, debounce_ms: Some(25) });

    std::fs::remove_dir_all(dir.join("dir")).unwrap();
    dir.write("step1.txt", b"ok");
    wait_for_suffixes(&mut rx, &["/dir/", "/step1.txt"], Duration::from_secs(5)).await;

    for sib in ["dir!/nested", "dir-other/nested", "dir2/nested"] {
      std::fs::remove_dir(dir.join(sib)).unwrap();
    }
    let evs = wait_for_suffixes(&mut rx, &["dir!/nested/", "dir-other/nested/", "dir2/nested/"], Duration::from_secs(5)).await;
    for sib in ["dir!/nested/", "dir-other/nested/", "dir2/nested/"] {
      assert!(evs.iter().any(|e| e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with(sib)));
    }
    w.dispose();
    dispose();
  }

  #[tokio::test]
  async fn confined_watch_escapes_ancestor_symlink_root_reuse_and_new_subtree_files() {
    let (root_dir, out_dir) = (TempDir::new("conf-watch-root"), TempDir::new("conf-watch-out"));
    root_dir.mkdir("sub");
    out_dir.write("secret.txt", "top-secret");

    let fs = local_fs();
    let root_url = root_dir.url("");
    let confined = fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).unwrap();

    // 1. Direct outside paths, traversal, and escaping symlinks rejected by watch & watch_async
    let traversal = Url::parse(&format!("{}../{}", root_url, out_dir.path().file_name().unwrap().to_string_lossy())).unwrap();
    let mut bad_urls = vec![out_dir.url(""), out_dir.url("secret.txt"), traversal];
    #[cfg(unix)]
    {
      root_dir.symlink(out_dir.path(), "escape_dir");
      root_dir.symlink(out_dir.join("secret.txt"), "escape_file");
      bad_urls.push(root_dir.url("escape_dir"));
      bad_urls.push(root_dir.url("escape_file"));
    }
    for bad in &bad_urls {
      assert_eq!(confined.watch(bad).err().unwrap().code, FsErrorCode::InterceptDenied);
      assert_eq!(confined.watch_async(bad).await.err().unwrap().code, FsErrorCode::InterceptDenied);
    }

    // 2. Confined watch_async on in-root dir delivers in-root events and ignores outside mutations
    let w = confined.watch_async(root_dir.url("sub")).await.unwrap();
    let (mut rx, _u) = watch_events(&w);
    out_dir.write("secret.txt", "mutated");
    root_dir.write("sub/hello.txt", "inside");
    let ev = wait_for_event_suffix(&mut rx, "/sub/hello.txt", Duration::from_secs(3)).await;
    assert!(!ev.url.as_str().contains("secret.txt"));
    w.dispose();

    // 3. New directory subtree move emits Create for pre-existing regular files while filtering temps/ignored/escapes
    let stage = TempDir::new("new-subtree-stage");
    stage.mkdir("incoming/sub/nested");
    stage.mkdir("incoming/ignored");
    stage.write("incoming/sub/a.txt", b"alpha");
    stage.write("incoming/sub/nested/b.txt", b"beta");
    stage.write("incoming/sub/.cordis-0123456789ab.tmp", b"temp");
    stage.write("incoming/ignored/skip.txt", b"filtered");
    #[cfg(unix)]
    {
      let ext_d = stage.mkdir("outside_dir");
      let ext_f = stage.write("outside_dir/outside_secret.txt", b"secret");
      stage.symlink(&ext_f, "incoming/sub/escape_link.txt");
      stage.symlink(&ext_d, "incoming/sub/escape_dir");
    }
    let ws = confined.watch_async_with(&root_url, WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".into(), "!incoming/ignored".into()])), debounce_ms: Some(15) }).await.unwrap();
    let (mut rxs, _us) = watch_events(&ws);
    let (chs, _crx, _ucs) = record_changes(&ws);
    std::fs::rename(stage.join("incoming"), root_dir.join("incoming")).unwrap();
    root_dir.write("sentinel.txt", b"done");
    let evs = wait_for_suffixes(&mut rxs, &["/incoming/sub/a.txt", "/incoming/sub/nested/b.txt", "/sentinel.txt"], Duration::from_secs(5)).await;
    for f in [".cordis-0123456789ab.tmp", "/incoming/ignored/skip.txt", "escape_link.txt", "escape_dir", "outside_secret.txt"] {
      assert!(!evs.iter().any(|e| e.url.as_str().contains(f)), "unexpected event {f}");
    }
    let ch = chs.lock().unwrap().clone();
    assert!(ch.iter().any(|u| u.as_str().ends_with("/incoming/sub/a.txt")) && ch.iter().any(|u| u.as_str().ends_with("/incoming/sub/nested/b.txt")));
    ws.dispose();

    // 4. Ancestor symlink & replaced root fail closed (Unix)
    #[cfg(unix)]
    {
      let anc = TempDir::new("watch-anc");
      anc.mkdir("real_anc/mid/root");
      let link_anc = anc.symlink(anc.join("real_anc"), "link_anc");
      let sym_root_url = Url::from_directory_path(link_anc.join("mid/root")).unwrap();
      let c_anc = fs.with_intercept(FsIntercept::allow(sym_root_url.as_str(), FsPermissionSet::WATCH)).unwrap();
      assert_eq!(c_anc.watch(sym_root_url).err().unwrap().code, FsErrorCode::InterceptDenied);

      let d_reuse = TempDir::new("watch-reuse");
      let allowed = d_reuse.mkdir("allowed");
      let outside = d_reuse.mkdir("outside");
      d_reuse.mkdir("allowed/sub");
      let allowed_url = d_reuse.url("allowed/");
      let c_reuse = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();
      let wr = c_reuse.watch_async_with(&allowed_url, WatchOptions { filter: None, debounce_ms: Some(15) }).await.unwrap();
      let (mut rxr, _ur) = watch_events(&wr);
      let nested = d_reuse.mkdir("allowed/sub/nested");
      wait_for_event_suffix(&mut rxr, "/sub/nested/", Duration::from_secs(5)).await;
      d_reuse.symlink("sub/nested", "allowed/in_root_link");
      let suffixes: Vec<String> = (0..20usize)
        .map(|i| {
          let n = format!("b_{i:02}.txt");
          std::fs::write(nested.join(&n), format!("v{i}")).unwrap();
          format!("/sub/nested/{n}")
        })
        .collect();
      let s_refs: Vec<&str> = suffixes.iter().map(String::as_str).collect();
      wait_for_suffixes(&mut rxr, &s_refs, Duration::from_secs(5)).await;
      wr.dispose();
      std::fs::remove_dir_all(&allowed).unwrap();
      d_reuse.symlink(&outside, "allowed");
      assert_eq!(c_reuse.watch_async(allowed_url).await.err().unwrap().code, FsErrorCode::InterceptDenied);
    }
  }

  #[test]
  fn watch_path_rejects_invalid_or_unconfined_targets_and_saturates_debounce_cap() {
    let dir = TempDir::new("watch-neg-targets");
    let outside = TempDir::new("watch-neg-outside");
    let inside = dir.mkdir("inside");
    let outside_file = outside.write("secret.txt", b"secret");

    // 1. Escaping filter pattern rejected cleanly by watch_path
    let w_bad_filter = Arc::new(Watcher::new(dir.url("inside/"), WatchOptions { filter: Some(WatchFilter::Patterns(vec!["../outside".into()])), debounce_ms: None }));
    let err = watch_path(w_bad_filter, inside.clone()).err().expect("escaping filter must fail");
    assert_eq!(err.code, FsErrorCode::InvalidPath);

    // 2. Direct watch_path with confined policy rejects out-of-root path cleanly
    let conf_pol = Arc::new(FsPolicy::compile(FsIntercept::allow(dir.url("inside/").as_str(), FsPermissionSet::WATCH)).unwrap());
    let w_out = Arc::new(Watcher::new(dir.url("inside/"), WatchOptions::default()).with_policy(Some(Arc::clone(&conf_pol))));
    let err = watch_path(w_out, outside_file.clone()).err().expect("out-of-root watch_path must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);

    #[cfg(unix)]
    {
      // 3. Non-regular FIFO target rejected immediately with NotSupported
      let fifo = dir.join("pipe.fifo");
      assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
      let fifo_url = Url::from_file_path(&fifo).unwrap();
      let err = watch_path(Arc::new(Watcher::new(fifo_url.clone(), WatchOptions::default())), fifo.clone()).err().expect("FIFO watch must fail");
      assert_eq!(err.code, FsErrorCode::NotSupported);
      let fs = local_fs();
      assert_eq!(fs.watch(&fifo_url).err().expect("Fs::watch FIFO must fail").code, FsErrorCode::NotSupported);

      // 4. Dangling symlink -> NotFound, symlink cycle -> InvalidPath, escaping symlink under confined watch_path -> InterceptDenied
      let dangling = dir.symlink(dir.join("missing_target"), "dangling_link");
      let err = watch_path(Arc::new(Watcher::new(Url::from_file_path(&dangling).unwrap(), WatchOptions::default())), dangling).err().expect("dangling symlink watch must fail");
      assert_eq!(err.code, FsErrorCode::NotFound);

      let loop_link = dir.symlink("loop_link", "loop_link");
      let err = watch_path(Arc::new(Watcher::new(Url::from_file_path(&loop_link).unwrap(), WatchOptions::default())), loop_link).err().expect("symlink loop watch must fail");
      assert_eq!(err.code, FsErrorCode::InvalidPath);

      let esc_link = dir.symlink(outside.path(), "inside/escape_dir");
      let esc_url = Url::from_file_path(&esc_link).unwrap();
      let w_esc = Arc::new(Watcher::new(esc_url, WatchOptions::default()).with_policy(Some(Arc::clone(&conf_pol))));
      let err = watch_path(w_esc, esc_link).err().expect("escaping symlink watch_path must fail");
      assert_eq!(err.code, FsErrorCode::InterceptDenied);
    }

    // 5. MAX_DEBOUNCE_PENDING (16_384) cap saturation: bounds pending entries without unbounded growth or panic
    let base = Instant::now();
    let debounce = Duration::from_millis(100);
    let max_pending = 16_384usize;
    let mut q = DebounceQueue::new(debounce, max_pending);
    for i in 0..max_pending {
      assert!(q.push(PathBuf::from(format!("/cap/{i}")), WatchEventKind::Create, base).is_none());
    }
    assert_eq!(q.len(), max_pending);

    // Additional distinct paths beyond cap are immediately emitted rather than growing pending map
    for i in max_pending..(max_pending + 256) {
      let p = PathBuf::from(format!("/cap/{i}"));
      assert_eq!(q.push(p.clone(), WatchEventKind::Modify, base + Duration::from_millis(5)), Some((p, WatchEventKind::Modify)));
      assert_eq!(q.len(), max_pending);
    }

    // Existing pending keys still coalesce in-place at capacity and compact stale deadlines safely
    for round in 1..=6u64 {
      let t = base + Duration::from_millis(10 * round);
      for i in 0..16usize {
        assert!(q.push(PathBuf::from(format!("/cap/{i}")), WatchEventKind::Modify, t).is_none());
      }
      assert_eq!(q.len(), max_pending);
    }
    assert!(q.push(PathBuf::from("/cap/0"), WatchEventKind::Remove, base + Duration::from_millis(70)).is_none());
    assert_eq!(q.len(), max_pending);

    // Drain all pending entries once deadlines elapse and verify queue recovers cleanly
    let mut drained = Vec::new();
    q.drain_due(base + Duration::from_millis(200), &mut drained);
    assert_eq!(drained.len(), max_pending);
    assert!(q.is_empty() && q.next_due().is_none());
    assert!(drained.iter().any(|(p, k)| p == Path::new("/cap/0") && *k == WatchEventKind::Remove));

    // Fresh entries are accepted again after draining
    assert!(q.push(PathBuf::from("/cap/fresh"), WatchEventKind::Create, base + Duration::from_millis(250)).is_none());
    assert_eq!(q.len(), 1);

    // Zero-capacity queue immediately passes through every event
    let mut zero_cap = DebounceQueue::new(debounce, 0);
    assert_eq!(zero_cap.push(PathBuf::from("/zero/a"), WatchEventKind::Create, base), Some((PathBuf::from("/zero/a"), WatchEventKind::Create)));
    assert!(zero_cap.is_empty());
  }

  #[tokio::test]
  async fn watch_path_partial_and_denied_fs_policy_filters_events_deterministically() {
    let root = TempDir::new("watch-policy-partial");
    let stage = TempDir::new("watch-policy-stage");
    root.mkdir("allowed");
    root.mkdir("denied");
    stage.write("moved_denied/secret.txt", b"secret-subtree");
    stage.write("moved_allowed/ok.txt", b"allowed-subtree");

    let fs = local_fs();

    // 1. Deny-all and read/write-only (no WATCH) policies reject Fs::watch and Fs::watch_async
    let deny_all_fs = fs.with_intercept(FsIntercept::deny_all()).unwrap();
    assert_eq!(deny_all_fs.watch(root.url("")).err().unwrap().code, FsErrorCode::InterceptDenied);
    assert_eq!(deny_all_fs.watch_async(root.url("")).await.err().unwrap().code, FsErrorCode::InterceptDenied);

    let no_watch_fs = fs.with_intercept(FsIntercept::allow(root.url("").as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
    assert_eq!(no_watch_fs.watch(root.url("")).err().unwrap().code, FsErrorCode::InterceptDenied);
    assert_eq!(no_watch_fs.watch_async(root.url("allowed/")).await.err().unwrap().code, FsErrorCode::InterceptDenied);

    // Direct Watcher with deny-all policy suppresses emit_event for all files
    let deny_pol = Arc::new(FsPolicy::compile(FsIntercept::deny_all()).unwrap());
    let w_deny = Arc::new(Watcher::new(root.url(""), WatchOptions::default()).with_policy(Some(deny_pol)));
    let (mut rx_deny, _ud) = watch_events(&w_deny);
    w_deny.emit_event(WatchEvent { url: root.url("allowed/suppressed.txt"), kind: WatchEventKind::Create });
    assert!(rx_deny.try_recv().is_err());
    w_deny.dispose();

    // 2. Partial FsPolicy (WATCH only on allowed/) on watch_path over parent root suppresses denied/ events and moved subtrees
    let partial_pol = Arc::new(FsPolicy::compile(FsIntercept::allow(root.url("allowed/").as_str(), FsPermissionSet::WATCH).with_rule(root.url("denied/").as_str(), FsPermissionSet::READ)).unwrap());
    let w = Arc::new(Watcher::new(root.url(""), WatchOptions { filter: None, debounce_ms: Some(15) }).with_policy(Some(partial_pol)));
    let (mut rx, _u) = watch_events(&w);
    let dispose = watch_path(Arc::clone(&w), root.path().to_path_buf()).unwrap();
    wait_for_ready(&w).await;

    // Mutate denied/ and move a subtree into denied/ BEFORE mutating allowed/ and writing sentinel
    root.write("denied/secret.txt", b"must-not-emit");
    std::fs::rename(stage.join("moved_denied"), root.join("denied/moved_denied")).unwrap();
    std::fs::rename(stage.join("moved_allowed"), root.join("allowed/moved_allowed")).unwrap();
    root.write("allowed/permitted.txt", b"must-emit");
    root.write("allowed/sentinel.txt", b"done");

    let mut recorded = wait_for_suffixes(&mut rx, &["/allowed/moved_allowed/ok.txt", "/allowed/permitted.txt", "/allowed/sentinel.txt"], Duration::from_secs(5)).await;
    while let Ok(ev) = rx.try_recv() {
      recorded.push(ev);
    }
    assert!(!recorded.iter().any(|e| e.url.as_str().contains("/denied/")), "denied policy path must not emit watch events: {recorded:?}");

    w.dispose();
    dispose();
  }

  #[tokio::test]
  async fn watch_path_enforces_scan_depth_cap_and_nonblocking_initial_setup() {
    use cordis_fs::local::watcher::{MAX_KNOWN_DIRS, MAX_SCAN_DEPTH, MAX_SCAN_ENTRIES};

    const {
      assert!(MAX_SCAN_DEPTH > 0 && MAX_SCAN_ENTRIES > 0 && MAX_KNOWN_DIRS > 0);
    }

    // 1. Deep tree beyond MAX_SCAN_DEPTH: shallow symlink alias works, deep symlink beyond cap is not traversed
    #[cfg(unix)]
    {
      let (root, shallow_ext, deep_ext) = (TempDir::new("watch-depth-cap"), TempDir::new("watch-depth-shallow"), TempDir::new("watch-depth-deep"));
      root.symlink(shallow_ext.path(), "shallow_link");
      let mut deep_rel = String::new();
      for i in 0..(MAX_SCAN_DEPTH + 4) {
        if i > 0 {
          deep_rel.push('/');
        }
        deep_rel.push_str(&format!("d{i}"));
      }
      root.mkdir(&deep_rel);
      root.symlink(deep_ext.path(), format!("{deep_rel}/deep_link"));

      let (w, mut rx, _u, dispose) = start_watch(root.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
      wait_for_ready(&w).await;
      sync_watcher_with_sentinel(root.path(), &mut rx, "sync_depth.txt", "/sync_depth.txt").await;

      deep_ext.write("beyond_cap.txt", b"ignored");
      shallow_ext.write("within_cap.txt", b"ok");
      wait_for_event_suffix(&mut rx, "/shallow_link/within_cap.txt", Duration::from_secs(3)).await;
      assert_no_event_matching(&mut rx, |e| e.url.as_str().contains("beyond_cap.txt"), Duration::from_millis(200)).await;
      w.dispose();
      dispose();
    }

    // 2. Wide tree exceeding initial sync budget hands recursive scan off-thread and stays responsive
    let wide = TempDir::new("watch-wide-handoff");
    for i in 0..120usize {
      wide.mkdir(format!("dir_{i:03}/nested"));
    }
    let t0 = Instant::now();
    let (w, mut rx, _u, dispose) = start_watch(wide.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
    assert!(w.is_ready());
    assert!(t0.elapsed() < Duration::from_secs(2), "initial watch setup blocked for {:?}", t0.elapsed());
    wide.write("dir_119/nested/leaf.txt", b"ok");
    wait_for_event_suffix(&mut rx, "/dir_119/nested/leaf.txt", Duration::from_secs(3)).await;
    w.dispose();
    dispose();
  }

  #[tokio::test]
  async fn watch_path_emits_any_on_scan_truncation_and_not_on_bounded_scans() {
    use cordis_fs::local::watcher::{MAX_SCAN_DEPTH, MAX_SCAN_ENTRIES};

    async fn wait_root_any(rx: &mut tokio::sync::mpsc::UnboundedReceiver<WatchEvent>, root_url: &Url, timeout: Duration) -> WatchEvent {
      let expected = root_url.as_str().trim_end_matches('/');
      tokio::time::timeout(timeout, async {
        loop {
          let ev = rx.recv().await.expect("watch channel closed");
          if ev.kind == WatchEventKind::Any && ev.url.as_str().trim_end_matches('/') == expected {
            return ev;
          }
        }
      })
      .await
      .unwrap_or_else(|_| panic!("timed out waiting for WatchEventKind::Any on {expected}"))
    }

    // 1. Normal bounded directory move-in emits exact Create events and zero spurious Any
    let (r_ok, stage_ok) = (TempDir::new("watch-bounded-root"), TempDir::new("watch-bounded-stage"));
    stage_ok.write("bounded/sub/a.txt", b"alpha");
    stage_ok.write("bounded/sub/b.txt", b"beta");
    stage_ok.write("bounded/sub/.cordis-0123456789ab.tmp", b"temp");
    let (w_ok, mut rx_ok, _u_ok, d_ok) = start_watch(r_ok.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
    wait_for_ready(&w_ok).await;
    std::fs::rename(stage_ok.join("bounded"), r_ok.join("bounded")).unwrap();
    r_ok.write("sentinel.txt", b"done");
    let mut ok_evs = wait_for_suffixes(&mut rx_ok, &["/bounded/sub/a.txt", "/bounded/sub/b.txt", "/sentinel.txt"], Duration::from_secs(5)).await;
    while let Ok(ev) = rx_ok.try_recv() {
      ok_evs.push(ev);
    }
    assert!(ok_evs.iter().any(|e| e.url.as_str().ends_with("/bounded/sub/a.txt") && e.kind == WatchEventKind::Create), "expected Create on a.txt: {ok_evs:?}");
    assert!(ok_evs.iter().any(|e| e.url.as_str().ends_with("/bounded/sub/b.txt") && e.kind == WatchEventKind::Create), "expected Create on b.txt: {ok_evs:?}");
    assert!(!ok_evs.iter().any(|e| e.kind == WatchEventKind::Any), "normal bounded scan must not emit Any: {ok_evs:?}");
    w_ok.dispose();
    d_ok();

    // 2. Moving in a directory deeper than MAX_SCAN_DEPTH emits Any for root (even with a WatchFilter)
    let (r_depth, stage_depth) = (TempDir::new("watch-trunc-depth-root"), TempDir::new("watch-trunc-depth-stage"));
    let mut deep_rel = String::from("deep_in");
    for i in 0..=(MAX_SCAN_DEPTH + 1) {
      deep_rel.push_str(&format!("/d{i}"));
    }
    stage_depth.mkdir(&deep_rel);
    stage_depth.write("deep_in/d0/top.txt", b"ok");
    let (w_depth, mut rx_depth, _u_depth, d_depth) = start_watch(r_depth.path(), WatchOptions { filter: Some(WatchFilter::Patterns(vec!["**".into(), "!ignored".into()])), debounce_ms: Some(15) });
    wait_for_ready(&w_depth).await;
    std::fs::rename(stage_depth.join("deep_in"), r_depth.join("deep_in")).unwrap();
    wait_root_any(&mut rx_depth, &r_depth.url(""), Duration::from_secs(5)).await;
    w_depth.dispose();
    d_depth();

    // 3. Moving in a directory exceeding MAX_SCAN_ENTRIES emits Any for root
    let (r_wide, stage_wide) = (TempDir::new("watch-trunc-entries-root"), TempDir::new("watch-trunc-entries-stage"));
    let wide_dir = stage_wide.mkdir("wide_in");
    for i in 0..=(MAX_SCAN_ENTRIES + 1) {
      std::fs::File::create(wide_dir.join(format!("f_{i:05}"))).unwrap();
    }
    let (w_wide, mut rx_wide, _u_wide, d_wide) = start_watch(r_wide.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
    wait_for_ready(&w_wide).await;
    std::fs::rename(&wide_dir, r_wide.join("wide_in")).unwrap();
    wait_root_any(&mut rx_wide, &r_wide.url(""), Duration::from_secs(10)).await;
    w_wide.dispose();
    d_wide();

    // 4. Initial scan on a pre-existing directory deeper than MAX_SCAN_DEPTH emits Any for root
    let r_init = TempDir::new("watch-trunc-init-root");
    let mut init_deep = String::new();
    for i in 0..=(MAX_SCAN_DEPTH + 1) {
      if i > 0 {
        init_deep.push('/');
      }
      init_deep.push_str(&format!("d{i}"));
    }
    r_init.mkdir(&init_deep);
    let (w_init, mut rx_init, _u_init, d_init) = start_watch(r_init.path(), WatchOptions { filter: None, debounce_ms: Some(15) });
    wait_for_ready(&w_init).await;
    wait_root_any(&mut rx_init, &r_init.url(""), Duration::from_secs(5)).await;
    w_init.dispose();
    d_init();
  }

  #[test]
  fn merge_event_kind_and_debounce_queue_preserve_remove_and_create_dir() {
    use WatchEventKind as K;
    use cordis_fs::local::watcher::merge_event_kind;

    assert_eq!(merge_event_kind(K::Remove, K::Modify), K::Remove);
    assert_eq!(merge_event_kind(K::Remove, K::Any), K::Remove);
    assert_eq!(merge_event_kind(K::CreateDir, K::Modify), K::CreateDir);
    assert_eq!(merge_event_kind(K::CreateDir, K::Any), K::CreateDir);
    assert_eq!(merge_event_kind(K::RemoveDir, K::Modify), K::RemoveDir);
    assert_eq!(merge_event_kind(K::RemoveDir, K::Any), K::RemoveDir);
    assert_eq!(merge_event_kind(K::Remove, K::Create), K::Create);
    assert_eq!(merge_event_kind(K::CreateDir, K::RemoveDir), K::RemoveDir);

    let mut q = DebounceQueue::new(Duration::from_millis(50), 64);
    let t0 = Instant::now();
    let cases = [
      ("rem_mod.txt", K::Remove, K::Modify, K::Remove),
      ("rem_any.txt", K::Remove, K::Any, K::Remove),
      ("dir_mod", K::CreateDir, K::Modify, K::CreateDir),
      ("dir_any", K::CreateDir, K::Any, K::CreateDir),
      ("rem_create.txt", K::Remove, K::Create, K::Create),
      ("dir_rem", K::CreateDir, K::RemoveDir, K::RemoveDir),
    ];
    for (name, first, second, _) in cases {
      let p = std::path::PathBuf::from(name);
      assert!(q.push(p.clone(), first, t0).is_none());
      assert!(q.push(p, second, t0 + Duration::from_millis(10)).is_none());
    }
    let mut drained = Vec::new();
    q.drain_due(t0 + Duration::from_millis(100), &mut drained);
    let by_name: std::collections::HashMap<_, _> = drained.into_iter().map(|(p, k)| (p.to_string_lossy().into_owned(), k)).collect();
    for (name, _, _, expected) in cases {
      assert_eq!(by_name.get(name).copied(), Some(expected), "debounce mismatch for {name}");
    }
  }

  #[tokio::test]
  async fn confined_watcher_handles_root_rotation_and_path_resolution() {
    let base = TempDir::new("watch-conf-rotate");
    let root = base.mkdir("watched");
    let rotated = base.join("watched_old");
    let root_url = Url::from_directory_path(&root).unwrap();
    let pol = Arc::new(FsPolicy::compile(FsIntercept::deny_all().with_rule(root_url.as_str(), FsPermissionSet::WATCH | FsPermissionSet::READ)).unwrap());
    let w = Arc::new(Watcher::new(root_url.clone(), WatchOptions { debounce_ms: Some(15), ..Default::default() }).with_policy(Some(pol)));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let _unsub = w.on_event(move |ev| _ = tx.send(ev));
    let disposer = watch_path(Arc::clone(&w), root.clone()).unwrap();
    wait_for_ready(&w).await;

    std::fs::write(root.join("before.txt"), b"1").unwrap();
    let evs = wait_for_suffixes(&mut rx, &["/before.txt"], Duration::from_secs(5)).await;
    assert!(evs.iter().any(|e| e.url.as_str().ends_with("/before.txt")), "{evs:?}");

    // Rotate the confined root directory and ensure subsequent events fail closed on the old root
    // and/or refresh cleanly if recreated.
    std::fs::rename(&root, &rotated).unwrap();
    std::fs::create_dir(&root).unwrap();
    std::fs::write(rotated.join("stale.txt"), b"no").unwrap();
    std::fs::write(root.join("after.txt"), b"2").unwrap();
    // Recreating the root directory replaces the inotify inode, so re-watching or receiving
    // events on the old inode must never leak stale events from the rotated directory.
    w.dispose();
    disposer();
    while let Ok(ev) = rx.try_recv() {
      assert!(!ev.url.as_str().contains("watched_old"), "rotated path leaked: {ev:?}");
    }
  }
}
