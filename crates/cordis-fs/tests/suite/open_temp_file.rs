use crate::common::assert_err;
#[cfg(feature = "local")]
use crate::common::{dir_url, file_url};
#[cfg(feature = "local")]
use crate::common_temp_dir::TempDir as OsTempDir;
#[cfg(feature = "local")]
use cordis_fs::LocalFs;
#[cfg(feature = "memory")]
use cordis_fs::MemoryFs;
#[cfg(any(feature = "memory", feature = "local"))]
use cordis_fs::{EntryType, FsIntercept, FsPermissionSet, OpenedFile};
use cordis_fs::{Fs, FsErrorCode, FsProvider, OpContext, SupportedOps};
#[cfg(any(feature = "memory", feature = "local"))]
use futures_util::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
#[cfg(any(feature = "memory", feature = "local"))]
use std::io::{IoSlice, IoSliceMut, SeekFrom};
use std::sync::Arc;
use url::Url;

#[cfg(any(feature = "memory", feature = "local"))]
async fn exercise_opened_temp_file(mut file: OpenedFile) {
  // Positional write & read
  assert_eq!(file.write_at(0, b"hello world").await.unwrap(), 11);
  assert_eq!(file.read_at(0, 16).await.unwrap(), b"hello world");

  // Vectored write & read
  let written = file.write_vectored_at(6, &[IoSlice::new(b"cordis"), IoSlice::new(b"!")]).await.unwrap();
  assert_eq!(written, 7);
  let mut a = [0u8; 6];
  let mut b = [0u8; 7];
  let read_n = file.read_vectored_at(0, &mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)]).await.unwrap();
  assert_eq!(read_n, 13);
  assert_eq!(&a, b"hello ");
  assert_eq!(&b, b"cordis!");

  // AsyncSeek / AsyncWrite / AsyncRead
  assert_eq!(file.seek(SeekFrom::Start(0)).await.unwrap(), 0);
  file.write_all(b"abcdef").await.unwrap();
  assert_eq!(file.seek(SeekFrom::End(-3)).await.unwrap(), 10);
  let mut tail = Vec::new();
  file.read_to_end(&mut tail).await.unwrap();
  assert_eq!(tail, b"is!");

  // Stat & truncate
  let st = file.stat().await.unwrap();
  assert_eq!(st.entry_type, EntryType::File);
  assert_eq!(st.size, 13);

  file.truncate(6).await.unwrap();
  let st2 = file.stat().await.unwrap();
  assert_eq!(st2.size, 6);
  assert_eq!(file.read_at(0, 16).await.unwrap(), b"abcdef");

  // Sync & advisory locking
  file.sync_data().await.unwrap();
  file.sync_all().await.unwrap();
  file.try_lock().await.unwrap();
  file.unlock().await.unwrap();
  file.lock_shared().await.unwrap();
  file.unlock().await.unwrap();
  file.lock().await.unwrap();
  file.unlock().await.unwrap();

  file.close().await.unwrap();
  assert!(file.is_closed());
}

#[tokio::test]
async fn custom_provider_without_open_temp_file_returns_not_supported() {
  struct NoTempProvider;
  impl FsProvider for NoTempProvider {
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { open: true, ..SupportedOps::default() }
    }
  }

  let provider = Arc::new(NoTempProvider);
  let dir = Url::parse("custom:///scratch/").unwrap();
  match provider.open_temp_file(dir.clone(), None, &OpContext::unconfined()).await {
    Err(e) => assert_eq!(e.code, FsErrorCode::NotSupported),
    Ok(_) => panic!("expected NotSupported"),
  }

  let fs = Fs::new();
  let _g = fs.mount("custom:", provider).unwrap();
  assert_err!(fs.open_temp_file("custom:///scratch/").await, NotSupported);
  assert_err!(fs.open_temp_file_with_mode("custom:///scratch/", 0o600).await, NotSupported);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_open_temp_file_io_invisibility_and_no_watch_events() {
  let mem = Arc::new(MemoryFs::new());
  let fs = Fs::new();
  let _g = fs.mount("memory:", mem.clone()).unwrap();
  fs.mkdir_all("memory:///scratch").await.unwrap();

  let events = Arc::new(std::sync::Mutex::new(Vec::new()));
  let ev_clone = Arc::clone(&events);
  let watcher = fs.watch("memory:///scratch/").unwrap();
  let _unsub = watcher.on_event(move |ev| ev_clone.lock().unwrap().push(ev));

  let file = fs.open_temp_file("memory:///scratch").await.unwrap();
  assert_eq!(file.stat().await.unwrap().mode, Some(0o600));
  assert!(fs.readdir("memory:///scratch").await.unwrap().is_empty());
  assert_eq!(mem.entry_count(), 1); // only "scratch" dir

  exercise_opened_temp_file(file).await;

  assert!(fs.readdir("memory:///scratch").await.unwrap().is_empty());
  assert!(events.lock().unwrap().is_empty(), "anonymous temp file must emit no watch events");

  // Also works on virtual root and with custom mode
  let root_file = fs.open_temp_file_with_mode("memory:///", 0o640).await.unwrap();
  assert_eq!(root_file.stat().await.unwrap().mode, Some(0o640));
  root_file.write_at(0, b"root").await.unwrap();
  assert_eq!(root_file.read_at(0, 8).await.unwrap(), b"root");
  root_file.close().await.unwrap();
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_open_temp_file_quota_accounting_and_reclamation() {
  let mem = Arc::new(MemoryFs::with_limits(64, 100, 10));
  let fs = Fs::new();
  let _g = fs.mount("memory:", mem.clone()).unwrap();
  fs.mkdir_all("memory:///q").await.unwrap();
  assert_eq!(mem.total_bytes(), 0);
  assert_eq!(mem.entry_count(), 1);

  // Close path reclaims bytes
  let f1 = fs.open_temp_file("memory:///q").await.unwrap();
  f1.write_at(0, &[b'a'; 50]).await.unwrap();
  assert_eq!(mem.total_bytes(), 50);
  assert_eq!(mem.entry_count(), 1);

  // Truncate down releases bytes
  f1.truncate(20).await.unwrap();
  assert_eq!(mem.total_bytes(), 20);

  // Exceeding per-file limit fails without corrupting quota
  assert_err!(f1.write_at(0, &[b'b'; 65]).await, PermissionDenied);
  assert_eq!(mem.total_bytes(), 20);

  // Second anonymous handle shares total_bytes quota
  let f2 = fs.open_temp_file("memory:///q").await.unwrap();
  f2.write_at(0, &[b'c'; 60]).await.unwrap();
  assert_eq!(mem.total_bytes(), 80);

  // Exceeding total_bytes quota (80 + 30 > 100) fails
  assert_err!(f1.write_at(20, &[b'd'; 30]).await, PermissionDenied);
  assert_eq!(mem.total_bytes(), 80);

  // Explicit close reclaims f1 bytes
  f1.close().await.unwrap();
  assert_eq!(mem.total_bytes(), 60);

  // Drop without close reclaims f2 bytes
  drop(f2);
  assert_eq!(mem.total_bytes(), 0);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_open_temp_file_errors_temp_dir_and_policy() {
  let fs = Fs::new();
  let _g = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///allowed").await.unwrap();
  fs.write_file("memory:///allowed/file.txt", "data").await.unwrap();

  // Missing directory
  assert_err!(fs.open_temp_file("memory:///missing").await, NotFound);
  // File path passed as directory
  assert_err!(fs.open_temp_file("memory:///allowed/file.txt").await, NotADirectory);

  // TempDir::open_temp_file
  let td = fs.temp_dir("memory:///allowed/td-").await.unwrap();
  let tf = td.open_temp_file().await.unwrap();
  tf.write_at(0, b"inside-td").await.unwrap();
  assert_eq!(tf.read_at(0, 16).await.unwrap(), b"inside-td");
  assert!(td.fs().readdir(td.url()).await.unwrap().is_empty());
  tf.close().await.unwrap();
  td.close().await.unwrap();

  // Policy enforcement: requires READ | WRITE
  let ro = fs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::READ)).unwrap();
  assert_err!(ro.open_temp_file("memory:///allowed/").await, InterceptDenied);

  let wo = fs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::WRITE)).unwrap();
  assert_err!(wo.open_temp_file("memory:///allowed/").await, InterceptDenied);

  let rw = fs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
  let ok = rw.open_temp_file("memory:///allowed/").await.unwrap();
  ok.write_at(0, b"rw").await.unwrap();
  assert_eq!(ok.read_at(0, 4).await.unwrap(), b"rw");
  ok.close().await.unwrap();
  assert_err!(rw.open_temp_file("memory:///other/").await, InterceptDenied);
}

#[cfg(feature = "local")]
#[tokio::test]
async fn local_open_temp_file_io_invisibility_and_temp_dir() {
  let tmp = OsTempDir::new("cordis-open-temp-local");
  let fs = Fs::new();
  let _g = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let base = dir_url(tmp.path());

  let file = fs.open_temp_file(&base).await.unwrap();
  #[cfg(unix)]
  assert_eq!(file.stat().await.unwrap().mode.map(|m| m & 0o777), Some(0o600));
  assert!(fs.readdir(&base).await.unwrap().is_empty(), "anonymous temp file must not appear in readdir");

  exercise_opened_temp_file(file).await;
  assert!(fs.readdir(&base).await.unwrap().is_empty());

  // Mode variants (including group/world write bits that umask would otherwise strip)
  #[cfg(all(unix, feature = "memory"))]
  let mem_fs = {
    let mfs = Fs::new();
    let _mg = mfs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
    mfs.mkdir_all("memory:///scratch").await.unwrap();
    (mfs, _mg)
  };
  for mode in [0o600, 0o660, 0o666] {
    let mod_file = fs.open_temp_file_with_mode(&base, mode).await.unwrap();
    #[cfg(unix)]
    {
      let local_mode = mod_file.stat().await.unwrap().mode.map(|m| m & 0o777);
      assert_eq!(local_mode, Some(mode));
      #[cfg(feature = "memory")]
      {
        let mem_file = mem_fs.0.open_temp_file_with_mode("memory:///scratch", mode).await.unwrap();
        let mem_mode = mem_file.stat().await.unwrap().mode.map(|m| m & 0o777);
        assert_eq!(local_mode, mem_mode);
        mem_file.close().await.unwrap();
      }
    }
    mod_file.close().await.unwrap();
  }

  // TempDir::open_temp_file
  let td = fs.temp_dir(file_url(&tmp.path().join("td-"))).await.unwrap();
  let tf = td.open_temp_file().await.unwrap();
  tf.write_at(0, b"confined-temp").await.unwrap();
  assert_eq!(tf.read_at(0, 32).await.unwrap(), b"confined-temp");
  assert!(td.fs().readdir(td.url()).await.unwrap().is_empty());
  tf.close().await.unwrap();
  td.close().await.unwrap();
}

#[cfg(feature = "local")]
#[tokio::test]
async fn local_open_temp_file_errors_confinement_and_policy() {
  let _hub_guard = crate::common::watch_hub_lock().read().await;
  let tmp = OsTempDir::new("cordis-open-temp-sec");
  let root_dir = tmp.path().join("root");
  let outside_dir = tmp.path().join("outside");
  let sub_dir = root_dir.join("sub");
  std::fs::create_dir_all(&sub_dir).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();
  let regular_file = root_dir.join("regular.txt");
  std::fs::write(&regular_file, b"hello").unwrap();

  let fs = Fs::new();
  let _g = fs.mount("file:", Arc::new(LocalFs::confined(&root_dir))).unwrap();

  // Missing directory
  assert_err!(fs.open_temp_file(dir_url(&root_dir.join("missing"))).await, NotFound);
  // File path passed as directory
  assert_err!(fs.open_temp_file(file_url(&regular_file)).await, NotADirectory);
  // Outside confined root
  assert_err!(fs.open_temp_file(dir_url(&outside_dir)).await, InterceptDenied);

  // Valid confined root and subdir succeed
  let f_root = fs.open_temp_file(dir_url(&root_dir)).await.unwrap();
  f_root.write_at(0, b"root").await.unwrap();
  assert_eq!(f_root.read_at(0, 8).await.unwrap(), b"root");
  f_root.close().await.unwrap();

  let f_sub = fs.open_temp_file(dir_url(&sub_dir)).await.unwrap();
  f_sub.write_at(0, b"sub").await.unwrap();
  assert_eq!(f_sub.read_at(0, 8).await.unwrap(), b"sub");
  f_sub.close().await.unwrap();

  // Symlink escape outside confined root is rejected
  #[cfg(unix)]
  {
    let escape_link = root_dir.join("escape");
    std::os::unix::fs::symlink(&outside_dir, &escape_link).unwrap();
    assert_err!(fs.open_temp_file(dir_url(&escape_link)).await, InterceptDenied);

    let intra_link = root_dir.join("intra");
    std::os::unix::fs::symlink("sub", &intra_link).unwrap();
    let f_intra = fs.open_temp_file(dir_url(&intra_link)).await.unwrap();
    f_intra.write_at(0, b"intra").await.unwrap();
    assert_eq!(f_intra.read_at(0, 8).await.unwrap(), b"intra");
    f_intra.close().await.unwrap();
    assert!(fs.readdir(dir_url(&sub_dir)).await.unwrap().is_empty());
  }

  // Policy checks on unconfined LocalFs
  let fs_pol = Fs::new();
  let _g2 = fs_pol.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let sub_url = dir_url(&sub_dir);
  let ro = fs_pol.with_intercept(FsIntercept::allow(sub_url.as_str(), FsPermissionSet::READ)).unwrap();
  assert_err!(ro.open_temp_file(&sub_url).await, InterceptDenied);
  let wo = fs_pol.with_intercept(FsIntercept::allow(sub_url.as_str(), FsPermissionSet::WRITE)).unwrap();
  assert_err!(wo.open_temp_file(&sub_url).await, InterceptDenied);
  let rw = fs_pol.with_intercept(FsIntercept::allow(sub_url.as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
  let ok = rw.open_temp_file(&sub_url).await.unwrap();
  ok.write_at(0, b"pol").await.unwrap();
  assert_eq!(ok.read_at(0, 4).await.unwrap(), b"pol");
  ok.close().await.unwrap();

  // max_read_bytes is enforced on LocalFs::open_temp_file handles
  let fs_lim = Fs::new();
  let _g3 = fs_lim.mount("file:", Arc::new(LocalFs::new().with_max_read_bytes(4))).unwrap();
  let lim_file = fs_lim.open_temp_file(&sub_url).await.unwrap();
  lim_file.write_at(0, b"12345678").await.unwrap();
  assert_err!(lim_file.read_at(0, 8).await, PermissionDenied);
  lim_file.close().await.unwrap();
}
