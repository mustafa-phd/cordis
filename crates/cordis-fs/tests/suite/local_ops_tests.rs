use std::sync::Arc;

use cordis_fs::local::LocalFs;
use cordis_fs::{EntryType, Fs, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, ReadOptions, StatOptions};
use futures_util::StreamExt;
use url::Url;

use crate::common::TempDir;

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

  let res = fs.read(small_url.clone(), ReadOptions::default()).await.unwrap();
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
  assert_eq!(chunks.len(), 1);
  assert_eq!(chunks[0], small_data);

  // 2. Exact CHUNK_SIZE file yields a single 256 KiB chunk.
  let exact_path = dir.path().join("exact.bin");
  let exact_data: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 241) as u8).collect();
  std::fs::write(&exact_path, &exact_data).unwrap();
  let exact_url = Url::from_file_path(&exact_path).unwrap();

  let res = fs.read(exact_url, ReadOptions::default()).await.unwrap();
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

  let res = fs.read(large_url.clone(), ReadOptions::default()).await.unwrap();
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
  assert_eq!(chunks.len(), 3);
  assert_eq!(chunks[0].len(), CHUNK_SIZE);
  assert_eq!(chunks[1].len(), CHUNK_SIZE);
  assert_eq!(chunks[2].len(), 12_345);
  let combined: Vec<u8> = chunks.into_iter().flatten().collect();
  assert_eq!(combined, large_data);

  // 4. Range read fitting in one chunk on a large file yields a single chunk.
  let res = fs.read(large_url.clone(), ReadOptions { start: Some(100), end: Some(100 + 8192), if_match: None }).await.unwrap();
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
  assert_eq!(chunks.len(), 1);
  assert_eq!(chunks[0], large_data[100..8292]);

  // 5. Range read spanning multiple chunks on a large file.
  let res = fs.read(large_url, ReadOptions { start: Some(1000), end: Some((CHUNK_SIZE + 5000) as i64), if_match: None }).await.unwrap();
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
  let res = fs.realpath(file_url).await.unwrap();
  assert_eq!(res.url.to_file_path().unwrap(), std::fs::canonicalize(&file_path).unwrap());

  let dir_url = Url::from_directory_path(&sub_dir).unwrap();
  let res = fs.realpath(dir_url).await.unwrap();
  assert_eq!(res.url.to_file_path().unwrap(), std::fs::canonicalize(&sub_dir).unwrap());

  let file_with_slash = Url::parse(&format!("{}/", Url::from_file_path(&file_path).unwrap())).unwrap();
  let err = fs.realpath(file_with_slash).await.unwrap_err();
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
  let res = fs.resolve_and_stat(file_url.clone(), true).await.unwrap();
  assert_eq!(res.url.to_file_path().unwrap(), std::fs::canonicalize(&file_path).unwrap());
  assert_eq!(res.stats.entry_type, EntryType::File);
  assert_eq!(res.stats.size, 11);
  assert!(res.stats.version.is_some());

  // Directory with trailing slash succeeds
  let dir_url = Url::from_directory_path(&sub_dir).unwrap();
  let dir_res = fs.resolve_and_stat(dir_url, true).await.unwrap();
  assert_eq!(dir_res.url.to_file_path().unwrap(), std::fs::canonicalize(&sub_dir).unwrap());
  assert_eq!(dir_res.stats.entry_type, EntryType::Directory);

  // File with trailing slash fails with NotADirectory
  let file_with_slash = Url::parse(&format!("{file_url}/")).unwrap();
  let err = fs.resolve_and_stat(file_with_slash, true).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);

  // Missing file returns NotFound with canonical parent in error URL
  let missing_path = sub_dir.join("missing.txt");
  let missing_url = Url::from_file_path(&missing_path).unwrap();
  let err = fs.resolve_and_stat(missing_url, true).await.unwrap_err();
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
    let link_res = fs.resolve_and_stat(link_url.clone(), true).await.unwrap();
    assert_eq!(link_res.url.to_file_path().unwrap(), std::fs::canonicalize(&file_path).unwrap());
    assert_eq!(link_res.stats.size, 11);

    // follow: false on symlink to file returns EntryType::Symlink at canonical parent + leaf
    let link_nofollow = fs.resolve_and_stat(link_url.clone(), false).await.unwrap();
    assert_eq!(link_nofollow.url.to_file_path().unwrap(), canon_dir.join("alias.txt"));
    assert_eq!(link_nofollow.stats.entry_type, EntryType::Symlink);

    // Trailing slash on symlink to file fails with NotADirectory even when follow is false
    let link_with_slash = Url::parse(&format!("{link_url}/")).unwrap();
    let err = fs.resolve_and_stat(link_with_slash, false).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotADirectory);

    let dir_link = dir.path().join("sub-link");
    symlink("sub", &dir_link).unwrap();
    let dir_link_url = Url::from_file_path(&dir_link).unwrap();
    // follow: false on symlink to directory returns EntryType::Symlink
    let dir_link_nofollow = fs.resolve_and_stat(dir_link_url, false).await.unwrap();
    assert_eq!(dir_link_nofollow.url.to_file_path().unwrap(), canon_dir.join("sub-link"));
    assert_eq!(dir_link_nofollow.stats.entry_type, EntryType::Symlink);

    // follow: false on dangling symlink returns EntryType::Symlink without reading target
    let dangling_link = dir.path().join("dangling.txt");
    symlink("sub/does-not-exist.txt", &dangling_link).unwrap();
    let dangling_url = Url::from_file_path(&dangling_link).unwrap();
    let dangling_nofollow = fs.resolve_and_stat(dangling_url, false).await.unwrap();
    assert_eq!(dangling_nofollow.url.to_file_path().unwrap(), canon_dir.join("dangling.txt"));
    assert_eq!(dangling_nofollow.stats.entry_type, EntryType::Symlink);

    // follow: false on symlink under a symlinked parent canonicalizes only the parent
    let nested_link = sub_dir.join("nested-link");
    symlink("hello.txt", &nested_link).unwrap();
    let nested_via_dir_link = Url::from_file_path(dir_link.join("nested-link")).unwrap();
    let nested_res = fs.resolve_and_stat(nested_via_dir_link, false).await.unwrap();
    assert_eq!(nested_res.url.to_file_path().unwrap(), canon_sub.join("nested-link"));
    assert_eq!(nested_res.stats.entry_type, EntryType::Symlink);

    let missing_in_link = Url::from_file_path(dir_link.join("nope.txt")).unwrap();
    let err = fs.resolve_and_stat(missing_in_link.clone(), true).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotFound);
    assert_eq!(err.url.unwrap().to_file_path().unwrap(), canon_sub.join("nope.txt"));

    // follow: false on missing entry under missing parent resolves missing parent only
    let missing_deep = Url::from_file_path(dir_link.join("missing_parent").join("leaf.txt")).unwrap();
    let err = fs.resolve_and_stat(missing_deep, false).await.unwrap_err();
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
  local.write(prov_url, bytes_stream(b"provider-synced".to_vec()), TransferOptions { sync: true, ..Default::default() }).await.unwrap();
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

  let res = fs.read(small_url.clone(), ReadOptions::default()).await.unwrap();
  let ver = res.version.clone().expect("small file version");
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect().await;
  assert_eq!(chunks.len(), 1);
  assert_eq!(chunks[0], small_data);
  assert_eq!(chunks[0].capacity(), small_data.len(), "small unbounded read must size buffer to meta.len(), not 256 KiB");

  // 2. Empty file returns empty stream with version populated.
  let empty_path = dir.path().join("empty.txt");
  std::fs::write(&empty_path, b"").unwrap();
  let empty_url = Url::from_file_path(&empty_path).unwrap();
  let res = fs.read(empty_url, ReadOptions::default()).await.unwrap();
  assert!(res.version.is_some());
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect().await;
  assert!(chunks.is_empty());

  // 3. Ranged read with end past EOF clamps to meta.len() and allocates exact remaining size.
  let res = fs.read(small_url.clone(), ReadOptions { start: Some(6), end: Some(10_000), if_match: None }).await.unwrap();
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect().await;
  assert_eq!(chunks.len(), 1);
  assert_eq!(chunks[0], &small_data[6..]);
  assert_eq!(chunks[0].capacity(), small_data.len() - 6);

  // 4. Ranged read with start >= meta.len() returns empty stream with version.
  let res = fs.read(small_url.clone(), ReadOptions { start: Some(100), end: Some(200), if_match: None }).await.unwrap();
  assert_eq!(res.version.as_deref(), Some(ver.as_str()));
  let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect().await;
  assert!(chunks.is_empty());

  // 5. Conditional if_match succeeds on matching version and fails on mismatch.
  let res = fs.read(small_url.clone(), ReadOptions { start: None, end: None, if_match: Some(ver) }).await.unwrap();
  let data = cordis_fs::collect_stream(res.stream).await.unwrap();
  assert_eq!(data, small_data);

  let err = fs.read(small_url, ReadOptions { start: None, end: None, if_match: Some("stale-version".into()) }).await.err().expect("expected VersionMismatch");
  assert_eq!(err.code, FsErrorCode::VersionMismatch);
}

#[tokio::test]
async fn resolve_and_stat_batch_local_and_custom_provider_with_policy() {
  use cordis_fs::{BoxFuture, Fs, FsError, FsIntercept, FsPermissionSet, FsResult, ResolveAndStatResult, StatOptions, Stats, SupportedOps};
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
  struct RemoteStub {
    entries: HashMap<Url, FsResult<ResolveAndStatResult>>,
    calls: Arc<AtomicUsize>,
  }
  impl FsProvider for RemoteStub {
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { stat: true, ..SupportedOps::default() }
    }
    fn resolve_and_stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
      self.calls.fetch_add(1, Ordering::Relaxed);
      let found = self.entries.get(&url).cloned();
      Box::pin(async move { found.unwrap_or_else(|| Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found"))) })
    }
  }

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
  let _rg = remote_fs.mount("remote:", Arc::new(RemoteStub { entries, calls: Arc::clone(&calls) })).unwrap();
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
  let stat_err = fs.stat(loop_url.clone(), true).await.unwrap_err();
  assert_eq!(stat_err.code, FsErrorCode::InvalidPath);

  let read_err = fs.read(loop_url.clone(), ReadOptions::default()).await.err().expect("reading symlink loop must fail");
  assert_eq!(read_err.code, FsErrorCode::InvalidPath);

  // Non-following stat still inspects the symlink entry itself.
  let nofollow = fs.stat(loop_url, false).await.unwrap();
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
  assert_eq!(local.write(trailing, bytes_stream(b"x".to_vec()), WriteOptions { atomic: true, ..WriteOptions::default() }).await.unwrap_err().code, FsErrorCode::IsADirectory);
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
