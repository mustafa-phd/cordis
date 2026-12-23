#![forbid(unsafe_code)]
#![cfg(all(feature = "local", not(target_arch = "wasm32")))]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_fs::local::LocalFs;
use cordis_fs::{EntryType, FsErrorCode, FsProvider, ReadOptions};
use futures_util::StreamExt;
use url::Url;

const CHUNK_SIZE: usize = 256 * 1024;

static UNIT_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct UnitTempDir(PathBuf);

impl UnitTempDir {
    fn new(prefix: &str) -> Self {
        let id = UNIT_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cordis-fs-ops-unit-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp unit dir");
        Self(path)
    }
}

impl Drop for UnitTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn read_small_exact_and_multi_chunk_files_with_ranges() {
    let dir = UnitTempDir::new("read-chunks");
    let fs = LocalFs::new();

    // 1. Small file (<= CHUNK_SIZE) yields a single chunk with exact length.
    let small_path = dir.0.join("small.bin");
    let small_data: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    std::fs::write(&small_path, &small_data).unwrap();
    let small_url = Url::from_file_path(&small_path).unwrap();

    let res = fs
        .read(small_url.clone(), ReadOptions::default())
        .await
        .unwrap();
    let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0], small_data);

    // 2. Exact CHUNK_SIZE file yields a single 256 KiB chunk.
    let exact_path = dir.0.join("exact.bin");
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
    let large_path = dir.0.join("large.bin");
    let large_data: Vec<u8> = (0..large_len).map(|i| (i % 239) as u8).collect();
    std::fs::write(&large_path, &large_data).unwrap();
    let large_url = Url::from_file_path(&large_path).unwrap();

    let res = fs
        .read(large_url.clone(), ReadOptions::default())
        .await
        .unwrap();
    let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
    assert_eq!(chunks.len(), 3);
    assert_eq!(chunks[0].len(), CHUNK_SIZE);
    assert_eq!(chunks[1].len(), CHUNK_SIZE);
    assert_eq!(chunks[2].len(), 12_345);
    let combined: Vec<u8> = chunks.into_iter().flatten().collect();
    assert_eq!(combined, large_data);

    // 4. Range read fitting in one chunk on a large file yields a single chunk.
    let res = fs
        .read(
            large_url.clone(),
            ReadOptions {
                start: Some(100),
                end: Some(100 + 8192),
                if_match: None,
            },
        )
        .await
        .unwrap();
    let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0], large_data[100..8292]);

    // 5. Range read spanning multiple chunks on a large file.
    let res = fs
        .read(
            large_url,
            ReadOptions {
                start: Some(1000),
                end: Some((CHUNK_SIZE + 5000) as i64),
                if_match: None,
            },
        )
        .await
        .unwrap();
    let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].len(), CHUNK_SIZE);
    assert_eq!(chunks[1].len(), 4000);
    let combined: Vec<u8> = chunks.into_iter().flatten().collect();
    assert_eq!(combined, large_data[1000..CHUNK_SIZE + 5000]);
}

#[tokio::test]
async fn realpath_existing_file_dir_and_trailing_sep() {
    let dir = UnitTempDir::new("realpath-unit");
    let sub_dir = dir.0.join("sub");
    std::fs::create_dir(&sub_dir).unwrap();
    let file_path = sub_dir.join("hello.txt");
    std::fs::write(&file_path, b"hello").unwrap();

    let fs = LocalFs::new();
    let file_url = Url::from_file_path(&file_path).unwrap();
    let res = fs.realpath(file_url).await.unwrap();
    assert_eq!(
        res.url.to_file_path().unwrap(),
        std::fs::canonicalize(&file_path).unwrap()
    );

    let dir_url = Url::from_directory_path(&sub_dir).unwrap();
    let res = fs.realpath(dir_url).await.unwrap();
    assert_eq!(
        res.url.to_file_path().unwrap(),
        std::fs::canonicalize(&sub_dir).unwrap()
    );

    let file_with_slash =
        Url::parse(&format!("{}/", Url::from_file_path(&file_path).unwrap())).unwrap();
    let err = fs.realpath(file_with_slash).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotADirectory);
}

#[tokio::test]
async fn resolve_and_stat_fuses_canonicalize_and_metadata() {
    let dir = UnitTempDir::new("resolve-and-stat");
    let sub_dir = dir.0.join("sub");
    std::fs::create_dir(&sub_dir).unwrap();
    let file_path = sub_dir.join("hello.txt");
    std::fs::write(&file_path, b"hello world").unwrap();

    let fs = LocalFs::new();
    let file_url = Url::from_file_path(&file_path).unwrap();
    let res = fs.resolve_and_stat(file_url.clone(), true).await.unwrap();
    assert_eq!(
        res.url.to_file_path().unwrap(),
        std::fs::canonicalize(&file_path).unwrap()
    );
    assert_eq!(res.stats.entry_type, EntryType::File);
    assert_eq!(res.stats.size, 11);
    assert!(res.stats.version.is_some());

    // Directory with trailing slash succeeds
    let dir_url = Url::from_directory_path(&sub_dir).unwrap();
    let dir_res = fs.resolve_and_stat(dir_url, true).await.unwrap();
    assert_eq!(
        dir_res.url.to_file_path().unwrap(),
        std::fs::canonicalize(&sub_dir).unwrap()
    );
    assert_eq!(dir_res.stats.entry_type, EntryType::Directory);

    // File with trailing slash fails with NotADirectory
    let file_with_slash = Url::parse(&format!("{file_url}/")).unwrap();
    let err = fs
        .resolve_and_stat(file_with_slash, true)
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotADirectory);

    // Missing file returns NotFound with canonical parent in error URL
    let missing_path = sub_dir.join("missing.txt");
    let missing_url = Url::from_file_path(&missing_path).unwrap();
    let err = fs.resolve_and_stat(missing_url, true).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotFound);
    assert_eq!(
        err.url.unwrap().to_file_path().unwrap(),
        std::fs::canonicalize(&sub_dir).unwrap().join("missing.txt")
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let canon_dir = std::fs::canonicalize(&dir.0).unwrap();
        let canon_sub = std::fs::canonicalize(&sub_dir).unwrap();

        let link_path = dir.0.join("alias.txt");
        symlink("sub/hello.txt", &link_path).unwrap();
        let link_url = Url::from_file_path(&link_path).unwrap();
        let link_res = fs.resolve_and_stat(link_url.clone(), true).await.unwrap();
        assert_eq!(
            link_res.url.to_file_path().unwrap(),
            std::fs::canonicalize(&file_path).unwrap()
        );
        assert_eq!(link_res.stats.size, 11);

        // follow: false on symlink to file returns EntryType::Symlink at canonical parent + leaf
        let link_nofollow = fs.resolve_and_stat(link_url.clone(), false).await.unwrap();
        assert_eq!(
            link_nofollow.url.to_file_path().unwrap(),
            canon_dir.join("alias.txt")
        );
        assert_eq!(link_nofollow.stats.entry_type, EntryType::Symlink);

        // Trailing slash on symlink to file fails with NotADirectory even when follow is false
        let link_with_slash = Url::parse(&format!("{link_url}/")).unwrap();
        let err = fs
            .resolve_and_stat(link_with_slash, false)
            .await
            .unwrap_err();
        assert_eq!(err.code, FsErrorCode::NotADirectory);

        let dir_link = dir.0.join("sub-link");
        symlink("sub", &dir_link).unwrap();
        let dir_link_url = Url::from_file_path(&dir_link).unwrap();
        // follow: false on symlink to directory returns EntryType::Symlink
        let dir_link_nofollow = fs.resolve_and_stat(dir_link_url, false).await.unwrap();
        assert_eq!(
            dir_link_nofollow.url.to_file_path().unwrap(),
            canon_dir.join("sub-link")
        );
        assert_eq!(dir_link_nofollow.stats.entry_type, EntryType::Symlink);

        // follow: false on dangling symlink returns EntryType::Symlink without reading target
        let dangling_link = dir.0.join("dangling.txt");
        symlink("sub/does-not-exist.txt", &dangling_link).unwrap();
        let dangling_url = Url::from_file_path(&dangling_link).unwrap();
        let dangling_nofollow = fs.resolve_and_stat(dangling_url, false).await.unwrap();
        assert_eq!(
            dangling_nofollow.url.to_file_path().unwrap(),
            canon_dir.join("dangling.txt")
        );
        assert_eq!(dangling_nofollow.stats.entry_type, EntryType::Symlink);

        // follow: false on symlink under a symlinked parent canonicalizes only the parent
        let nested_link = sub_dir.join("nested-link");
        symlink("hello.txt", &nested_link).unwrap();
        let nested_via_dir_link = Url::from_file_path(dir_link.join("nested-link")).unwrap();
        let nested_res = fs
            .resolve_and_stat(nested_via_dir_link, false)
            .await
            .unwrap();
        assert_eq!(
            nested_res.url.to_file_path().unwrap(),
            canon_sub.join("nested-link")
        );
        assert_eq!(nested_res.stats.entry_type, EntryType::Symlink);

        let missing_in_link = Url::from_file_path(dir_link.join("nope.txt")).unwrap();
        let err = fs
            .resolve_and_stat(missing_in_link.clone(), true)
            .await
            .unwrap_err();
        assert_eq!(err.code, FsErrorCode::NotFound);
        assert_eq!(
            err.url.unwrap().to_file_path().unwrap(),
            canon_sub.join("nope.txt")
        );

        // follow: false on missing entry under missing parent resolves missing parent only
        let missing_deep =
            Url::from_file_path(dir_link.join("missing_parent").join("leaf.txt")).unwrap();
        let err = fs.resolve_and_stat(missing_deep, false).await.unwrap_err();
        assert_eq!(err.code, FsErrorCode::NotFound);
        assert_eq!(
            err.url.unwrap().to_file_path().unwrap(),
            canon_sub.join("missing_parent").join("leaf.txt")
        );
    }
}

#[tokio::test]
async fn local_fs_direct_append_and_atomic_writes_with_sync_flag() {
    use std::sync::Arc;

    use cordis_fs::{Fs, TransferOptions, WriteOptions, bytes_stream, is_temporary_file};

    let dir = UnitTempDir::new("sync-writes");
    let local = Arc::new(LocalFs::new());
    let fs = Fs::new();
    let _g = fs
        .mount("file:", Arc::clone(&local) as Arc<dyn FsProvider>)
        .unwrap();

    // Direct write via Fs with sync: true and sync: false
    let direct_sync = dir.0.join("direct-sync.txt");
    let direct_sync_url = Url::from_file_path(&direct_sync).unwrap();
    fs.write_file(
        direct_sync_url.clone(),
        "durable-direct",
        WriteOptions {
            sync: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&direct_sync).unwrap(),
        "durable-direct"
    );

    let direct_nosync = dir.0.join("direct-nosync.txt");
    let direct_nosync_url = Url::from_file_path(&direct_nosync).unwrap();
    fs.write_file(
        direct_nosync_url.clone(),
        "fast-direct",
        WriteOptions {
            sync: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&direct_nosync).unwrap(),
        "fast-direct"
    );

    // Append with sync: true and sync: false
    fs.append_file(
        direct_sync_url.clone(),
        "+synced-tail",
        WriteOptions {
            sync: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&direct_sync).unwrap(),
        "durable-direct+synced-tail"
    );

    fs.append_file(
        direct_nosync_url.clone(),
        "+fast-tail",
        WriteOptions {
            sync: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&direct_nosync).unwrap(),
        "fast-direct+fast-tail"
    );

    // Staged atomic write (create + overwrite) with sync: true and sync: false
    let atomic_path = dir.0.join("manifest.json");
    let atomic_url = Url::from_file_path(&atomic_path).unwrap();
    fs.write_file(
        atomic_url.clone(),
        "{\"v\":1}",
        WriteOptions {
            atomic: true,
            sync: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read_to_string(&atomic_path).unwrap(), "{\"v\":1}");

    fs.write_file(
        atomic_url.clone(),
        "{\"v\":2}",
        WriteOptions {
            atomic: true,
            sync: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read_to_string(&atomic_path).unwrap(), "{\"v\":2}");

    fs.write_file(
        atomic_url,
        "{\"v\":3}",
        WriteOptions {
            atomic: true,
            sync: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read_to_string(&atomic_path).unwrap(), "{\"v\":3}");

    // Direct provider call with TransferOptions { sync: true, .. }
    let prov_path = dir.0.join("provider-sync.txt");
    let prov_url = Url::from_file_path(&prov_path).unwrap();
    local
        .write(
            prov_url,
            bytes_stream(b"provider-synced".to_vec()),
            TransferOptions {
                sync: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&prov_path).unwrap(),
        "provider-synced"
    );

    // Ensure no leftover temporary staging files exist in the directory.
    for entry in std::fs::read_dir(&dir.0).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!is_temporary_file(&name), "unexpected temp file: {name}");
    }
}

#[tokio::test]
async fn mkdir_recursive_under_missing_writable_policy_root_and_non_recursive_not_found() {
    use std::sync::Arc;

    use cordis_fs::{Fs, FsIntercept, FsPermissionSet, MkdirOptions};

    let dir = UnitTempDir::new("mkdir-missing-root");
    let base_canon = std::fs::canonicalize(&dir.0).expect("canonicalize base dir");
    let missing_root = base_canon.join("workspace");
    let missing_root_url = Url::from_directory_path(&missing_root).unwrap();

    let base_fs = Fs::new();
    let _guard = base_fs
        .mount("file:", Arc::new(LocalFs::new()))
        .expect("mount LocalFs");
    let fs = base_fs
        .with_intercept(FsIntercept::allow(
            missing_root_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .expect("apply FsIntercept");

    // 1. Non-recursive mkdir beneath a missing policy root must fail with NotFound and not create root.
    let nested_child = missing_root.join("child");
    let err = fs
        .mkdir(
            Url::from_file_path(&nested_child).unwrap(),
            MkdirOptions { recursive: false },
        )
        .await
        .expect_err("non-recursive mkdir under missing root must fail with NotFound");
    assert_eq!(err.code, FsErrorCode::NotFound);
    assert!(!missing_root.exists());

    // 2. Recursive mkdir beneath a missing policy root creates both root and nested descendants.
    let deep_dir = missing_root.join("a").join("b").join("c");
    fs.mkdir(
        Url::from_file_path(&deep_dir).unwrap(),
        MkdirOptions { recursive: true },
    )
    .await
    .expect("recursive mkdir under missing writable policy root must succeed");
    assert!(deep_dir.is_dir());

    // 3. Non-recursive mkdir with a missing intermediate parent beneath an existing root still fails with NotFound.
    let missing_parent_child = missing_root.join("no_parent").join("leaf");
    let err = fs
        .mkdir(
            Url::from_file_path(&missing_parent_child).unwrap(),
            MkdirOptions { recursive: false },
        )
        .await
        .expect_err("non-recursive mkdir with missing intermediate parent must fail with NotFound");
    assert_eq!(err.code, FsErrorCode::NotFound);

    // 4. Recursive mkdir on a missing policy root itself creates the root and is idempotent.
    let self_root = base_canon.join("self-root");
    let self_root_url = Url::from_directory_path(&self_root).unwrap();
    let self_fs = base_fs
        .with_intercept(FsIntercept::allow(
            self_root_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .expect("apply self-root FsIntercept");

    self_fs
        .mkdir(self_root_url.clone(), MkdirOptions { recursive: true })
        .await
        .expect("recursive mkdir creating policy root itself must succeed");
    assert!(self_root.is_dir());

    self_fs
        .mkdir(self_root_url.clone(), MkdirOptions { recursive: true })
        .await
        .expect("repeat recursive mkdir on existing policy root must succeed");

    let err = self_fs
        .mkdir(self_root_url, MkdirOptions { recursive: false })
        .await
        .expect_err("non-recursive mkdir on existing policy root must fail with AlreadyExists");
    assert_eq!(err.code, FsErrorCode::AlreadyExists);

    // 5. Concurrent recursive mkdir calls on a missing policy root (both root and nested children) succeed cleanly.
    let race_root = base_canon.join("race-root");
    let race_root_url = Url::from_directory_path(&race_root).unwrap();
    let race_fs = Arc::new(
        base_fs
            .with_intercept(FsIntercept::allow(
                race_root_url.as_str(),
                FsPermissionSet::ALL,
            ))
            .expect("apply race-root FsIntercept"),
    );

    let mut handles = Vec::new();
    for i in 0..8usize {
        let fs_clone = Arc::clone(&race_fs);
        let url = if i % 2 == 0 {
            race_root_url.clone()
        } else {
            Url::from_file_path(race_root.join(format!("branch_{i}")).join("leaf")).unwrap()
        };
        handles.push(tokio::spawn(async move {
            fs_clone.mkdir(url, MkdirOptions { recursive: true }).await
        }));
    }
    for h in handles {
        h.await
            .expect("concurrent mkdir task panicked")
            .expect("concurrent recursive mkdir under missing root must succeed");
    }
    assert!(race_root.is_dir());
    for i in (1..8usize).step_by(2) {
        assert!(race_root.join(format!("branch_{i}")).join("leaf").is_dir());
    }
}
