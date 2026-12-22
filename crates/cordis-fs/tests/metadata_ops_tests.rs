#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
#[cfg(feature = "memory")]
use std::sync::Mutex;

use cordis_fs::entry::AccessMode;
#[cfg(feature = "memory")]
use cordis_fs::entry::{StatOptions, WriteOptions};
use cordis_fs::error::{FsErrorCode, FsResult};
use cordis_fs::fs::Fs;
#[cfg(any(feature = "memory", feature = "local"))]
use cordis_fs::intercept::{FsIntercept, FsPermissionSet};
use cordis_fs::provider::{BoxFuture, FsProvider, SupportedOps};
#[cfg(feature = "memory")]
use cordis_fs::watcher::WatchOptions;
use url::Url;

#[test]
fn access_mode_and_supported_ops_postcard_roundtrip() {
    for mode in [
        AccessMode::Exists,
        AccessMode::Read,
        AccessMode::Write,
        AccessMode::Execute,
    ] {
        let encoded = postcard::to_allocvec(&mode).unwrap();
        let decoded: AccessMode = postcard::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, mode);
    }

    for ops in [
        SupportedOps::default(),
        SupportedOps::ALL,
        SupportedOps::WITHOUT_SYMLINKS,
    ] {
        let encoded = postcard::to_allocvec(&ops).unwrap();
        let decoded: SupportedOps = postcard::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, ops);
    }
}

#[tokio::test]
async fn custom_provider_defaults_compile_and_return_not_supported() {
    struct MinimalProvider;
    impl FsProvider for MinimalProvider {}

    struct SetLenOnlyProvider;
    impl FsProvider for SetLenOnlyProvider {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                set_len: true,
                ..SupportedOps::default()
            }
        }

        fn set_len(&self, _url: Url, _size: u64) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    let url = Url::parse("custom:///file.txt").unwrap();
    let minimal = MinimalProvider;
    assert_eq!(
        minimal
            .set_permissions(url.clone(), 0o644)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotSupported
    );
    assert_eq!(
        minimal
            .set_times(url.clone(), Some(1000), Some(2000))
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotSupported
    );
    assert_eq!(
        minimal.set_len(url.clone(), 0).await.unwrap_err().code,
        FsErrorCode::NotSupported
    );

    let fs = Fs::new();
    let _g1 = fs.mount("custom:", Arc::new(MinimalProvider)).unwrap();
    let _g2 = fs.mount("partial:", Arc::new(SetLenOnlyProvider)).unwrap();

    assert_eq!(
        fs.set_permissions("custom:///a.txt", 0o644)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotSupported
    );
    assert_eq!(
        fs.set_times("custom:///a.txt", Some(1000), Some(2000))
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotSupported
    );
    assert_eq!(
        fs.set_len("custom:///a.txt", 10).await.unwrap_err().code,
        FsErrorCode::NotSupported
    );

    // Partial provider: set_len succeeds, set_permissions and set_times fail fast at mount routing.
    fs.set_len("partial:///a.txt", 10).await.unwrap();
    assert_eq!(
        fs.set_permissions("partial:///a.txt", 0o644)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotSupported
    );
    assert_eq!(
        fs.set_times("partial:///a.txt", None, Some(2000))
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotSupported
    );
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_wrappers_permissions_watch_notifications_and_versions() {
    use cordis_fs::MemoryFs;

    let fs = Fs::with_base_url("memory:///").unwrap();
    let mem = Arc::new(MemoryFs::new());
    let _guard = fs.mount("memory:", mem).unwrap();

    fs.mkdir("dir", Default::default()).await.unwrap();
    fs.write_text("dir/file.txt", "abcdef", WriteOptions::default())
        .await
        .unwrap();

    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_cb = Arc::clone(&seen);
    let watcher = fs.watch("dir", WatchOptions::default()).unwrap();
    let _unsub = watcher.on_change(move |url| {
        seen_cb.lock().unwrap().push(url.to_string());
    });

    let file_ref = fs.file("dir/file.txt").unwrap();
    let v0 = fs
        .stat("dir/file.txt", StatOptions::default())
        .await
        .unwrap()
        .version
        .unwrap();

    // FileRef::set_permissions
    file_ref.set_permissions(0o750).await.unwrap();
    let s1 = fs
        .stat("dir/file.txt", StatOptions::default())
        .await
        .unwrap();
    assert_eq!(s1.mode, Some(0o750));
    assert_ne!(s1.version.as_deref(), Some(v0.as_str()));
    fs.access("dir/file.txt", AccessMode::Execute)
        .await
        .unwrap();

    // FileRef::set_times
    file_ref
        .set_times(Some(1_700_000_001_000), Some(1_700_000_002_000))
        .await
        .unwrap();
    let s2 = fs
        .stat("dir/file.txt", StatOptions::default())
        .await
        .unwrap();
    assert_eq!(s2.mtime_ms, 1_700_000_002_000);
    assert_ne!(s2.version, s1.version);

    // FileRef::set_len
    file_ref.set_len(3).await.unwrap();
    let s3 = fs
        .stat("dir/file.txt", StatOptions::default())
        .await
        .unwrap();
    assert_eq!(s3.size, 3);
    assert_ne!(s3.version, s2.version);
    assert_eq!(file_ref.text(None).await.unwrap(), "abc");

    // Sliced FileRef::set_len fails with InvalidPath
    assert_eq!(
        file_ref
            .slice(Some(1), Some(2))
            .set_len(1)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InvalidPath
    );

    // EntryRef wrappers
    let entry_ref = fs.entry("dir/file.txt").unwrap();
    entry_ref.set_len(5).await.unwrap();
    assert_eq!(file_ref.bytes(None).await.unwrap(), b"abc\0\0");
    entry_ref
        .set_times(None, Some(1_700_000_005_000))
        .await
        .unwrap();
    assert_eq!(
        fs.stat("dir/file.txt", StatOptions::default())
            .await
            .unwrap()
            .mtime_ms,
        1_700_000_005_000
    );
    entry_ref.set_permissions(0o000).await.unwrap();
    fs.access("dir/file.txt", AccessMode::Exists).await.unwrap();
    for denied in [AccessMode::Read, AccessMode::Write, AccessMode::Execute] {
        assert_eq!(
            fs.access("dir/file.txt", denied).await.unwrap_err().code,
            FsErrorCode::PermissionDenied
        );
    }

    // All 6 metadata mutations emitted watch notifications.
    let events = seen.lock().unwrap().clone();
    assert_eq!(events.len(), 6);
    assert!(events.iter().all(|u| u == "memory:///dir/file.txt"));
    watcher.dispose();
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn intercept_policy_enforces_access_modes_and_metadata_ops_on_memory() {
    use cordis_fs::MemoryFs;

    let fs = Fs::with_base_url("memory:///").unwrap();
    let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();

    fs.mkdir("ro", Default::default()).await.unwrap();
    fs.mkdir("rw", Default::default()).await.unwrap();
    fs.mkdir("secret", Default::default()).await.unwrap();

    fs.write_text("ro/doc.txt", "read-only", WriteOptions::default())
        .await
        .unwrap();
    fs.set_permissions("ro/doc.txt", 0o755).await.unwrap();
    fs.write_text("rw/doc.txt", "read-write", WriteOptions::default())
        .await
        .unwrap();
    fs.write_text("secret/doc.txt", "hidden", WriteOptions::default())
        .await
        .unwrap();

    let policy = FsIntercept::allow("memory:///ro/", FsPermissionSet::READ)
        .with_rule("memory:///rw/", FsPermissionSet::ALL);
    let scoped = fs.with_intercept(policy).unwrap();

    // Read-only path: Exists/Read/Execute allowed; Write and metadata mutations denied.
    scoped
        .access("ro/doc.txt", AccessMode::Exists)
        .await
        .unwrap();
    scoped.access("ro/doc.txt", AccessMode::Read).await.unwrap();
    scoped
        .access("ro/doc.txt", AccessMode::Execute)
        .await
        .unwrap();
    assert_eq!(
        scoped
            .access("ro/doc.txt", AccessMode::Write)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .set_permissions("ro/doc.txt", 0o644)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .set_times("ro/doc.txt", Some(1000), Some(2000))
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped.set_len("ro/doc.txt", 0).await.unwrap_err().code,
        FsErrorCode::InterceptDenied
    );

    // Denied path: all AccessMode variants and metadata mutations denied.
    for mode in [
        AccessMode::Exists,
        AccessMode::Read,
        AccessMode::Write,
        AccessMode::Execute,
    ] {
        assert_eq!(
            scoped
                .access("secret/doc.txt", mode)
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
    }
    assert_eq!(
        scoped
            .set_permissions("secret/doc.txt", 0o644)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .set_times("secret/doc.txt", Some(1000), Some(2000))
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped.set_len("secret/doc.txt", 0).await.unwrap_err().code,
        FsErrorCode::InterceptDenied
    );

    // Read-write path: all operations succeed.
    scoped.set_permissions("rw/doc.txt", 0o755).await.unwrap();
    scoped
        .access("rw/doc.txt", AccessMode::Write)
        .await
        .unwrap();
    scoped
        .access("rw/doc.txt", AccessMode::Execute)
        .await
        .unwrap();
    scoped
        .set_times("rw/doc.txt", Some(1000), Some(2000))
        .await
        .unwrap();
    scoped.set_len("rw/doc.txt", 4).await.unwrap();
    assert_eq!(scoped.read_text("rw/doc.txt", None).await.unwrap(), "read");
}

#[cfg(feature = "local")]
#[tokio::test]
async fn local_fs_metadata_ops_and_symlink_policy_enforcement() {
    use cordis_fs::LocalFs;
    use std::time::UNIX_EPOCH;

    let unique = format!(
        "cordis-fs-metadata-ops-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let raw_root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(raw_root.join("allowed")).unwrap();
    std::fs::create_dir_all(raw_root.join("secret")).unwrap();
    let root = std::fs::canonicalize(&raw_root).unwrap();

    let allowed_dir = root.join("allowed");
    let secret_dir = root.join("secret");
    let allowed_file = allowed_dir.join("work.txt");
    let secret_file = secret_dir.join("secret.txt");
    std::fs::write(&allowed_file, "0123456789").unwrap();
    std::fs::write(&secret_file, "classified").unwrap();

    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
    let work_url = Url::from_file_path(&allowed_file).unwrap();

    let fs = Fs::new();
    let _guard = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();

    // Plant symlink escaping allowed/ into secret/
    fs.symlink(
        "../secret/secret.txt",
        allowed_url.join("escape.txt").unwrap(),
    )
    .await
    .unwrap();

    // Test set_times updates both accessed and modified timestamps on LocalFs.
    let target_atime_ms = 1_700_000_010_000i64;
    let target_mtime_ms = 1_700_000_020_000i64;
    fs.set_times(
        work_url.clone(),
        Some(target_atime_ms),
        Some(target_mtime_ms),
    )
    .await
    .unwrap();
    let meta = std::fs::metadata(&allowed_file).unwrap();
    let mtime = meta
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    assert_eq!(mtime, target_mtime_ms);
    if let Ok(atime) = meta.accessed() {
        let atime_ms = atime.duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
        assert_eq!(atime_ms, target_atime_ms);
    }

    // Test trailing slash on file fails with NotADirectory for set_permissions and set_times.
    let work_trailing = Url::parse(&format!("{work_url}/")).unwrap();
    assert_eq!(
        fs.set_permissions(work_trailing.clone(), 0o644)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotADirectory
    );
    assert_eq!(
        fs.set_times(work_trailing, None, Some(target_mtime_ms))
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotADirectory
    );

    // Test 0o000 on Unix: Exists succeeds, Read/Write/Execute fail with PermissionDenied.
    #[cfg(unix)]
    {
        fs.set_permissions(work_url.clone(), 0o000).await.unwrap();
        fs.access(work_url.clone(), AccessMode::Exists)
            .await
            .unwrap();
        for mode in [AccessMode::Read, AccessMode::Write, AccessMode::Execute] {
            assert_eq!(
                fs.access(work_url.clone(), mode).await.unwrap_err().code,
                FsErrorCode::PermissionDenied
            );
        }
        fs.set_permissions(work_url.clone(), 0o644).await.unwrap();
    }

    // Test symlink escape is blocked by FsInterceptPolicy for all new operations.
    let scoped = fs
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();
    let escape_url = allowed_url.join("escape.txt").unwrap();
    for mode in [
        AccessMode::Exists,
        AccessMode::Read,
        AccessMode::Write,
        AccessMode::Execute,
    ] {
        assert_eq!(
            scoped
                .access(escape_url.clone(), mode)
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
    }
    assert_eq!(
        scoped
            .set_permissions(escape_url.clone(), 0o777)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .set_times(escape_url.clone(), Some(1000), Some(2000))
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped.set_len(escape_url, 0).await.unwrap_err().code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), "classified");

    let _ = std::fs::remove_dir_all(&root);
}
