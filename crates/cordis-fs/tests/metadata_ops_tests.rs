#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
#[cfg(feature = "memory")]
use std::sync::Mutex;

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
fn supported_ops_postcard_roundtrip() {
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

    struct SetPermsOnlyProvider;
    impl FsProvider for SetPermsOnlyProvider {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                set_permissions: true,
                ..SupportedOps::default()
            }
        }

        fn set_permissions(&self, _url: Url, _mode: u32) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    let url = Url::parse("custom:///file.txt").unwrap();
    let minimal = MinimalProvider;
    assert_eq!(
        minimal.set_permissions(url, 0o644).await.unwrap_err().code,
        FsErrorCode::NotSupported
    );

    let fs = Fs::new();
    let _g1 = fs.mount("custom:", Arc::new(MinimalProvider)).unwrap();
    let _g2 = fs
        .mount("partial:", Arc::new(SetPermsOnlyProvider))
        .unwrap();

    assert_eq!(
        fs.set_permissions("custom:///a.txt", 0o644)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotSupported
    );

    // Partial provider: set_permissions succeeds, mkdir fails fast at mount routing.
    fs.set_permissions("partial:///a.txt", 0o644).await.unwrap();
    assert_eq!(
        fs.mkdir("partial:///a", Default::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotSupported
    );
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_permissions_watch_notifications_and_versions() {
    use cordis_fs::MemoryFs;

    let fs = Fs::with_base_url("memory:///").unwrap();
    let mem = Arc::new(MemoryFs::new());
    let _guard = fs.mount("memory:", mem).unwrap();

    fs.mkdir("dir", Default::default()).await.unwrap();
    fs.file("dir/file.txt")
        .unwrap()
        .write("abcdef", WriteOptions::default())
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

    let events = seen.lock().unwrap().clone();
    assert_eq!(events.len(), 1);
    assert!(events.iter().all(|u| u == "memory:///dir/file.txt"));
    watcher.dispose();
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn intercept_policy_enforces_set_permissions_on_memory() {
    use cordis_fs::MemoryFs;

    let fs = Fs::with_base_url("memory:///").unwrap();
    let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();

    fs.mkdir("ro", Default::default()).await.unwrap();
    fs.mkdir("rw", Default::default()).await.unwrap();
    fs.mkdir("secret", Default::default()).await.unwrap();

    fs.file("ro/doc.txt")
        .unwrap()
        .write("read-only", WriteOptions::default())
        .await
        .unwrap();
    fs.set_permissions("ro/doc.txt", 0o755).await.unwrap();
    fs.file("rw/doc.txt")
        .unwrap()
        .write("read-write", WriteOptions::default())
        .await
        .unwrap();
    fs.file("secret/doc.txt")
        .unwrap()
        .write("hidden", WriteOptions::default())
        .await
        .unwrap();

    let policy = FsIntercept::allow("memory:///ro/", FsPermissionSet::READ)
        .with_rule("memory:///rw/", FsPermissionSet::ALL);
    let scoped = fs.with_intercept(policy).unwrap();

    // Read-only path: metadata mutations denied.
    assert_eq!(
        scoped
            .set_permissions("ro/doc.txt", 0o644)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );

    // Denied path: metadata mutations denied.
    assert_eq!(
        scoped
            .set_permissions("secret/doc.txt", 0o644)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );

    // Read-write path: succeeds.
    scoped.set_permissions("rw/doc.txt", 0o755).await.unwrap();
    assert_eq!(
        scoped
            .stat("rw/doc.txt", StatOptions::default())
            .await
            .unwrap()
            .mode,
        Some(0o755)
    );
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_set_permissions_and_symlink_policy_enforcement() {
    use cordis_fs::LocalFs;
    use std::os::unix::fs::symlink;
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
    symlink("../secret/secret.txt", allowed_dir.join("escape.txt")).unwrap();

    // Test trailing slash on file fails with NotADirectory for set_permissions.
    let work_trailing = Url::parse(&format!("{work_url}/")).unwrap();
    assert_eq!(
        fs.set_permissions(work_trailing, 0o644)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotADirectory
    );

    // Test symlink escape is blocked by FsInterceptPolicy for set_permissions.
    let scoped = fs
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();
    let escape_url = allowed_url.join("escape.txt").unwrap();
    assert_eq!(
        scoped
            .set_permissions(escape_url, 0o777)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), "classified");

    let _ = std::fs::remove_dir_all(&root);
}
