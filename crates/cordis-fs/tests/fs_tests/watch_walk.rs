use std::sync::Arc;
#[cfg(feature = "memory")]
use std::sync::Mutex;

#[cfg(any(feature = "memory", all(feature = "local", unix)))]
use futures_util::StreamExt;
use url::Url;

#[cfg(feature = "memory")]
use cordis_fs::entry::{MkdirOptions, Stats};
use cordis_fs::entry::{TransferOptions, WriteOptions, WriteResult};
use cordis_fs::error::{FsError, FsErrorCode, FsResult};
use cordis_fs::intercept::{FsIntercept, FsPermissionSet};
use cordis_fs::provider::{BoxFuture, ByteStream, FsProvider, SupportedOps};
#[cfg(any(feature = "memory", all(feature = "local", unix)))]
use cordis_fs::walk::{GlobOptions, WalkOptions};
use cordis_fs::watcher::{WatchDisposer, WatchOptions, Watcher};

use cordis_fs::fs::Fs;
use cordis_fs::fs::canonicalize_local_watch_url;
#[cfg(feature = "memory")]
use cordis_fs::fs::split_parent_leaf;

#[test]
fn canonicalize_local_watch_url_fails_closed_on_errors_and_handles_not_a_directory() {
    // A `file:` URL with a remote host cannot be converted via `to_file_path()` and must fail closed.
    let unconvertible_file = Url::parse("file://example.com/allowed/file.txt").unwrap();
    let err = canonicalize_local_watch_url(&unconvertible_file).unwrap_err();
    assert_eq!(err.code, FsErrorCode::InvalidPath);

    let unique = format!(
        "cordis-fs-watch-canon-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let raw_root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(raw_root.join("allowed")).unwrap();
    std::fs::create_dir_all(raw_root.join("secret")).unwrap();
    let root = std::fs::canonicalize(&raw_root).unwrap();
    let allowed_dir = root.join("allowed");
    let secret_dir = root.join("secret");
    let secret_file = secret_dir.join("marker.txt");
    std::fs::write(&secret_file, "top-secret").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        // 1. NotADirectory through a symlink-to-file pointing outside allowed/:
        // `allowed/escape_file/child` must canonicalize to `secret/marker.txt/child`.
        symlink("../secret/marker.txt", allowed_dir.join("escape_file")).unwrap();
        let not_a_dir_url = Url::from_file_path(allowed_dir.join("escape_file/child")).unwrap();
        let resolved = canonicalize_local_watch_url(&not_a_dir_url).unwrap();
        let expected = Url::from_file_path(secret_dir.join("marker.txt/child")).unwrap();
        assert_eq!(resolved, expected);

        // 2. Symlink loop must fail closed with an error instead of returning the input URL.
        symlink("loop_b", allowed_dir.join("loop_a")).unwrap();
        symlink("loop_a", allowed_dir.join("loop_b")).unwrap();
        let loop_url = Url::from_file_path(allowed_dir.join("loop_a")).unwrap();
        assert!(
            canonicalize_local_watch_url(&loop_url).is_err(),
            "symlink loop must fail closed in canonicalize_local_watch_url"
        );

        // 3. PermissionDenied must fail closed with FsErrorCode::PermissionDenied.
        let locked_dir = allowed_dir.join("locked");
        std::fs::create_dir_all(&locked_dir).unwrap();
        std::fs::write(locked_dir.join("inner.txt"), "data").unwrap();
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        let locked_url = Url::from_file_path(locked_dir.join("inner.txt")).unwrap();
        let perm_err = canonicalize_local_watch_url(&locked_url).unwrap_err();
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(perm_err.code, FsErrorCode::PermissionDenied);
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(feature = "memory")]
#[test]
fn restricted_watch_succeeds_on_memory_fs() {
    let fs = Fs::new();
    let _guard = fs
        .mount("memory:", Arc::new(cordis_fs::MemoryFs::new()))
        .unwrap();
    let scoped = fs
        .with_intercept(FsIntercept::allow(
            "memory:///allowed/",
            FsPermissionSet::ALL,
        ))
        .unwrap();

    let watcher = scoped
        .watch("memory:///allowed/file.txt", WatchOptions::default())
        .expect("watch on non-symlink MemoryFs succeeds");
    assert_eq!(watcher.url().as_str(), "memory:///allowed/file.txt");
    watcher.dispose();
}

#[test]
fn restricted_watch_enforces_resolve_watch_url_for_symlink_capable_non_file_providers() {
    type WatchResolver = Box<dyn Fn(&Url) -> Option<FsResult<Url>> + Send + Sync>;

    struct CustomWatchProvider {
        ops: SupportedOps,
        resolver: Option<WatchResolver>,
    }

    impl FsProvider for CustomWatchProvider {
        fn supported_ops(&self) -> SupportedOps {
            self.ops
        }

        fn watch(&self, _watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
            Ok(Box::new(|| {}))
        }

        fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
            self.resolver.as_ref().and_then(|f| f(url))
        }
    }

    // 1. Custom provider with `realpath: true` and `resolve_watch_url` implemented.
    let fs = Fs::new();
    let _guard = fs
        .mount(
            "custom:",
            Arc::new(CustomWatchProvider {
                ops: SupportedOps {
                    watch: true,
                    realpath: true,
                    symlink: true,
                    ..SupportedOps::default()
                },
                resolver: Some(Box::new(|url| match url.path() {
                    "/allowed/internal_link" => {
                        Some(Ok(Url::parse("custom:///allowed/real.txt").unwrap()))
                    }
                    "/allowed/escape_link" => {
                        Some(Ok(Url::parse("custom:///secret/marker.txt").unwrap()))
                    }
                    "/allowed/error_link" => Some(Err(FsError::new(
                        FsErrorCode::PermissionDenied,
                        Some(url.clone()),
                        "simulated watch resolution error",
                    ))),
                    _ => Some(Ok(url.clone())),
                })),
            }),
        )
        .unwrap();

    let scoped = fs
        .with_intercept(FsIntercept::allow(
            "custom:///allowed/",
            FsPermissionSet::ALL,
        ))
        .unwrap();

    // Allowed canonical target succeeds and watcher uses the canonical URL.
    let ok_watcher = scoped
        .watch("custom:///allowed/internal_link", WatchOptions::default())
        .expect("allowed canonical watch succeeds");
    assert_eq!(ok_watcher.url().as_str(), "custom:///allowed/real.txt");
    ok_watcher.dispose();

    // Escaping canonical target is denied with InterceptDenied.
    let escape_err = scoped
        .watch("custom:///allowed/escape_link", WatchOptions::default())
        .err()
        .expect("escaping canonical watch must be denied");
    assert_eq!(escape_err.code, FsErrorCode::InterceptDenied);

    // Errors from resolve_watch_url are propagated.
    let resolve_err = scoped
        .watch("custom:///allowed/error_link", WatchOptions::default())
        .err()
        .expect("resolve_watch_url error must propagate");
    assert_eq!(resolve_err.code, FsErrorCode::PermissionDenied);

    // 2. Symlink-capable non-file providers without `resolve_watch_url` fail closed under policy,
    //    while unrestricted views continue to succeed.
    for (scheme, ops) in [
        (
            "realpath-only:",
            SupportedOps {
                watch: true,
                realpath: true,
                ..SupportedOps::default()
            },
        ),
        (
            "symlink-only:",
            SupportedOps {
                watch: true,
                symlink: true,
                ..SupportedOps::default()
            },
        ),
    ] {
        let fs = Fs::new();
        let _guard = fs
            .mount(
                scheme,
                Arc::new(CustomWatchProvider {
                    ops,
                    resolver: None,
                }),
            )
            .unwrap();

        let target_url = format!("{scheme}///allowed/file.txt");
        let unrestricted_watcher = fs
            .watch(target_url.as_str(), WatchOptions::default())
            .expect("unrestricted watch succeeds without resolve_watch_url");
        unrestricted_watcher.dispose();

        let scoped = fs
            .with_intercept(FsIntercept::allow(
                format!("{scheme}///allowed/"),
                FsPermissionSet::ALL,
            ))
            .unwrap();
        let denied = scoped
            .watch(target_url.as_str(), WatchOptions::default())
            .err()
            .expect("restricted watch must fail closed when resolve_watch_url returns None");
        assert_eq!(denied.code, FsErrorCode::InterceptDenied);
    }
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn append_file_fails_closed_on_symlink_outside_policy() {
    use std::os::unix::fs::symlink;

    let unique = format!(
        "cordis-fs-append-policy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let raw_root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(raw_root.join("allowed")).unwrap();
    std::fs::create_dir_all(raw_root.join("secret")).unwrap();
    let root = std::fs::canonicalize(&raw_root).unwrap();
    let allowed_dir = root.join("allowed");
    let secret_file = root.join("secret/marker.txt");
    std::fs::write(&secret_file, "secret").unwrap();
    symlink("../secret/marker.txt", allowed_dir.join("escape.txt")).unwrap();

    let fs = Fs::new();
    let _guard = fs
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
    let scoped = fs
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();

    let escape_url = Url::from_file_path(allowed_dir.join("escape.txt")).unwrap();
    let err = scoped
        .append_file(escape_url, "pwned", WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), "secret");

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn append_file_rejects_provider_without_append_capability() {
    struct NoAppendProvider;

    impl FsProvider for NoAppendProvider {
        fn capabilities(&self) -> cordis_fs::provider::Capabilities {
            cordis_fs::provider::Capabilities::default()
        }

        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                write: true,
                ..SupportedOps::default()
            }
        }

        fn write(
            &self,
            _url: Url,
            _body: ByteStream,
            _options: TransferOptions,
        ) -> BoxFuture<'_, FsResult<WriteResult>> {
            Box::pin(async { Ok(WriteResult::default()) })
        }
    }

    let fs = Fs::new();
    let _guard = fs.mount("noappend:", Arc::new(NoAppendProvider)).unwrap();
    let err = fs
        .append_file("noappend:///a.txt", "data", WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotSupported);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn glob_rejects_invalid_and_over_budget_patterns() {
    let fs = Fs::new();
    let _guard = fs
        .mount("memory:", Arc::new(cordis_fs::MemoryFs::new()))
        .unwrap();

    for bad in [
        "/abs/*.rs".to_owned(),
        "../escape/*.rs".to_owned(),
        "".to_owned(),
        "a".repeat(cordis_fs::glob::MAX_PATTERN_BYTES + 1),
        format!("{}a{}", "{".repeat(20), "}".repeat(20)),
    ] {
        let err = fs
            .glob("memory:///ws/", GlobOptions::pattern(bad))
            .err()
            .expect("expected InvalidPath");
        assert_eq!(err.code, FsErrorCode::InvalidPath);
    }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn walk_and_glob_lazy_drop_and_prefix_pruning_limit_readdir_calls() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingMemoryProvider {
        inner: cordis_fs::MemoryFs,
        readdir_urls: Mutex<Vec<String>>,
        readdir_count: AtomicUsize,
    }

    impl FsProvider for CountingMemoryProvider {
        fn capabilities(&self) -> cordis_fs::provider::Capabilities {
            self.inner.capabilities()
        }

        fn supported_ops(&self) -> SupportedOps {
            self.inner.supported_ops()
        }

        fn write(
            &self,
            url: Url,
            body: ByteStream,
            options: TransferOptions,
        ) -> BoxFuture<'_, FsResult<WriteResult>> {
            self.inner.write(url, body, options)
        }

        fn mkdir(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            self.inner.mkdir(url, recursive)
        }

        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            self.inner.stat(url, follow)
        }

        fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<cordis_fs::DirEntryStream>> {
            self.readdir_count.fetch_add(1, Ordering::SeqCst);
            self.readdir_urls
                .lock()
                .unwrap()
                .push(url.path().to_owned());
            self.inner.readdir(url)
        }
    }

    let provider = Arc::new(CountingMemoryProvider {
        inner: cordis_fs::MemoryFs::new(),
        readdir_urls: Mutex::new(Vec::new()),
        readdir_count: AtomicUsize::new(0),
    });
    let fs = Fs::new();
    let _guard = fs
        .mount("memory:", Arc::clone(&provider) as Arc<dyn FsProvider>)
        .unwrap();

    for path in [
        "memory:///ws/src/a.rs",
        "memory:///ws/src/sub/b.rs",
        "memory:///ws/src/target/out.rs",
        "memory:///ws/lib/c.rs",
        "memory:///ws/other/d/e/f.rs",
    ] {
        let url = Url::parse(path).unwrap();
        if let Some((parent, _, _)) = split_parent_leaf(&url) {
            fs.mkdir(parent, MkdirOptions { recursive: true })
                .await
                .unwrap();
        }
        fs.file(url)
            .unwrap()
            .write("x", WriteOptions::default())
            .await
            .unwrap();
    }

    // 1. Prefix pruning + exclude pruning: never lists /ws/, /ws/lib/, /ws/other/, or /ws/src/target/.
    let matched: Vec<String> = fs
        .glob(
            "memory:///ws/",
            GlobOptions::pattern("src/**/*.rs").with_exclude(["**/target/**"]),
        )
        .unwrap()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|r| r.unwrap().relative_path)
        .collect();
    assert_eq!(matched.len(), 2);
    let listed = provider.readdir_urls.lock().unwrap().clone();
    assert!(!listed.iter().any(|p| p == "/ws/"));
    assert!(!listed.iter().any(|p| p.contains("/lib/")));
    assert!(!listed.iter().any(|p| p.contains("/other/")));
    assert!(!listed.iter().any(|p| p.contains("/target/")));

    // 2. Dropping WalkStream after 1 item stops further readdir calls immediately.
    provider.readdir_count.store(0, Ordering::SeqCst);
    {
        let mut stream = fs.walk("memory:///ws/", WalkOptions::default()).unwrap();
        let first = stream.next().await.expect("first item").unwrap();
        assert_eq!(first.depth, 1);
        // Drop stream here before descending into subdirectories.
    }
    assert_eq!(
        provider.readdir_count.load(Ordering::SeqCst),
        1,
        "dropping WalkStream after first root item must not readdir subdirectories"
    );
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn walk_fails_closed_on_policy_denied_and_cross_mount_symlink() {
    use std::os::unix::fs::symlink;

    let unique = format!(
        "cordis-fs-walk-policy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let raw_root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(raw_root.join("allowed")).unwrap();
    std::fs::create_dir_all(raw_root.join("secret")).unwrap();
    let root = std::fs::canonicalize(&raw_root).unwrap();
    let allowed_dir = root.join("allowed");
    let secret_dir = root.join("secret");
    std::fs::write(secret_dir.join("data.txt"), "secret").unwrap();
    symlink("../secret", allowed_dir.join("escape_dir")).unwrap();

    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

    // 1. Policy-denied symlink target fails closed with InterceptDenied when follow_symlinks=true.
    let fs = Fs::new();
    let _guard = fs
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    let scoped = fs
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();
    let items: Vec<_> = scoped
        .walk(
            allowed_url.clone(),
            WalkOptions {
                follow_symlinks: true,
                ..WalkOptions::default()
            },
        )
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    assert!(
        items
            .iter()
            .any(|r| matches!(r, Err(e) if e.code == FsErrorCode::InterceptDenied)),
        "expected InterceptDenied on policy-escaping symlink, got {items:?}"
    );

    // 2. Cross-mount symlink target fails closed with InvalidPath when follow_symlinks=true.
    let fs2 = Fs::new();
    let _guard2 = fs2
        .mount(allowed_url.as_str(), Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    let items2: Vec<_> = fs2
        .walk(
            allowed_url.clone(),
            WalkOptions {
                follow_symlinks: true,
                ..WalkOptions::default()
            },
        )
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    assert!(
        items2
            .iter()
            .any(|r| matches!(r, Err(e) if e.code == FsErrorCode::InvalidPath)),
        "expected InvalidPath on cross-mount symlink, got {items2:?}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn glob_prefix_jump_enforces_symlink_and_mount_boundaries() {
    use std::os::unix::fs::symlink;

    let unique = format!(
        "cordis-fs-glob-prefix-jump-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let raw_root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(raw_root.join("allowed/real_dir/sub")).unwrap();
    std::fs::create_dir_all(raw_root.join("secret/sub")).unwrap();
    let root = std::fs::canonicalize(&raw_root).unwrap();
    let allowed_dir = root.join("allowed");
    let secret_dir = root.join("secret");

    std::fs::write(allowed_dir.join("real_dir/sub/ok.txt"), "inside").unwrap();
    std::fs::write(secret_dir.join("top.txt"), "secret-top").unwrap();
    std::fs::write(secret_dir.join("sub/leak.txt"), "secret-sub").unwrap();

    symlink("../secret", allowed_dir.join("escape_link")).unwrap();
    symlink("real_dir", allowed_dir.join("internal_link")).unwrap();

    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

    // Mount scoped directly to allowed_url (no FsIntercept policy).
    let mounted_fs = Fs::new();
    let _mount_guard = mounted_fs
        .mount(allowed_url.as_str(), Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();

    // Mount at file: with FsIntercept restricted to allowed_url.
    let policy_base = Fs::new();
    let _file_guard = policy_base
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    let scoped_fs = policy_base
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();

    // 1. Multi-segment external symlink prefix with follow_symlinks=false must not leak
    //    either without FsIntercept or with FsIntercept.
    for (label, fs_inst) in [
        ("without intercept", &mounted_fs),
        ("with intercept", &scoped_fs),
    ] {
        let items: Vec<_> = fs_inst
            .glob(
                allowed_url.clone(),
                GlobOptions {
                    follow_symlinks: false,
                    ..GlobOptions::pattern("escape_link/sub/*.txt")
                },
            )
            .unwrap()
            .collect::<Vec<_>>()
            .await;
        assert!(
            items.is_empty(),
            "expected empty result for escape_link/sub/*.txt ({label}), got {items:?}"
        );
    }

    // 2. Multi-segment internal symlink prefix with follow_symlinks=false must not traverse
    //    the intermediate symlink either without FsIntercept or with FsIntercept.
    for (label, fs_inst) in [
        ("without intercept", &mounted_fs),
        ("with intercept", &scoped_fs),
    ] {
        let items: Vec<_> = fs_inst
            .glob(
                allowed_url.clone(),
                GlobOptions {
                    follow_symlinks: false,
                    ..GlobOptions::pattern("internal_link/sub/*.txt")
                },
            )
            .unwrap()
            .collect::<Vec<_>>()
            .await;
        assert!(
            items.is_empty(),
            "expected empty result for internal_link/sub/*.txt ({label}), got {items:?}"
        );
    }

    // 3. Single-segment external symlink prefix with follow_symlinks=true must enforce
    //    mount boundary even without FsIntercept (InvalidPath) and policy with FsIntercept (InterceptDenied).
    let items_mount_escape: Vec<_> = mounted_fs
        .glob(
            allowed_url.clone(),
            GlobOptions {
                follow_symlinks: true,
                ..GlobOptions::pattern("escape_link/*.txt")
            },
        )
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    assert!(
        items_mount_escape
            .iter()
            .any(|r| matches!(r, Err(e) if e.code == FsErrorCode::InvalidPath)),
        "expected InvalidPath on cross-mount symlink prefix jump without intercept, got {items_mount_escape:?}"
    );

    let items_policy_escape: Vec<_> = scoped_fs
        .glob(
            allowed_url.clone(),
            GlobOptions {
                follow_symlinks: true,
                ..GlobOptions::pattern("escape_link/*.txt")
            },
        )
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    assert!(
        items_policy_escape
            .iter()
            .any(|r| matches!(r, Err(e) if e.code == FsErrorCode::InterceptDenied)),
        "expected InterceptDenied on policy-escaping symlink prefix jump, got {items_policy_escape:?}"
    );

    // 4. Valid internal static multi-segment prefix continues to match expected files.
    for follow in [false, true] {
        for (label, fs_inst) in [
            ("without intercept", &mounted_fs),
            ("with intercept", &scoped_fs),
        ] {
            let entries: Vec<_> = fs_inst
                .glob(
                    allowed_url.clone(),
                    GlobOptions {
                        follow_symlinks: follow,
                        ..GlobOptions::pattern("real_dir/sub/*.txt")
                    },
                )
                .unwrap()
                .collect::<Vec<_>>()
                .await
                .into_iter()
                .map(|r| r.expect("valid static prefix should succeed").relative_path)
                .collect();
            assert_eq!(
                entries,
                vec!["real_dir/sub/ok.txt"],
                "expected match for real_dir/sub/*.txt (follow={follow}, {label})"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_glob_missing_and_file_static_prefixes_return_empty() {
    let fs = Fs::new();
    let _guard = fs
        .mount("memory:", Arc::new(cordis_fs::MemoryFs::new()))
        .unwrap();

    fs.mkdir("memory:///ws/real_dir/", MkdirOptions { recursive: true })
        .await
        .unwrap();
    fs.file("memory:///ws/regular.txt")
        .unwrap()
        .write("hello", WriteOptions::default())
        .await
        .unwrap();

    for follow in [false, true] {
        for pattern in [
            "missing/*.txt",
            "missing/nested/*.txt",
            "regular.txt/*.txt",
            "regular.txt/sub/*.txt",
        ] {
            let items: Vec<_> = fs
                .glob(
                    "memory:///ws/",
                    GlobOptions {
                        follow_symlinks: follow,
                        ..GlobOptions::pattern(pattern)
                    },
                )
                .unwrap()
                .collect::<Vec<_>>()
                .await;
            assert!(
                items.is_empty(),
                "expected empty result for {pattern} (follow={follow}), got {items:?}"
            );
        }
    }

    // Non-prefix-jump walk/glob on a missing root still returns NotFound.
    let walk_items: Vec<_> = fs
        .walk(
            "memory:///ws/does_not_exist/",
            WalkOptions {
                follow_symlinks: true,
                ..WalkOptions::default()
            },
        )
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    assert!(
        walk_items
            .iter()
            .any(|r| matches!(r, Err(e) if e.code == FsErrorCode::NotFound)),
        "expected NotFound on missing MemoryFs walk root, got {walk_items:?}"
    );
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_glob_missing_and_file_static_prefixes_and_symlink_checks() {
    use std::os::unix::fs::symlink;

    let unique = format!(
        "cordis-fs-glob-missing-prefix-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let raw_root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(raw_root.join("allowed/real_dir")).unwrap();
    std::fs::create_dir_all(raw_root.join("secret")).unwrap();
    let root = std::fs::canonicalize(&raw_root).unwrap();
    let allowed_dir = root.join("allowed");
    let secret_dir = root.join("secret");

    std::fs::write(allowed_dir.join("regular.txt"), "file").unwrap();
    std::fs::write(allowed_dir.join("real_dir/ok.txt"), "inside").unwrap();
    std::fs::write(secret_dir.join("leak.txt"), "secret").unwrap();

    symlink("../secret", allowed_dir.join("escape_link")).unwrap();
    symlink("missing_target", allowed_dir.join("dangling_internal")).unwrap();
    symlink(".", allowed_dir.join("real_dir/self_loop")).unwrap();
    symlink("loop_b", allowed_dir.join("loop_a")).unwrap();
    symlink("loop_a", allowed_dir.join("loop_b")).unwrap();

    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

    let mounted_fs = Fs::new();
    let _mount_guard = mounted_fs
        .mount(allowed_url.as_str(), Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();

    let policy_base = Fs::new();
    let _file_guard = policy_base
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    let scoped_fs = policy_base
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();

    // 1. Missing static prefixes, file prefixes, and internal dangling symlink return empty
    //    for both follow_symlinks=false and follow_symlinks=true.
    for follow in [false, true] {
        for (label, fs_inst) in [
            ("without intercept", &mounted_fs),
            ("with intercept", &scoped_fs),
        ] {
            for pattern in [
                "missing/*.txt",
                "missing/nested/*.txt",
                "regular.txt/*.txt",
                "regular.txt/sub/*.txt",
                "dangling_internal/*.txt",
            ] {
                let items: Vec<_> = fs_inst
                    .glob(
                        allowed_url.clone(),
                        GlobOptions {
                            follow_symlinks: follow,
                            ..GlobOptions::pattern(pattern)
                        },
                    )
                    .unwrap()
                    .collect::<Vec<_>>()
                    .await;
                assert!(
                    items.is_empty(),
                    "expected empty result for {pattern} (follow={follow}, {label}), got {items:?}"
                );
            }
        }
    }

    // 2. Escaping symlink and missing subpath under escaping symlink still fail closed
    //    when follow_symlinks=true.
    for pattern in ["escape_link/*.txt", "escape_link/missing/*.txt"] {
        let mount_items: Vec<_> = mounted_fs
            .glob(
                allowed_url.clone(),
                GlobOptions {
                    follow_symlinks: true,
                    ..GlobOptions::pattern(pattern)
                },
            )
            .unwrap()
            .collect::<Vec<_>>()
            .await;
        assert!(
            mount_items
                .iter()
                .any(|r| matches!(r, Err(e) if e.code == FsErrorCode::InvalidPath)),
            "expected InvalidPath for {pattern} without intercept, got {mount_items:?}"
        );

        let policy_items: Vec<_> = scoped_fs
            .glob(
                allowed_url.clone(),
                GlobOptions {
                    follow_symlinks: true,
                    ..GlobOptions::pattern(pattern)
                },
            )
            .unwrap()
            .collect::<Vec<_>>()
            .await;
        assert!(
            policy_items
                .iter()
                .any(|r| matches!(r, Err(e) if e.code == FsErrorCode::InterceptDenied)),
            "expected InterceptDenied for {pattern} with intercept, got {policy_items:?}"
        );
    }

    // 3. Root symlink loops still fail: both cyclic prefix and self-loop back to prefix root.
    let self_loop_items: Vec<_> = mounted_fs
        .glob(
            allowed_url.clone(),
            GlobOptions {
                follow_symlinks: true,
                ..GlobOptions::pattern("real_dir/**/*.txt")
            },
        )
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    assert!(
        self_loop_items
            .iter()
            .any(|r| matches!(r, Err(e) if e.code == FsErrorCode::InvalidPath)),
        "expected InvalidPath on symlink loop back to prefix root, got {self_loop_items:?}"
    );

    let cyclic_prefix_items: Vec<_> = mounted_fs
        .glob(
            allowed_url.clone(),
            GlobOptions {
                follow_symlinks: true,
                ..GlobOptions::pattern("loop_a/*.txt")
            },
        )
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    assert!(
        cyclic_prefix_items.iter().any(|r| r.is_err()),
        "expected error on cyclic symlink prefix, got {cyclic_prefix_items:?}"
    );

    // 4. Non-prefix-jump walk on a missing root still returns NotFound.
    let missing_root = Url::from_directory_path(allowed_dir.join("no_such_root")).unwrap();
    let walk_items: Vec<_> = mounted_fs
        .walk(
            missing_root,
            WalkOptions {
                follow_symlinks: true,
                ..WalkOptions::default()
            },
        )
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    assert!(
        walk_items
            .iter()
            .any(|r| matches!(r, Err(e) if e.code == FsErrorCode::NotFound)),
        "expected NotFound on missing LocalFs walk root, got {walk_items:?}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn watch_dispose_removes_entries_in_o1_and_keeps_rerouting_live_only() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingWatchProvider {
        watches: AtomicUsize,
        disposes: Arc<AtomicUsize>,
    }

    impl FsProvider for CountingWatchProvider {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                watch: true,
                ..SupportedOps::default()
            }
        }

        fn watch(&self, _watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
            self.watches.fetch_add(1, Ordering::Relaxed);
            let disposes = Arc::clone(&self.disposes);
            Ok(Box::new(move || {
                disposes.fetch_add(1, Ordering::Relaxed);
            }))
        }
    }

    let disposes_a = Arc::new(AtomicUsize::new(0));
    let provider_a = Arc::new(CountingWatchProvider {
        watches: AtomicUsize::new(0),
        disposes: Arc::clone(&disposes_a),
    });

    let fs = Fs::new();
    let _guard_a = fs
        .mount("mem:", Arc::clone(&provider_a) as Arc<dyn FsProvider>)
        .unwrap();

    // 50,000 watch + dispose/drop cycles must leave zero entries in FsState::watchers.
    for i in 0..50_000usize {
        let w = fs
            .watch(format!("mem:///file_{i}.txt"), WatchOptions::default())
            .unwrap();
        if i % 2 == 0 {
            w.dispose();
        }
        // odd iterations dispose via Drop
    }

    assert_eq!(disposes_a.load(Ordering::Relaxed), 50_000);
    assert_eq!(
        fs.debug_watcher_count(),
        0,
        "FsState::watchers must hold zero entries after 50,000 dispose cycles"
    );

    // Live watchers are rerouted across unmount/remount, and their
    // unregister hook stays intact across provider disposer swaps.
    let live = fs
        .watch("mem:///sub/live.txt", WatchOptions::default())
        .unwrap();
    assert_eq!(fs.debug_watcher_count(), 1);

    drop(_guard_a);
    assert_eq!(disposes_a.load(Ordering::Relaxed), 50_001);
    assert_eq!(fs.debug_watcher_count(), 1);

    let disposes_b = Arc::new(AtomicUsize::new(0));
    let provider_b = Arc::new(CountingWatchProvider {
        watches: AtomicUsize::new(0),
        disposes: Arc::clone(&disposes_b),
    });
    let _guard_b = fs
        .mount("mem:", Arc::clone(&provider_b) as Arc<dyn FsProvider>)
        .unwrap();
    assert_eq!(provider_b.watches.load(Ordering::Relaxed), 1);
    assert_eq!(fs.debug_watcher_count(), 1);

    live.dispose();
    assert_eq!(disposes_b.load(Ordering::Relaxed), 1);
    assert_eq!(
        fs.debug_watcher_count(),
        0,
        "unregister hook must remain intact after mount reroute disposer swap"
    );
}
