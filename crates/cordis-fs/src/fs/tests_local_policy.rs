use std::sync::Arc;

use url::Url;

#[cfg(feature = "local")]
use crate::entry::{
    AccessMode, CopyOptions, EntryType, MkdirOptions, RemoveOptions, StatOptions, WriteOptions,
};
use crate::error::{FsError, FsErrorCode, FsResult};
use crate::intercept::{FsIntercept, FsPermissionSet};
use crate::provider::{BoxFuture, FsProvider, SupportedOps};
#[cfg(feature = "local")]
use crate::watcher::WatchOptions;

use super::Fs;

#[cfg(feature = "local")]
#[tokio::test]
async fn local_fs_symlink_policy_blocks_all_escape_vectors() {
    let unique = format!(
        "cordis-fs-symlink-policy-{}",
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
    std::fs::write(secret_dir.join("marker.txt"), "top-secret").unwrap();
    std::fs::write(secret_dir.join("removable.txt"), "keep-me").unwrap();
    std::fs::write(allowed_dir.join("inner.txt"), "inside-ok").unwrap();

    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
    let secret_url = Url::from_directory_path(&secret_dir).unwrap();

    let fs = Fs::new();
    let _guard = fs.mount("file:", Arc::new(crate::LocalFs::new())).unwrap();

    // Plant pre-existing symlinks using the unrestricted host handle.
    fs.symlink(
        "../secret/marker.txt",
        allowed_url.join("escape_marker").unwrap(),
    )
    .await
    .unwrap();
    fs.symlink("../secret", allowed_url.join("dir_escape").unwrap())
        .await
        .unwrap();
    fs.symlink(
        "../secret/dangling_new.txt",
        allowed_url.join("dangling_escape").unwrap(),
    )
    .await
    .unwrap();
    fs.symlink(
        "../secret/missing_dir/deep.txt",
        allowed_url.join("dangling_deep").unwrap(),
    )
    .await
    .unwrap();
    fs.symlink("inner.txt", allowed_url.join("internal_link").unwrap())
        .await
        .unwrap();

    let scoped = fs
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();

    // 0. Baseline lexical escape fails.
    assert_eq!(
        scoped
            .file(secret_url.join("marker.txt").unwrap())
            .unwrap()
            .text(None)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );

    // 1. read_stream through leaf and parent symlinks fails; internal symlink succeeds.
    assert_eq!(
        scoped
            .file(allowed_url.join("escape_marker").unwrap())
            .unwrap()
            .text(None)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .file(allowed_url.join("dir_escape/marker.txt").unwrap())
            .unwrap()
            .text(None)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .file(allowed_url.join("internal_link").unwrap())
            .unwrap()
            .text(None)
            .await
            .unwrap(),
        "inside-ok"
    );

    // 2. write_file (non-staged, staged atomic, exclusive) through leaf, parent, and dangling symlinks fails.
    for opts in [
        WriteOptions::default(),
        WriteOptions {
            atomic: true,
            ..WriteOptions::default()
        },
        WriteOptions {
            exclusive: true,
            ..WriteOptions::default()
        },
    ] {
        for target in [
            "escape_marker",
            "dir_escape/new.txt",
            "dangling_escape",
            "dangling_deep",
        ] {
            assert_eq!(
                scoped
                    .file(allowed_url.join(target).unwrap())
                    .unwrap()
                    .write("inert", opts.clone())
                    .await
                    .unwrap_err()
                    .code,
                FsErrorCode::InterceptDenied,
                "write_file({target}, {opts:?}) must be denied"
            );
        }
    }
    assert_eq!(
        std::fs::read_to_string(secret_dir.join("marker.txt")).unwrap(),
        "top-secret"
    );
    assert!(!secret_dir.join("new.txt").exists());
    assert!(!secret_dir.join("dangling_new.txt").exists());

    // 3. access through leaf and parent symlinks fails.
    assert_eq!(
        scoped
            .access(
                allowed_url.join("escape_marker").unwrap(),
                AccessMode::Write
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .access(
                allowed_url.join("dir_escape/marker.txt").unwrap(),
                AccessMode::Write
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );

    // 4. stat: following leaf/parent fails; non-following through parent fails; non-following on link entry inside allowed succeeds.
    assert_eq!(
        scoped
            .stat(
                allowed_url.join("escape_marker").unwrap(),
                StatOptions { follow: true }
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .stat(
                allowed_url.join("dir_escape/marker.txt").unwrap(),
                StatOptions { follow: true }
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .stat(
                allowed_url.join("dir_escape/marker.txt").unwrap(),
                StatOptions { follow: false }
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .stat(
                allowed_url.join("escape_marker").unwrap(),
                StatOptions { follow: false }
            )
            .await
            .unwrap()
            .entry_type,
        EntryType::Symlink
    );

    // 5. readdir through parent symlink fails.
    assert_eq!(
        scoped
            .readdir(allowed_url.join("dir_escape/").unwrap())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );

    // 6. mkdir (non-recursive and recursive) through parent symlink fails.
    assert_eq!(
        scoped
            .mkdir(
                allowed_url.join("dir_escape/sub").unwrap(),
                MkdirOptions::default()
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .mkdir(
                allowed_url.join("dir_escape/a/b/c").unwrap(),
                MkdirOptions { recursive: true }
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert!(!secret_dir.join("sub").exists());
    assert!(!secret_dir.join("a").exists());

    // 7. remove through parent symlink fails without touching secret/.
    assert_eq!(
        scoped
            .remove(
                allowed_url.join("dir_escape/removable.txt").unwrap(),
                RemoveOptions::default()
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert!(secret_dir.join("removable.txt").exists());

    // 8. rename source or destination through parent symlink fails.
    assert_eq!(
        scoped
            .rename(
                allowed_url.join("dir_escape/removable.txt").unwrap(),
                allowed_url.join("stolen.txt").unwrap(),
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .rename(
                allowed_url.join("inner.txt").unwrap(),
                allowed_url.join("dir_escape/planted.txt").unwrap(),
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );

    // 9. symlink creation rejects outside targets, chained outside targets, and parent-symlink destinations; allows internal targets.
    assert_eq!(
        scoped
            .symlink(
                "../secret/marker.txt",
                allowed_url.join("new_escape").unwrap()
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .symlink("escape_marker", allowed_url.join("chained_escape").unwrap())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .symlink(
                "inner.txt",
                allowed_url.join("dir_escape/planted_link").unwrap()
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    scoped
        .symlink("inner.txt", allowed_url.join("new_internal").unwrap())
        .await
        .unwrap();

    // 10. readlink through parent symlink fails; inside allowed succeeds.
    assert_eq!(
        scoped
            .readlink(allowed_url.join("dir_escape/marker.txt").unwrap())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .readlink(allowed_url.join("new_internal").unwrap())
            .await
            .unwrap(),
        "inner.txt"
    );

    // 11. realpath never discloses outside paths; internal symlink resolves.
    assert_eq!(
        scoped
            .realpath(allowed_url.join("escape_marker").unwrap())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .realpath(allowed_url.join("dir_escape/marker.txt").unwrap())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .realpath(allowed_url.join("new_internal").unwrap())
            .await
            .unwrap(),
        allowed_url.join("inner.txt").unwrap()
    );

    // 12. copy rejects dereferencing outside link, copying outside link as link, and writing through parent symlink; allows internal link copy.
    assert_eq!(
        scoped
            .copy(
                allowed_url.join("escape_marker").unwrap(),
                allowed_url.join("copied_deref.txt").unwrap(),
                CopyOptions {
                    dereference: true,
                    ..CopyOptions::default()
                },
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .copy(
                allowed_url.join("escape_marker").unwrap(),
                allowed_url.join("copied_link").unwrap(),
                CopyOptions {
                    dereference: false,
                    ..CopyOptions::default()
                },
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .copy(
                allowed_url.join("inner.txt").unwrap(),
                allowed_url.join("dir_escape/copied.txt").unwrap(),
                CopyOptions::default(),
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    scoped
        .copy(
            allowed_url.join("new_internal").unwrap(),
            allowed_url.join("copied_internal_link").unwrap(),
            CopyOptions {
                dereference: false,
                ..CopyOptions::default()
            },
        )
        .await
        .unwrap();

    // 13. watch rejects leaf, parent, and missing-under-parent symlink escapes; allows allowed_dir.
    assert_eq!(
        scoped
            .watch(
                allowed_url.join("dir_escape").unwrap(),
                WatchOptions::default()
            )
            .err()
            .expect("watch through dir_escape must fail")
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .watch(
                allowed_url.join("dir_escape/missing_sub").unwrap(),
                WatchOptions::default()
            )
            .err()
            .expect("watch through dir_escape/missing_sub must fail")
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        scoped
            .watch(
                allowed_url.join("escape_marker").unwrap(),
                WatchOptions::default()
            )
            .err()
            .expect("watch through escape_marker must fail")
            .code,
        FsErrorCode::InterceptDenied
    );
    let ok_watcher = scoped
        .watch(allowed_url.clone(), WatchOptions::default())
        .expect("watch on allowed dir succeeds");
    ok_watcher.dispose();

    // 14. Removing a symlink entry located inside allowed dir is permitted.
    scoped
        .remove(
            allowed_url.join("internal_link").unwrap(),
            RemoveOptions::default(),
        )
        .await
        .unwrap();

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn validate_symlink_target_fails_closed_on_symlink_loop_and_permission_denied() {
    struct ErrorRealpathProvider {
        realpath_err: FsErrorCode,
    }

    impl FsProvider for ErrorRealpathProvider {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                symlink: true,
                realpath: true,
                readlink: true,
                ..SupportedOps::default()
            }
        }

        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<crate::entry::RealpathResult>> {
            let code = self.realpath_err;
            Box::pin(async move {
                if url.path().ends_with("/allowed/") || url.path().ends_with("/allowed") {
                    return Ok(crate::entry::RealpathResult { url });
                }
                Err(FsError::new(
                    code,
                    Some(url),
                    format!("simulated {code} in realpath"),
                ))
            })
        }

        fn symlink(&self, _target: String, _url: Url) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    for (code, label) in [
        (FsErrorCode::InvalidPath, "symlink loop"),
        (FsErrorCode::PermissionDenied, "permission denied"),
    ] {
        let fs = Fs::new();
        let _guard = fs
            .mount(
                "custom:",
                Arc::new(ErrorRealpathProvider { realpath_err: code }),
            )
            .unwrap();
        let scoped = fs
            .with_intercept(FsIntercept::allow(
                "custom:///allowed/",
                FsPermissionSet::ALL,
            ))
            .unwrap();

        let err = scoped
            .symlink("target_entry", "custom:///allowed/new_link")
            .await
            .unwrap_err();
        assert_eq!(
            err.code, code,
            "validate_symlink_target must fail closed on {label}"
        );
    }
}

#[cfg(feature = "local")]
#[tokio::test]
async fn local_validate_symlink_target_fails_closed_on_loop_and_permission_denied() {
    let unique = format!(
        "cordis-fs-symlink-fail-closed-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let raw_root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(raw_root.join("allowed")).unwrap();
    let root = std::fs::canonicalize(&raw_root).unwrap();
    let allowed_dir = root.join("allowed");
    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

    let fs = Fs::new();
    let _guard = fs.mount("file:", Arc::new(crate::LocalFs::new())).unwrap();

    // Create a symlink loop inside allowed/: loop_a -> loop_b -> loop_a.
    fs.symlink("loop_b", allowed_url.join("loop_a").unwrap())
        .await
        .unwrap();
    fs.symlink("loop_a", allowed_url.join("loop_b").unwrap())
        .await
        .unwrap();

    let scoped = fs
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();

    let loop_err = scoped
        .symlink("loop_a", allowed_url.join("link_to_loop").unwrap())
        .await
        .unwrap_err();
    assert_eq!(loop_err.code, FsErrorCode::InvalidPath);
    assert!(!allowed_dir.join("link_to_loop").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let locked_dir = allowed_dir.join("locked");
        std::fs::create_dir_all(&locked_dir).unwrap();
        std::fs::write(locked_dir.join("file.txt"), "secret").unwrap();
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        let perm_err = scoped
            .symlink(
                "locked/file.txt",
                allowed_url.join("link_to_locked").unwrap(),
            )
            .await
            .unwrap_err();
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(perm_err.code, FsErrorCode::PermissionDenied);
        assert!(!allowed_dir.join("link_to_locked").exists());
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(feature = "local")]
#[tokio::test]
async fn local_fs_resolve_and_stat_respects_follow_and_policy() {
    let unique = format!(
        "cordis-fs-resolve-and-stat-policy-{}",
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
    std::fs::write(secret_dir.join("marker.txt"), "top-secret").unwrap();

    let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

    let fs = Fs::new();
    let _guard = fs.mount("file:", Arc::new(crate::LocalFs::new())).unwrap();

    fs.symlink(
        "../secret/marker.txt",
        allowed_url.join("escape_marker").unwrap(),
    )
    .await
    .unwrap();
    fs.symlink("../secret", allowed_url.join("dir_escape").unwrap())
        .await
        .unwrap();
    fs.symlink(
        "../secret/dangling_new.txt",
        allowed_url.join("dangling_escape").unwrap(),
    )
    .await
    .unwrap();
    fs.symlink(
        "../secret/missing_dir/deep.txt",
        allowed_url.join("dangling_deep").unwrap(),
    )
    .await
    .unwrap();

    let scoped = fs
        .with_intercept(FsIntercept::allow(
            allowed_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .unwrap();

    // follow: true on symlinks to existing or missing targets in denied subtree must be denied.
    for name in [
        "escape_marker",
        "dir_escape",
        "dangling_escape",
        "dangling_deep",
        "dir_escape/marker.txt",
        "dir_escape/missing.txt",
    ] {
        let err = scoped
            .resolve_and_stat(
                allowed_url.join(name).unwrap(),
                StatOptions { follow: true },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            FsErrorCode::InterceptDenied,
            "resolve_and_stat({name}, follow: true) must be denied"
        );
    }

    // follow: false on symlinks inside allowed subtree returns EntryType::Symlink without leaking target.
    for name in [
        "escape_marker",
        "dir_escape",
        "dangling_escape",
        "dangling_deep",
    ] {
        let link_url = allowed_url.join(name).unwrap();
        let res = scoped
            .resolve_and_stat(link_url.clone(), StatOptions { follow: false })
            .await
            .unwrap_or_else(|e| panic!("resolve_and_stat({name}, follow: false) failed: {e}"));
        assert_eq!(res.stats.entry_type, EntryType::Symlink);
        assert_eq!(res.url, link_url);
        assert!(
            !res.url.as_str().contains("/secret"),
            "resolved URL must not leak denied target: {}",
            res.url
        );
    }

    // follow: false through an ancestor symlink into a denied subtree must still be denied.
    for name in ["dir_escape/marker.txt", "dir_escape/missing.txt"] {
        let err = scoped
            .resolve_and_stat(
                allowed_url.join(name).unwrap(),
                StatOptions { follow: false },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            FsErrorCode::InterceptDenied,
            "resolve_and_stat({name}, follow: false) must be denied"
        );
    }

    // Trailing slash forces follow_leaf: true, so a symlink to a denied directory is denied even with follow: false.
    let err = scoped
        .resolve_and_stat(
            allowed_url.join("dir_escape/").unwrap(),
            StatOptions { follow: false },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn resolve_and_stat_redacts_denied_provider_error_url() {
    struct LeakingErrorProvider;

    impl FsProvider for LeakingErrorProvider {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                stat: true,
                ..SupportedOps::default()
            }
        }

        fn resolve_and_stat(
            &self,
            _url: Url,
            _follow: bool,
        ) -> BoxFuture<'_, FsResult<crate::entry::ResolveAndStatResult>> {
            Box::pin(async move {
                Err(FsError::new(
                    FsErrorCode::NotFound,
                    Some(Url::parse("custom:///secret/hidden.txt").unwrap()),
                    "missing custom:///secret/hidden.txt",
                ))
            })
        }
    }

    let fs = Fs::new();
    let _guard = fs.mount("custom:", Arc::new(LeakingErrorProvider)).unwrap();
    let scoped = fs
        .with_intercept(FsIntercept::allow(
            "custom:///allowed/",
            FsPermissionSet::ALL,
        ))
        .unwrap();

    let requested = Url::parse("custom:///allowed/entry").unwrap();
    let err = scoped
        .resolve_and_stat(
            requested.clone(),
            crate::entry::StatOptions { follow: false },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert_eq!(err.url.as_deref(), Some(&requested));
    assert!(
        !err.message.contains("secret"),
        "error message must not leak denied canonical path: {}",
        err.message
    );
}
