#![forbid(unsafe_code)]
#![cfg(all(feature = "local", unix, not(target_arch = "wasm32")))]

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use cordis_fs::local::LocalFs;
use cordis_fs::{
    Fs, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, MountGuard, ReadOptions,
    TransferOptions, WriteOptions, bytes_stream,
};
use url::Url;

static SEC_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = SEC_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cordis-fs-sec-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp security dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir_url(path: &Path) -> Url {
    Url::from_directory_path(path).expect("dir url")
}

fn file_url(path: &Path) -> Url {
    Url::from_file_path(path).expect("file url")
}

fn make_confined_fs(allowed_dir: &Path) -> (Fs, MountGuard) {
    let root = std::fs::canonicalize(allowed_dir).expect("canonicalize allowed_dir");
    let root_url = dir_url(&root);
    let base = Fs::new();
    let guard = base
        .mount("file:", Arc::new(LocalFs::new()))
        .expect("mount LocalFs");
    let confined = base
        .with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL))
        .expect("apply FsIntercept");
    (confined, guard)
}

#[tokio::test]
async fn local_policy_symlink_escape_deterministic_fails_closed() {
    let base = TempDir::new("det-escape");
    let inside = base.path().join("inside");
    let outside = base.path().join("outside");
    std::fs::create_dir_all(&inside).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let outside_secret = outside.join("secret.txt");
    let secret_bytes = b"TOP_SECRET_OUTSIDE";
    std::fs::write(&outside_secret, secret_bytes).unwrap();
    let orig_mtime = std::fs::metadata(&outside_secret)
        .unwrap()
        .modified()
        .unwrap();

    // Intermediate directory symlink pointing outside the policy root.
    let escape_dir = inside.join("escape_dir");
    symlink(&outside, &escape_dir).unwrap();
    let through_dir_url = file_url(&escape_dir.join("secret.txt"));

    // Leaf file symlink pointing outside the policy root.
    let escape_leaf = inside.join("escape_leaf.txt");
    symlink(&outside_secret, &escape_leaf).unwrap();
    let leaf_url = file_url(&escape_leaf);

    let (fs, _guard) = make_confined_fs(&inside);

    for target_url in [&through_dir_url, &leaf_url] {
        // read
        let err = fs
            .read_bytes(target_url.clone(), None)
            .await
            .expect_err("read through escape symlink must fail");
        assert_eq!(err.code, FsErrorCode::InterceptDenied);

        // write
        let err = fs
            .write_file(
                target_url.clone(),
                b"OVERWRITTEN".to_vec(),
                WriteOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, FsErrorCode::InterceptDenied);
    }

    // Outside file must be completely untouched.
    assert_eq!(std::fs::read(&outside_secret).unwrap(), secret_bytes);
    assert_eq!(
        std::fs::metadata(&outside_secret)
            .unwrap()
            .modified()
            .unwrap(),
        orig_mtime
    );
}

#[tokio::test]
async fn local_policy_symlink_swap_race_fails_closed() {
    let base = TempDir::new("swap-race");
    let inside = base.path().join("inside");
    let outside = base.path().join("outside");
    std::fs::create_dir_all(&inside).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let outside_secret = outside.join("target.txt");
    let secret_bytes = b"DO_NOT_TOUCH_OUTSIDE_SECRET";
    std::fs::write(&outside_secret, secret_bytes).unwrap();
    let orig_mtime = std::fs::metadata(&outside_secret)
        .unwrap()
        .modified()
        .unwrap();

    // Prepare real inside directory and real inside leaf file.
    let real_sub = inside.join("real_sub");
    std::fs::create_dir_all(&real_sub).unwrap();
    std::fs::write(real_sub.join("target.txt"), b"inside-payload").unwrap();

    let swapped_dir = inside.join("sub");
    let swapped_leaf = inside.join("leaf.txt");
    std::fs::write(&swapped_leaf, b"inside-leaf-data").unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_swapper = Arc::clone(&stop);
    let inside_clone = inside.clone();
    let outside_clone = outside.clone();
    let outside_secret_clone = outside_secret.clone();

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

    // Background thread rapidly swaps:
    // 1. `inside/sub` between symlink -> `inside/real_sub` and symlink -> `outside`
    // 2. `inside/leaf.txt` between real file and symlink -> `outside/target.txt`
    let swapper = std::thread::spawn(move || {
        let mut ready_tx = Some(ready_tx);
        let mut iter = 0u64;
        while !stop_swapper.load(Ordering::Relaxed) {
            let tmp_dir_link = inside_clone.join("sub_tmp");
            let _ = std::fs::remove_file(&tmp_dir_link);
            let dir_target = if iter.is_multiple_of(2) {
                inside_clone.join("real_sub")
            } else {
                outside_clone.clone()
            };
            if symlink(&dir_target, &tmp_dir_link).is_ok() {
                let _ = std::fs::rename(&tmp_dir_link, inside_clone.join("sub"));
            }

            let tmp_leaf = inside_clone.join("leaf_tmp");
            let _ = std::fs::remove_file(&tmp_leaf);
            if iter.is_multiple_of(2) {
                let _ = std::fs::write(&tmp_leaf, b"inside-leaf-data");
            } else {
                let _ = symlink(&outside_secret_clone, &tmp_leaf);
            }
            let _ = std::fs::rename(&tmp_leaf, inside_clone.join("leaf.txt"));

            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(());
            }

            iter = iter.wrapping_add(1);
        }
    });

    // Wait until the swapper has completed at least one full swap cycle.
    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("timed out waiting for swapper thread startup")
        .expect("swapper readiness channel closed");

    let (fs, _guard) = make_confined_fs(&inside);
    let dir_target_url = file_url(&swapped_dir.join("target.txt"));
    let leaf_url = file_url(&swapped_leaf);

    for _ in 0..80 {
        for url in [&dir_target_url, &leaf_url] {
            // read: must never return outside secret
            if let Ok(bytes) = fs.read_bytes(url.clone(), None).await {
                assert_ne!(
                    bytes.as_slice(),
                    secret_bytes,
                    "read escaped FsPolicy confinement and read outside file"
                );
            }

            // write
            let _ = fs
                .write_file(
                    url.clone(),
                    b"inside-payload".to_vec(),
                    WriteOptions::default(),
                )
                .await;
        }
    }

    stop.store(true, Ordering::Relaxed);
    swapper.join().expect("swapper thread panicked");

    // Verify outside file was NEVER read or modified.
    assert_eq!(
        std::fs::read(&outside_secret).unwrap(),
        secret_bytes,
        "outside file contents were modified during symlink swap race"
    );
    assert_eq!(
        std::fs::metadata(&outside_secret)
            .unwrap()
            .modified()
            .unwrap(),
        orig_mtime,
        "outside file mtime was modified during symlink swap race"
    );
}

#[tokio::test]
async fn local_policy_valid_in_root_symlinks_remain_supported() {
    let base = TempDir::new("in-root-symlinks");
    let inside = base.path().join("inside");
    let nested = inside.join("nested");
    std::fs::create_dir_all(&nested).unwrap();

    let real_file = nested.join("real.txt");
    std::fs::write(&real_file, b"hello-in-root").unwrap();

    // Valid symlink to directory inside root
    let dir_link = inside.join("dir_link");
    symlink(&nested, &dir_link).unwrap();

    // Valid symlink to file inside root
    let file_link = inside.join("file_link.txt");
    symlink(&real_file, &file_link).unwrap();

    let (fs, _guard) = make_confined_fs(&inside);

    // Read through directory symlink and leaf symlink
    let b1 = fs
        .read_bytes(file_url(&dir_link.join("real.txt")), None)
        .await
        .expect("read via in-root dir symlink");
    assert_eq!(b1, b"hello-in-root");

    let b2 = fs
        .read_bytes(file_url(&file_link), None)
        .await
        .expect("read via in-root leaf symlink");
    assert_eq!(b2, b"hello-in-root");

    // Write through in-root symlink
    fs.write_file(
        file_url(&file_link),
        b"updated-via-link".to_vec(),
        WriteOptions::default(),
    )
    .await
    .expect("write via in-root symlink");
    assert_eq!(std::fs::read(&real_file).unwrap(), b"updated-via-link");
}

#[tokio::test]
async fn local_fifo_all_ops_reject_immediately_without_blocking() {
    let base = TempDir::new("fifo-reject");
    let fifo_path = base.path().join("pipe.fifo");
    let status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo failed");

    let fifo_url = file_url(&fifo_path);

    let local = LocalFs::new();
    let deadline = Duration::from_secs(2);

    // 1. LocalFs::read on FIFO (no writer attached) must fail immediately.
    let err = tokio::time::timeout(
        deadline,
        local.read(fifo_url.clone(), ReadOptions::default()),
    )
    .await
    .expect("LocalFs::read on FIFO blocked")
    .err()
    .expect("LocalFs::read on FIFO must fail");
    assert_eq!(err.code, FsErrorCode::NotSupported);

    // 2. LocalFs::write on FIFO (no reader attached) must fail immediately.
    let err = tokio::time::timeout(
        deadline,
        local.write(
            fifo_url.clone(),
            bytes_stream(b"hello".to_vec()),
            TransferOptions::default(),
        ),
    )
    .await
    .expect("LocalFs::write on FIFO blocked")
    .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotSupported);

    // Also verify via confined Fs wrapper (openat2 path).
    let (fs, _guard) = make_confined_fs(base.path());

    let err = tokio::time::timeout(deadline, fs.read_bytes(fifo_url.clone(), None))
        .await
        .expect("Fs::read_bytes on FIFO blocked")
        .expect_err("Fs::read_bytes on FIFO must fail");
    assert_eq!(err.code, FsErrorCode::NotSupported);

    let err = tokio::time::timeout(
        deadline,
        fs.write_file(fifo_url, b"hello".to_vec(), WriteOptions::default()),
    )
    .await
    .expect("Fs::write_file on FIFO blocked")
    .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotSupported);
}

#[tokio::test]
async fn local_policy_atomic_staged_write_with_overlapping_dir_and_file_rules() {
    let base = TempDir::new("overlapping-atomic");
    let root = std::fs::canonicalize(base.path()).expect("canonicalize base dir");
    let target = root.join("target.txt");
    std::fs::write(&target, b"initial-content").unwrap();

    let root_url = dir_url(&root);
    let target_url = file_url(&target);

    let base_fs = Fs::new();
    let _guard = base_fs
        .mount("file:", Arc::new(LocalFs::new()))
        .expect("mount LocalFs");
    // Overlapping directory rule and single-file rule: FsPolicy::confinement_root(&target_url)
    // resolves to the file itself, while sibling temp files resolve to the directory rule.
    let fs = base_fs
        .with_intercept(
            FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)
                .with_rule(target_url.as_str(), FsPermissionSet::ALL),
        )
        .expect("apply overlapping FsIntercept");

    // 1. Retryable atomic write (WriteSource::Bytes)
    fs.write_file(
        target_url.clone(),
        b"atomic-bytes-update".to_vec(),
        WriteOptions {
            atomic: true,
            ..Default::default()
        },
    )
    .await
    .expect("retryable atomic write under overlapping dir and file rules");
    assert_eq!(std::fs::read(&target).unwrap(), b"atomic-bytes-update");

    // 2. Non-retryable stream atomic write (WriteSource::Stream -> reserve_file + transfer)
    fs.write_file(
        target_url.clone(),
        bytes_stream(b"atomic-stream-update".to_vec()),
        WriteOptions {
            atomic: true,
            ..Default::default()
        },
    )
    .await
    .expect("non-retryable stream atomic write under overlapping dir and file rules");
    assert_eq!(std::fs::read(&target).unwrap(), b"atomic-stream-update");

    // Verify no leftover temporary files remain in the directory.
    let entries: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries.len(), 1);
}

#[tokio::test]
async fn local_policy_single_file_rule_creates_missing_file_and_preserves_not_found() {
    let base = TempDir::new("single-file-create");
    let root = std::fs::canonicalize(base.path()).expect("canonicalize base dir");
    let missing_file = root.join("created.txt");
    let exclusive_file = root.join("exclusive.txt");
    let missing_parent_file = root.join("no_such_dir").join("file.txt");

    let missing_url = file_url(&missing_file);
    let exclusive_url = file_url(&exclusive_file);
    let missing_parent_url = file_url(&missing_parent_file);

    let base_fs = Fs::new();
    let _guard = base_fs
        .mount("file:", Arc::new(LocalFs::new()))
        .expect("mount LocalFs");
    let fs = base_fs
        .with_intercept(
            FsIntercept::allow(missing_url.as_str(), FsPermissionSet::ALL)
                .with_rule(exclusive_url.as_str(), FsPermissionSet::ALL)
                .with_rule(missing_parent_url.as_str(), FsPermissionSet::ALL),
        )
        .expect("apply single-file FsIntercept");

    // Opening a missing file without create/create_new must still return NotFound.
    let err = fs
        .read_bytes(missing_url.clone(), None)
        .await
        .expect_err("reading missing single-file target must fail with NotFound");
    assert_eq!(err.code, FsErrorCode::NotFound);

    // Creating a missing file whose parent directory does not exist must return NotFound.
    let err = fs
        .write_file(
            missing_parent_url,
            b"should-fail".to_vec(),
            WriteOptions::default(),
        )
        .await
        .expect_err("creating file under missing parent dir must fail with NotFound");
    assert_eq!(err.code, FsErrorCode::NotFound);

    // Non-atomic creation of a missing file under a single-file rule must succeed.
    fs.write_file(
        missing_url.clone(),
        b"created-via-single-file-rule".to_vec(),
        WriteOptions::default(),
    )
    .await
    .expect("non-atomic creation of missing file under single-file rule");
    assert_eq!(
        std::fs::read(&missing_file).unwrap(),
        b"created-via-single-file-rule"
    );

    // Exclusive creation of a missing file under a single-file rule must also succeed.
    fs.write_file(
        exclusive_url,
        b"created-exclusively".to_vec(),
        WriteOptions {
            exclusive: true,
            ..Default::default()
        },
    )
    .await
    .expect("exclusive creation of missing file under single-file rule");
    assert_eq!(
        std::fs::read(&exclusive_file).unwrap(),
        b"created-exclusively"
    );
}

#[tokio::test]
async fn local_policy_single_file_only_staged_write_fails_closed() {
    let base = TempDir::new("single-file-staged-deny");
    let root = std::fs::canonicalize(base.path()).expect("canonicalize base dir");
    let target = root.join("only_this.txt");
    std::fs::write(&target, b"original-data").unwrap();
    let target_url = file_url(&target);

    let base_fs = Fs::new();
    let _guard = base_fs
        .mount("file:", Arc::new(LocalFs::new()))
        .expect("mount LocalFs");
    // Grant write access ONLY to the single target file, without parent directory write access.
    let fs = base_fs
        .with_intercept(FsIntercept::allow(
            target_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .expect("apply single-file-only FsIntercept");

    // 1. Retryable atomic write must fail closed with InterceptDenied.
    let err = fs
        .write_file(
            target_url.clone(),
            b"bypass-attempt-bytes".to_vec(),
            WriteOptions {
                atomic: true,
                ..Default::default()
            },
        )
        .await
        .expect_err("retryable atomic write without parent dir write rule must fail closed");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);

    // 2. Non-retryable stream atomic write (reserve_file) must also fail closed with InterceptDenied.
    let err = fs
        .write_file(
            target_url,
            bytes_stream(b"bypass-attempt-stream".to_vec()),
            WriteOptions {
                atomic: true,
                ..Default::default()
            },
        )
        .await
        .expect_err("stream atomic write without parent dir write rule must fail closed");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);

    // Target file must remain unmodified and no sibling temporary files may exist.
    assert_eq!(std::fs::read(&target).unwrap(), b"original-data");
    let entries: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries.len(), 1);
}

#[cfg(feature = "conformance")]
#[test]
fn open_beneath_via_openat_root_dot_nested_traversal_and_leaf_creation() {
    use std::io::{Read, Write};

    use cordis_fs::local::__test_support::open_beneath_via_openat_for_test;

    let base = TempDir::new("openat-ok");
    let root = std::fs::canonicalize(base.path()).expect("canonicalize base dir");
    let deep_dir = root.join("nested").join("sub").join("dir");
    std::fs::create_dir_all(&deep_dir).unwrap();
    std::fs::write(deep_dir.join("existing.txt"), b"existing-payload").unwrap();

    // Root dot opens: empty relative path and explicit ".".
    for rel in [Path::new(""), Path::new(".")] {
        let dir_file =
            open_beneath_via_openat_for_test(&root, rel, libc::O_RDONLY | libc::O_DIRECTORY, 0)
                .expect("root dot open via openat");
        assert!(dir_file.metadata().unwrap().is_dir());
    }

    // Nested subdirectory traversal with CurDir segments exercises intermediate OwnedFd handoff.
    let mut existing = open_beneath_via_openat_for_test(
        &root,
        Path::new("./nested/./sub/dir/existing.txt"),
        libc::O_RDONLY,
        0,
    )
    .expect("nested traversal open via openat");
    let mut buf = Vec::new();
    existing.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"existing-payload");

    // Leaf file creation beneath nested directories.
    let mut created = open_beneath_via_openat_for_test(
        &root,
        Path::new("nested/sub/dir/created.txt"),
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
        0o644,
    )
    .expect("leaf file creation via openat");
    created.write_all(b"created-via-openat").unwrap();
    drop(created);
    assert_eq!(
        std::fs::read(deep_dir.join("created.txt")).unwrap(),
        b"created-via-openat"
    );

    // Exclusive creation of an existing leaf fails with AlreadyExists.
    let err = open_beneath_via_openat_for_test(
        &root,
        Path::new("nested/sub/dir/created.txt"),
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
        0o644,
    )
    .expect_err("O_EXCL must fail for existing file");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
}

#[cfg(feature = "conformance")]
#[test]
fn open_beneath_via_openat_rejects_escape_symlinks_and_nul_bytes() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    use cordis_fs::local::__test_support::open_beneath_via_openat_for_test;

    let base = TempDir::new("openat-reject");
    let inside = base.path().join("inside");
    let outside = base.path().join("outside");
    let real_dir = inside.join("real_dir");
    std::fs::create_dir_all(&real_dir).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let outside_secret = outside.join("secret.txt");
    std::fs::write(&outside_secret, b"outside-secret").unwrap();
    let inside_file = real_dir.join("file.txt");
    std::fs::write(&inside_file, b"inside-file").unwrap();

    symlink(&outside, inside.join("dir_link")).unwrap();
    symlink(&real_dir, inside.join("in_root_dir_link")).unwrap();
    symlink(&outside_secret, inside.join("leaf_link")).unwrap();
    symlink(&inside_file, inside.join("in_root_leaf_link")).unwrap();

    let root = std::fs::canonicalize(&inside).expect("canonicalize inside dir");

    // Parent ("..") and absolute paths must fail with EXDEV.
    for escape in [
        Path::new("../outside/secret.txt"),
        Path::new("real_dir/../../outside/secret.txt"),
        Path::new("/etc/hosts"),
        Path::new("/"),
    ] {
        let err = open_beneath_via_openat_for_test(&root, escape, libc::O_RDONLY, 0)
            .expect_err("escape path must fail");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::EXDEV),
            "expected EXDEV for {escape:?}, got {err:?}"
        );
    }

    // Intermediate directory symlinks and leaf symlinks must fail with ELOOP.
    for link_path in [
        Path::new("dir_link/secret.txt"),
        Path::new("in_root_dir_link/file.txt"),
        Path::new("leaf_link"),
        Path::new("in_root_leaf_link"),
    ] {
        let err = open_beneath_via_openat_for_test(&root, link_path, libc::O_RDONLY, 0)
            .expect_err("symlink traversal must fail");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ELOOP),
            "expected ELOOP for {link_path:?}, got {err:?}"
        );
    }

    // Regular file used as an intermediate parent still fails with ENOTDIR.
    let err = open_beneath_via_openat_for_test(
        &root,
        Path::new("real_dir/file.txt/child.txt"),
        libc::O_RDONLY,
        0,
    )
    .expect_err("non-directory parent must fail");
    assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));

    // Embedded NUL bytes in parent or leaf components must fail with InvalidInput.
    for nul_bytes in [b"real_dir/bad\0leaf.txt".as_slice(), b"bad\0dir/file.txt"] {
        let nul_path = Path::new(OsStr::from_bytes(nul_bytes));
        let err = open_beneath_via_openat_for_test(&root, nul_path, libc::O_RDONLY, 0)
            .expect_err("NUL path must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[tokio::test]
async fn local_policy_all_metadata_and_mutation_ops_reject_symlink_escapes() {
    use cordis_fs::{MkdirOptions, RemoveOptions, StatOptions};
    use std::os::unix::fs::PermissionsExt;

    let base = TempDir::new("all-ops-escape");
    let inside = base.path().join("inside");
    let outside = base.path().join("outside");
    std::fs::create_dir_all(&inside).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let outside_file = outside.join("secret.txt");
    std::fs::write(&outside_file, b"OUTSIDE_SECRET").unwrap();
    std::fs::set_permissions(&outside_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let outside_sub = outside.join("keep_dir");
    std::fs::create_dir_all(&outside_sub).unwrap();
    std::fs::write(outside_sub.join("nested.txt"), b"KEEP_ME").unwrap();

    // Intermediate directory symlink pointing outside the policy root.
    let escape_dir = inside.join("escape_dir");
    symlink(&outside, &escape_dir).unwrap();

    // Leaf symlink pointing outside the policy root.
    let escape_leaf = inside.join("escape_leaf.txt");
    symlink(&outside_file, &escape_leaf).unwrap();

    // Inside file for rename source/dest tests.
    let inside_file = inside.join("inside.txt");
    std::fs::write(&inside_file, b"INSIDE_DATA").unwrap();

    let (fs, _guard) = make_confined_fs(&inside);

    // 1. set_permissions through intermediate and leaf escape symlinks -> InterceptDenied.
    for target in [escape_dir.join("secret.txt"), escape_leaf.clone()] {
        let err = fs
            .set_permissions(file_url(&target), 0o600)
            .await
            .expect_err("set_permissions through escape symlink must fail");
        assert_eq!(err.code, FsErrorCode::InterceptDenied);
    }
    assert_eq!(
        std::fs::metadata(&outside_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );

    // 2. mkdir (non-recursive & recursive) through escape dir symlink -> InterceptDenied.
    for recursive in [false, true] {
        let err = fs
            .mkdir(
                file_url(&escape_dir.join("new_dir").join("deep")),
                MkdirOptions { recursive },
            )
            .await
            .expect_err("mkdir through escape symlink must fail");
        assert_eq!(err.code, FsErrorCode::InterceptDenied);
    }
    assert!(!outside.join("new_dir").exists());

    // 3. remove (non-recursive & recursive) through escape dir symlink -> InterceptDenied.
    for recursive in [false, true] {
        let err = fs
            .remove(
                file_url(&escape_dir.join("keep_dir")),
                RemoveOptions {
                    recursive,
                    force: false,
                },
            )
            .await
            .expect_err("remove through escape symlink must fail");
        assert_eq!(err.code, FsErrorCode::InterceptDenied);
    }
    assert!(outside_sub.join("nested.txt").exists());

    // 4. rename with src or dest escaping via symlink -> InterceptDenied.
    let err = fs
        .rename(
            file_url(&escape_dir.join("secret.txt")),
            file_url(&inside.join("stolen.txt")),
        )
        .await
        .expect_err("rename from escape symlink must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);

    let err = fs
        .rename(
            file_url(&inside_file),
            file_url(&escape_dir.join("pwned.txt")),
        )
        .await
        .expect_err("rename into escape symlink must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert!(outside_file.exists());
    assert!(!outside.join("pwned.txt").exists());
    assert!(inside_file.exists());

    // 5. stat (follow=true & follow=false) through escape dir symlink -> InterceptDenied.
    for follow in [false, true] {
        let err = fs
            .stat(
                file_url(&escape_dir.join("secret.txt")),
                StatOptions { follow },
            )
            .await
            .expect_err("stat through escape dir symlink must fail");
        assert_eq!(err.code, FsErrorCode::InterceptDenied);
    }
    // stat(follow=true) on leaf escape symlink -> InterceptDenied.
    let err = fs
        .stat(file_url(&escape_leaf), StatOptions { follow: true })
        .await
        .expect_err("stat(follow=true) on escape leaf symlink must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);

    // 6. readdir through escape dir symlink -> InterceptDenied.
    let err = fs
        .readdir(dir_url(&escape_dir))
        .await
        .expect_err("readdir on escape dir symlink must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);

    // 7. resolve_and_stat through escape symlinks -> InterceptDenied.
    let err = fs
        .resolve_and_stat(file_url(&escape_leaf), StatOptions { follow: true })
        .await
        .expect_err("resolve_and_stat on escape leaf symlink must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);

    // 8. Recursive remove of an inside directory containing an escape symlink removes ONLY the
    //    inside directory and symlink itself, leaving the outside directory untouched.
    let trap_dir = inside.join("trap_dir");
    std::fs::create_dir_all(&trap_dir).unwrap();
    symlink(&outside_sub, trap_dir.join("link_to_outside")).unwrap();
    std::fs::write(trap_dir.join("local.txt"), b"local").unwrap();

    fs.remove(
        dir_url(&trap_dir),
        RemoveOptions {
            recursive: true,
            force: false,
        },
    )
    .await
    .expect("recursive remove of confined dir with escape symlink succeeds safely");
    assert!(!trap_dir.exists());
    assert_eq!(
        std::fs::read(outside_sub.join("nested.txt")).unwrap(),
        b"KEEP_ME"
    );
}

#[tokio::test]
async fn local_policy_symlink_swap_race_metadata_and_mutations_fail_closed() {
    use cordis_fs::{MkdirOptions, RemoveOptions, StatOptions};
    use std::os::unix::fs::PermissionsExt;

    let base = TempDir::new("swap-race-all-ops");
    let inside = base.path().join("inside");
    let outside = base.path().join("outside");
    let real_sub = inside.join("real_sub");
    std::fs::create_dir_all(&real_sub).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let outside_secret = outside.join("target.txt");
    let secret_bytes = b"OUTSIDE_UNTOUCHED";
    std::fs::write(&outside_secret, secret_bytes).unwrap();
    std::fs::set_permissions(&outside_secret, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(outside.join("outside_only_sentinel"), b"sentinel").unwrap();

    std::fs::write(real_sub.join("target.txt"), b"inside").unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_swapper = Arc::clone(&stop);
    let inside_clone = inside.clone();
    let outside_clone = outside.clone();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

    let swapper = std::thread::spawn(move || {
        let mut ready_tx = Some(ready_tx);
        let mut iter = 0u64;
        while !stop_swapper.load(Ordering::Relaxed) {
            let tmp_link = inside_clone.join("swap_tmp");
            let _ = std::fs::remove_file(&tmp_link);
            let target = if iter.is_multiple_of(2) {
                inside_clone.join("real_sub")
            } else {
                outside_clone.clone()
            };
            if symlink(&target, &tmp_link).is_ok() {
                let _ = std::fs::rename(&tmp_link, inside_clone.join("sub"));
            }
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(());
            }
            iter = iter.wrapping_add(1);
        }
    });

    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("timed out waiting for swapper")
        .expect("swapper channel closed");

    let (fs, _guard) = make_confined_fs(&inside);
    let swapped_sub = inside.join("sub");
    let swapped_target = swapped_sub.join("target.txt");

    for i in 0..60usize {
        let _ = fs.set_permissions(file_url(&swapped_target), 0o600).await;
        let _ = fs
            .mkdir(
                file_url(&swapped_sub.join(format!("d_{i}"))),
                MkdirOptions { recursive: false },
            )
            .await;
        let _ = fs
            .remove(
                file_url(&swapped_sub.join(format!("d_{i}"))),
                RemoveOptions {
                    recursive: true,
                    force: true,
                },
            )
            .await;
        let _ = fs
            .rename(
                file_url(&swapped_target),
                file_url(&swapped_sub.join("renamed.txt")),
            )
            .await;
        let _ = fs
            .stat(file_url(&swapped_target), StatOptions { follow: true })
            .await;
        if let Ok(entries) = fs.readdir(dir_url(&swapped_sub)).await {
            // Readdir must never leak outside-only entries.
            assert!(!entries.iter().any(|e| e.name() == "outside_only_sentinel"));
        }
    }

    stop.store(true, Ordering::Relaxed);
    swapper.join().expect("swapper panicked");

    // Outside secret must be completely unmodified and still mode 0o644.
    assert_eq!(std::fs::read(&outside_secret).unwrap(), secret_bytes);
    assert_eq!(
        std::fs::metadata(&outside_secret)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert!(!outside.join("renamed.txt").exists());
}

#[tokio::test]
async fn local_fs_resolve_policy_url_runs_asynchronously_off_worker_thread() {
    let base = TempDir::new("async-policy-resolve");
    let root = std::fs::canonicalize(base.path()).unwrap();
    let real_dir = root.join("real");
    std::fs::create_dir_all(&real_dir).unwrap();
    let link_dir = root.join("link");
    symlink(&real_dir, &link_dir).unwrap();

    let local = LocalFs::new();
    let missing_through_link = file_url(&link_dir.join("nonexistent").join("leaf.txt"));
    let resolved = local
        .resolve_policy_url(missing_through_link)
        .await
        .expect("LocalFs implements resolve_policy_url")
        .expect("async policy resolution succeeds");
    assert_eq!(
        resolved,
        file_url(&real_dir.join("nonexistent").join("leaf.txt"))
    );
}

#[tokio::test]
async fn local_policy_recursive_mkdir_missing_root_rejects_symlinks_at_and_beneath_root() {
    use cordis_fs::MkdirOptions;

    let base = TempDir::new("missing-root-symlink");
    let base_canon = std::fs::canonicalize(base.path()).expect("canonicalize base dir");
    let outside = base_canon.join("outside");
    std::fs::create_dir_all(&outside).unwrap();

    let missing_root = base_canon.join("policy_root");
    let missing_root_url = dir_url(&missing_root);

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

    // 1. Symlink planted AT the policy root pointing outside must be rejected for recursive mkdir.
    symlink(&outside, &missing_root).unwrap();
    let err = fs
        .mkdir(missing_root_url.clone(), MkdirOptions { recursive: true })
        .await
        .expect_err("recursive mkdir on symlinked policy root must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);

    let err = fs
        .mkdir(
            file_url(&missing_root.join("escape").join("deep")),
            MkdirOptions { recursive: true },
        )
        .await
        .expect_err("recursive mkdir through symlinked policy root must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert!(!outside.join("escape").exists());

    // 2. Remove the symlink, create the policy root and a subdir via recursive mkdir,
    //    then plant a symlink beneath the root and verify recursive mkdir rejects it.
    std::fs::remove_file(&missing_root).unwrap();
    fs.mkdir(
        file_url(&missing_root.join("sub")),
        MkdirOptions { recursive: true },
    )
    .await
    .expect("recursive mkdir under real missing root succeeds");
    assert!(missing_root.join("sub").is_dir());

    let escape_link = missing_root.join("sub").join("escape_link");
    symlink(&outside, &escape_link).unwrap();
    let err = fs
        .mkdir(
            file_url(&escape_link.join("pwned").join("nested")),
            MkdirOptions { recursive: true },
        )
        .await
        .expect_err("recursive mkdir through symlink beneath root must fail");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert!(!outside.join("pwned").exists());
}

#[tokio::test]
async fn local_policy_recursive_mkdir_missing_root_symlink_swap_race_fails_closed() {
    use cordis_fs::MkdirOptions;

    let base = TempDir::new("missing-root-swap-race");
    let base_canon = std::fs::canonicalize(base.path()).expect("canonicalize base dir");
    let outside = base_canon.join("outside");
    std::fs::create_dir_all(&outside).unwrap();

    let race_root = base_canon.join("race_root");
    let race_root_url = dir_url(&race_root);

    let base_fs = Fs::new();
    let _guard = base_fs
        .mount("file:", Arc::new(LocalFs::new()))
        .expect("mount LocalFs");
    let fs = base_fs
        .with_intercept(FsIntercept::allow(
            race_root_url.as_str(),
            FsPermissionSet::ALL,
        ))
        .expect("apply FsIntercept");

    let stop = Arc::new(AtomicBool::new(false));
    let stop_swapper = Arc::clone(&stop);
    let race_root_clone = race_root.clone();
    let outside_clone = outside.clone();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

    // Rapidly alternate `race_root` between missing and symlink -> `outside`.
    let swapper = std::thread::spawn(move || {
        let mut ready_tx = Some(ready_tx);
        while !stop_swapper.load(Ordering::Relaxed) {
            let _ = std::fs::remove_file(&race_root_clone);
            let _ = std::fs::remove_dir_all(&race_root_clone);
            let _ = symlink(&outside_clone, &race_root_clone);
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(());
            }
            let _ = std::fs::remove_file(&race_root_clone);
        }
    });

    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("timed out waiting for swapper")
        .expect("swapper channel closed");

    for i in 0..80usize {
        let _ = fs
            .mkdir(
                file_url(&race_root.join(format!("dir_{i}")).join("nested")),
                MkdirOptions { recursive: true },
            )
            .await;
    }

    stop.store(true, Ordering::Relaxed);
    swapper.join().expect("swapper panicked");

    // Outside directory must remain completely empty.
    let outside_entries: Vec<_> = std::fs::read_dir(&outside).unwrap().collect();
    assert!(
        outside_entries.is_empty(),
        "recursive mkdir escaped via missing-root symlink swap race: {outside_entries:?}"
    );
}
