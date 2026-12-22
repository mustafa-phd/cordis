#![cfg(all(feature = "local", unix, not(target_arch = "wasm32")))]

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use cordis_fs::local::LocalFs;
use cordis_fs::{
    CopyOptions, Fs, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, MountGuard,
    ReadOptions, TransferOptions, WriteOptions, bytes_stream,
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

    let safe_src = inside.join("safe_src.txt");
    std::fs::write(&safe_src, b"safe").unwrap();
    let safe_src_url = file_url(&safe_src);
    let safe_dst_url = file_url(&inside.join("safe_dst.txt"));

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

        // set_times
        let err = fs
            .set_times(target_url.clone(), Some(1_000_000), Some(1_000_000))
            .await
            .unwrap_err();
        assert_eq!(err.code, FsErrorCode::InterceptDenied);

        // set_len
        let err = fs.set_len(target_url.clone(), 0).await.unwrap_err();
        assert_eq!(err.code, FsErrorCode::InterceptDenied);

        // copy (escape as source)
        let err = fs
            .copy(
                target_url.clone(),
                safe_dst_url.clone(),
                CopyOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, FsErrorCode::InterceptDenied);

        // copy (escape as destination)
        let err = fs
            .copy(
                safe_src_url.clone(),
                target_url.clone(),
                CopyOptions::default(),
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

    let safe_src = inside.join("safe_src.txt");
    std::fs::write(&safe_src, b"inside-copy-src").unwrap();
    let safe_dst = inside.join("safe_dst.txt");

    let stop = Arc::new(AtomicBool::new(false));
    let stop_swapper = Arc::clone(&stop);
    let inside_clone = inside.clone();
    let outside_clone = outside.clone();
    let outside_secret_clone = outside_secret.clone();

    // Background thread rapidly swaps:
    // 1. `inside/sub` between symlink -> `inside/real_sub` and symlink -> `outside`
    // 2. `inside/leaf.txt` between real file and symlink -> `outside/target.txt`
    let swapper = std::thread::spawn(move || {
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

            iter = iter.wrapping_add(1);
        }
    });

    // Give the swapper a moment to create initial links.
    tokio::time::sleep(Duration::from_millis(10)).await;

    let (fs, _guard) = make_confined_fs(&inside);
    let dir_target_url = file_url(&swapped_dir.join("target.txt"));
    let leaf_url = file_url(&swapped_leaf);
    let safe_src_url = file_url(&safe_src);
    let safe_dst_url = file_url(&safe_dst);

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

            // set_times
            let _ = fs
                .set_times(
                    url.clone(),
                    Some(1_700_000_000_000),
                    Some(1_700_000_000_000),
                )
                .await;

            // set_len
            let _ = fs.set_len(url.clone(), 5).await;

            // copy (as source)
            if fs
                .copy(url.clone(), safe_dst_url.clone(), CopyOptions::default())
                .await
                .is_ok()
                && let Ok(copied) = std::fs::read(&safe_dst)
            {
                assert_ne!(
                    copied.as_slice(),
                    secret_bytes,
                    "copy escaped FsPolicy confinement and copied outside file"
                );
            }

            // copy (as destination)
            let _ = fs
                .copy(safe_src_url.clone(), url.clone(), CopyOptions::default())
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

    // set_times through in-root symlink
    fs.set_times(
        file_url(&file_link),
        Some(1_700_000_000_000),
        Some(1_700_000_000_000),
    )
    .await
    .expect("set_times via in-root symlink");

    // set_len through in-root symlink
    fs.set_len(file_url(&file_link), 7)
        .await
        .expect("set_len via in-root symlink");
    assert_eq!(std::fs::read(&real_file).unwrap(), b"updated");

    // copy from in-root symlink
    let copied_dst = inside.join("copied.txt");
    fs.copy(
        file_url(&file_link),
        file_url(&copied_dst),
        CopyOptions::default(),
    )
    .await
    .expect("copy via in-root symlink");
    assert_eq!(std::fs::read(&copied_dst).unwrap(), b"updated");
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

    let regular_src = base.path().join("src.txt");
    std::fs::write(&regular_src, b"regular-file-bytes").unwrap();
    let regular_dst = base.path().join("dst.txt");

    let fifo_url = file_url(&fifo_path);
    let src_url = file_url(&regular_src);
    let dst_url = file_url(&regular_dst);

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

    // 3. LocalFs::set_times on FIFO must fail immediately.
    let err = tokio::time::timeout(
        deadline,
        local.set_times(
            fifo_url.clone(),
            Some(1_700_000_000_000),
            Some(1_700_000_000_000),
        ),
    )
    .await
    .expect("LocalFs::set_times on FIFO blocked")
    .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotSupported);

    // 4. LocalFs::set_len on FIFO must fail immediately.
    let err = tokio::time::timeout(deadline, local.set_len(fifo_url.clone(), 0))
        .await
        .expect("LocalFs::set_len on FIFO blocked")
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotSupported);

    // 5. LocalFs::copy with FIFO as source must fail immediately.
    let err = tokio::time::timeout(
        deadline,
        local.copy(fifo_url.clone(), dst_url.clone(), false, false),
    )
    .await
    .expect("LocalFs::copy from FIFO blocked")
    .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotSupported);

    // 6. LocalFs::copy with FIFO as destination must fail immediately.
    let err = tokio::time::timeout(
        deadline,
        local.copy(src_url.clone(), fifo_url.clone(), false, false),
    )
    .await
    .expect("LocalFs::copy to FIFO blocked")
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
        fs.write_file(fifo_url.clone(), b"hello".to_vec(), WriteOptions::default()),
    )
    .await
    .expect("Fs::write_file on FIFO blocked")
    .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotSupported);

    let err = tokio::time::timeout(
        deadline,
        fs.set_times(
            fifo_url.clone(),
            Some(1_700_000_000_000),
            Some(1_700_000_000_000),
        ),
    )
    .await
    .expect("Fs::set_times on FIFO blocked")
    .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotSupported);

    let err = tokio::time::timeout(deadline, fs.set_len(fifo_url.clone(), 0))
        .await
        .expect("Fs::set_len on FIFO blocked")
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotSupported);

    let err = tokio::time::timeout(
        deadline,
        fs.copy(fifo_url.clone(), dst_url, CopyOptions::default()),
    )
    .await
    .expect("Fs::copy from FIFO blocked")
    .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotSupported);

    let err = tokio::time::timeout(deadline, fs.copy(src_url, fifo_url, CopyOptions::default()))
        .await
        .expect("Fs::copy to FIFO blocked")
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
