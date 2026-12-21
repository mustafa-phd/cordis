use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_fs::local::LocalFs;
use cordis_fs::{
    AccessMode, CopyOptions, Fs, FsErrorCode, StatOptions, WatchOptions, WriteOptions,
};
use url::Url;

use super::harness::TempDir;

#[cfg(unix)]
#[tokio::test]
async fn local_fifo_nonblock_and_bounded_range_reads() {
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;

    let dir = TempDir::new("fifo");
    let fifo_path = dir.path().join("fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("run mkfifo");
    assert!(status.success());

    let fs = Fs::new();
    fs.mount("file:", Arc::new(LocalFs::new()))
        .unwrap()
        .detach();
    let fifo_url = dir.url("fifo");

    // Conditional read/write on FIFO without other end must fail immediately with VersionMismatch
    std::fs::write(dir.path().join("a.txt"), "foo").unwrap();
    let ver = fs
        .stat(dir.url("a.txt"), StatOptions::default())
        .await
        .unwrap()
        .version
        .unwrap();
    assert_eq!(
        fs.file(fifo_url.clone())
            .unwrap()
            .text(Some(ver.clone()))
            .await
            .unwrap_err()
            .code,
        FsErrorCode::VersionMismatch
    );
    assert_eq!(
        fs.file(fifo_url.clone())
            .unwrap()
            .write(
                "bar",
                WriteOptions {
                    if_match: Some(ver),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::VersionMismatch
    );

    // Bounded range reads finish while FIFO writer stays open and do not over-read
    let mut rw = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo_path)
        .unwrap();
    rw.write_all(b"abcdef").unwrap();

    assert_eq!(
        fs.file(fifo_url.clone())
            .unwrap()
            .slice(Some(0), Some(2))
            .text(None)
            .await
            .unwrap(),
        "ab"
    );
    assert_eq!(
        fs.file(fifo_url.clone())
            .unwrap()
            .slice(Some(1), Some(2))
            .text(None)
            .await
            .unwrap(),
        "d"
    );
    assert_eq!(
        fs.file(fifo_url.clone())
            .unwrap()
            .slice(Some(4), Some(4))
            .text(None)
            .await
            .unwrap(),
        ""
    );
    let mut rem = [0u8; 8];
    let n = rw.read(&mut rem).unwrap();
    assert_eq!(&rem[..n], b"ef");
}

#[cfg(unix)]
#[tokio::test]
async fn local_dangling_symlink_realpath_and_max_links_loop() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new("realpath");
    let fs = Fs::new();
    fs.mount("file:", Arc::new(LocalFs::new()))
        .unwrap()
        .detach();

    // Dangling symlink with trailing separator
    symlink("missing/", dir.path().join("slash")).unwrap();
    let resolved = fs.realpath(dir.url("slash")).await.unwrap();
    assert!(resolved.as_str().ends_with("/missing/"));

    // Symlink loop exceeds MAX_LINKS and fails with InvalidPath
    symlink("loop", dir.path().join("loop")).unwrap();
    let err = fs.realpath(dir.url("loop")).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::InvalidPath);

    // Trailing separator on existing regular file fails with NotADirectory
    std::fs::write(dir.path().join("file.txt"), "hi").unwrap();
    let err = fs.realpath(dir.url("file.txt/")).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotADirectory);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn local_invalid_utf8_filename_and_symlink_target_fail_with_invalid_path() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let dir = TempDir::new("utf8");
    let fs = Fs::new();
    fs.mount("file:", Arc::new(LocalFs::new()))
        .unwrap()
        .detach();

    // Invalid UTF-8 symlink target
    let bad_target = OsStr::from_bytes(&[0x61, 0xff, 0x62]);
    symlink(bad_target, dir.path().join("bad_link")).unwrap();
    assert_eq!(
        fs.readlink(dir.url("bad_link")).await.unwrap_err().code,
        FsErrorCode::InvalidPath
    );
    assert_eq!(
        fs.realpath(dir.url("bad_link")).await.unwrap_err().code,
        FsErrorCode::InvalidPath
    );

    // Invalid UTF-8 directory entry name
    let bad_name = OsStr::from_bytes(&[b'b', b'a', b'd', b'-', 0x80, 0xfe]);
    std::fs::write(dir.path().join(bad_name), b"secret").unwrap();
    assert_eq!(
        fs.dir(dir.url("")).unwrap().list().await.unwrap_err().code,
        FsErrorCode::InvalidPath
    );
}

#[tokio::test]
async fn local_single_file_watch_reports_atomic_rename_replace() {
    let dir = TempDir::new("watch");
    let file_path = dir.path().join("a.txt");
    std::fs::write(&file_path, "initial").unwrap();

    let fs = Fs::new();
    fs.mount("file:", Arc::new(LocalFs::new()))
        .unwrap()
        .detach();

    let (tx, rx) = tokio::sync::oneshot::channel::<Url>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));
    let watcher = fs.watch(dir.url("a.txt"), WatchOptions::default()).unwrap();
    assert!(watcher.is_ready());
    let _unsub = watcher.on_change(move |url| {
        if let Some(tx) = tx_cell.lock().unwrap().take() {
            let _ = tx.send(url);
        }
    });

    // Give OS watcher a brief moment to settle, then perform atomic replace via rename
    tokio::time::sleep(Duration::from_millis(50)).await;
    fs.file(dir.url("a.txt"))
        .unwrap()
        .write(
            "replaced",
            WriteOptions {
                atomic: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let changed = tokio::time::timeout(Duration::from_secs(3), rx)
        .await
        .expect("timed out waiting for single-file rename watch event")
        .expect("watcher channel");
    assert!(changed.as_str().ends_with("/a.txt"));
    watcher.dispose();
}

#[cfg(unix)]
#[tokio::test]
async fn local_permissions_and_cross_mount_copy_and_host_rejection() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("perms");
    std::fs::create_dir_all(dir.path().join("a")).unwrap();
    std::fs::create_dir_all(dir.path().join("b")).unwrap();

    let fs = Fs::new();
    fs.mount(dir.url("a/").as_str(), Arc::new(LocalFs::new()))
        .unwrap()
        .detach();
    fs.mount(dir.url("b/").as_str(), Arc::new(LocalFs::new()))
        .unwrap()
        .detach();

    fs.file(dir.url("a/script.sh"))
        .unwrap()
        .write(
            "#!/bin/sh\n",
            WriteOptions {
                mode: Some(0o751),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    fs.copy(
        dir.url("a/script.sh"),
        dir.url("b/script.sh"),
        CopyOptions::default(),
    )
    .await
    .unwrap();

    let stats = fs
        .stat(dir.url("b/script.sh"), StatOptions::default())
        .await
        .unwrap();
    assert_eq!(stats.mode, Some(0o751));
    assert!(stats.ino.is_some());
    assert!(stats.dev.is_some());

    // Read-only file access check (skip if running as root)
    #[allow(unsafe_code)]
    let is_root = {
        // SAFETY: `geteuid` has no preconditions.
        unsafe { libc::geteuid() == 0 }
    };
    if !is_root {
        let ro_path = dir.path().join("a/ro.txt");
        std::fs::write(&ro_path, "ro").unwrap();
        std::fs::set_permissions(&ro_path, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(
            fs.access(dir.url("a/ro.txt"), AccessMode::Write)
                .await
                .unwrap_err()
                .code,
            FsErrorCode::PermissionDenied
        );
        std::fs::set_permissions(&ro_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    // Reject file://host/a.txt on Unix
    let fs2 = Fs::new();
    fs2.mount("file:", Arc::new(LocalFs::new()))
        .unwrap()
        .detach();
    assert_eq!(
        fs2.file("file://host/a.txt")
            .unwrap()
            .text(None)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InvalidPath
    );
}

#[tokio::test]
async fn local_readdir_eager_errors_before_polling() {
    use cordis_fs::FsProvider;

    let dir = TempDir::new("readdir-eager-err");
    std::fs::write(dir.path().join("file.txt"), "hello").unwrap();

    let provider = LocalFs::new();

    // Missing directory fails eagerly before returning a stream
    let err = provider
        .readdir(dir.url("does-not-exist/"))
        .await
        .err()
        .expect("missing dir should fail eagerly");
    assert_eq!(err.code, FsErrorCode::NotFound);

    // Regular file fails eagerly with NotADirectory
    let err = provider
        .readdir(dir.url("file.txt"))
        .await
        .err()
        .expect("file path should fail eagerly");
    assert_eq!(err.code, FsErrorCode::NotADirectory);

    // Invalid URL scheme fails eagerly with InvalidPath
    let err = provider
        .readdir(Url::parse("memory:///tmp/").unwrap())
        .await
        .err()
        .expect("non-file URL should fail eagerly");
    assert_eq!(err.code, FsErrorCode::InvalidPath);

    // Unreadable directory fails eagerly with PermissionDenied (non-root Unix)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        #[allow(unsafe_code)]
        let is_root = {
            // SAFETY: `geteuid` has no preconditions.
            unsafe { libc::geteuid() == 0 }
        };
        if !is_root {
            let secret = dir.path().join("no-read");
            std::fs::create_dir(&secret).unwrap();
            std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
            let err = provider
                .readdir(dir.url("no-read/"))
                .await
                .err()
                .expect("unreadable dir should fail eagerly");
            std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(err.code, FsErrorCode::PermissionDenied);
        }
    }
}

#[tokio::test]
async fn local_readdir_lazy_batched_streaming_and_walk_max_entries_early_drop() {
    use std::collections::HashMap;

    use cordis_fs::{EntryType, FsProvider, WalkOptions};
    use futures_util::StreamExt;

    let dir = TempDir::new("readdir-batched");
    let total_files = 300usize;
    for i in 0..total_files {
        std::fs::write(dir.path().join(format!("file-{i:04}.txt")), b"").unwrap();
    }
    std::fs::create_dir(dir.path().join("subdir")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("file-0000.txt", dir.path().join("link.txt")).unwrap();

    let provider = LocalFs::new();

    // 1. Full batched scan spans multiple 128-entry batches and preserves entry types.
    let mut stream = provider.readdir(dir.url("")).await.unwrap();
    let mut seen = HashMap::new();
    while let Some(item) = stream.next().await {
        let entry = item.unwrap();
        seen.insert(entry.name, entry.entry_type);
    }
    #[cfg(unix)]
    let expected_total = total_files + 2;
    #[cfg(not(unix))]
    let expected_total = total_files + 1;
    assert_eq!(seen.len(), expected_total);
    assert_eq!(seen.get("subdir"), Some(&EntryType::Directory));
    assert_eq!(seen.get("file-0000.txt"), Some(&EntryType::File));
    assert_eq!(seen.get("file-0299.txt"), Some(&EntryType::File));
    #[cfg(unix)]
    assert_eq!(seen.get("link.txt"), Some(&EntryType::Symlink));

    // 2. Dropping the stream before polling and after polling 1 entry works cleanly.
    let unpolled = provider.readdir(dir.url("")).await.unwrap();
    drop(unpolled);

    let mut early = provider.readdir(dir.url("")).await.unwrap();
    let first = early.next().await.expect("first entry").unwrap();
    assert!(!first.name.is_empty());
    drop(early);

    // 3. Fs::walk with max_entries stops early on a large directory without scanning all entries.
    let large_dir = TempDir::new("walk-max-entries");
    for i in 0..1000usize {
        std::fs::write(large_dir.path().join(format!("item-{i:04}.txt")), b"").unwrap();
    }
    let fs = Fs::new();
    fs.mount("file:", Arc::new(LocalFs::new()))
        .unwrap()
        .detach();

    let mut walk = fs
        .walk(
            large_dir.url(""),
            WalkOptions {
                max_entries: Some(10),
                ..Default::default()
            },
        )
        .unwrap();
    let mut walked = Vec::new();
    while let Some(entry) = walk.next().await {
        walked.push(entry.unwrap());
    }
    assert_eq!(walked.len(), 10);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn local_readdir_mid_batch_error_yields_preceding_entries_then_terminates() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    use cordis_fs::FsProvider;
    use futures_util::StreamExt;

    let dir = TempDir::new("readdir-mid-err");
    for i in 0..20 {
        std::fs::write(dir.path().join(format!("valid-{i:02}.txt")), b"ok").unwrap();
    }
    let bad_name = OsStr::from_bytes(&[b'b', b'a', b'd', b'-', 0x80, 0xfe]);
    std::fs::write(dir.path().join(bad_name), b"bad").unwrap();

    let provider = LocalFs::new();
    let mut stream = provider.readdir(dir.url("")).await.unwrap();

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
    assert!(saw_error, "stream must yield the invalid UTF-8 error");
    assert!(
        stream.next().await.is_none(),
        "stream must terminate cleanly after yielding an error"
    );
}

#[tokio::test]
async fn local_regular_file_persistent_streaming_range_and_early_drop() {
    use cordis_fs::{FsProvider, ReadOptions};
    use futures_util::StreamExt;

    let dir = TempDir::new("persistent-read");
    let file_path = dir.path().join("large.bin");
    let total_len = 1_536 * 1024 + 137; // > 1 MiB, spans 7 chunks of 256 KiB
    let expected: Vec<u8> = (0..total_len)
        .map(|i: usize| ((i.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8)
        .collect();
    std::fs::write(&file_path, &expected).unwrap();

    let provider = LocalFs::new();
    let url = dir.url("large.bin");

    // 1. Full multi-chunk async streaming read
    let res = provider
        .read(url.clone(), ReadOptions::default())
        .await
        .unwrap();
    assert!(res.version.is_some());
    let mut stream = res.stream;
    let mut collected = Vec::with_capacity(total_len);
    let mut chunks = 0usize;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.unwrap();
        assert!(!bytes.is_empty());
        chunks += 1;
        collected.extend_from_slice(&bytes);
    }
    assert!(chunks > 4, "expected > 4 chunks, got {chunks}");
    assert_eq!(collected, expected);

    // 2. Ranged read spanning multiple 256 KiB chunk boundaries
    let range_start = 200_000usize;
    let range_end = 900_000usize;
    let res = provider
        .read(
            url.clone(),
            ReadOptions {
                start: Some(range_start as i64),
                end: Some(range_end as i64),
                if_match: None,
            },
        )
        .await
        .unwrap();
    let mut stream = res.stream;
    let mut ranged = Vec::with_capacity(range_end - range_start);
    let mut range_chunks = 0usize;
    while let Some(chunk) = stream.next().await {
        range_chunks += 1;
        ranged.extend_from_slice(&chunk.unwrap());
    }
    assert!(
        range_chunks >= 3,
        "expected >= 3 chunks across boundaries, got {range_chunks}"
    );
    assert_eq!(ranged, &expected[range_start..range_end]);

    // 3. Early drop before polling and after first chunk cancels persistent reader cleanly
    for _ in 0..8 {
        let unpolled = provider
            .read(url.clone(), ReadOptions::default())
            .await
            .unwrap();
        drop(unpolled);

        let mut early = provider
            .read(url.clone(), ReadOptions::default())
            .await
            .unwrap()
            .stream;
        let first = early
            .next()
            .await
            .expect("first chunk must be present")
            .unwrap();
        assert_eq!(first, &expected[..first.len()]);
        drop(early);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn local_unbounded_fifo_multi_chunk_streaming() {
    use std::io::Write;

    use cordis_fs::{FsProvider, ReadOptions};
    use futures_util::StreamExt;

    let dir = TempDir::new("fifo-unbounded");
    let fifo_path = dir.path().join("stream.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("run mkfifo");
    assert!(status.success());

    let provider = LocalFs::new();
    let fifo_url = dir.url("stream.fifo");

    // 1. Full unbounded multi-chunk FIFO read (> 2 * 256 KiB exercises scratch buffer reuse)
    let payload_len = 600 * 1024 + 73;
    let expected: Vec<u8> = (0..payload_len)
        .map(|i: usize| ((i.wrapping_mul(13).wrapping_add(7)) & 0xff) as u8)
        .collect();
    let writer_path = fifo_path.clone();
    let writer_data = expected.clone();
    let writer = std::thread::spawn(move || {
        let mut w = std::fs::OpenOptions::new()
            .write(true)
            .open(&writer_path)
            .unwrap();
        w.write_all(&writer_data).unwrap();
    });

    let mut stream = provider
        .read(fifo_url.clone(), ReadOptions::default())
        .await
        .unwrap()
        .stream;
    let mut got = Vec::with_capacity(payload_len);
    let mut chunks = 0usize;
    while let Some(chunk) = stream.next().await {
        chunks += 1;
        got.extend_from_slice(&chunk.unwrap());
    }
    writer.join().unwrap();
    assert!(chunks >= 3, "expected >= 3 FIFO chunks, got {chunks}");
    assert_eq!(got, expected);

    // 2. Unbounded FIFO read with start offset > CHUNK_SIZE (skips full chunk on reused scratch)
    let skip_start = 300_000usize;
    let writer_path2 = fifo_path.clone();
    let writer_data2 = expected.clone();
    let writer2 = std::thread::spawn(move || {
        let mut w = std::fs::OpenOptions::new()
            .write(true)
            .open(&writer_path2)
            .unwrap();
        w.write_all(&writer_data2).unwrap();
    });

    let mut stream2 = provider
        .read(
            fifo_url,
            ReadOptions {
                start: Some(skip_start as i64),
                end: None,
                if_match: None,
            },
        )
        .await
        .unwrap()
        .stream;
    let mut got2 = Vec::with_capacity(payload_len - skip_start);
    while let Some(chunk) = stream2.next().await {
        got2.extend_from_slice(&chunk.unwrap());
    }
    writer2.join().unwrap();
    assert_eq!(got2, &expected[skip_start..]);
}
