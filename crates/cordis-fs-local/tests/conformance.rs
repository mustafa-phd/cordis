#![cfg(not(target_arch = "wasm32"))]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_fs::{
    AccessMode, BoxFuture, CopyOptions, Fs, FsErrorCode, StatOptions, WatchFilter, WatchOptions,
    WriteOptions,
};
use cordis_fs_conformance::{
    define_conformance_tests, ConformanceCapabilities, ConformanceConditional, ConformanceFixture,
    ConformanceHarness,
};
use cordis_fs_local::LocalFs;
use url::Url;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cordis-fs-local-{prefix}-{pid}-{id}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn url(&self, rel: &str) -> Url {
        let mut base = Url::from_directory_path(&self.path).expect("dir URL");
        if rel.is_empty() {
            return base;
        }
        base = base.join(rel).expect("join rel URL");
        base
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct LocalFsHarness;

impl ConformanceHarness for LocalFsHarness {
    fn setup(&self) -> BoxFuture<'_, ConformanceFixture> {
        Box::pin(async {
            let dir = TempDir::new("conf");
            let base = Url::from_directory_path(dir.path()).expect("base dir URL");
            let fs = Fs::new();
            fs.mount("file:", Arc::new(LocalFs::new()))
                .unwrap()
                .detach();
            ConformanceFixture::new(
                fs,
                base,
                ConformanceCapabilities {
                    symlink: true,
                    exclusive: true,
                    atomic: true,
                    conditional: ConformanceConditional {
                        stat: true,
                        read: true,
                        write: true,
                        atomic_write: true,
                    },
                    windows: cfg!(windows),
                },
            )
            .with_teardown(move || {
                drop(dir);
            })
        })
    }
}

define_conformance_tests!(local_fs, LocalFsHarness);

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
    // SAFETY: `geteuid` has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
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
async fn local_watch_trailing_negated_rule_and_custom_predicate_exclusions() {
    let dir = TempDir::new("watch-filters");
    std::fs::create_dir_all(dir.path().join("node_modules/pkg")).unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::create_dir_all(dir.path().join("ignored/sub")).unwrap();
    std::fs::create_dir_all(dir.path().join("kept/sub")).unwrap();

    let fs = Fs::new();
    fs.mount("file:", Arc::new(LocalFs::new()))
        .unwrap()
        .detach();

    // 1. Trailing negated pattern: ["**", "!node_modules"]
    let seen_pat = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_pat_cb = Arc::clone(&seen_pat);
    let (tx_pat, rx_pat) = tokio::sync::oneshot::channel::<()>();
    let tx_pat_cell = Arc::new(Mutex::new(Some(tx_pat)));
    let watcher_pat = fs
        .watch(
            dir.url(""),
            WatchOptions {
                filter: Some(WatchFilter::Patterns(vec![
                    "**".to_owned(),
                    "!node_modules".to_owned(),
                ])),
            },
        )
        .unwrap();
    let _unsub_pat = watcher_pat.on_change(move |url| {
        let s = url.to_string();
        let done = s.ends_with("/src/index.ts");
        seen_pat_cb.lock().unwrap().push(s);
        if done {
            if let Some(tx) = tx_pat_cell.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }
    });

    // 2. Custom WatchFilter::Predicate excluding an ancestor directory
    let seen_pred = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_pred_cb = Arc::clone(&seen_pred);
    let (tx_pred, rx_pred) = tokio::sync::oneshot::channel::<()>();
    let tx_pred_cell = Arc::new(Mutex::new(Some(tx_pred)));
    let watcher_pred = fs
        .watch(
            dir.url(""),
            WatchOptions {
                filter: Some(WatchFilter::Predicate(Arc::new(|rel, is_dir| {
                    !(is_dir && rel == "ignored")
                }))),
            },
        )
        .unwrap();
    let _unsub_pred = watcher_pred.on_change(move |url| {
        let s = url.to_string();
        let done = s.ends_with("/kept/sub/ok.txt");
        seen_pred_cb.lock().unwrap().push(s);
        if done {
            if let Some(tx) = tx_pred_cell.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    fs.file(dir.url("node_modules/pkg/index.js"))
        .unwrap()
        .write("excluded", WriteOptions::default())
        .await
        .unwrap();
    fs.file(dir.url("ignored/sub/skip.txt"))
        .unwrap()
        .write("excluded", WriteOptions::default())
        .await
        .unwrap();
    fs.file(dir.url("src/index.ts"))
        .unwrap()
        .write("kept", WriteOptions::default())
        .await
        .unwrap();
    fs.file(dir.url("kept/sub/ok.txt"))
        .unwrap()
        .write("kept", WriteOptions::default())
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), rx_pat)
        .await
        .expect("timed out waiting for pattern watcher event")
        .expect("pattern watcher channel");
    tokio::time::timeout(Duration::from_secs(3), rx_pred)
        .await
        .expect("timed out waiting for predicate watcher event")
        .expect("predicate watcher channel");

    let pat_events = seen_pat.lock().unwrap().clone();
    assert!(
        pat_events.iter().any(|u| u.ends_with("/src/index.ts")),
        "expected /src/index.ts in {pat_events:?}"
    );
    assert!(
        !pat_events.iter().any(|u| u.contains("/node_modules")),
        "unexpected node_modules event in {pat_events:?}"
    );

    let pred_events = seen_pred.lock().unwrap().clone();
    assert!(
        pred_events.iter().any(|u| u.ends_with("/kept/sub/ok.txt")),
        "expected /kept/sub/ok.txt in {pred_events:?}"
    );
    assert!(
        !pred_events.iter().any(|u| u.contains("/ignored")),
        "unexpected ignored event in {pred_events:?}"
    );

    watcher_pat.dispose();
    watcher_pred.dispose();
}
