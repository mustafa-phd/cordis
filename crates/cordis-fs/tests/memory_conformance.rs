#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

#[path = "common/conformance.rs"]
#[macro_use]
mod conformance;

use conformance::{
    ConformanceCapabilities, ConformanceConditional, ConformanceFixture, ConformanceHarness,
};
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{
    AccessMode, BoxFuture, Capabilities, ConditionalCapabilities, CopyOptions, EntryType, Fs,
    FsErrorCode, FsProvider, RangeCapability, ReadOptions, RemoveOptions, StatOptions,
    TransferOptions, WatchFilter, WatchOptions, WriteOptions, bytes_stream,
};
use futures_util::TryStreamExt;
use url::Url;

struct MemoryFullHarness;

impl ConformanceHarness for MemoryFullHarness {
    fn setup(&self) -> BoxFuture<'_, ConformanceFixture> {
        Box::pin(async {
            let fs = Fs::new();
            let provider = Arc::new(MemoryFs::new());
            fs.mount("memory:", provider).unwrap().detach();
            ConformanceFixture::new(
                fs,
                Url::parse("memory://conformance/").unwrap(),
                ConformanceCapabilities {
                    symlink: false,
                    exclusive: true,
                    atomic: true,
                    conditional: ConformanceConditional {
                        stat: true,
                        read: true,
                        write: true,
                        atomic_write: true,
                    },
                    windows: false,
                },
            )
        })
    }
}

define_conformance_tests!(memory_fs_full, MemoryFullHarness);

struct MemoryComposedHarness;

impl ConformanceHarness for MemoryComposedHarness {
    fn setup(&self) -> BoxFuture<'_, ConformanceFixture> {
        Box::pin(async {
            let fs = Fs::new();
            let provider = Arc::new(MemoryFs::with_capabilities(Capabilities {
                range: None,
                atomic: false,
                exclusive: true,
                conditional: ConditionalCapabilities {
                    stat: true,
                    read: false,
                    write: false,
                },
                append: true,
            }));
            fs.mount("memory:", provider).unwrap().detach();
            ConformanceFixture::new(
                fs,
                Url::parse("memory://conformance/").unwrap(),
                ConformanceCapabilities {
                    symlink: false,
                    exclusive: true,
                    atomic: true,
                    conditional: ConformanceConditional {
                        stat: true,
                        read: true,
                        write: true,
                        atomic_write: true,
                    },
                    windows: false,
                },
            )
        })
    }
}

define_conformance_tests!(memory_fs_composed, MemoryComposedHarness);

struct MemoryReadWriteVersionedHarness;

impl ConformanceHarness for MemoryReadWriteVersionedHarness {
    fn setup(&self) -> BoxFuture<'_, ConformanceFixture> {
        Box::pin(async {
            let fs = Fs::new();
            let provider = Arc::new(MemoryFs::with_capabilities(Capabilities {
                range: Some(RangeCapability::Signed),
                atomic: false,
                exclusive: true,
                conditional: ConditionalCapabilities {
                    stat: false,
                    read: true,
                    write: true,
                },
                append: true,
            }));
            fs.mount("memory:", Arc::clone(&provider) as Arc<dyn FsProvider>)
                .unwrap()
                .detach();
            ConformanceFixture::new(
                fs,
                Url::parse("memory://conformance/").unwrap(),
                ConformanceCapabilities {
                    symlink: false,
                    exclusive: true,
                    atomic: true,
                    conditional: ConformanceConditional {
                        stat: false,
                        read: true,
                        write: true,
                        atomic_write: false,
                    },
                    windows: false,
                },
            )
            .with_version_fn(move |_fs, url| {
                let provider = Arc::clone(&provider);
                Box::pin(async move {
                    let res = provider.read(url, ReadOptions::default()).await?;
                    Ok(res.version.expect("read() reports version"))
                })
            })
        })
    }
}

define_conformance_tests!(
    memory_fs_conditional_read_write,
    MemoryReadWriteVersionedHarness
);

#[tokio::test]
async fn memory_populate_tree_and_mtime_semantics() {
    let clock = Arc::new(AtomicI64::new(1000));
    let clock_clone = Arc::clone(&clock);
    let mem =
        Arc::new(MemoryFs::new().with_clock(Arc::new(move || clock_clone.load(Ordering::SeqCst))));
    let tree = BTreeMap::from([("dir/a.txt".to_owned(), MemoryTree::text("foo"))]);
    mem.populate("memory:", &tree).unwrap();

    let fs = Fs::with_base_url("memory:///").unwrap();
    fs.mount("memory:", mem).unwrap().detach();

    clock.store(2000, Ordering::SeqCst);
    fs.file("dir/a.txt")
        .unwrap()
        .write("bar", WriteOptions::default())
        .await
        .unwrap();
    assert_eq!(
        fs.stat("dir/a.txt", StatOptions::default())
            .await
            .unwrap()
            .mtime_ms,
        2000
    );
    // Replacing an existing file leaves parent directory mtime unchanged
    assert_eq!(
        fs.stat("dir", StatOptions::default())
            .await
            .unwrap()
            .mtime_ms,
        1000
    );

    clock.store(3000, Ordering::SeqCst);
    fs.file("dir/b.txt")
        .unwrap()
        .write("", WriteOptions::default())
        .await
        .unwrap();
    assert_eq!(
        fs.stat("dir", StatOptions::default())
            .await
            .unwrap()
            .mtime_ms,
        3000
    );

    clock.store(4000, Ordering::SeqCst);
    fs.remove("dir/b.txt", RemoveOptions::default())
        .await
        .unwrap();
    assert_eq!(
        fs.stat("dir", StatOptions::default())
            .await
            .unwrap()
            .mtime_ms,
        4000
    );

    clock.store(5000, Ordering::SeqCst);
    fs.copy("dir/a.txt", "dir/c.txt", CopyOptions::default())
        .await
        .unwrap();
    assert_eq!(
        fs.stat("dir/c.txt", StatOptions::default())
            .await
            .unwrap()
            .mtime_ms,
        5000
    );
    assert_eq!(
        fs.stat("dir", StatOptions::default())
            .await
            .unwrap()
            .mtime_ms,
        5000
    );
}

#[tokio::test]
async fn memory_watch_synchronous_notifications_and_glob_filter() {
    let mem = Arc::new(MemoryFs::new());
    let tree = BTreeMap::from([
        ("dir/src/".to_owned(), MemoryTree::empty_dir()),
        ("dir/lib/".to_owned(), MemoryTree::empty_dir()),
    ]);
    mem.populate("memory:", &tree).unwrap();

    let fs = Fs::with_base_url("memory:///").unwrap();
    fs.mount("memory:", mem).unwrap().detach();

    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_cb = Arc::clone(&seen);
    let watcher = fs
        .watch(
            "dir",
            WatchOptions {
                filter: Some(WatchFilter::Patterns(vec![
                    "src/**/*.ts".to_owned(),
                    "!src/**/*.spec.ts".to_owned(),
                ])),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(watcher.is_ready());
    let _unsub = watcher.on_change(move |url| {
        seen_cb.lock().unwrap().push(url.to_string());
    });

    for name in ["src/a.ts", "src/a.spec.ts", "lib/b.ts"] {
        fs.file(format!("dir/{name}"))
            .unwrap()
            .write("", WriteOptions::default())
            .await
            .unwrap();
    }
    assert_eq!(*seen.lock().unwrap(), vec!["memory:///dir/src/a.ts"]);

    watcher.dispose();
    fs.file("dir/src/c.ts")
        .unwrap()
        .write("", WriteOptions::default())
        .await
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), vec!["memory:///dir/src/a.ts"]);
}

#[tokio::test]
async fn memory_cross_mount_copy_and_opaque_url_rejection() {
    let fs = Fs::with_base_url("memory:///").unwrap();
    let one = Arc::new(MemoryFs::new());
    one.populate(
        "memory://one/",
        &BTreeMap::from([
            ("src/a.txt".to_owned(), MemoryTree::text("foo")),
            ("src/sub/b.txt".to_owned(), MemoryTree::text("bar")),
        ]),
    )
    .unwrap();
    let two = Arc::new(MemoryFs::new());
    fs.mount("memory://one/", one).unwrap().detach();
    fs.mount("memory://two/", two).unwrap().detach();

    fs.copy(
        "memory://one/src",
        "memory://two/dest",
        CopyOptions {
            recursive: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        fs.file("memory://two/dest/a.txt")
            .unwrap()
            .text(None)
            .await
            .unwrap(),
        "foo"
    );
    assert_eq!(
        fs.file("memory://two/dest/sub/b.txt")
            .unwrap()
            .text(None)
            .await
            .unwrap(),
        "bar"
    );

    let err = fs
        .file("memory:opaque")
        .unwrap()
        .text(None)
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NoProvider);
}

#[tokio::test]
async fn memory_root_directory_operations_and_if_match() {
    let clock = Arc::new(AtomicI64::new(1000));
    let clock_clone = Arc::clone(&clock);
    let mem =
        Arc::new(MemoryFs::new().with_clock(Arc::new(move || clock_clone.load(Ordering::SeqCst))));
    let tree = BTreeMap::from([
        ("dir/a.txt".to_owned(), MemoryTree::text("hello")),
        ("top.txt".to_owned(), MemoryTree::text("world")),
    ]);
    mem.populate("memory:", &tree).unwrap();

    let root_url = Url::parse("memory:///").unwrap();
    let stats = mem.stat(root_url.clone(), false).await.unwrap();
    assert_eq!(stats.entry_type, EntryType::Directory);
    assert_eq!(stats.size, 0);
    assert_eq!(stats.mtime_ms, 1000);
    assert_eq!(stats.version, None);

    mem.access(root_url.clone(), AccessMode::Write)
        .await
        .unwrap();

    let entries: Vec<_> = mem
        .readdir(root_url.clone())
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    let names: Vec<_> = entries
        .iter()
        .map(|e| (e.name.as_str(), e.entry_type))
        .collect();
    assert_eq!(
        names,
        vec![("dir", EntryType::Directory), ("top.txt", EntryType::File)]
    );

    assert_eq!(
        mem.remove(root_url.clone(), true).await.unwrap_err().code,
        FsErrorCode::PermissionDenied
    );
    assert_eq!(
        mem.rename(root_url.clone(), Url::parse("memory:///moved").unwrap())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::PermissionDenied
    );
    assert_eq!(
        mem.rename(Url::parse("memory:///dir").unwrap(), root_url.clone())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::PermissionDenied
    );

    // Non-trailing-slash root URL exercises check_write_target with names.is_empty().
    let host_root = Url::parse("memory://host").unwrap();
    let write_if_match_err = mem
        .write(
            host_root.clone(),
            bytes_stream(b"x".to_vec()),
            TransferOptions {
                if_match: Some("1".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(write_if_match_err.code, FsErrorCode::VersionMismatch);

    let write_root_err = mem
        .write(
            host_root,
            bytes_stream(b"x".to_vec()),
            TransferOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(write_root_err.code, FsErrorCode::IsADirectory);

    let dir_url = Url::parse("memory:///dir").unwrap();
    let read_if_match_err = mem
        .read(
            dir_url.clone(),
            ReadOptions {
                if_match: Some("1".to_owned()),
                ..Default::default()
            },
        )
        .await
        .err()
        .expect("reading directory with if_match should fail");
    assert_eq!(read_if_match_err.code, FsErrorCode::VersionMismatch);

    let read_dir_err = mem
        .read(dir_url, ReadOptions::default())
        .await
        .err()
        .expect("reading directory should fail");
    assert_eq!(read_dir_err.code, FsErrorCode::IsADirectory);
}

#[tokio::test]
async fn memory_rename_subtree_preserves_contents_mtime_and_watcher_order() {
    let clock = Arc::new(AtomicI64::new(1000));
    let clock_clone = Arc::clone(&clock);
    let mem =
        Arc::new(MemoryFs::new().with_clock(Arc::new(move || clock_clone.load(Ordering::SeqCst))));
    let tree = BTreeMap::from([
        ("src/a/1.txt".to_owned(), MemoryTree::text("one")),
        ("src/a/2.txt".to_owned(), MemoryTree::text("two")),
        ("src/b/3.txt".to_owned(), MemoryTree::text("three")),
        ("dst/".to_owned(), MemoryTree::empty_dir()),
        ("occupied/keep.txt".to_owned(), MemoryTree::text("keep")),
    ]);
    mem.populate("memory:", &tree).unwrap();

    let fs = Fs::with_base_url("memory:///").unwrap();
    fs.mount("memory:", mem).unwrap().detach();

    let orig_stat = fs
        .stat("src/a/1.txt", StatOptions::default())
        .await
        .unwrap();

    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_cb = Arc::clone(&seen);
    let watcher = fs.watch("memory:///", WatchOptions::default()).unwrap();
    let _unsub = watcher.on_change(move |url| {
        seen_cb.lock().unwrap().push(url.to_string());
    });

    clock.store(2500, Ordering::SeqCst);
    fs.rename("src", "dst").await.unwrap();

    assert_eq!(
        fs.stat("src", StatOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotFound
    );
    assert_eq!(
        fs.file("dst/a/1.txt").unwrap().text(None).await.unwrap(),
        "one"
    );
    assert_eq!(
        fs.file("dst/a/2.txt").unwrap().text(None).await.unwrap(),
        "two"
    );
    assert_eq!(
        fs.file("dst/b/3.txt").unwrap().text(None).await.unwrap(),
        "three"
    );

    let moved_stat = fs
        .stat("dst/a/1.txt", StatOptions::default())
        .await
        .unwrap();
    assert_eq!(moved_stat.version, orig_stat.version);
    assert_eq!(moved_stat.mtime_ms, 1000);
    assert_eq!(
        fs.stat("memory:///", StatOptions::default())
            .await
            .unwrap()
            .mtime_ms,
        2500
    );

    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            "memory:///dst/a/1.txt",
            "memory:///dst/a/2.txt",
            "memory:///dst/b/3.txt",
        ]
    );

    // Renaming onto a non-empty directory fails without mutating either side.
    assert_eq!(
        fs.rename("dst", "occupied").await.unwrap_err().code,
        FsErrorCode::DirectoryNotEmpty
    );
    assert_eq!(
        fs.file("dst/a/1.txt").unwrap().text(None).await.unwrap(),
        "one"
    );
    assert_eq!(
        fs.file("occupied/keep.txt")
            .unwrap()
            .text(None)
            .await
            .unwrap(),
        "keep"
    );

    // Non-recursive remove rejects non-empty directory; recursive succeeds.
    assert_eq!(
        fs.remove("dst", RemoveOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::DirectoryNotEmpty
    );
    fs.remove(
        "dst",
        RemoveOptions {
            recursive: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        fs.stat("dst", StatOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotFound
    );
}

#[tokio::test]
async fn memory_directory_ops_on_large_subtree() {
    let mem = Arc::new(MemoryFs::new());
    let mut subdirs = BTreeMap::new();
    for d in 0..10 {
        let mut files = BTreeMap::new();
        for f in 0..200 {
            files.insert(format!("file_{f:04}.txt"), MemoryTree::text("payload"));
        }
        subdirs.insert(format!("sub_{d:02}"), MemoryTree::Dir(files));
    }
    let tree = BTreeMap::from([("tree_a".to_owned(), MemoryTree::Dir(subdirs))]);
    mem.populate("memory:", &tree).unwrap();

    let tree_a = Url::parse("memory:///tree_a").unwrap();
    let tree_b = Url::parse("memory:///tree_b").unwrap();

    assert_eq!(
        mem.stat(tree_a.clone(), false).await.unwrap().entry_type,
        EntryType::Directory
    );
    mem.access(tree_a.clone(), AccessMode::Write).await.unwrap();

    let direct: Vec<_> = mem
        .readdir(tree_a.clone())
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(direct.len(), 10);

    assert_eq!(
        mem.remove(tree_a.clone(), false).await.unwrap_err().code,
        FsErrorCode::DirectoryNotEmpty
    );

    mem.rename(tree_a.clone(), tree_b.clone()).await.unwrap();
    assert_eq!(
        mem.stat(tree_a, false).await.unwrap_err().code,
        FsErrorCode::NotFound
    );
    assert_eq!(
        mem.stat(
            Url::parse("memory:///tree_b/sub_09/file_0199.txt").unwrap(),
            false
        )
        .await
        .unwrap()
        .size,
        7
    );
}

#[tokio::test]
async fn memory_watch_trailing_negated_rule_and_custom_predicate_exclusions() {
    let mem = Arc::new(MemoryFs::new());
    let tree = BTreeMap::from([
        ("dir/node_modules/pkg/".to_owned(), MemoryTree::empty_dir()),
        ("dir/src/".to_owned(), MemoryTree::empty_dir()),
        ("dir/ignored/sub/".to_owned(), MemoryTree::empty_dir()),
        ("dir/kept/sub/".to_owned(), MemoryTree::empty_dir()),
    ]);
    mem.populate("memory:", &tree).unwrap();

    let fs = Fs::with_base_url("memory:///").unwrap();
    fs.mount("memory:", mem).unwrap().detach();

    // 1. Trailing negated pattern: ["**", "!node_modules"]
    let seen_pat = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_pat_cb = Arc::clone(&seen_pat);
    let watcher_pat = fs
        .watch(
            "dir",
            WatchOptions {
                filter: Some(WatchFilter::Patterns(vec![
                    "**".to_owned(),
                    "!node_modules".to_owned(),
                ])),
                ..Default::default()
            },
        )
        .unwrap();
    let _unsub_pat = watcher_pat.on_change(move |url| {
        seen_pat_cb.lock().unwrap().push(url.to_string());
    });

    // 2. Custom WatchFilter::Predicate excluding an ancestor directory
    let seen_pred = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_pred_cb = Arc::clone(&seen_pred);
    let watcher_pred = fs
        .watch(
            "dir",
            WatchOptions {
                filter: Some(WatchFilter::Predicate(Arc::new(|rel, is_dir| {
                    !(is_dir && rel == "ignored")
                }))),
                ..Default::default()
            },
        )
        .unwrap();
    let _unsub_pred = watcher_pred.on_change(move |url| {
        seen_pred_cb.lock().unwrap().push(url.to_string());
    });

    for name in [
        "node_modules/pkg/index.js",
        "src/index.ts",
        "ignored/sub/skip.txt",
        "kept/sub/ok.txt",
    ] {
        fs.file(format!("dir/{name}"))
            .unwrap()
            .write("payload", WriteOptions::default())
            .await
            .unwrap();
    }

    assert_eq!(
        *seen_pat.lock().unwrap(),
        vec![
            "memory:///dir/src/index.ts",
            "memory:///dir/ignored/sub/skip.txt",
            "memory:///dir/kept/sub/ok.txt",
        ]
    );
    assert_eq!(
        *seen_pred.lock().unwrap(),
        vec![
            "memory:///dir/node_modules/pkg/index.js",
            "memory:///dir/src/index.ts",
            "memory:///dir/kept/sub/ok.txt",
        ]
    );

    watcher_pat.dispose();
    watcher_pred.dispose();
}
