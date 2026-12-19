#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use cordis_fs::{
    BoxFuture, Capabilities, ConditionalCapabilities, CopyOptions, Fs, FsErrorCode, FsProvider,
    RangeCapability, ReadOptions, RemoveOptions, StatOptions, WatchFilter, WatchOptions,
    WriteOptions,
};
use cordis_fs_conformance::{
    define_conformance_tests, ConformanceCapabilities, ConformanceConditional, ConformanceFixture,
    ConformanceHarness,
};
use cordis_fs_memory::{MemoryFs, MemoryTree};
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
