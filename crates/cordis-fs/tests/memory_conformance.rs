#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[path = "common/conformance.rs"]
#[macro_use]
mod conformance;

use conformance::{
    ConformanceCapabilities, ConformanceConditional, ConformanceFixture, ConformanceHarness,
};
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{
    BoxFuture, EntryType, Fs, FsErrorCode, FsProvider, ReadOptions, RemoveOptions, StatOptions,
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

#[tokio::test]
async fn memory_watch_synchronous_notifications_and_glob_filter() {
    let mem = Arc::new(MemoryFs::new());
    let tree = BTreeMap::from([
        ("dir/src/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
        ("dir/lib/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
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
async fn memory_opaque_url_rejection() {
    let fs = Fs::with_base_url("memory:///").unwrap();
    let one = Arc::new(MemoryFs::new());
    fs.mount("memory://one/", one).unwrap().detach();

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
    let mem = Arc::new(MemoryFs::new());
    let tree = BTreeMap::from([
        ("dir/a.txt".to_owned(), MemoryTree::text("hello")),
        ("top.txt".to_owned(), MemoryTree::text("world")),
    ]);
    mem.populate("memory:", &tree).unwrap();

    let root_url = Url::parse("memory:///").unwrap();
    let stats = mem.stat(root_url.clone(), false).await.unwrap();
    assert_eq!(stats.entry_type, EntryType::Directory);
    assert_eq!(stats.size, 0);
    assert_eq!(stats.version, None);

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
    let mem = Arc::new(MemoryFs::new());
    let tree = BTreeMap::from([
        ("src/a/1.txt".to_owned(), MemoryTree::text("one")),
        ("src/a/2.txt".to_owned(), MemoryTree::text("two")),
        ("src/b/3.txt".to_owned(), MemoryTree::text("three")),
        ("dst/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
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
    assert_eq!(moved_stat.mtime_ms, orig_stat.mtime_ms);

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
        (
            "dir/node_modules/pkg/".to_owned(),
            MemoryTree::Dir(BTreeMap::new()),
        ),
        ("dir/src/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
        (
            "dir/ignored/sub/".to_owned(),
            MemoryTree::Dir(BTreeMap::new()),
        ),
        ("dir/kept/sub/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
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
