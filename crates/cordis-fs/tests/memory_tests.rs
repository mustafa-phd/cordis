#![forbid(unsafe_code)]
#![cfg(all(feature = "memory", not(target_arch = "wasm32")))]

use cordis_core::lock::lock;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use cordis_fs::memory::*;
use cordis_fs::{
    EntryType, Fs, FsErrorCode, FsProvider, ReadOptions, TransferOptions, WatchFilter,
    WatchOptions, WriteOptions, bytes_stream, collect_stream,
};
use futures_util::TryStreamExt;
use url::Url;

#[tokio::test]
async fn missing_root_read_stat_readdir_and_nested_not_found() {
    let mem = Arc::new(MemoryFs::new());

    let root_url = Url::parse("memory://fresh/").unwrap();
    let root_no_slash = Url::parse("memory://fresh").unwrap();

    let s1 = mem.stat(root_url.clone(), false).await.unwrap();
    assert_eq!(s1.entry_type, EntryType::Directory);
    assert_eq!(s1.size, 0);

    let s2 = mem.stat(root_no_slash.clone(), false).await.unwrap();
    assert_eq!(s2.entry_type, EntryType::Directory);

    let entries: Vec<_> = mem
        .readdir(root_url.clone())
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert!(entries.is_empty());

    let read_root_err = mem
        .read(root_no_slash, ReadOptions::default())
        .await
        .err()
        .unwrap();
    assert_eq!(read_root_err.code, FsErrorCode::IsADirectory);

    // Nested and top-level missing paths under missing root return NotFound.
    for missing in ["memory://fresh/file.txt", "memory://fresh/sub/deep.txt"] {
        let url = Url::parse(missing).unwrap();
        assert_eq!(
            mem.stat(url.clone(), false).await.unwrap_err().code,
            FsErrorCode::NotFound
        );
        assert_eq!(
            mem.readdir(url.clone()).await.err().unwrap().code,
            FsErrorCode::NotFound
        );
        assert_eq!(
            mem.read(url, ReadOptions::default())
                .await
                .err()
                .unwrap()
                .code,
            FsErrorCode::NotFound
        );
    }

    // Writing a top-level file on a fresh root succeeds and materializes the root.
    mem.write(
        Url::parse("memory://fresh/hello.txt").unwrap(),
        bytes_stream(b"hi".to_vec()),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        mem.stat(Url::parse("memory://fresh/hello.txt").unwrap(), false)
            .await
            .unwrap()
            .size,
        2
    );
}

#[test]
fn concurrent_memory_fs_reads() {
    let mem = Arc::new(MemoryFs::new());
    let mut tree = BTreeMap::new();
    for i in 0..16 {
        tree.insert(
            format!("dir/file_{i}.txt"),
            MemoryTree::text(format!("payload-{i}")),
        );
    }
    mem.populate("memory:", &tree).unwrap();

    std::thread::scope(|scope| {
        for t in 0..4 {
            let mem = Arc::clone(&mem);
            scope.spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    for iter in 0..32 {
                        let idx = (t + iter) % 16;
                        let url = Url::parse(&format!("memory:///dir/file_{idx}.txt")).unwrap();
                        let stats = mem.stat(url.clone(), false).await.unwrap();
                        assert_eq!(stats.entry_type, EntryType::File);
                        let read = mem.read(url, ReadOptions::default()).await.unwrap();
                        let bytes = collect_stream(read.stream).await.unwrap();
                        assert_eq!(bytes, format!("payload-{idx}").into_bytes());
                    }
                    let dir_entries: Vec<_> = mem
                        .readdir(Url::parse("memory:///dir").unwrap())
                        .await
                        .unwrap()
                        .try_collect()
                        .await
                        .unwrap();
                    assert_eq!(dir_entries.len(), 16);
                });
            });
        }
    });
}

#[tokio::test]
async fn prefix_trie_watchers_delivery_disposal_and_rename() {
    let mem = Arc::new(MemoryFs::new());
    let tree = BTreeMap::from([
        ("src/sub/a.txt".to_owned(), MemoryTree::text("a")),
        ("src/sub/b.log".to_owned(), MemoryTree::text("b")),
        ("src/other/c.txt".to_owned(), MemoryTree::text("c")),
        ("dst/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
        ("unrelated/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
    ]);
    mem.populate("memory:", &tree).unwrap();

    let fs = Fs::with_base_url("memory:///").unwrap();
    fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>)
        .unwrap()
        .detach();

    let attach = |path: &str, opts: WatchOptions| {
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_cb = Arc::clone(&seen);
        let watcher = fs.watch(path, opts).unwrap();
        let unsub = watcher.on_change(move |url| {
            lock(&seen_cb).push(url.to_string());
        });
        (watcher, unsub, seen)
    };

    let (w_root, _u1, seen_root) = attach("memory:///", WatchOptions::default());
    let (w_dst, _u2, seen_dst) = attach("memory:///dst", WatchOptions::default());
    let (w_dst_sub_txt, _u3, seen_dst_sub_txt) = attach(
        "memory:///dst/sub",
        WatchOptions {
            filter: Some(WatchFilter::Patterns(vec!["*.txt".to_owned()])),
            ..Default::default()
        },
    );
    let (w_exact, _u4, seen_exact) = attach("memory:///dst/sub/a.txt", WatchOptions::default());
    let (w_unrelated, _u5, seen_unrelated) = attach("memory:///unrelated", WatchOptions::default());
    let (w_other_root, _u6, seen_other_root) =
        attach("memory://other-root/", WatchOptions::default());

    // Rename src -> dst exercises ancestor, destination-root, descendant, exact, and skipped subtrees.
    fs.rename("src", "dst").await.unwrap();

    assert_eq!(
        *lock(&seen_root),
        vec![
            "memory:///dst/other/c.txt",
            "memory:///dst/sub/a.txt",
            "memory:///dst/sub/b.log",
        ]
    );
    assert_eq!(
        *lock(&seen_dst),
        vec![
            "memory:///dst/other/c.txt",
            "memory:///dst/sub/a.txt",
            "memory:///dst/sub/b.log",
        ]
    );
    assert_eq!(*lock(&seen_dst_sub_txt), vec!["memory:///dst/sub/a.txt"]);
    assert_eq!(*lock(&seen_exact), vec!["memory:///dst/sub/a.txt"]);
    assert!(lock(&seen_unrelated).is_empty());
    assert!(lock(&seen_other_root).is_empty());

    // Dispose w_dst and w_exact; remaining watchers still receive notifications.
    w_dst.dispose();
    w_exact.dispose();

    fs.file("dst/sub/a.txt")
        .unwrap()
        .write("updated", WriteOptions::default())
        .await
        .unwrap();

    assert_eq!(lock(&seen_root).len(), 4);
    assert_eq!(lock(&seen_dst).len(), 3);
    assert_eq!(lock(&seen_dst_sub_txt).len(), 2);
    assert_eq!(lock(&seen_exact).len(), 1);

    // Dispose remaining watchers.
    w_root.dispose();
    w_dst_sub_txt.dispose();
    w_unrelated.dispose();
    w_other_root.dispose();
}

#[tokio::test]
async fn dropping_memory_watcher_without_dispose_frees_state_and_prunes_trie() {
    let mem = Arc::new(MemoryFs::new());
    let tree = BTreeMap::from([
        ("dir/a.txt".to_owned(), MemoryTree::text("a")),
        ("src/b.txt".to_owned(), MemoryTree::text("b")),
        ("dst/".to_owned(), MemoryTree::Dir(BTreeMap::new())),
    ]);
    mem.populate("memory:", &tree).unwrap();

    let fs = Fs::with_base_url("memory:///").unwrap();
    fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>)
        .unwrap()
        .detach();

    // 1. Dropping Arc<Watcher> without calling dispose() breaks any reference cycle.
    let watcher = fs.watch("memory:///dir/", WatchOptions::default()).unwrap();
    let weak_watcher = Arc::downgrade(&watcher);
    drop(watcher);
    assert!(
        weak_watcher.upgrade().is_none(),
        "Watcher must not be kept alive by MemoryState"
    );

    // 2. Dead weak subscriptions whose disposer never ran are pruned on write/rename.
    let raw_watcher = Arc::new(cordis_fs::Watcher::new(
        Url::parse("memory:///dir/").unwrap(),
        WatchOptions::default(),
    ));
    let _orphan_disposer = mem.watch(Arc::clone(&raw_watcher)).unwrap();
    let weak_raw = Arc::downgrade(&raw_watcher);
    drop(raw_watcher);
    assert!(weak_raw.upgrade().is_none());

    fs.file("dir/a.txt")
        .unwrap()
        .write("updated", WriteOptions::default())
        .await
        .unwrap();

    // 3. Dead weak subscriptions are also pruned on rename.
    let raw_tree_watcher = Arc::new(cordis_fs::Watcher::new(
        Url::parse("memory:///dst/").unwrap(),
        WatchOptions::default(),
    ));
    let _orphan_tree_disposer = mem.watch(Arc::clone(&raw_tree_watcher)).unwrap();
    drop(raw_tree_watcher);

    fs.rename("src", "dst").await.unwrap();

    // 4. Dropping MemoryFs before Watcher::dispose() disposes cleanly.
    let live_watcher = fs.watch("memory:///dst/", WatchOptions::default()).unwrap();
    drop(mem);
    drop(fs);
    live_watcher.dispose();
}

#[tokio::test]
async fn bounded_write_append_and_populate_enforce_max_file_bytes() {
    let mem = MemoryFs::new().with_max_file_bytes(10);
    let a_url = Url::parse("memory:///a.bin").unwrap();

    // Multi-chunk stream exceeding max_file_bytes is rejected before committing.
    let multi_chunk: cordis_fs::ByteStream = Box::pin(futures_util::stream::iter(vec![
        Ok(vec![1u8; 6]),
        Ok(vec![2u8; 5]),
    ]));
    let err = mem
        .write(a_url.clone(), multi_chunk, TransferOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);
    assert_eq!(
        mem.stat(a_url.clone(), false).await.unwrap_err().code,
        FsErrorCode::NotFound
    );

    // Valid write (8 bytes) + append (2 bytes -> 10 bytes == max_file_bytes).
    mem.write(
        a_url.clone(),
        bytes_stream(b"12345678".to_vec()),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    mem.write(
        a_url.clone(),
        bytes_stream(b"90".to_vec()),
        TransferOptions {
            append: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Appending 1 more byte exceeds max_file_bytes (11 > 10).
    let err = mem
        .write(
            a_url.clone(),
            bytes_stream(b"x".to_vec()),
            TransferOptions {
                append: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);

    // Single file in populate exceeding max_file_bytes is rejected.
    let too_big_file = BTreeMap::from([("big.bin".to_owned(), MemoryTree::bytes(vec![0u8; 11]))]);
    let err = mem.populate("memory:", &too_big_file).unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);
}

#[tokio::test]
async fn memory_fs_accepts_sync_option_as_noop() {
    let mem = Arc::new(MemoryFs::new());
    let fs = Fs::new();
    let _g = fs
        .mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>)
        .unwrap();

    // Direct provider write with sync: true
    let url = Url::parse("memory:///sync.txt").unwrap();
    mem.write(
        url.clone(),
        bytes_stream(b"hello".to_vec()),
        TransferOptions {
            sync: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Append with sync: true via Fs
    fs.append_file(
        "memory:///sync.txt",
        "-world",
        WriteOptions {
            sync: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        fs.read_text("memory:///sync.txt", None).await.unwrap(),
        "hello-world"
    );

    // Atomic write with sync: true via Fs
    fs.write_file(
        "memory:///atomic-sync.txt",
        "snapshot",
        WriteOptions {
            atomic: true,
            sync: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        fs.read_text("memory:///atomic-sync.txt", None)
            .await
            .unwrap(),
        "snapshot"
    );
}
