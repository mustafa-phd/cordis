#![cfg(all(feature = "memory", not(target_arch = "wasm32")))]

use cordis_core::lock::lock;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

use std::collections::BTreeMap;
use std::sync::Arc;

use cordis_fs::memory::*;
use cordis_fs::{
    AccessMode, EntryType, Fs, FsErrorCode, FsProvider, ReadOptions, TransferOptions, WatchFilter,
    WatchOptions, WriteOptions, bytes_stream, collect_stream,
};
use futures_util::TryStreamExt;
use url::Url;

#[tokio::test]
async fn missing_root_read_stat_readdir_access_and_nested_not_found() {
    let clock = Arc::new(AtomicI64::new(1000));
    let clock_ref = Arc::clone(&clock);
    let mem =
        Arc::new(MemoryFs::new().with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst))));

    let root_url = Url::parse("memory://fresh/").unwrap();
    let root_no_slash = Url::parse("memory://fresh").unwrap();

    let s1 = mem.stat(root_url.clone(), false).await.unwrap();
    assert_eq!(s1.entry_type, EntryType::Directory);
    assert_eq!(s1.size, 0);
    assert_eq!(s1.mtime_ms, 1000);

    // Missing root is not materialized by read-only operations.
    clock.store(2000, Ordering::SeqCst);
    let s2 = mem.stat(root_no_slash.clone(), false).await.unwrap();
    assert_eq!(s2.entry_type, EntryType::Directory);
    assert_eq!(s2.mtime_ms, 2000);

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
            mem.access(url.clone(), AccessMode::Write)
                .await
                .unwrap_err()
                .code,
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

    // Still no roots materialized until a write occurs.
    assert_eq!(mem.debug_state_counts().0, 0);

    // Writing a top-level file on a fresh root succeeds and materializes the root.
    mem.write(
        Url::parse("memory://fresh/hello.txt").unwrap(),
        bytes_stream(b"hi".to_vec()),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(mem.debug_state_counts().0, 1);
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
                        mem.access(url.clone(), AccessMode::Write).await.unwrap();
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
        ("dst/".to_owned(), MemoryTree::empty_dir()),
        ("unrelated/".to_owned(), MemoryTree::empty_dir()),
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

    // Dispose remaining watchers and verify full trie cleanup.
    w_root.dispose();
    w_dst_sub_txt.dispose();
    w_unrelated.dispose();
    w_other_root.dispose();

    let (_, sub_count, watch_roots, sub_paths) = mem.debug_state_counts();
    assert_eq!(sub_count, 0);
    assert_eq!(watch_roots, 0);
    assert_eq!(sub_paths, 0);
}

#[tokio::test]
async fn dropping_memory_watcher_without_dispose_frees_state_and_prunes_trie() {
    let mem = Arc::new(MemoryFs::new());
    let tree = BTreeMap::from([
        ("dir/a.txt".to_owned(), MemoryTree::text("a")),
        ("src/b.txt".to_owned(), MemoryTree::text("b")),
        ("dst/".to_owned(), MemoryTree::empty_dir()),
    ]);
    mem.populate("memory:", &tree).unwrap();

    let fs = Fs::with_base_url("memory:///").unwrap();
    fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>)
        .unwrap()
        .detach();

    // 1. Dropping Arc<Watcher> without calling dispose() breaks the cycle and cleans the trie.
    let watcher = fs.watch("memory:///dir/", WatchOptions::default()).unwrap();
    let weak_watcher = Arc::downgrade(&watcher);
    {
        let (_, sub_count, watch_roots, sub_paths) = mem.debug_state_counts();
        assert_eq!(sub_count, 1);
        assert!(watch_roots > 0);
        assert!(sub_paths > 0);
    }
    drop(watcher);
    assert!(
        weak_watcher.upgrade().is_none(),
        "Watcher must not be kept alive by MemoryState"
    );
    {
        let (_, sub_count, watch_roots, sub_paths) = mem.debug_state_counts();
        assert_eq!(sub_count, 0);
        assert_eq!(watch_roots, 0);
        assert_eq!(sub_paths, 0);
    }

    // 2. Dead weak subscriptions whose disposer never ran are pruned by collect_notifications.
    let raw_watcher = Arc::new(cordis_fs::Watcher::new(
        Url::parse("memory:///dir/").unwrap(),
        WatchOptions::default(),
    ));
    let _orphan_disposer = mem.watch(Arc::clone(&raw_watcher)).unwrap();
    let weak_raw = Arc::downgrade(&raw_watcher);
    drop(raw_watcher);
    assert!(weak_raw.upgrade().is_none());
    assert_eq!(mem.debug_state_counts().1, 1);

    fs.file("dir/a.txt")
        .unwrap()
        .write("updated", WriteOptions::default())
        .await
        .unwrap();
    {
        let (_, sub_count, watch_roots, sub_paths) = mem.debug_state_counts();
        assert_eq!(sub_count, 0);
        assert_eq!(watch_roots, 0);
        assert_eq!(sub_paths, 0);
    }

    // 3. Dead weak subscriptions are also pruned by collect_tree_notifications on rename.
    let raw_tree_watcher = Arc::new(cordis_fs::Watcher::new(
        Url::parse("memory:///dst/").unwrap(),
        WatchOptions::default(),
    ));
    let _orphan_tree_disposer = mem.watch(Arc::clone(&raw_tree_watcher)).unwrap();
    drop(raw_tree_watcher);
    assert_eq!(mem.debug_state_counts().1, 1);

    fs.rename("src", "dst").await.unwrap();
    {
        let (_, sub_count, watch_roots, sub_paths) = mem.debug_state_counts();
        assert_eq!(sub_count, 0);
        assert_eq!(watch_roots, 0);
        assert_eq!(sub_paths, 0);
    }

    // 4. Dropping MemoryFs before Watcher::dispose() frees MemoryState and disposes cleanly.
    let live_watcher = fs.watch("memory:///dst/", WatchOptions::default()).unwrap();
    let weak_state = mem.debug_state_weak();
    drop(mem);
    drop(fs);
    assert!(
        weak_state.upgrade().is_none(),
        "MemoryState must not be kept alive by Watcher disposer"
    );
    live_watcher.dispose();
}

#[tokio::test]
async fn set_len_enforces_max_file_and_total_quotas_and_preserves_state() {
    let mem = MemoryFs::new()
        .with_max_file_bytes(16)
        .with_max_total_bytes(24);

    let a_url = Url::parse("memory:///a.bin").unwrap();
    let b_url = Url::parse("memory:///b.bin").unwrap();

    mem.write(
        a_url.clone(),
        bytes_stream(b"hello".to_vec()),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    let before = mem.stat(a_url.clone(), false).await.unwrap();

    // Exceeding max_file_bytes (both just over limit and u64::MAX) fails with Unknown.
    for huge in [17u64, u64::MAX] {
        let err = mem.set_len(a_url.clone(), huge).await.unwrap_err();
        assert_eq!(err.code, FsErrorCode::Unknown);
    }

    // Failed set_len must not mutate size, content, or version.
    let after_err = mem.stat(a_url.clone(), false).await.unwrap();
    assert_eq!(after_err.size, before.size);
    assert_eq!(after_err.version, before.version);
    let read = mem
        .read(a_url.clone(), ReadOptions::default())
        .await
        .unwrap();
    assert_eq!(collect_stream(read.stream).await.unwrap(), b"hello");

    // Growing within both limits succeeds and zero-extends.
    mem.set_len(a_url.clone(), 16).await.unwrap();
    let extended = mem
        .read(a_url.clone(), ReadOptions::default())
        .await
        .unwrap();
    let mut expected = b"hello".to_vec();
    expected.resize(16, 0);
    assert_eq!(collect_stream(extended.stream).await.unwrap(), expected);

    // Second file can take the remaining 8 bytes, but growing it past max_total_bytes fails.
    mem.write(
        b_url.clone(),
        bytes_stream(vec![1u8; 8]),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    let b_before = mem.stat(b_url.clone(), false).await.unwrap();
    let err = mem.set_len(b_url.clone(), 9).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);
    let b_after = mem.stat(b_url.clone(), false).await.unwrap();
    assert_eq!(b_after.size, b_before.size);
    assert_eq!(b_after.version, b_before.version);
}

#[tokio::test]
async fn set_len_reclaims_quota_on_shrink_and_handles_cow_shared_files() {
    let mem = MemoryFs::new()
        .with_max_file_bytes(20)
        .with_max_total_bytes(24);

    let a_url = Url::parse("memory:///a.bin").unwrap();
    let b_url = Url::parse("memory:///b.bin").unwrap();

    mem.write(
        a_url.clone(),
        bytes_stream(b"abcdefghij".to_vec()),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    // Copy shares backing Arc<Vec<u8>> (10 + 10 = 20 bytes total).
    mem.copy(a_url.clone(), b_url.clone(), false, false)
        .await
        .unwrap();

    // Growing b_url by 5 bytes would reach 25 > 24 -> rejected.
    let err = mem.set_len(b_url.clone(), 15).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);

    // Growing b_url by 4 bytes reaches 24 == max_total_bytes -> succeeds via COW without corrupting a_url.
    mem.set_len(b_url.clone(), 14).await.unwrap();
    let a_bytes = collect_stream(
        mem.read(a_url.clone(), ReadOptions::default())
            .await
            .unwrap()
            .stream,
    )
    .await
    .unwrap();
    let b_bytes = collect_stream(
        mem.read(b_url.clone(), ReadOptions::default())
            .await
            .unwrap()
            .stream,
    )
    .await
    .unwrap();
    assert_eq!(a_bytes, b"abcdefghij");
    assert_eq!(b_bytes, b"abcdefghij\0\0\0\0");

    // Shrinking a_url from 10 to 2 reclaims 8 bytes (total becomes 16), allowing b_url to grow to 20.
    mem.set_len(a_url.clone(), 2).await.unwrap();
    mem.set_len(b_url.clone(), 20).await.unwrap();
    assert_eq!(mem.stat(a_url, false).await.unwrap().size, 2);
    assert_eq!(mem.stat(b_url, false).await.unwrap().size, 20);
}

#[tokio::test]
async fn remove_reclaims_quota_for_files_and_recursive_directories() {
    let mem = MemoryFs::new()
        .with_max_file_bytes(16)
        .with_max_total_bytes(16);

    let dir_url = Url::parse("memory:///dir").unwrap();
    let f1_url = Url::parse("memory:///dir/one.bin").unwrap();
    let f2_url = Url::parse("memory:///dir/sub/two.bin").unwrap();
    let fresh_url = Url::parse("memory:///fresh.bin").unwrap();

    mem.mkdir(Url::parse("memory:///dir/sub").unwrap(), true)
        .await
        .unwrap();
    mem.write(
        f1_url.clone(),
        bytes_stream(vec![1u8; 8]),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    mem.write(
        f2_url.clone(),
        bytes_stream(vec![2u8; 8]),
        TransferOptions::default(),
    )
    .await
    .unwrap();

    // Quota is full (16/16).
    let err = mem
        .write(
            fresh_url.clone(),
            bytes_stream(vec![3u8; 1]),
            TransferOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);

    // Removing single file frees 8 bytes.
    mem.remove(f1_url, false).await.unwrap();
    mem.write(
        fresh_url.clone(),
        bytes_stream(vec![3u8; 8]),
        TransferOptions::default(),
    )
    .await
    .unwrap();

    // Quota is full again (8 + 8 = 16). Recursive remove of /dir frees the other 8 bytes.
    mem.remove(dir_url, true).await.unwrap();
    mem.write(
        Url::parse("memory:///other.bin").unwrap(),
        bytes_stream(vec![4u8; 8]),
        TransferOptions::default(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn bounded_write_and_append_enforce_quotas_and_reclaim_on_overwrite() {
    let mem = MemoryFs::new()
        .with_max_file_bytes(10)
        .with_max_total_bytes(15);

    let a_url = Url::parse("memory:///a.bin").unwrap();
    let b_url = Url::parse("memory:///b.bin").unwrap();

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

    // Write b_url (5 bytes -> total 15/15). Appending 1 byte to b_url exceeds max_total_bytes.
    mem.write(
        b_url.clone(),
        bytes_stream(b"abcde".to_vec()),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    let err = mem
        .write(
            b_url.clone(),
            bytes_stream(b"f".to_vec()),
            TransferOptions {
                append: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);

    // Overwriting a_url with a smaller payload (2 bytes) reclaims 8 bytes, so b_url can append 5 bytes.
    mem.write(
        a_url.clone(),
        bytes_stream(b"ok".to_vec()),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    mem.write(
        b_url.clone(),
        bytes_stream(b"fghij".to_vec()),
        TransferOptions {
            append: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let b_bytes = collect_stream(
        mem.read(b_url, ReadOptions::default())
            .await
            .unwrap()
            .stream,
    )
    .await
    .unwrap();
    assert_eq!(b_bytes, b"abcdefghij");
}

#[tokio::test]
async fn rename_overwrite_and_copy_enforce_and_reclaim_quotas() {
    let mem = MemoryFs::new()
        .with_max_file_bytes(12)
        .with_max_total_bytes(16);

    let small_url = Url::parse("memory:///small.bin").unwrap();
    let big_url = Url::parse("memory:///big.bin").unwrap();
    let copy_url = Url::parse("memory:///copy.bin").unwrap();

    mem.write(
        small_url.clone(),
        bytes_stream(vec![1u8; 4]),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    mem.write(
        big_url.clone(),
        bytes_stream(vec![2u8; 12]),
        TransferOptions::default(),
    )
    .await
    .unwrap();

    // Total is 16/16; copying small_url to a new file fails with Unknown.
    let err = mem
        .copy(small_url.clone(), copy_url.clone(), false, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);

    // Copying small_url over big_url replaces 12 bytes with 4 bytes (total becomes 8).
    mem.copy(small_url.clone(), big_url.clone(), false, false)
        .await
        .unwrap();
    // Now 8 bytes are free, so copying small_url to copy_url (4 bytes -> total 12) succeeds.
    mem.copy(small_url.clone(), copy_url.clone(), false, false)
        .await
        .unwrap();

    // Overwrite big_url to 8 bytes (total 4 + 8 + 4 = 16/16).
    mem.write(
        big_url.clone(),
        bytes_stream(vec![9u8; 8]),
        TransferOptions::default(),
    )
    .await
    .unwrap();

    // Rename small_url (4 bytes) over big_url (8 bytes): total drops from 16 to 8.
    mem.rename(small_url.clone(), big_url.clone())
        .await
        .unwrap();

    // Verify 8 bytes were reclaimed by writing an 8-byte file.
    mem.write(
        small_url,
        bytes_stream(vec![7u8; 8]),
        TransferOptions::default(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn populate_enforces_quotas_atomically_and_accounts_for_overwrites() {
    let mem = MemoryFs::new()
        .with_max_file_bytes(10)
        .with_max_total_bytes(15);

    // Single file exceeding max_file_bytes is rejected.
    let too_big_file = BTreeMap::from([("big.bin".to_owned(), MemoryTree::bytes(vec![0u8; 11]))]);
    let err = mem.populate("memory:", &too_big_file).unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);

    // Multi-file tree exceeding max_total_bytes is rejected without leaving partial entries.
    let too_big_total = BTreeMap::from([
        ("a.bin".to_owned(), MemoryTree::bytes(vec![1u8; 8])),
        ("b.bin".to_owned(), MemoryTree::bytes(vec![2u8; 8])),
    ]);
    let err = mem.populate("memory:", &too_big_total).unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);
    assert_eq!(
        mem.stat(Url::parse("memory:///a.bin").unwrap(), false)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotFound
    );

    // Valid populate (10 + 5 = 15/15).
    let valid = BTreeMap::from([
        ("a.bin".to_owned(), MemoryTree::bytes(vec![1u8; 10])),
        ("b.bin".to_owned(), MemoryTree::bytes(vec![2u8; 5])),
    ]);
    mem.populate("memory:", &valid).unwrap();

    // Populating an overwrite of a.bin with 2 bytes reclaims 8 bytes, allowing c.bin (8 bytes).
    let overwrite = BTreeMap::from([
        ("a.bin".to_owned(), MemoryTree::bytes(vec![3u8; 2])),
        ("c.bin".to_owned(), MemoryTree::bytes(vec![4u8; 8])),
    ]);
    mem.populate("memory:", &overwrite).unwrap();
    assert_eq!(
        mem.stat(Url::parse("memory:///c.bin").unwrap(), false)
            .await
            .unwrap()
            .size,
        8
    );
}

#[tokio::test]
async fn stream_write_bounded_by_max_total_bytes_stops_reading_early() {
    let mem = MemoryFs::new().with_max_total_bytes(1024);
    let url = Url::parse("memory:///oversized.bin").unwrap();

    let chunks_polled = Arc::new(AtomicUsize::new(0));
    let bytes_polled = Arc::new(AtomicUsize::new(0));
    let chunks_counter = Arc::clone(&chunks_polled);
    let bytes_counter = Arc::clone(&bytes_polled);

    // 64 chunks * 256 bytes = 16 KiB (> 1024 bytes, << 64 MiB default max_file_bytes).
    let stream: cordis_fs::ByteStream =
        Box::pin(futures_util::stream::unfold(0usize, move |idx| {
            let chunks_counter = Arc::clone(&chunks_counter);
            let bytes_counter = Arc::clone(&bytes_counter);
            async move {
                if idx >= 64 {
                    return None;
                }
                chunks_counter.fetch_add(1, Ordering::SeqCst);
                bytes_counter.fetch_add(256, Ordering::SeqCst);
                Some((Ok(vec![0xABu8; 256]), idx + 1))
            }
        }));

    let err = mem
        .write(url.clone(), stream, TransferOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);
    // 4 chunks fit (1024 bytes); the 5th chunk (1280 > 1024) triggers immediate rejection.
    assert_eq!(chunks_polled.load(Ordering::SeqCst), 5);
    assert_eq!(bytes_polled.load(Ordering::SeqCst), 1280);
    assert_eq!(
        mem.stat(url.clone(), false).await.unwrap_err().code,
        FsErrorCode::NotFound
    );

    // A stream at the exact 1024-byte quota still succeeds.
    mem.write(
        url.clone(),
        bytes_stream(vec![0xCDu8; 1024]),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(mem.stat(url, false).await.unwrap().size, 1024);
}

#[tokio::test]
async fn stream_write_with_zero_max_total_bytes_allows_empty_and_rejects_non_empty() {
    let mem = MemoryFs::new().with_max_total_bytes(0);
    let empty_url = Url::parse("memory:///empty.bin").unwrap();
    let nonempty_url = Url::parse("memory:///nonempty.bin").unwrap();

    // 0-byte writes succeed (both empty stream and stream yielding only empty chunks).
    mem.write(
        empty_url.clone(),
        bytes_stream(Vec::new()),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(mem.stat(empty_url.clone(), false).await.unwrap().size, 0);

    let zero_chunks: cordis_fs::ByteStream = Box::pin(futures_util::stream::iter(vec![
        Ok(Vec::new()),
        Ok(Vec::new()),
    ]));
    mem.write(empty_url.clone(), zero_chunks, TransferOptions::default())
        .await
        .unwrap();
    assert_eq!(mem.stat(empty_url, false).await.unwrap().size, 0);

    // Non-empty stream is rejected on the very first non-empty chunk without polling further.
    let chunks_polled = Arc::new(AtomicUsize::new(0));
    let chunks_counter = Arc::clone(&chunks_polled);
    let stream: cordis_fs::ByteStream =
        Box::pin(futures_util::stream::unfold(0usize, move |idx| {
            let chunks_counter = Arc::clone(&chunks_counter);
            async move {
                if idx >= 8 {
                    return None;
                }
                chunks_counter.fetch_add(1, Ordering::SeqCst);
                Some((Ok(vec![1u8; 1]), idx + 1))
            }
        }));

    let err = mem
        .write(nonempty_url.clone(), stream, TransferOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);
    assert_eq!(chunks_polled.load(Ordering::SeqCst), 1);
    assert_eq!(
        mem.stat(nonempty_url, false).await.unwrap_err().code,
        FsErrorCode::NotFound
    );
}
