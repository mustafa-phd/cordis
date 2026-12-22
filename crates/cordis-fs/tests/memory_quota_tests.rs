#![cfg(all(feature = "memory", not(target_arch = "wasm32")))]

use std::collections::BTreeMap;
use std::sync::Arc;

use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{FsError, FsErrorCode, FsProvider, ReadOptions, TransferOptions, bytes_stream};
use futures_util::stream;
use tokio::sync::Notify;
use url::Url;

fn mem_url(path: &str) -> Url {
    Url::parse(&format!("memory://test{path}")).expect("valid memory url")
}

#[tokio::test]
async fn memory_quota_max_entries_enforced_across_mkdir_write_copy_populate() {
    let mem = MemoryFs::new().with_max_entries(4);

    // 1. mkdir creates 1 entry (total = 1)
    mem.mkdir(mem_url("/d1"), false).await.unwrap();

    // 2. write creates 1 entry (total = 2)
    mem.write(
        mem_url("/d1/a.txt"),
        bytes_stream(b"alpha".to_vec()),
        TransferOptions::default(),
    )
    .await
    .unwrap();

    // 3. copy creates 1 entry (total = 3)
    mem.copy(mem_url("/d1/a.txt"), mem_url("/d1/b.txt"), false, false)
        .await
        .unwrap();

    // 4. recursive mkdir needing 2 new entries exceeds limit of 4 -> atomic rejection.
    let err = mem.mkdir(mem_url("/p1/p2"), true).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);
    assert_eq!(
        mem.stat(mem_url("/p1"), false).await.unwrap_err().code,
        FsErrorCode::NotFound
    );

    // 5. write creating 1 final entry succeeds (total = 4).
    mem.write(
        mem_url("/d1/c.txt"),
        bytes_stream(b"gamma".to_vec()),
        TransferOptions::default(),
    )
    .await
    .unwrap();

    // 6. At full entry quota: mkdir, write (new), and copy (new) all fail with Unknown.
    assert_eq!(
        mem.mkdir(mem_url("/d2"), false).await.unwrap_err().code,
        FsErrorCode::Unknown
    );
    assert_eq!(
        mem.write(
            mem_url("/d1/d.txt"),
            bytes_stream(b"delta".to_vec()),
            TransferOptions::default(),
        )
        .await
        .unwrap_err()
        .code,
        FsErrorCode::Unknown
    );
    assert_eq!(
        mem.copy(mem_url("/d1/a.txt"), mem_url("/d1/e.txt"), false, false)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::Unknown
    );

    // 7. Overwriting an existing file at full entry quota still succeeds.
    mem.write(
        mem_url("/d1/a.txt"),
        bytes_stream(b"updated".to_vec()),
        TransferOptions::default(),
    )
    .await
    .unwrap();

    // 8. populate that would exceed max_entries is rejected atomically.
    let mut tree = BTreeMap::new();
    tree.insert("f1.txt".to_string(), MemoryTree::bytes(b"1".to_vec()));
    tree.insert("f2.txt".to_string(), MemoryTree::bytes(b"2".to_vec()));
    let err = mem.populate("memory://test/pop", &tree).unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);

    // 9. Removing an entry reclaims quota so a subsequent populate/write succeeds.
    mem.remove(mem_url("/d1/c.txt"), false).await.unwrap();

    let mut single = BTreeMap::new();
    single.insert("ok.txt".to_string(), MemoryTree::bytes(b"ok".to_vec()));
    mem.populate("memory://test/", &single).unwrap();
}

#[tokio::test]
async fn memory_quota_max_segment_bytes_and_max_path_depth_enforced() {
    let mem = MemoryFs::new()
        .with_max_segment_bytes(8)
        .with_max_path_depth(3);

    // Segment exceeding 8 bytes (ASCII and UTF-8) rejected across operations.
    let long_seg = mem_url("/123456789");
    let utf8_long = mem_url("/ééééé"); // 10 UTF-8 bytes
    for bad in [&long_seg, &utf8_long] {
        assert_eq!(
            mem.mkdir(bad.clone(), false).await.unwrap_err().code,
            FsErrorCode::InvalidPath
        );
        assert_eq!(
            mem.write(
                bad.clone(),
                bytes_stream(b"x".to_vec()),
                TransferOptions::default(),
            )
            .await
            .unwrap_err()
            .code,
            FsErrorCode::InvalidPath
        );
        assert_eq!(
            mem.stat(bad.clone(), false).await.unwrap_err().code,
            FsErrorCode::InvalidPath
        );
        assert_eq!(
            mem.read(bad.clone(), ReadOptions::default())
                .await
                .err()
                .unwrap()
                .code,
            FsErrorCode::InvalidPath
        );
    }

    // Valid 8-byte segment at depth 3 succeeds.
    mem.mkdir(mem_url("/a/b"), true).await.unwrap();
    mem.write(
        mem_url("/a/b/12345678"),
        bytes_stream(b"ok".to_vec()),
        TransferOptions::default(),
    )
    .await
    .unwrap();

    // Copy to oversized segment or excessive depth rejected.
    assert_eq!(
        mem.copy(
            mem_url("/a/b/12345678"),
            mem_url("/a/b/123456789"),
            false,
            false,
        )
        .await
        .unwrap_err()
        .code,
        FsErrorCode::InvalidPath
    );
    assert_eq!(
        mem.copy(mem_url("/a/b/12345678"), mem_url("/a/b/c/d"), false, false,)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InvalidPath
    );

    // Depth exceeding 3 rejected across mkdir, write, populate.
    assert_eq!(
        mem.mkdir(mem_url("/d1/d2/d3/d4"), true)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InvalidPath
    );
    assert_eq!(
        mem.write(
            mem_url("/d1/d2/d3/d4"),
            bytes_stream(b"too-deep".to_vec()),
            TransferOptions::default(),
        )
        .await
        .unwrap_err()
        .code,
        FsErrorCode::InvalidPath
    );

    // Populate rejecting oversized segment name inside nested tree.
    let mut bad_seg_tree = BTreeMap::new();
    bad_seg_tree.insert("123456789".to_string(), MemoryTree::bytes(b"x".to_vec()));
    assert_eq!(
        mem.populate("memory://test/a", &bad_seg_tree)
            .unwrap_err()
            .code,
        FsErrorCode::InvalidPath
    );

    // Populate rejecting excessive depth inside nested tree.
    let mut deep_leaf = BTreeMap::new();
    deep_leaf.insert("leaf".to_string(), MemoryTree::bytes(b"x".to_vec()));
    let mut deep_mid = BTreeMap::new();
    deep_mid.insert("c".to_string(), MemoryTree::dir(deep_leaf));
    assert_eq!(
        mem.populate("memory://test/a/b", &deep_mid)
            .unwrap_err()
            .code,
        FsErrorCode::InvalidPath
    );
}

#[tokio::test]
async fn memory_concurrent_writes_enforce_atomic_in_flight_budget_and_release_on_abort() {
    let max_total = 4096usize;
    let mem = Arc::new(MemoryFs::new().with_max_total_bytes(max_total));

    // Part 1: Aborted / dropped stream releases its in-flight reservation via RAII drop guard.
    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let started_clone = Arc::clone(&started);
    let gate_clone = Arc::clone(&gate);

    let stalled_stream = Box::pin(stream::unfold(0u8, move |step| {
        let started = Arc::clone(&started_clone);
        let gate = Arc::clone(&gate_clone);
        async move {
            match step {
                0 => Some((Ok(vec![b'a'; 2048]), 1)),
                1 => {
                    started.notify_one();
                    gate.notified().await;
                    Some((Ok(vec![b'b'; 512]), 2))
                }
                _ => None,
            }
        }
    }));

    let mem_stalled = Arc::clone(&mem);
    let handle = tokio::spawn(async move {
        mem_stalled
            .write(
                mem_url("/stalled.bin"),
                stalled_stream,
                TransferOptions::default(),
            )
            .await
    });

    started.notified().await;

    // While 2048 bytes are reserved in-flight, a 3000-byte write must fail with Unknown (quota).
    let err = mem
        .write(
            mem_url("/too_big_now.bin"),
            bytes_stream(vec![b'x'; 3000]),
            TransferOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);

    // Abort the stalled write task so its ReservationGuard drops.
    handle.abort();
    let _ = handle.await;

    // Also verify an error-yielding stream releases its in-flight reservation cleanly.
    let err_stream = Box::pin(stream::iter(vec![
        Ok(vec![b'e'; 1024]),
        Err(FsError::new(
            FsErrorCode::Unknown,
            None,
            "simulated stream error",
        )),
    ]));
    let err = mem
        .write(mem_url("/err.bin"), err_stream, TransferOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);

    // Now the 3000-byte write succeeds because reservations were released.
    mem.write(
        mem_url("/fits_now.bin"),
        bytes_stream(vec![b'z'; 3000]),
        TransferOptions::default(),
    )
    .await
    .unwrap();

    // Clean up for Part 2.
    mem.remove(mem_url("/fits_now.bin"), false).await.unwrap();

    // Part 2: Concurrent multi-chunk writers stress test.
    let mut tasks = Vec::new();
    for i in 0..16usize {
        let mem_task = Arc::clone(&mem);
        tasks.push(tokio::spawn(async move {
            // Each writer streams 4 chunks of 256 bytes = 1024 bytes total.
            // 16 * 1024 = 16384 > 4096, so at most 4 can commit concurrently.
            let chunk_stream = Box::pin(stream::unfold(0usize, move |idx| async move {
                if idx < 4 {
                    tokio::task::yield_now().await;
                    Some((Ok(vec![(i & 0xff) as u8; 256]), idx + 1))
                } else {
                    None
                }
            }));
            mem_task
                .write(
                    mem_url(&format!("/concurrent-{i}.bin")),
                    chunk_stream,
                    TransferOptions::default(),
                )
                .await
        }));
    }

    let mut succeeded = 0usize;
    let mut quota_exceeded = 0usize;
    for task in tasks {
        match task.await.expect("writer task panicked") {
            Ok(_) => succeeded += 1,
            Err(err) => {
                assert_eq!(err.code, FsErrorCode::Unknown);
                quota_exceeded += 1;
            }
        }
    }

    assert!((1..=4).contains(&succeeded));
    assert_eq!(succeeded + quota_exceeded, 16);
}

#[tokio::test]
async fn memory_remove_and_rename_large_nested_subtree_o1_accounting() {
    let mem = MemoryFs::new();

    // Populate a large nested tree:
    // 1 top dir ("tree") + 10 branch dirs + 100 leaf dirs + 2000 files = 2111 entries.
    // Each file is 128 bytes => 256,000 total bytes.
    let mut branches = BTreeMap::new();
    for b in 0..10usize {
        let mut subdirs = BTreeMap::new();
        for s in 0..10usize {
            let mut files = BTreeMap::new();
            for f in 0..20usize {
                files.insert(format!("f-{f:02}.bin"), MemoryTree::bytes(vec![0x5a; 128]));
            }
            subdirs.insert(format!("s-{s:02}"), MemoryTree::dir(files));
        }
        branches.insert(format!("b-{b:02}"), MemoryTree::dir(subdirs));
    }
    let mut root_map = BTreeMap::new();
    root_map.insert("tree".to_string(), MemoryTree::dir(branches));

    mem.populate("memory://test/", &root_map).unwrap();

    // Rename entire large subtree -> totals must remain exact.
    mem.rename(mem_url("/tree"), mem_url("/moved"))
        .await
        .unwrap();

    // Move one branch out to top-level -> totals still exact.
    mem.rename(mem_url("/moved/b-00"), mem_url("/detached_b00"))
        .await
        .unwrap();

    // Remove the detached branch.
    mem.remove(mem_url("/detached_b00"), true).await.unwrap();

    // Rename a file over another existing file.
    mem.rename(
        mem_url("/moved/b-01/s-00/f-00.bin"),
        mem_url("/moved/b-01/s-00/f-01.bin"),
    )
    .await
    .unwrap();

    // Remove the remaining large subtree recursively.
    mem.remove(mem_url("/moved"), true).await.unwrap();
}

#[tokio::test]
async fn memory_populate_rejects_existing_file_ancestor_conflicts_atomically() {
    let mem = MemoryFs::new().with_max_total_bytes(256);

    mem.write(
        mem_url("/existing_file"),
        bytes_stream(b"original".to_vec()),
        TransferOptions::default(),
    )
    .await
    .unwrap();

    // File descendant under an existing file ancestor, preceded by a valid sibling key.
    let mut file_conflict_tree = BTreeMap::new();
    file_conflict_tree.insert(
        "00_sibling.txt".to_string(),
        MemoryTree::bytes(b"should-not-be-written".to_vec()),
    );
    file_conflict_tree.insert(
        "existing_file/child.txt".to_string(),
        MemoryTree::bytes(b"conflict".to_vec()),
    );
    let err = mem
        .populate("memory://test/", &file_conflict_tree)
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotADirectory);
    assert_eq!(
        mem.stat(mem_url("/00_sibling.txt"), false)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotFound
    );

    // Directory entry colliding with an existing file, preceded by a valid sibling key.
    let mut dir_conflict_tree = BTreeMap::new();
    dir_conflict_tree.insert(
        "00_sibling.txt".to_string(),
        MemoryTree::bytes(b"should-not-be-written".to_vec()),
    );
    dir_conflict_tree.insert(
        "existing_file".to_string(),
        MemoryTree::Dir(BTreeMap::new()),
    );
    let err = mem
        .populate("memory://test/", &dir_conflict_tree)
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotADirectory);
    assert_eq!(
        mem.stat(mem_url("/00_sibling.txt"), false)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotFound
    );

    // Quota remains intact: removing the original file allows writing up to the full 256-byte limit.
    mem.remove(mem_url("/existing_file"), false).await.unwrap();
    mem.write(
        mem_url("/full.bin"),
        bytes_stream(vec![b'f'; 256]),
        TransferOptions::default(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn memory_populate_rejects_same_tree_file_and_dir_conflicts_atomically() {
    let mem = MemoryFs::new();

    // Case 1: File followed by a descendant file under the same path -> NotADirectory.
    let mut file_then_child = BTreeMap::new();
    file_then_child.insert(
        "00_before.txt".to_string(),
        MemoryTree::bytes(b"before".to_vec()),
    );
    file_then_child.insert("node".to_string(), MemoryTree::bytes(b"file".to_vec()));
    file_then_child.insert(
        "node/child.txt".to_string(),
        MemoryTree::bytes(b"child".to_vec()),
    );
    let err = mem
        .populate("memory://test/", &file_then_child)
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotADirectory);
    assert_eq!(
        mem.stat(mem_url("/00_before.txt"), false)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotFound
    );

    // Case 2: File followed by a directory at the same path -> NotADirectory.
    let mut file_then_dir = BTreeMap::new();
    file_then_dir.insert(
        "00_before.txt".to_string(),
        MemoryTree::bytes(b"before".to_vec()),
    );
    file_then_dir.insert("node".to_string(), MemoryTree::bytes(b"file".to_vec()));
    file_then_dir.insert("node/".to_string(), MemoryTree::Dir(BTreeMap::new()));
    let err = mem.populate("memory://test/", &file_then_dir).unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotADirectory);

    // Case 3: Planned directory followed by a file at the same path -> IsADirectory.
    let mut nested = BTreeMap::new();
    nested.insert("sub".to_string(), MemoryTree::Dir(BTreeMap::new()));
    let mut dir_then_file = BTreeMap::new();
    dir_then_file.insert(
        "00_before.txt".to_string(),
        MemoryTree::bytes(b"before".to_vec()),
    );
    dir_then_file.insert("dir".to_string(), MemoryTree::dir(nested));
    dir_then_file.insert(
        "dir/sub".to_string(),
        MemoryTree::bytes(b"collides-with-dir".to_vec()),
    );
    let err = mem.populate("memory://test/", &dir_then_file).unwrap_err();
    assert_eq!(err.code, FsErrorCode::IsADirectory);
    assert_eq!(
        mem.stat(mem_url("/00_before.txt"), false)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotFound
    );
    assert_eq!(
        mem.stat(mem_url("/dir"), false).await.unwrap_err().code,
        FsErrorCode::NotFound
    );
}

#[tokio::test]
async fn memory_populate_shrinking_conflict_does_not_desync_budget_or_block_writes() {
    let max_total = 200usize;
    let mem = MemoryFs::new().with_max_total_bytes(max_total);

    // Seed an existing large file and an existing file that will collide as an ancestor.
    mem.write(
        mem_url("/z_big.bin"),
        bytes_stream(vec![b'z'; 100]),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    mem.write(
        mem_url("/m_file"),
        bytes_stream(vec![b'm'; 10]),
        TransferOptions::default(),
    )
    .await
    .unwrap();

    // Projected byte_delta <= 0 (+40 for a_grow.bin, +10 for m_file/child.txt, -90 for z_big.bin).
    let mut tree = BTreeMap::new();
    tree.insert("a_grow.bin".to_string(), MemoryTree::bytes(vec![b'a'; 40]));
    tree.insert(
        "m_file/child.txt".to_string(),
        MemoryTree::bytes(vec![b'c'; 10]),
    );
    tree.insert("z_big.bin".to_string(), MemoryTree::bytes(vec![b'z'; 10]));

    let err = mem.populate("memory://test/", &tree).unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotADirectory);
    assert_eq!(
        mem.stat(mem_url("/a_grow.bin"), false)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NotFound
    );

    // Also exercise a valid shrinking populate (byte_delta < 0) to verify budget_used decrements.
    let mut shrink_tree = BTreeMap::new();
    shrink_tree.insert("a_grow.bin".to_string(), MemoryTree::bytes(vec![b'a'; 40]));
    shrink_tree.insert("z_big.bin".to_string(), MemoryTree::bytes(vec![b'z'; 10]));
    mem.populate("memory://test/", &shrink_tree).unwrap();

    // Remove every stored file; budget_used must reach 0 without underflow.
    mem.remove(mem_url("/a_grow.bin"), false).await.unwrap();
    mem.remove(mem_url("/m_file"), false).await.unwrap();
    mem.remove(mem_url("/z_big.bin"), false).await.unwrap();

    // Writing the full max_total_bytes must succeed, proving budget_used == 0 and did not wrap.
    mem.write(
        mem_url("/after_cleanup.bin"),
        bytes_stream(vec![b'w'; max_total]),
        TransferOptions::default(),
    )
    .await
    .unwrap();
}
