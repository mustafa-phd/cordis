#![cfg(all(feature = "memory", not(target_arch = "wasm32")))]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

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
    assert_eq!(mem.debug_accounting().1, 1);

    // 2. write creates 1 entry (total = 2)
    mem.write(
        mem_url("/d1/a.txt"),
        bytes_stream(b"alpha".to_vec()),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(mem.debug_accounting().1, 2);

    // 3. copy creates 1 entry (total = 3)
    mem.copy(mem_url("/d1/a.txt"), mem_url("/d1/b.txt"), false, false)
        .await
        .unwrap();
    assert_eq!(mem.debug_accounting().1, 3);

    // 4. recursive mkdir needing 2 new entries exceeds limit of 4 -> atomic rejection.
    let err = mem.mkdir(mem_url("/p1/p2"), true).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);
    assert_eq!(mem.debug_accounting().1, 3);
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
    assert_eq!(mem.debug_accounting().1, 4);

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
    assert_eq!(mem.debug_accounting().1, 4);

    // 8. populate that would exceed max_entries is rejected atomically.
    let mut tree = BTreeMap::new();
    tree.insert("f1.txt".to_string(), MemoryTree::bytes(b"1".to_vec()));
    tree.insert("f2.txt".to_string(), MemoryTree::bytes(b"2".to_vec()));
    let err = mem.populate("memory://test/pop", &tree).unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);
    assert_eq!(mem.debug_accounting().1, 4);

    // 9. Removing an entry reclaims quota so a subsequent populate/write succeeds.
    mem.remove(mem_url("/d1/c.txt"), false).await.unwrap();
    assert_eq!(mem.debug_accounting().1, 3);

    let mut single = BTreeMap::new();
    single.insert("ok.txt".to_string(), MemoryTree::bytes(b"ok".to_vec()));
    mem.populate("memory://test/", &single).unwrap();
    assert_eq!(mem.debug_accounting().1, 4);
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
    // Wait until the first 2048-byte chunk has been reserved in-flight.
    let (_, _, in_flight) = mem.debug_accounting();
    assert_eq!(in_flight, 2048);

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

    let (committed, entries, in_flight_after_abort) = mem.debug_accounting();
    assert_eq!(committed, 0);
    assert_eq!(entries, 0);
    assert_eq!(in_flight_after_abort, 0);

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
    assert_eq!(mem.debug_accounting(), (0, 0, 0));

    // Now the 3000-byte write succeeds because reservations were released.
    mem.write(
        mem_url("/fits_now.bin"),
        bytes_stream(vec![b'z'; 3000]),
        TransferOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(mem.debug_accounting(), (3000, 1, 0));

    // Clean up for Part 2.
    mem.remove(mem_url("/fits_now.bin"), false).await.unwrap();
    assert_eq!(mem.debug_accounting(), (0, 0, 0));

    // Part 2: Concurrent multi-chunk writers stress test.
    let done = Arc::new(AtomicBool::new(false));
    let done_monitor = Arc::clone(&done);
    let mem_monitor = Arc::clone(&mem);
    let monitor = tokio::spawn(async move {
        while !done_monitor.load(Ordering::Relaxed) {
            let (committed, _, in_flight) = mem_monitor.debug_accounting();
            assert!(
                committed + in_flight <= max_total,
                "budget exceeded: committed={committed} + in_flight={in_flight} > {max_total}"
            );
            tokio::task::yield_now().await;
        }
    });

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

    done.store(true, Ordering::Relaxed);
    monitor.await.expect("monitor task panicked");

    assert!((1..=4).contains(&succeeded));
    assert_eq!(succeeded + quota_exceeded, 16);
    let (final_committed, final_entries, final_in_flight) = mem.debug_accounting();
    assert_eq!(final_in_flight, 0);
    assert_eq!(final_committed, succeeded * 1024);
    assert_eq!(final_entries, succeeded);
    assert!(final_committed <= max_total);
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

    let expected_files = 10 * 10 * 20;
    let expected_bytes = expected_files * 128;
    let expected_entries = 1 + 10 + 100 + expected_files;
    assert_eq!(
        mem.debug_accounting(),
        (expected_bytes, expected_entries, 0)
    );

    // Rename entire large subtree -> totals must remain exact.
    mem.rename(mem_url("/tree"), mem_url("/moved"))
        .await
        .unwrap();
    assert_eq!(
        mem.debug_accounting(),
        (expected_bytes, expected_entries, 0)
    );

    // Move one branch out to top-level -> totals still exact.
    mem.rename(mem_url("/moved/b-00"), mem_url("/detached_b00"))
        .await
        .unwrap();
    assert_eq!(
        mem.debug_accounting(),
        (expected_bytes, expected_entries, 0)
    );

    // Remove the detached branch (1 branch + 10 subdirs + 200 files = 211 entries, 25,600 bytes).
    mem.remove(mem_url("/detached_b00"), true).await.unwrap();
    let b00_entries = 1 + 10 + 200;
    let b00_bytes = 200 * 128;
    assert_eq!(
        mem.debug_accounting(),
        (
            expected_bytes - b00_bytes,
            expected_entries - b00_entries,
            0
        )
    );

    // Rename a file over another existing file -> replaced file bytes & entry reclaimed.
    mem.rename(
        mem_url("/moved/b-01/s-00/f-00.bin"),
        mem_url("/moved/b-01/s-00/f-01.bin"),
    )
    .await
    .unwrap();
    assert_eq!(
        mem.debug_accounting(),
        (
            expected_bytes - b00_bytes - 128,
            expected_entries - b00_entries - 1,
            0
        )
    );

    // Remove the remaining large subtree recursively -> everything reclaimed to (0, 0, 0).
    mem.remove(mem_url("/moved"), true).await.unwrap();
    assert_eq!(mem.debug_accounting(), (0, 0, 0));
}
