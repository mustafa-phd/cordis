use futures_util::{StreamExt, stream};

use crate::{
    AccessMode, ByteStream, CopyOptions, FsErrorCode, GlobOptions, MkdirOptions, RemoveOptions,
    StatOptions, WalkOptions, WriteOptions,
};

use super::harness::{ConformanceHarness, assert_code, blob_slice};

// ============================================================================
// 13. slice
// ============================================================================

pub async fn slice_reads_range_with_blob_semantics(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let content = "0123456789";
    f.write_text("a.txt", content).await;
    let file = f.fs.file(f.url("a.txt")).unwrap();
    let ranges: &[(Option<i64>, Option<i64>)] = &[
        (None, None),
        (Some(2), None),
        (Some(2), Some(5)),
        (Some(-3), None),
        (Some(-5), Some(-2)),
        (Some(3), Some(-2)),
        (Some(-20), Some(2)),
        (Some(8), Some(-5)),
        (Some(5), Some(2)),
        (Some(20), None),
        (Some(0), Some(20)),
        (Some(10), None),
        (Some(1i64 << 53), None),
        (Some(0), Some(1i64 << 60)),
        (Some(-(1i64 << 60)), None),
    ];
    for &(start, end) in ranges {
        let actual = file.slice(start, end).bytes(None).await.unwrap();
        let expected = blob_slice(content.as_bytes(), start, end);
        assert_eq!(actual, expected, "slice({start:?}, {end:?})");
    }
}

pub async fn slice_reads_slice_of_slice(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let content = "0123456789";
    f.write_text("a.txt", content).await;
    let file = f.fs.file(f.url("a.txt")).unwrap();
    let chains: &[&[(Option<i64>, Option<i64>)]] = &[
        &[(Some(2), Some(8)), (Some(1), Some(3))],
        &[(Some(-6), None), (Some(-3), Some(-1))],
        &[(Some(2), None), (Some(-3), None)],
        &[(Some(1), Some(-1)), (Some(2), Some(100))],
        &[(Some(5), Some(2)), (Some(0), Some(1))],
        &[(Some(1), None), (Some(1), None), (Some(1), Some(3))],
        &[(Some((1i64 << 53) - 1), None), (Some(1), None)],
    ];
    for chain in chains {
        let mut cur_file = file.clone();
        let mut expected = content.as_bytes().to_vec();
        for &(start, end) in *chain {
            cur_file = cur_file.slice(start, end);
            expected = blob_slice(&expected, start, end);
        }
        assert_eq!(
            cur_file.bytes(None).await.unwrap(),
            expected,
            "chain {chain:?}"
        );
    }
}

pub async fn slice_reads_range_of_multi_chunk_content(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let bytes: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
    f.write_bytes("a.bin", bytes.clone()).await;
    let file = f.fs.file(f.url("a.bin")).unwrap();
    assert_eq!(
        file.slice(Some(70_000), Some(140_000))
            .bytes(None)
            .await
            .unwrap(),
        bytes[70_000..140_000]
    );
    assert_eq!(
        file.slice(Some(-70_000), None).bytes(None).await.unwrap(),
        bytes[(bytes.len() - 70_000)..]
    );
}

pub async fn slice_fails_on_missing_file_or_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    for (start, end) in [(Some(1), Some(2)), (Some(0), Some(0)), (Some(-2), None)] {
        assert_code(
            f.fs.file(f.url("missing.txt"))
                .unwrap()
                .slice(start, end)
                .text(None)
                .await,
            &[FsErrorCode::NotFound],
        );
        assert_code(
            f.fs.file(f.url("dir"))
                .unwrap()
                .slice(start, end)
                .text(None)
                .await,
            &[FsErrorCode::IsADirectory],
        );
    }
}

pub async fn slice_rejects_write_to_slice(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "0123456789").await;
    assert_code(
        f.fs.file(f.url("a.txt"))
            .unwrap()
            .slice(Some(1), None)
            .write("foo", WriteOptions::default())
            .await,
        &[FsErrorCode::InvalidPath],
    );
    assert_eq!(f.text("a.txt").await, "0123456789");
}

// ============================================================================
// 14. location
// ============================================================================

pub async fn location_does_not_apply_directory_ops_to_file(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    let dir = f.url("a.txt/");
    assert_code(
        f.fs.file(dir.clone()).unwrap().text(None).await,
        &[FsErrorCode::IsADirectory],
    );
    assert_code(
        f.fs.file(dir.clone())
            .unwrap()
            .write("bar", WriteOptions::default())
            .await,
        &[FsErrorCode::IsADirectory],
    );
    assert_code(
        f.fs.access(dir.clone(), AccessMode::Write).await,
        &[FsErrorCode::NotADirectory],
    );
    assert_code(
        f.fs.stat(dir.clone(), StatOptions::default()).await,
        &[FsErrorCode::NotADirectory],
    );
    assert_code(
        f.fs.dir(dir.clone()).unwrap().list().await.map(|_| ()),
        &[FsErrorCode::NotADirectory],
    );
    assert_code(
        f.fs.rename(dir.clone(), f.url("b.txt")).await,
        &[FsErrorCode::NotADirectory],
    );
    assert_code(
        f.fs.copy(dir.clone(), f.url("b.txt"), CopyOptions::default())
            .await,
        &[FsErrorCode::NotADirectory],
    );
    assert_code(
        f.fs.remove(dir, RemoveOptions::default()).await,
        &[FsErrorCode::NotADirectory],
    );
    assert_eq!(f.text("a.txt").await, "foo");
}

// =========================================================================
// 15. append
// =========================================================================

pub async fn append_creates_missing_and_appends_multiple_writes(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let file = f.fs.file(f.url("log.txt")).unwrap();

    file.append("hello", WriteOptions::default()).await.unwrap();
    assert_eq!(f.text("log.txt").await, "hello");

    f.fs.append_file(f.url("log.txt"), ", ", WriteOptions::default())
        .await
        .unwrap();
    let chunks: ByteStream = Box::pin(stream::iter(vec![Ok(b"world".to_vec()), Ok(b"!".to_vec())]));
    file.append(chunks, WriteOptions::default()).await.unwrap();
    assert_eq!(f.text("log.txt").await, "hello, world!");
}

pub async fn append_rejects_atomic_sliced_and_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "abc").await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();

    assert_code(
        f.fs.append_file(
            f.url("a.txt"),
            "def",
            WriteOptions {
                atomic: true,
                ..WriteOptions::default()
            },
        )
        .await,
        &[FsErrorCode::InvalidPath],
    );
    assert_code(
        f.fs.file(f.url("a.txt"))
            .unwrap()
            .slice(Some(0), Some(2))
            .append("def", WriteOptions::default())
            .await,
        &[FsErrorCode::InvalidPath],
    );
    assert_code(
        f.fs.append_file(f.url("dir"), "def", WriteOptions::default())
            .await,
        &[FsErrorCode::IsADirectory],
    );
    assert_eq!(f.text("a.txt").await, "abc");
}

pub async fn append_supports_conditional_if_match(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.conditional.write {
        return;
    }
    f.write_text("ver.txt", "line1\n").await;
    let v1 = f.version("ver.txt").await;

    f.fs.append_file(
        f.url("ver.txt"),
        "line2\n",
        WriteOptions {
            if_match: Some(v1.clone()),
            ..WriteOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(f.text("ver.txt").await, "line1\nline2\n");

    // Stale version fails with VersionMismatch without modifying file.
    assert_code(
        f.fs.append_file(
            f.url("ver.txt"),
            "line3\n",
            WriteOptions {
                if_match: Some(v1),
                ..WriteOptions::default()
            },
        )
        .await,
        &[FsErrorCode::VersionMismatch],
    );
    assert_eq!(f.text("ver.txt").await, "line1\nline2\n");
}

// =========================================================================
// 16. walk and glob
// =========================================================================

pub async fn walk_streams_nested_entries_with_depth_and_entry_caps(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("root/a.txt", "a").await;
    f.write_text("root/.hidden", "h").await;
    f.write_text("root/sub/b.txt", "b").await;
    f.write_text("root/sub/deep/c.txt", "c").await;

    // Full walk includes directories and dotfiles by default.
    let mut all: Vec<String> =
        f.fs.walk(f.url("root"), WalkOptions::default())
            .unwrap()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(|r| r.unwrap().relative_path)
            .collect();
    all.sort();
    assert_eq!(
        all,
        vec![
            ".hidden",
            "a.txt",
            "sub",
            "sub/b.txt",
            "sub/deep",
            "sub/deep/c.txt",
        ]
    );

    // Depth cap = 1 yields only direct children.
    let mut depth1: Vec<String> =
        f.fs.walk(
            f.url("root"),
            WalkOptions {
                max_depth: Some(1),
                dot: false,
                ..WalkOptions::default()
            },
        )
        .unwrap()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|r| r.unwrap().relative_path)
        .collect();
    depth1.sort();
    assert_eq!(depth1, vec!["a.txt", "sub"]);

    // Entry cap = 2 stops cleanly after 2 entries.
    let capped: Vec<_> =
        f.fs.dir(f.url("root"))
            .unwrap()
            .walk(WalkOptions {
                max_entries: Some(2),
                include_dirs: false,
                ..WalkOptions::default()
            })
            .unwrap()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
    assert_eq!(capped.len(), 2);
}

pub async fn glob_matches_include_exclude_dotfiles_and_percent_encoded_names(
    h: &dyn ConformanceHarness,
) {
    let f = h.setup().await;
    f.write_text("ws/src/lib.rs", "lib").await;
    f.write_text("ws/src/nested/mod.rs", "mod").await;
    f.write_text("ws/src/target/gen.rs", "gen").await;
    f.write_text("ws/src/.secret.rs", "sec").await;
    f.write_text("ws/docs/readme.md", "doc").await;
    f.write_text("ws/special/a%20%23%25b.txt", "enc").await;

    // Include src/**/*.rs, exclude **/target/**, default dot=false.
    let mut matched: Vec<String> =
        f.fs.glob(
            f.url("ws"),
            GlobOptions::pattern("src/**/*.rs").with_exclude(["**/target/**"]),
        )
        .unwrap()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|r| r.unwrap().relative_path)
        .collect();
    matched.sort();
    assert_eq!(matched, vec!["src/lib.rs", "src/nested/mod.rs"]);

    // With dot=true, dotfiles are included.
    let mut with_dot: Vec<String> =
        f.fs.dir(f.url("ws"))
            .unwrap()
            .glob(
                GlobOptions::pattern("src/**/*.rs")
                    .with_exclude(["**/target/**"])
                    .with_dot(true),
            )
            .unwrap()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(|r| r.unwrap().relative_path)
            .collect();
    with_dot.sort();
    assert_eq!(
        with_dot,
        vec!["src/.secret.rs", "src/lib.rs", "src/nested/mod.rs"]
    );

    // Percent-encoded filename round-trips cleanly.
    let enc_entries: Vec<_> =
        f.fs.glob(f.url("ws"), GlobOptions::pattern("special/*.txt"))
            .unwrap()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
    assert_eq!(enc_entries.len(), 1);
    assert_eq!(enc_entries[0].name, "a #%b.txt");
    assert_eq!(enc_entries[0].relative_path, "special/a #%b.txt");
    assert_eq!(
        f.fs.file(enc_entries[0].url.clone())
            .unwrap()
            .text(None)
            .await
            .unwrap(),
        "enc"
    );
}

pub async fn walk_and_glob_symlink_default_and_cycle_detection(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink {
        return;
    }
    f.write_text("tree/real/file.txt", "ok").await;
    f.fs.symlink("real", f.url("tree/link_to_real"))
        .await
        .unwrap();
    f.fs.symlink(".", f.url("tree/self_loop")).await.unwrap();

    // Default follow_symlinks=false reports symlinks as Symlink and does not descend or loop.
    let entries: Vec<_> =
        f.fs.walk(f.url("tree"), WalkOptions::default())
            .unwrap()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
    assert!(
        entries
            .iter()
            .any(|e| e.relative_path == "self_loop" && e.is_symlink())
    );
    assert!(
        !entries
            .iter()
            .any(|e| e.relative_path.starts_with("self_loop/"))
    );

    // With follow_symlinks=true, symlink loop fails closed immediately with InvalidPath.
    let mut saw_error = false;
    let mut stream =
        f.fs.walk(
            f.url("tree"),
            WalkOptions {
                follow_symlinks: true,
                ..WalkOptions::default()
            },
        )
        .unwrap();
    while let Some(item) = stream.next().await {
        if let Err(err) = item {
            assert_eq!(err.code, FsErrorCode::InvalidPath);
            saw_error = true;
            break;
        }
    }
    assert!(saw_error, "expected symlink loop to fail closed");
}
