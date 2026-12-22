#![cfg(all(feature = "local", not(target_arch = "wasm32")))]

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_fs::local::{CHUNK_SIZE, LocalFs, read_dir_batch, read_regular_chunk};
use cordis_fs::{EntryType, FsErrorCode, FsProvider, ReadOptions};
use futures_util::StreamExt;
use url::Url;

static UNIT_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct UnitTempDir(PathBuf);

impl UnitTempDir {
    fn new(prefix: &str) -> Self {
        let id = UNIT_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cordis-fs-ops-unit-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp unit dir");
        Self(path)
    }
}

impl Drop for UnitTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn read_dir_batch_reads_bounded_chunks_until_eof() {
    let dir = UnitTempDir::new("batch");
    for i in 0..10 {
        std::fs::write(dir.0.join(format!("f-{i:02}.txt")), b"x").unwrap();
    }
    let url = Url::from_directory_path(&dir.0).unwrap();
    let rd = std::fs::read_dir(&dir.0).unwrap();

    let (rd, b1) = read_dir_batch(rd, &url, 4);
    assert!(rd.is_some());
    assert_eq!(b1.len(), 4);

    let (rd, b2) = read_dir_batch(rd.unwrap(), &url, 4);
    assert!(rd.is_some());
    assert_eq!(b2.len(), 4);

    let (rd, b3) = read_dir_batch(rd.unwrap(), &url, 4);
    assert!(rd.is_none());
    assert_eq!(b3.len(), 2);

    let names: HashSet<String> = b1
        .into_iter()
        .chain(b2)
        .chain(b3)
        .map(|r| r.unwrap().name)
        .collect();
    assert_eq!(names.len(), 10);
}

#[cfg(target_os = "linux")]
#[test]
fn read_dir_batch_mid_batch_error_preserves_preceding_entries_and_closes_dir() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = UnitTempDir::new("mid-batch-err");
    for i in 0..10 {
        std::fs::write(dir.0.join(format!("good-{i:02}.txt")), b"ok").unwrap();
    }
    let bad_name = OsStr::from_bytes(&[b'b', b'a', b'd', b'-', 0x80, 0xfe]);
    std::fs::write(dir.0.join(bad_name), b"bad").unwrap();

    let url = Url::from_directory_path(&dir.0).unwrap();
    let rd = std::fs::read_dir(&dir.0).unwrap();

    // Batch size > total entries so the invalid UTF-8 entry is guaranteed to appear in batch 1.
    let (next_dir, mut batch) = read_dir_batch(rd, &url, 32);
    assert!(
        next_dir.is_none(),
        "ReadDir handle must be dropped immediately on error"
    );
    let last = batch.pop_back().expect("batch must contain the error");
    assert_eq!(last.unwrap_err().code, FsErrorCode::InvalidPath);
    for item in batch {
        let entry = item.expect("all entries preceding the error must be Ok");
        assert!(entry.name.starts_with("good-"));
    }
}

#[test]
fn read_regular_chunk_reads_exact_limit_without_overallocating() {
    let dir = UnitTempDir::new("regular-chunk");
    let path = dir.0.join("data.bin");
    let payload: Vec<u8> = (0..(CHUNK_SIZE + 4096)).map(|i| (i % 251) as u8).collect();
    std::fs::write(&path, &payload).unwrap();

    let mut file = std::fs::File::open(&path).unwrap();
    let first = read_regular_chunk(&mut file, CHUNK_SIZE).unwrap();
    assert_eq!(first.len(), CHUNK_SIZE);
    assert_eq!(first.capacity(), CHUNK_SIZE);
    assert_eq!(first, &payload[..CHUNK_SIZE]);

    let second = read_regular_chunk(&mut file, 4096).unwrap();
    assert_eq!(second.len(), 4096);
    assert_eq!(second.capacity(), 4096);
    assert_eq!(second, &payload[CHUNK_SIZE..]);

    let eof = read_regular_chunk(&mut file, 4096).unwrap();
    assert!(eof.is_empty());
}

#[tokio::test]
async fn read_small_exact_and_multi_chunk_files_with_ranges() {
    let dir = UnitTempDir::new("read-chunks");
    let fs = LocalFs::new();

    // 1. Small file (<= CHUNK_SIZE) yields a single chunk with exact length.
    let small_path = dir.0.join("small.bin");
    let small_data: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    std::fs::write(&small_path, &small_data).unwrap();
    let small_url = Url::from_file_path(&small_path).unwrap();

    let res = fs
        .read(small_url.clone(), ReadOptions::default())
        .await
        .unwrap();
    let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0], small_data);

    // 2. Exact CHUNK_SIZE file yields a single 256 KiB chunk.
    let exact_path = dir.0.join("exact.bin");
    let exact_data: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 241) as u8).collect();
    std::fs::write(&exact_path, &exact_data).unwrap();
    let exact_url = Url::from_file_path(&exact_path).unwrap();

    let res = fs.read(exact_url, ReadOptions::default()).await.unwrap();
    let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].len(), CHUNK_SIZE);
    assert_eq!(chunks[0], exact_data);

    // 3. Multi-chunk file (> 2 * CHUNK_SIZE) streams in 256 KiB chunks with exact final tail.
    let large_len = CHUNK_SIZE * 2 + 12_345;
    let large_path = dir.0.join("large.bin");
    let large_data: Vec<u8> = (0..large_len).map(|i| (i % 239) as u8).collect();
    std::fs::write(&large_path, &large_data).unwrap();
    let large_url = Url::from_file_path(&large_path).unwrap();

    let res = fs
        .read(large_url.clone(), ReadOptions::default())
        .await
        .unwrap();
    let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
    assert_eq!(chunks.len(), 3);
    assert_eq!(chunks[0].len(), CHUNK_SIZE);
    assert_eq!(chunks[1].len(), CHUNK_SIZE);
    assert_eq!(chunks[2].len(), 12_345);
    let combined: Vec<u8> = chunks.into_iter().flatten().collect();
    assert_eq!(combined, large_data);

    // 4. Range read fitting in one chunk on a large file yields a single chunk.
    let res = fs
        .read(
            large_url.clone(),
            ReadOptions {
                start: Some(100),
                end: Some(100 + 8192),
                if_match: None,
            },
        )
        .await
        .unwrap();
    let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0], large_data[100..8292]);

    // 5. Range read spanning multiple chunks on a large file.
    let res = fs
        .read(
            large_url,
            ReadOptions {
                start: Some(1000),
                end: Some((CHUNK_SIZE + 5000) as i64),
                if_match: None,
            },
        )
        .await
        .unwrap();
    let chunks: Vec<Vec<u8>> = res.stream.map(|r| r.unwrap()).collect::<Vec<_>>().await;
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].len(), CHUNK_SIZE);
    assert_eq!(chunks[1].len(), 4000);
    let combined: Vec<u8> = chunks.into_iter().flatten().collect();
    assert_eq!(combined, large_data[1000..CHUNK_SIZE + 5000]);
}

#[tokio::test]
async fn realpath_existing_file_dir_and_trailing_sep() {
    let dir = UnitTempDir::new("realpath-unit");
    let sub_dir = dir.0.join("sub");
    std::fs::create_dir(&sub_dir).unwrap();
    let file_path = sub_dir.join("hello.txt");
    std::fs::write(&file_path, b"hello").unwrap();

    let fs = LocalFs::new();
    let file_url = Url::from_file_path(&file_path).unwrap();
    let res = fs.realpath(file_url).await.unwrap();
    assert_eq!(
        res.url.to_file_path().unwrap(),
        std::fs::canonicalize(&file_path).unwrap()
    );

    let dir_url = Url::from_directory_path(&sub_dir).unwrap();
    let res = fs.realpath(dir_url).await.unwrap();
    assert_eq!(
        res.url.to_file_path().unwrap(),
        std::fs::canonicalize(&sub_dir).unwrap()
    );

    let file_with_slash =
        Url::parse(&format!("{}/", Url::from_file_path(&file_path).unwrap())).unwrap();
    let err = fs.realpath(file_with_slash).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotADirectory);
}

#[tokio::test]
async fn resolve_and_stat_fuses_canonicalize_and_metadata() {
    let dir = UnitTempDir::new("resolve-and-stat");
    let sub_dir = dir.0.join("sub");
    std::fs::create_dir(&sub_dir).unwrap();
    let file_path = sub_dir.join("hello.txt");
    std::fs::write(&file_path, b"hello world").unwrap();

    let fs = LocalFs::new();
    let file_url = Url::from_file_path(&file_path).unwrap();
    let res = fs.resolve_and_stat(file_url.clone(), true).await.unwrap();
    assert_eq!(
        res.url.to_file_path().unwrap(),
        std::fs::canonicalize(&file_path).unwrap()
    );
    assert_eq!(res.stats.entry_type, EntryType::File);
    assert_eq!(res.stats.size, 11);
    assert!(res.stats.version.is_some());

    // Directory with trailing slash succeeds
    let dir_url = Url::from_directory_path(&sub_dir).unwrap();
    let dir_res = fs.resolve_and_stat(dir_url, true).await.unwrap();
    assert_eq!(
        dir_res.url.to_file_path().unwrap(),
        std::fs::canonicalize(&sub_dir).unwrap()
    );
    assert_eq!(dir_res.stats.entry_type, EntryType::Directory);

    // File with trailing slash fails with NotADirectory
    let file_with_slash = Url::parse(&format!("{file_url}/")).unwrap();
    let err = fs
        .resolve_and_stat(file_with_slash, true)
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotADirectory);

    // Missing file returns NotFound with canonical parent in error URL
    let missing_path = sub_dir.join("missing.txt");
    let missing_url = Url::from_file_path(&missing_path).unwrap();
    let err = fs.resolve_and_stat(missing_url, true).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotFound);
    assert_eq!(
        err.url.unwrap().to_file_path().unwrap(),
        std::fs::canonicalize(&sub_dir).unwrap().join("missing.txt")
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let canon_dir = std::fs::canonicalize(&dir.0).unwrap();
        let canon_sub = std::fs::canonicalize(&sub_dir).unwrap();

        let link_path = dir.0.join("alias.txt");
        symlink("sub/hello.txt", &link_path).unwrap();
        let link_url = Url::from_file_path(&link_path).unwrap();
        let link_res = fs.resolve_and_stat(link_url.clone(), true).await.unwrap();
        assert_eq!(
            link_res.url.to_file_path().unwrap(),
            std::fs::canonicalize(&file_path).unwrap()
        );
        assert_eq!(link_res.stats.size, 11);

        // follow: false on symlink to file returns EntryType::Symlink at canonical parent + leaf
        let link_nofollow = fs.resolve_and_stat(link_url.clone(), false).await.unwrap();
        assert_eq!(
            link_nofollow.url.to_file_path().unwrap(),
            canon_dir.join("alias.txt")
        );
        assert_eq!(link_nofollow.stats.entry_type, EntryType::Symlink);

        // Trailing slash on symlink to file fails with NotADirectory even when follow is false
        let link_with_slash = Url::parse(&format!("{link_url}/")).unwrap();
        let err = fs
            .resolve_and_stat(link_with_slash, false)
            .await
            .unwrap_err();
        assert_eq!(err.code, FsErrorCode::NotADirectory);

        let dir_link = dir.0.join("sub-link");
        symlink("sub", &dir_link).unwrap();
        let dir_link_url = Url::from_file_path(&dir_link).unwrap();
        // follow: false on symlink to directory returns EntryType::Symlink
        let dir_link_nofollow = fs.resolve_and_stat(dir_link_url, false).await.unwrap();
        assert_eq!(
            dir_link_nofollow.url.to_file_path().unwrap(),
            canon_dir.join("sub-link")
        );
        assert_eq!(dir_link_nofollow.stats.entry_type, EntryType::Symlink);

        // follow: false on dangling symlink returns EntryType::Symlink without reading target
        let dangling_link = dir.0.join("dangling.txt");
        symlink("sub/does-not-exist.txt", &dangling_link).unwrap();
        let dangling_url = Url::from_file_path(&dangling_link).unwrap();
        let dangling_nofollow = fs.resolve_and_stat(dangling_url, false).await.unwrap();
        assert_eq!(
            dangling_nofollow.url.to_file_path().unwrap(),
            canon_dir.join("dangling.txt")
        );
        assert_eq!(dangling_nofollow.stats.entry_type, EntryType::Symlink);

        // follow: false on symlink under a symlinked parent canonicalizes only the parent
        let nested_link = sub_dir.join("nested-link");
        symlink("hello.txt", &nested_link).unwrap();
        let nested_via_dir_link = Url::from_file_path(dir_link.join("nested-link")).unwrap();
        let nested_res = fs
            .resolve_and_stat(nested_via_dir_link, false)
            .await
            .unwrap();
        assert_eq!(
            nested_res.url.to_file_path().unwrap(),
            canon_sub.join("nested-link")
        );
        assert_eq!(nested_res.stats.entry_type, EntryType::Symlink);

        let missing_in_link = Url::from_file_path(dir_link.join("nope.txt")).unwrap();
        let err = fs
            .resolve_and_stat(missing_in_link.clone(), true)
            .await
            .unwrap_err();
        assert_eq!(err.code, FsErrorCode::NotFound);
        assert_eq!(
            err.url.unwrap().to_file_path().unwrap(),
            canon_sub.join("nope.txt")
        );

        // follow: false on missing entry under missing parent resolves missing parent only
        let missing_deep =
            Url::from_file_path(dir_link.join("missing_parent").join("leaf.txt")).unwrap();
        let err = fs.resolve_and_stat(missing_deep, false).await.unwrap_err();
        assert_eq!(err.code, FsErrorCode::NotFound);
        assert_eq!(
            err.url.unwrap().to_file_path().unwrap(),
            canon_sub.join("missing_parent").join("leaf.txt")
        );
    }
}
