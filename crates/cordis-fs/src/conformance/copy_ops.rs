use crate::{CopyOptions, EntryType, FsErrorCode, MkdirOptions};

use super::harness::{ConformanceHarness, assert_code};

// ============================================================================
// 11. copy
// ============================================================================

pub async fn copy_file_and_replace_existing(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    f.fs.copy(f.url("a.txt"), f.url("b.txt"), CopyOptions::default())
        .await
        .unwrap();
    assert_eq!(f.text("b.txt").await, "foo");
    f.write_text("a.txt", "bar").await;
    f.fs.copy(f.url("a.txt"), f.url("b.txt"), CopyOptions::default())
        .await
        .unwrap();
    assert_eq!(f.text("b.txt").await, "bar");
    assert_eq!(f.text("a.txt").await, "bar");
}

pub async fn copy_keeps_existing_file_with_exclusive(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.exclusive {
        return;
    }
    f.write_text("a.txt", "foo").await;
    f.write_text("b.txt", "bar").await;
    let opts = CopyOptions {
        exclusive: true,
        ..Default::default()
    };
    assert_code(
        f.fs.copy(f.url("a.txt"), f.url("b.txt"), opts).await,
        &[FsErrorCode::AlreadyExists],
    );
    assert_eq!(f.text("b.txt").await, "bar");
    f.fs.copy(f.url("a.txt"), f.url("c.txt"), opts)
        .await
        .unwrap();
    assert_eq!(f.text("c.txt").await, "foo");
}

pub async fn copy_directory_recursively(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("src/a.txt", "foo").await;
    f.write_text("src/sub/b.txt", "bar").await;
    f.fs.mkdir(f.url("src/empty"), MkdirOptions::default())
        .await
        .unwrap();
    assert_code(
        f.fs.copy(f.url("src"), f.url("dest"), CopyOptions::default())
            .await,
        &[FsErrorCode::IsADirectory],
    );
    assert!(!f.fs.exists(f.url("dest")).await.unwrap());

    f.fs.copy(
        f.url("src"),
        f.url("dest"),
        CopyOptions {
            recursive: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        f.names("dest").await,
        vec![
            ("a.txt".to_owned(), EntryType::File),
            ("empty".to_owned(), EntryType::Directory),
            ("sub".to_owned(), EntryType::Directory),
        ]
    );
    assert_eq!(f.text("dest/a.txt").await, "foo");
    assert_eq!(f.text("dest/sub/b.txt").await, "bar");
    assert_eq!(f.text("src/a.txt").await, "foo");
}

pub async fn copy_merges_directory_into_existing(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("src/a.txt", "foo").await;
    f.write_text("src/sub/b.txt", "bar").await;
    f.write_text("dest/a.txt", "old").await;
    f.write_text("dest/sub/c.txt", "baz").await;
    f.fs.copy(
        f.url("src"),
        f.url("dest"),
        CopyOptions {
            recursive: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(f.text("dest/a.txt").await, "foo");
    assert_eq!(f.text("dest/sub/b.txt").await, "bar");
    assert_eq!(f.text("dest/sub/c.txt").await, "baz");
}

pub async fn copy_keeps_existing_files_of_merge_with_exclusive(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.exclusive {
        return;
    }
    f.write_text("src/a.txt", "foo").await;
    f.write_text("dest/a.txt", "old").await;
    assert_code(
        f.fs.copy(
            f.url("src"),
            f.url("dest"),
            CopyOptions {
                recursive: true,
                exclusive: true,
                ..Default::default()
            },
        )
        .await,
        &[FsErrorCode::AlreadyExists],
    );
    assert_eq!(f.text("dest/a.txt").await, "old");
}

pub async fn copy_fails_between_file_and_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    f.write_text("dir/b.txt", "bar").await;
    assert_code(
        f.fs.copy(f.url("a.txt"), f.url("dir"), CopyOptions::default())
            .await,
        &[FsErrorCode::IsADirectory],
    );
    assert_code(
        f.fs.copy(
            f.url("dir"),
            f.url("a.txt"),
            CopyOptions {
                recursive: true,
                ..Default::default()
            },
        )
        .await,
        &[FsErrorCode::NotADirectory],
    );
    assert_eq!(f.text("a.txt").await, "foo");
    assert_eq!(
        f.names("dir").await,
        vec![("b.txt".to_owned(), EntryType::File)]
    );
}

pub async fn copy_fails_on_dest_at_or_below_source(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("dir/a.txt", "foo").await;
    assert_code(
        f.fs.copy(
            f.url("dir"),
            f.url("dir/sub"),
            CopyOptions {
                recursive: true,
                ..Default::default()
            },
        )
        .await,
        &[FsErrorCode::InvalidPath],
    );
    assert_code(
        f.fs.copy(
            f.url("dir/"),
            f.url("dir"),
            CopyOptions {
                recursive: true,
                ..Default::default()
            },
        )
        .await,
        &[FsErrorCode::InvalidPath],
    );
    assert_code(
        f.fs.copy(
            f.url("dir/a.txt"),
            f.url("dir/a.txt"),
            CopyOptions::default(),
        )
        .await,
        &[FsErrorCode::InvalidPath],
    );
    assert_eq!(
        f.names("dir").await,
        vec![("a.txt".to_owned(), EntryType::File)]
    );
    assert_eq!(f.text("dir/a.txt").await, "foo");
}

pub async fn copy_does_not_create_dest_parent(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    f.write_text("dir/b.txt", "bar").await;
    assert_code(
        f.fs.copy(
            f.url("a.txt"),
            f.url("missing/a.txt"),
            CopyOptions::default(),
        )
        .await,
        &[FsErrorCode::NotFound],
    );
    assert_code(
        f.fs.copy(
            f.url("dir"),
            f.url("missing/dir"),
            CopyOptions {
                recursive: true,
                ..Default::default()
            },
        )
        .await,
        &[FsErrorCode::NotFound],
    );
    assert!(!f.fs.exists(f.url("missing")).await.unwrap());
}

pub async fn copy_fails_on_missing_source(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    assert_code(
        f.fs.copy(f.url("missing.txt"), f.url("b.txt"), CopyOptions::default())
            .await,
        &[FsErrorCode::NotFound],
    );
    assert!(!f.fs.exists(f.url("b.txt")).await.unwrap());
}
