use std::collections::BTreeMap;

use futures_util::StreamExt;

use crate::{
    AccessMode, EntryType, FsErrorCode, MkdirOptions, RemoveOptions, StatOptions, WalkOptions,
};

use super::harness::{ConformanceHarness, assert_code};

// ============================================================================
// 4. access
// ============================================================================

pub async fn access_resolves_for_existing_entry(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    f.fs.access(f.url("a.txt"), AccessMode::Write)
        .await
        .unwrap();
    f.fs.access(f.url("dir"), AccessMode::Write).await.unwrap();
    f.fs.access(f.url("dir/"), AccessMode::Write).await.unwrap();
}

pub async fn access_rejects_missing_entry(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    for mode in [
        AccessMode::Exists,
        AccessMode::Read,
        AccessMode::Write,
        AccessMode::Execute,
    ] {
        assert_code(
            f.fs.access(f.url("missing.txt"), mode).await,
            &[FsErrorCode::NotFound],
        );
    }
}

pub async fn access_checks_modes_and_set_permissions(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let url = f.url("script.sh");
    f.write_text("script.sh", "#!/bin/sh\necho hi\n").await;

    f.fs.access(url.clone(), AccessMode::Exists).await.unwrap();
    f.fs.access(url.clone(), AccessMode::Read).await.unwrap();
    f.fs.access(url.clone(), AccessMode::Write).await.unwrap();

    if !f.capabilities.windows {
        f.fs.set_permissions(url.clone(), 0o755).await.unwrap();
        let stats =
            f.fs.stat(url.clone(), StatOptions::default())
                .await
                .unwrap();
        assert_eq!(stats.mode, Some(0o755));
        f.fs.access(url.clone(), AccessMode::Execute).await.unwrap();

        f.fs.set_permissions(url.clone(), 0o444).await.unwrap();
        let ro_stats =
            f.fs.stat(url.clone(), StatOptions::default())
                .await
                .unwrap();
        assert_eq!(ro_stats.mode, Some(0o444));
        f.fs.access(url.clone(), AccessMode::Exists).await.unwrap();
        f.fs.access(url.clone(), AccessMode::Read).await.unwrap();
        assert_code(
            f.fs.access(url.clone(), AccessMode::Write).await,
            &[FsErrorCode::PermissionDenied],
        );
        assert_code(
            f.fs.access(url.clone(), AccessMode::Execute).await,
            &[FsErrorCode::PermissionDenied],
        );

        // Restore writable permissions before fixture teardown.
        f.fs.set_permissions(url.clone(), 0o644).await.unwrap();
    }

    assert_code(
        f.fs.set_permissions(f.url("missing.txt"), 0o644).await,
        &[FsErrorCode::NotFound],
    );
}

pub async fn set_times_updates_timestamps_without_altering_content(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let url = f.url("timed.txt");
    f.write_text("timed.txt", "keep-this-content").await;

    let target_atime = 1_700_000_000_000i64;
    let target_mtime = 1_700_000_123_000i64;
    f.fs.set_times(url.clone(), Some(target_atime), Some(target_mtime))
        .await
        .unwrap();

    let stats =
        f.fs.stat(url.clone(), StatOptions::default())
            .await
            .unwrap();
    assert_eq!(stats.mtime_ms, target_mtime);
    assert_eq!(f.text("timed.txt").await, "keep-this-content");

    assert_code(
        f.fs.set_times(f.url("missing.txt"), Some(target_atime), Some(target_mtime))
            .await,
        &[FsErrorCode::NotFound],
    );
}

pub async fn set_len_truncates_extends_and_rejects_directories(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let url = f.url("sized.txt");
    f.write_text("sized.txt", "hello world").await;

    let initial_version = if f.capabilities.conditional.stat {
        f.fs.stat(url.clone(), StatOptions::default())
            .await
            .unwrap()
            .version
    } else {
        None
    };

    // Shrink
    f.fs.set_len(url.clone(), 5).await.unwrap();
    let stats =
        f.fs.stat(url.clone(), StatOptions::default())
            .await
            .unwrap();
    assert_eq!(stats.size, 5);
    assert_eq!(f.text("sized.txt").await, "hello");
    if let Some(prev) = initial_version {
        assert_ne!(stats.version.as_deref(), Some(prev.as_str()));
    }

    // Zero-extend
    f.fs.set_len(url.clone(), 8).await.unwrap();
    let stats_ext =
        f.fs.stat(url.clone(), StatOptions::default())
            .await
            .unwrap();
    assert_eq!(stats_ext.size, 8);
    let bytes = f.fs.file(url.clone()).unwrap().bytes(None).await.unwrap();
    assert_eq!(bytes, b"hello\0\0\0");

    // Truncate to zero
    f.fs.set_len(url.clone(), 0).await.unwrap();
    assert_eq!(
        f.fs.stat(url.clone(), StatOptions::default())
            .await
            .unwrap()
            .size,
        0
    );

    // Reject directories
    f.fs.mkdir(f.url("subdir"), MkdirOptions::default())
        .await
        .unwrap();
    assert_code(
        f.fs.set_len(f.url("subdir"), 0).await,
        &[FsErrorCode::IsADirectory],
    );
    assert_code(
        f.fs.set_len(f.url("subdir/"), 0).await,
        &[FsErrorCode::IsADirectory],
    );

    // Missing file
    assert_code(
        f.fs.set_len(f.url("missing.txt"), 4).await,
        &[FsErrorCode::NotFound],
    );
}

// ============================================================================
// 5. stat
// ============================================================================

pub async fn stat_reports_file_with_length(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    let stats =
        f.fs.stat(f.url("a.txt"), StatOptions::default())
            .await
            .unwrap();
    assert_eq!(stats.entry_type, EntryType::File);
    assert_eq!(stats.size, 3);
}

pub async fn stat_reports_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    assert_eq!(
        f.fs.stat(f.url("dir"), StatOptions::default())
            .await
            .unwrap()
            .entry_type,
        EntryType::Directory
    );
    assert_eq!(
        f.fs.stat(f.url("dir/"), StatOptions::default())
            .await
            .unwrap()
            .entry_type,
        EntryType::Directory
    );
    assert_eq!(
        f.fs.stat(f.base.clone(), StatOptions::default())
            .await
            .unwrap()
            .entry_type,
        EntryType::Directory
    );
}

pub async fn stat_fails_on_missing_location(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    assert_code(
        f.fs.stat(f.url("missing.txt"), StatOptions::default())
            .await,
        &[FsErrorCode::NotFound],
    );
    assert_code(
        f.fs.stat(f.url("missing/a.txt"), StatOptions::default())
            .await,
        &[FsErrorCode::NotFound],
    );
}

pub async fn stat_requires_directory_before_trailing_separator_or_child(
    h: &dyn ConformanceHarness,
) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    assert_code(
        f.fs.stat(f.url("a.txt/"), StatOptions::default()).await,
        &[FsErrorCode::NotADirectory],
    );
    assert_code(
        f.fs.stat(f.url("a.txt/b.txt"), StatOptions::default())
            .await,
        f.below_file_codes(),
    );
}

// ============================================================================
// 6. exists
// ============================================================================

pub async fn exists_resolves_to_whether_entry_exists(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    assert!(f.fs.exists(f.url("a.txt")).await.unwrap());
    assert!(f.fs.exists(f.url("dir")).await.unwrap());
    assert!(f.fs.exists(f.url("dir/")).await.unwrap());
    assert!(!f.fs.exists(f.url("missing.txt")).await.unwrap());
    assert!(!f.fs.exists(f.url("missing/a.txt")).await.unwrap());
}

pub async fn exists_resolves_false_below_file(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    assert!(!f.fs.exists(f.url("a.txt/")).await.unwrap());
    assert!(!f.fs.exists(f.url("a.txt/b.txt")).await.unwrap());
}

// ============================================================================
// 7. list
// ============================================================================

pub async fn list_names_types_and_locations(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("dir/a.txt", "").await;
    f.fs.mkdir(f.url("dir/sub"), MkdirOptions::default())
        .await
        .unwrap();
    assert_eq!(
        f.names("dir").await,
        vec![
            ("a.txt".to_owned(), EntryType::File),
            ("sub".to_owned(), EntryType::Directory),
        ]
    );
    let mut urls: Vec<String> = f
        .list("dir/")
        .await
        .into_iter()
        .map(|e| e.url().as_str().to_owned())
        .collect();
    urls.sort();
    assert_eq!(
        urls,
        vec![
            f.url("dir/a.txt").as_str().to_owned(),
            f.url("dir/sub/").as_str().to_owned(),
        ]
    );
}

pub async fn list_entries_of_listed_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("dir/a.txt", "foo").await;
    f.write_text("dir/sub/b.txt", "bar").await;
    let mut contents = BTreeMap::new();
    let mut stream =
        f.fs.dir(f.url("dir"))
            .unwrap()
            .walk(WalkOptions {
                include_dirs: false,
                ..WalkOptions::default()
            })
            .unwrap();
    while let Some(item) = stream.next().await {
        let entry = item.unwrap();
        if entry.is_file() {
            let text = f.fs.file(entry.url).unwrap().text(None).await.unwrap();
            contents.insert(entry.relative_path, text);
        }
    }
    assert_eq!(
        contents,
        BTreeMap::from([
            ("a.txt".to_owned(), "foo".to_owned()),
            ("sub/b.txt".to_owned(), "bar".to_owned()),
        ])
    );
}

pub async fn list_empty_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    assert!(f.list("dir").await.is_empty());
}

pub async fn list_entry_with_url_special_characters(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let name = "a #%b.txt";
    f.write_text("dir/a%20%23%25b.txt", "foo").await;
    let entries = f.list("dir").await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name(), name);
    assert_eq!(
        f.fs.file(entries[0].url().clone())
            .unwrap()
            .text(None)
            .await
            .unwrap(),
        "foo"
    );
}

pub async fn list_fails_on_file_or_missing_location(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    assert_code(
        f.fs.dir(f.url("a.txt")).unwrap().list().await.map(|_| ()),
        &[FsErrorCode::NotADirectory],
    );
    assert_code(
        f.fs.dir(f.url("missing")).unwrap().list().await.map(|_| ()),
        &[FsErrorCode::NotFound],
    );
}

// ============================================================================
// 8. mkdir
// ============================================================================

pub async fn mkdir_creates_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    f.fs.mkdir(f.url("dir/sub/"), MkdirOptions::default())
        .await
        .unwrap();
    assert_eq!(
        f.fs.stat(f.url("dir/sub"), StatOptions::default())
            .await
            .unwrap()
            .entry_type,
        EntryType::Directory
    );
}

pub async fn mkdir_fails_on_existing_entry(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    f.write_text("a.txt", "foo").await;
    assert_code(
        f.fs.mkdir(f.url("dir"), MkdirOptions::default()).await,
        &[FsErrorCode::AlreadyExists],
    );
    assert_code(
        f.fs.mkdir(f.url("a.txt"), MkdirOptions::default()).await,
        &[FsErrorCode::AlreadyExists],
    );
    assert_eq!(f.text("a.txt").await, "foo");
}

pub async fn mkdir_fails_on_missing_parent(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    assert_code(
        f.fs.mkdir(f.url("missing/dir"), MkdirOptions::default())
            .await,
        &[FsErrorCode::NotFound],
    );
    assert!(!f.fs.exists(f.url("missing")).await.unwrap());
}

pub async fn mkdir_creates_missing_parents_recursively(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.fs.mkdir(f.url("a/b/c"), MkdirOptions { recursive: true })
        .await
        .unwrap();
    assert_eq!(
        f.fs.stat(f.url("a/b/c"), StatOptions::default())
            .await
            .unwrap()
            .entry_type,
        EntryType::Directory
    );
}

pub async fn mkdir_accepts_existing_directory_recursively(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("dir/a.txt", "foo").await;
    f.fs.mkdir(f.url("dir"), MkdirOptions { recursive: true })
        .await
        .unwrap();
    f.fs.mkdir(f.base.clone(), MkdirOptions { recursive: true })
        .await
        .unwrap();
    assert_eq!(f.text("dir/a.txt").await, "foo");
}

pub async fn mkdir_fails_on_existing_non_directory_recursively(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    assert_code(
        f.fs.mkdir(f.url("a.txt"), MkdirOptions { recursive: true })
            .await,
        &[FsErrorCode::AlreadyExists],
    );
    assert_code(
        f.fs.mkdir(f.url("a.txt/dir"), MkdirOptions { recursive: true })
            .await,
        &[FsErrorCode::NotADirectory],
    );
    assert_eq!(f.text("a.txt").await, "foo");
}

// ============================================================================
// 9. rename
// ============================================================================

pub async fn rename_replaces_existing_file(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    f.write_text("b.txt", "bar").await;
    f.fs.rename(f.url("a.txt"), f.url("b.txt")).await.unwrap();
    assert!(!f.fs.exists(f.url("a.txt")).await.unwrap());
    assert_eq!(f.text("b.txt").await, "foo");
}

pub async fn rename_moves_directory_with_entries(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("src/a.txt", "foo").await;
    f.fs.rename(f.url("src"), f.url("dest/")).await.unwrap();
    assert_eq!(f.text("dest/a.txt").await, "foo");
    assert!(!f.fs.exists(f.url("src")).await.unwrap());
}

pub async fn rename_replaces_empty_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if f.capabilities.windows {
        return;
    }
    f.write_text("src/a.txt", "foo").await;
    f.fs.mkdir(f.url("dest"), MkdirOptions::default())
        .await
        .unwrap();
    f.fs.rename(f.url("src"), f.url("dest/")).await.unwrap();
    assert_eq!(f.text("dest/a.txt").await, "foo");
    assert!(!f.fs.exists(f.url("src")).await.unwrap());
}

pub async fn rename_fails_on_non_empty_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if f.capabilities.windows {
        return;
    }
    f.fs.mkdir(f.url("a"), MkdirOptions::default())
        .await
        .unwrap();
    f.write_text("b/c.txt", "").await;
    assert_code(
        f.fs.rename(f.url("a"), f.url("b")).await,
        &[FsErrorCode::DirectoryNotEmpty],
    );
    assert!(f.fs.exists(f.url("b/c.txt")).await.unwrap());
}

pub async fn rename_fails_between_file_and_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if f.capabilities.windows {
        return;
    }
    f.write_text("a.txt", "foo").await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    assert_code(
        f.fs.rename(f.url("a.txt"), f.url("dir")).await,
        &[FsErrorCode::IsADirectory],
    );
    assert_code(
        f.fs.rename(f.url("dir"), f.url("a.txt")).await,
        &[FsErrorCode::NotADirectory],
    );
    assert_eq!(f.text("a.txt").await, "foo");
}

pub async fn rename_requires_directory_for_trailing_separator_of_dest(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    assert_code(
        f.fs.rename(f.url("a.txt"), f.url("b/")).await,
        &[FsErrorCode::NotADirectory],
    );
    assert_eq!(f.text("a.txt").await, "foo");
    f.fs.mkdir(f.url("src"), MkdirOptions::default())
        .await
        .unwrap();
    f.fs.rename(f.url("src"), f.url("b/")).await.unwrap();
    assert_eq!(
        f.fs.stat(f.url("b"), StatOptions::default())
            .await
            .unwrap()
            .entry_type,
        EntryType::Directory
    );
}

pub async fn rename_does_not_move_directory_into_itself(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("dir/a.txt", "foo").await;
    assert!(f.fs.rename(f.url("dir"), f.url("dir/sub")).await.is_err());
    assert_eq!(f.text("dir/a.txt").await, "foo");
}

pub async fn rename_fails_on_missing_source_or_missing_dest_parent(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    assert_code(
        f.fs.rename(f.url("missing.txt"), f.url("b.txt")).await,
        &[FsErrorCode::NotFound],
    );
    assert_code(
        f.fs.rename(f.url("a.txt"), f.url("missing/b.txt")).await,
        &[FsErrorCode::NotFound],
    );
    assert_eq!(f.text("a.txt").await, "foo");
}

// ============================================================================
// 10. remove
// ============================================================================

pub async fn remove_file_or_empty_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    f.fs.remove(f.url("a.txt"), RemoveOptions::default())
        .await
        .unwrap();
    f.fs.remove(f.url("dir"), RemoveOptions::default())
        .await
        .unwrap();
    assert!(!f.fs.exists(f.url("a.txt")).await.unwrap());
    assert!(!f.fs.exists(f.url("dir")).await.unwrap());
}

pub async fn remove_fails_on_non_empty_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("dir/a.txt", "").await;
    assert_code(
        f.fs.remove(f.url("dir"), RemoveOptions::default()).await,
        &[FsErrorCode::DirectoryNotEmpty],
    );
    assert!(f.fs.exists(f.url("dir/a.txt")).await.unwrap());
}

pub async fn remove_directory_recursively(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("dir/a.txt", "").await;
    f.write_text("dir/sub/b.txt", "").await;
    f.write_text("c.txt", "").await;
    f.fs.remove(
        f.url("dir"),
        RemoveOptions {
            recursive: true,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(!f.fs.exists(f.url("dir")).await.unwrap());
    assert_eq!(
        f.names(".").await,
        vec![("c.txt".to_owned(), EntryType::File)]
    );
}

pub async fn remove_file_recursively(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    f.fs.remove(
        f.url("a.txt"),
        RemoveOptions {
            recursive: true,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(!f.fs.exists(f.url("a.txt")).await.unwrap());
}

pub async fn remove_requires_directory_for_trailing_separator(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    assert_code(
        f.fs.remove(f.url("a.txt/"), RemoveOptions::default()).await,
        &[FsErrorCode::NotADirectory],
    );
    assert_code(
        f.fs.remove(
            f.url("a.txt/"),
            RemoveOptions {
                recursive: true,
                force: false,
            },
        )
        .await,
        &[FsErrorCode::NotADirectory],
    );
    assert!(f.fs.exists(f.url("a.txt")).await.unwrap());
}

pub async fn remove_fails_on_missing_unless_forced(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    assert_code(
        f.fs.remove(f.url("missing.txt"), RemoveOptions::default())
            .await,
        &[FsErrorCode::NotFound],
    );
    assert_code(
        f.fs.remove(
            f.url("missing"),
            RemoveOptions {
                recursive: true,
                force: false,
            },
        )
        .await,
        &[FsErrorCode::NotFound],
    );
    f.fs.remove(
        f.url("missing.txt"),
        RemoveOptions {
            recursive: false,
            force: true,
        },
    )
    .await
    .unwrap();
    f.fs.remove(
        f.url("missing"),
        RemoveOptions {
            recursive: true,
            force: true,
        },
    )
    .await
    .unwrap();
}
