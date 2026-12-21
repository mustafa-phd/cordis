use crate::{
    CopyOptions, EntryType, FsErrorCode, MkdirOptions, RemoveOptions, StatOptions, WriteOptions,
};

use super::harness::{ConformanceHarness, assert_code};

// ============================================================================
// 12. symlink
// ============================================================================

pub async fn symlink_stores_target_relative_to_link_dir(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink || f.capabilities.windows {
        return;
    }
    f.write_text("dir/a.txt", "foo").await;
    f.fs.symlink("a.txt", f.url("dir/link")).await.unwrap();
    assert_eq!(f.fs.readlink(f.url("dir/link")).await.unwrap(), "a.txt");
    assert_eq!(f.text("dir/link").await, "foo");
}

pub async fn symlink_creates_link_to_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink {
        return;
    }
    f.write_text("dir/a.txt", "foo").await;
    f.fs.symlink("dir", f.url("link")).await.unwrap();
    assert_eq!(f.text("link/a.txt").await, "foo");
}

pub async fn symlink_fails_on_existing_entry(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink {
        return;
    }
    f.write_text("a.txt", "foo").await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    assert_code(
        f.fs.symlink("dir", f.url("a.txt")).await,
        &[FsErrorCode::AlreadyExists],
    );
    assert_code(
        f.fs.symlink("a.txt", f.url("dir")).await,
        &[FsErrorCode::AlreadyExists],
    );
    assert_eq!(f.text("a.txt").await, "foo");
    assert_eq!(
        f.fs.stat(f.url("dir"), StatOptions { follow: false })
            .await
            .unwrap()
            .entry_type,
        EntryType::Directory
    );
}

pub async fn symlink_readlink_fails_on_non_link(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink {
        return;
    }
    f.write_text("a.txt", "").await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    assert_code(
        f.fs.readlink(f.url("a.txt")).await,
        &[FsErrorCode::NotALink],
    );
    assert_code(f.fs.readlink(f.url("dir")).await, &[FsErrorCode::NotALink]);
    assert_code(
        f.fs.readlink(f.url("missing")).await,
        &[FsErrorCode::NotFound],
    );
}

pub async fn symlink_stat_reports_link_with_follow_false(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink {
        return;
    }
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    f.fs.symlink("dir", f.url("link")).await.unwrap();
    assert_eq!(
        f.fs.stat(f.url("link"), StatOptions::default())
            .await
            .unwrap()
            .entry_type,
        EntryType::Directory
    );
    assert_eq!(
        f.fs.stat(f.url("link"), StatOptions { follow: false })
            .await
            .unwrap()
            .entry_type,
        EntryType::Symlink
    );
    assert_eq!(
        f.fs.stat(f.url("link/"), StatOptions { follow: false })
            .await
            .unwrap()
            .entry_type,
        EntryType::Directory
    );
}

pub async fn symlink_reports_dangling_link_only_with_follow_false(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink || f.capabilities.windows {
        return;
    }
    f.fs.symlink("missing", f.url("link")).await.unwrap();
    assert_code(
        f.fs.stat(f.url("link"), StatOptions::default()).await,
        &[FsErrorCode::NotFound],
    );
    assert_eq!(
        f.fs.stat(f.url("link"), StatOptions { follow: false })
            .await
            .unwrap()
            .entry_type,
        EntryType::Symlink
    );
    assert!(!f.fs.exists(f.url("link")).await.unwrap());
}

pub async fn symlink_lists_link_with_own_type(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink {
        return;
    }
    f.fs.mkdir(f.url("dir/target"), MkdirOptions { recursive: true })
        .await
        .unwrap();
    f.fs.symlink("target", f.url("dir/link")).await.unwrap();
    assert_eq!(
        f.names("dir").await,
        vec![
            ("link".to_owned(), EntryType::Symlink),
            ("target".to_owned(), EntryType::Directory),
        ]
    );
}

pub async fn symlink_mkdir_recursive_accepts_existing_dir_through_link(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink {
        return;
    }
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    f.fs.symlink("dir", f.url("link")).await.unwrap();
    f.fs.mkdir(f.url("link"), MkdirOptions { recursive: true })
        .await
        .unwrap();
    assert_code(
        f.fs.mkdir(f.url("link"), MkdirOptions::default()).await,
        &[FsErrorCode::AlreadyExists],
    );
}

pub async fn symlink_removes_link_without_target(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink {
        return;
    }
    f.write_text("dir/a.txt", "").await;
    f.fs.symlink("dir", f.url("link")).await.unwrap();
    f.fs.remove(f.url("link"), RemoveOptions::default())
        .await
        .unwrap();
    assert!(!f.fs.exists(f.url("link")).await.unwrap());
    assert!(f.fs.exists(f.url("dir/a.txt")).await.unwrap());
}

pub async fn symlink_removes_link_recursively_and_trailing_sep(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink {
        return;
    }
    f.write_text("dir/a.txt", "").await;
    f.fs.symlink("dir", f.url("link")).await.unwrap();
    f.fs.symlink("dir", f.url("other")).await.unwrap();
    f.fs.remove(
        f.url("link"),
        RemoveOptions {
            recursive: true,
            force: false,
        },
    )
    .await
    .unwrap();
    f.fs.remove(
        f.url("other/"),
        RemoveOptions {
            recursive: true,
            force: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        f.names(".").await,
        vec![("dir".to_owned(), EntryType::Directory)]
    );
    assert!(f.fs.exists(f.url("dir/a.txt")).await.unwrap());
}

pub async fn symlink_removes_links_below_dir_recursively_without_targets(
    h: &dyn ConformanceHarness,
) {
    let f = h.setup().await;
    if !f.capabilities.symlink {
        return;
    }
    f.write_text("target/a.txt", "").await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    f.fs.symlink("../target", f.url("dir/link")).await.unwrap();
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
    assert!(f.fs.exists(f.url("target/a.txt")).await.unwrap());
}

pub async fn symlink_removes_link_with_trailing_sep_without_target(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink {
        return;
    }
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    f.fs.symlink("dir", f.url("link")).await.unwrap();
    f.fs.remove(f.url("link/"), RemoveOptions::default())
        .await
        .unwrap();
    assert!(!f.fs.exists(f.url("link")).await.unwrap());
    assert!(f.fs.exists(f.url("dir")).await.unwrap());
}

pub async fn symlink_keeps_link_to_file_with_trailing_sep(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink || f.capabilities.windows {
        return;
    }
    f.write_text("a.txt", "").await;
    f.fs.symlink("a.txt", f.url("link")).await.unwrap();
    assert_code(
        f.fs.remove(f.url("link/"), RemoveOptions::default()).await,
        &[FsErrorCode::NotADirectory],
    );
    assert_eq!(
        f.fs.stat(f.url("link"), StatOptions { follow: false })
            .await
            .unwrap()
            .entry_type,
        EntryType::Symlink
    );
    assert!(f.fs.exists(f.url("a.txt")).await.unwrap());
}

pub async fn symlink_renames_link_with_trailing_sep_without_target(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink {
        return;
    }
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    f.fs.symlink("dir", f.url("link")).await.unwrap();
    f.fs.rename(f.url("link/"), f.url("moved")).await.unwrap();
    assert_eq!(
        f.fs.stat(f.url("moved"), StatOptions { follow: false })
            .await
            .unwrap()
            .entry_type,
        EntryType::Symlink
    );
    assert!(!f.fs.exists(f.url("link")).await.unwrap());
    assert!(f.fs.exists(f.url("dir")).await.unwrap());
}

pub async fn symlink_does_not_replace_target_of_link_with_trailing_sep(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink {
        return;
    }
    f.write_text("src/a.txt", "").await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    f.fs.symlink("dir", f.url("link")).await.unwrap();
    let _ = f.fs.rename(f.url("src"), f.url("link/")).await;
    assert!(!f.fs.exists(f.url("dir/a.txt")).await.unwrap());
}

pub async fn symlink_copies_link_as_link(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink || f.capabilities.windows {
        return;
    }
    f.write_text("dir/a.txt", "foo").await;
    f.fs.symlink("a.txt", f.url("dir/link")).await.unwrap();
    f.fs.copy(
        f.url("dir"),
        f.url("copied"),
        CopyOptions {
            recursive: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(f.fs.readlink(f.url("copied/link")).await.unwrap(), "a.txt");
    f.fs.copy(f.url("dir/link"), f.url("link"), CopyOptions::default())
        .await
        .unwrap();
    assert_eq!(f.fs.readlink(f.url("link")).await.unwrap(), "a.txt");
    assert_code(
        f.fs.copy(
            f.url("dir/link"),
            f.url("link"),
            CopyOptions {
                exclusive: true,
                ..Default::default()
            },
        )
        .await,
        &[FsErrorCode::AlreadyExists],
    );
}

pub async fn symlink_exclusively_creates_file_at_dangling_dest_link(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink || !f.capabilities.exclusive || f.capabilities.windows {
        return;
    }
    f.fs.symlink("missing", f.url("link")).await.unwrap();
    let entry = f.fs.file(f.url("link")).unwrap();
    let opts = WriteOptions {
        exclusive: true,
        ..Default::default()
    };
    entry.write("first", opts.clone()).await.unwrap();
    assert_code(
        entry.write("second", opts).await,
        &[FsErrorCode::AlreadyExists],
    );
    assert_eq!(f.text("missing").await, "first");
    assert_eq!(f.fs.readlink(f.url("link")).await.unwrap(), "missing");
}

pub async fn symlink_copies_file_through_dangling_link_with_exclusive(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink || !f.capabilities.exclusive || f.capabilities.windows {
        return;
    }
    f.write_text("a.txt", "foo").await;
    f.fs.symlink("target.txt", f.url("link")).await.unwrap();
    let opts = CopyOptions {
        exclusive: true,
        ..Default::default()
    };
    f.fs.copy(f.url("a.txt"), f.url("link"), opts)
        .await
        .unwrap();
    assert_eq!(f.text("target.txt").await, "foo");
    assert_eq!(
        f.fs.stat(f.url("link"), StatOptions { follow: false })
            .await
            .unwrap()
            .entry_type,
        EntryType::Symlink
    );
    assert_code(
        f.fs.copy(f.url("a.txt"), f.url("link"), opts).await,
        &[FsErrorCode::AlreadyExists],
    );
}

pub async fn symlink_copies_target_with_dereference(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.symlink || f.capabilities.windows {
        return;
    }
    f.write_text("dir/a.txt", "foo").await;
    f.fs.symlink("a.txt", f.url("dir/link")).await.unwrap();
    f.fs.symlink("dir", f.url("outer")).await.unwrap();
    f.fs.copy(
        f.url("outer"),
        f.url("copied"),
        CopyOptions {
            recursive: true,
            dereference: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        f.fs.stat(f.url("copied"), StatOptions { follow: false })
            .await
            .unwrap()
            .entry_type,
        EntryType::Directory
    );
    assert_eq!(
        f.fs.stat(f.url("copied/link"), StatOptions { follow: false })
            .await
            .unwrap()
            .entry_type,
        EntryType::File
    );
    assert_eq!(f.text("copied/link").await, "foo");
}

pub async fn symlink_not_supported_when_disabled(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if f.capabilities.symlink {
        return;
    }
    f.write_text("a.txt", "").await;
    assert_code(
        f.fs.symlink("a.txt", f.url("link")).await,
        &[FsErrorCode::NotSupported],
    );
    assert_code(
        f.fs.readlink(f.url("a.txt")).await,
        &[FsErrorCode::NotSupported],
    );
}
