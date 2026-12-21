use cordis_core::lock::lock;
use futures_util::{StreamExt, future, stream};

use url::Url;

use crate::{
    ByteStream, CopyOptions, EntryType, FsError, FsErrorCode, MkdirOptions, RemoveOptions,
    StatOptions, WriteOptions,
};

use super::harness::{ConformanceConditional, ConformanceHarness, assert_code};

// ============================================================================
// 1. file
// ============================================================================

pub async fn file_reads_current_content(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    assert_eq!(f.text("a.txt").await, "foo");
    f.write_text("a.txt", "bar").await;
    assert_eq!(f.text("a.txt").await, "bar");
}

pub async fn file_reads_and_writes_multi_chunk_content(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let content: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
    f.write_bytes("a.bin", content.clone()).await;
    assert_eq!(
        f.fs.file(f.url("a.bin"))
            .unwrap()
            .bytes(None)
            .await
            .unwrap(),
        content
    );
    let stream = f.fs.file(f.url("a.bin")).unwrap().stream(None).unwrap();
    f.fs.file(f.url("b.bin"))
        .unwrap()
        .write(stream, WriteOptions::default())
        .await
        .unwrap();
    assert_eq!(
        f.fs.file(f.url("b.bin"))
            .unwrap()
            .bytes(None)
            .await
            .unwrap(),
        content
    );
}

pub async fn file_allows_one_exclusive_creator_across_write_and_copy(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.exclusive {
        return;
    }
    f.write_text("src", "copy").await;
    let dest = f.fs.file(f.url("dest")).unwrap();
    let (r1, r2) = future::join(
        dest.write(
            "write",
            WriteOptions {
                exclusive: true,
                ..Default::default()
            },
        ),
        f.fs.copy(
            f.url("src"),
            dest.url().clone(),
            CopyOptions {
                exclusive: true,
                ..Default::default()
            },
        ),
    )
    .await;
    match (r1, r2) {
        (Ok(_), Err(err)) => {
            assert_eq!(err.code, FsErrorCode::AlreadyExists);
            assert_eq!(dest.text(None).await.unwrap(), "write");
        }
        (Err(err), Ok(())) => {
            assert_eq!(err.code, FsErrorCode::AlreadyExists);
            assert_eq!(dest.text(None).await.unwrap(), "copy");
        }
        (a, b) => panic!("expected exactly one winner and one AlreadyExists, got ({a:?}, {b:?})"),
    }
}

pub async fn file_does_not_create_parent_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    assert_code(
        f.fs.file(f.url("missing/a.txt"))
            .unwrap()
            .write("foo", WriteOptions::default())
            .await,
        &[FsErrorCode::NotFound],
    );
    assert!(!f.fs.exists(f.url("missing")).await.unwrap());
}

pub async fn file_rejects_write_with_stream_error(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let expected = FsError::new(FsErrorCode::Unknown, None, "aborted");
    let body: ByteStream = Box::pin(stream::iter(vec![
        Ok(b"foo".to_vec()),
        Err(expected.clone()),
    ]));
    let err =
        f.fs.file(f.url("a.txt"))
            .unwrap()
            .write(body, WriteOptions::default())
            .await
            .unwrap_err();
    assert_eq!(err.message, "aborted");
}

pub async fn file_fails_to_read_missing_file_with_location(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let file = f.fs.file(f.url("missing.txt")).unwrap();
    let err = assert_code(file.text(None).await, &[FsErrorCode::NotFound]);
    assert_eq!(err.url().map(Url::as_str), Some(file.url().as_str()));
}

pub async fn file_fails_to_read_or_write_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    assert_code(
        f.fs.file(f.url("dir")).unwrap().text(None).await,
        &[FsErrorCode::IsADirectory],
    );
    assert_code(
        f.fs.file(f.url("dir"))
            .unwrap()
            .write("foo", WriteOptions::default())
            .await,
        &[FsErrorCode::IsADirectory],
    );
}

pub async fn file_fails_to_read_or_write_trailing_separator(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    assert_code(
        f.fs.file(f.url("dir/")).unwrap().text(None).await,
        &[FsErrorCode::IsADirectory],
    );
    assert_code(
        f.fs.file(f.url("missing/"))
            .unwrap()
            .write("foo", WriteOptions::default())
            .await,
        &[FsErrorCode::IsADirectory],
    );
    assert!(!f.fs.exists(f.url("missing")).await.unwrap());
}

pub async fn file_fails_to_read_below_file(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    assert_code(
        f.fs.file(f.url("a.txt/b.txt")).unwrap().text(None).await,
        f.below_file_codes(),
    );
}

// ============================================================================
// 2. atomic write
// ============================================================================

pub async fn atomic_replaces_existing_and_creates_missing(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.atomic {
        return;
    }
    f.write_text("a.txt", "foo").await;
    let opts = WriteOptions {
        atomic: true,
        ..Default::default()
    };
    f.fs.file(f.url("a.txt"))
        .unwrap()
        .write("bar", opts.clone())
        .await
        .unwrap();
    f.fs.file(f.url("b.txt"))
        .unwrap()
        .write("baz", opts)
        .await
        .unwrap();
    assert_eq!(f.text("a.txt").await, "bar");
    assert_eq!(f.text("b.txt").await, "baz");
    assert_eq!(
        f.names("").await,
        vec![
            ("a.txt".to_owned(), EntryType::File),
            ("b.txt".to_owned(), EntryType::File),
        ]
    );
}

#[derive(Clone, Default)]
struct NotifySignal(std::sync::Arc<std::sync::Mutex<(bool, Option<std::task::Waker>)>>);

impl NotifySignal {
    fn trigger(&self) {
        let mut guard = lock(&self.0);
        guard.0 = true;
        if let Some(waker) = guard.1.take() {
            waker.wake();
        }
    }

    async fn wait(&self) {
        let state = self.0.clone();
        std::future::poll_fn(move |cx| {
            let mut guard = lock(&state);
            if guard.0 {
                std::task::Poll::Ready(())
            } else {
                guard.1 = Some(cx.waker().clone());
                std::task::Poll::Pending
            }
        })
        .await
    }
}

pub async fn atomic_keeps_previous_content_readable_until_stream_ends(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.atomic {
        return;
    }
    f.write_text("a", "old").await;
    let consumed = NotifySignal::default();
    let finish = NotifySignal::default();
    let consumed_tx = consumed.clone();
    let finish_rx = finish.clone();
    let body: ByteStream = Box::pin(stream::unfold(
        (0u8, consumed_tx, finish_rx),
        |(step, consumed_tx, finish_rx)| async move {
            match step {
                0 => Some((Ok(vec![b'A']), (1, consumed_tx, finish_rx))),
                1 => {
                    consumed_tx.trigger();
                    finish_rx.wait().await;
                    Some((Ok(vec![b'B']), (2, consumed_tx, finish_rx)))
                }
                _ => None,
            }
        },
    ));
    let file = f.fs.file(f.url("a")).unwrap();
    let write_fut = file.write(
        body,
        WriteOptions {
            atomic: true,
            ..Default::default()
        },
    );
    let check_fut = async {
        consumed.wait().await;
        assert_eq!(f.text("a").await, "old");
        finish.trigger();
    };
    let (write_res, ()) = future::join(write_fut, check_fut).await;
    write_res.unwrap();
    assert_eq!(f.text("a").await, "AB");
}

pub async fn atomic_keeps_previous_content_and_no_temp_file_on_stream_error(
    h: &dyn ConformanceHarness,
) {
    let f = h.setup().await;
    if !f.capabilities.atomic {
        return;
    }
    f.write_text("a.txt", "foo").await;
    let body: ByteStream = Box::pin(stream::iter(vec![
        Ok(b"bar".to_vec()),
        Err(FsError::new(FsErrorCode::Unknown, None, "aborted")),
    ]));
    let err =
        f.fs.file(f.url("a.txt"))
            .unwrap()
            .write(
                body,
                WriteOptions {
                    atomic: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
    assert_eq!(err.message, "aborted");
    assert_eq!(f.text("a.txt").await, "foo");
    assert_eq!(
        f.names("").await,
        vec![("a.txt".to_owned(), EntryType::File)]
    );
}

pub async fn atomic_copies_file_and_rejects_directory_before_changing_dest(
    h: &dyn ConformanceHarness,
) {
    let f = h.setup().await;
    if !f.capabilities.atomic {
        return;
    }
    f.write_text("src/a", "new").await;
    f.write_text("dest/a", "old").await;
    assert_code(
        f.fs.copy(
            f.url("src"),
            f.url("dest"),
            CopyOptions {
                recursive: true,
                atomic: true,
                ..Default::default()
            },
        )
        .await,
        &[FsErrorCode::NotSupported],
    );
    assert_eq!(f.text("dest/a").await, "old");
    f.fs.copy(
        f.url("src/a"),
        f.url("dest/a"),
        CopyOptions {
            atomic: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(f.text("dest/a").await, "new");
}

pub async fn atomic_copies_link_target_only_when_dereferencing(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.atomic || !f.capabilities.symlink || f.capabilities.windows {
        return;
    }
    f.write_text("a", "data").await;
    f.fs.symlink("a", f.url("link")).await.unwrap();
    assert_code(
        f.fs.copy(
            f.url("link"),
            f.url("b"),
            CopyOptions {
                atomic: true,
                ..Default::default()
            },
        )
        .await,
        &[FsErrorCode::NotSupported],
    );
    assert!(!f.fs.exists(f.url("b")).await.unwrap());
    f.fs.copy(
        f.url("link"),
        f.url("b"),
        CopyOptions {
            dereference: true,
            atomic: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(f.text("b").await, "data");
}

pub async fn atomic_does_not_create_parent_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.atomic {
        return;
    }
    assert_code(
        f.fs.file(f.url("missing/a.txt"))
            .unwrap()
            .write(
                "foo",
                WriteOptions {
                    atomic: true,
                    ..Default::default()
                },
            )
            .await,
        &[FsErrorCode::NotFound],
    );
    assert!(!f.fs.exists(f.url("missing")).await.unwrap());
}

pub async fn atomic_fails_to_write_directory_or_trailing_separator(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.atomic {
        return;
    }
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    let opts = WriteOptions {
        atomic: true,
        ..Default::default()
    };
    assert_code(
        f.fs.file(f.url("dir"))
            .unwrap()
            .write("foo", opts.clone())
            .await,
        &[FsErrorCode::IsADirectory],
    );
    assert_code(
        f.fs.file(f.url("missing/"))
            .unwrap()
            .write("foo", opts)
            .await,
        &[FsErrorCode::IsADirectory],
    );
    assert_eq!(
        f.names("").await,
        vec![("dir".to_owned(), EntryType::Directory)]
    );
}

pub async fn atomic_writes_through_symlinks_including_dangling(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.atomic || !f.capabilities.symlink {
        return;
    }
    f.write_text("dir/a.txt", "foo").await;
    f.fs.symlink("dir/a.txt", f.url("link.txt")).await.unwrap();
    f.fs.symlink("link.txt", f.url("chain.txt")).await.unwrap();
    f.fs.symlink("dir/new.txt", f.url("dangling.txt"))
        .await
        .unwrap();
    let opts = WriteOptions {
        atomic: true,
        ..Default::default()
    };
    f.fs.file(f.url("chain.txt"))
        .unwrap()
        .write("bar", opts.clone())
        .await
        .unwrap();
    f.fs.file(f.url("dangling.txt"))
        .unwrap()
        .write("baz", opts)
        .await
        .unwrap();
    assert_eq!(f.text("dir/a.txt").await, "bar");
    assert_eq!(f.text("dir/new.txt").await, "baz");
    assert_eq!(
        f.fs.stat(f.url("link.txt"), StatOptions { follow: false })
            .await
            .unwrap()
            .entry_type,
        EntryType::Symlink
    );
    assert_eq!(
        f.names("dir").await,
        vec![
            ("a.txt".to_owned(), EntryType::File),
            ("new.txt".to_owned(), EntryType::File),
        ]
    );
}

// ============================================================================
// 3. conditional
// ============================================================================

fn conditional_write_modes(cond: ConformanceConditional) -> Vec<WriteOptions> {
    let mut out = Vec::new();
    if cond.write {
        out.push(WriteOptions::default());
    }
    if cond.atomic_write {
        out.push(WriteOptions {
            atomic: true,
            ..Default::default()
        });
    }
    out
}

pub async fn conditional_reports_version_changing_with_content(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.conditional.stat {
        return;
    }
    f.write_text("a.txt", "foo").await;
    let before =
        f.fs.stat(f.url("a.txt"), StatOptions::default())
            .await
            .unwrap()
            .version
            .expect("version present");
    assert_eq!(
        f.fs.stat(f.url("a.txt"), StatOptions::default())
            .await
            .unwrap()
            .version
            .as_deref(),
        Some(before.as_str())
    );
    f.write_text("a.txt", "foobar").await;
    let after =
        f.fs.stat(f.url("a.txt"), StatOptions::default())
            .await
            .unwrap()
            .version
            .expect("version present");
    assert_ne!(after, before);
}

pub async fn conditional_reads_file_and_slices_of_version(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.conditional.read {
        return;
    }
    f.write_text("a.txt", "0123456789").await;
    let file = f.fs.file(f.url("a.txt")).unwrap();
    let current = f.version("a.txt").await;
    assert_eq!(
        file.text(Some(current.clone())).await.unwrap(),
        "0123456789"
    );
    assert_eq!(
        file.slice(Some(2), Some(8))
            .text(Some(current.clone()))
            .await
            .unwrap(),
        "234567"
    );
    assert_eq!(
        file.slice(Some(-3), None)
            .text(Some(current.clone()))
            .await
            .unwrap(),
        "789"
    );
    assert_eq!(
        file.slice(Some(2), Some(8))
            .slice(Some(-2), None)
            .text(Some(current))
            .await
            .unwrap(),
        "67"
    );
}

pub async fn conditional_fails_to_read_other_version_before_any_byte(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.conditional.read {
        return;
    }
    f.write_text("a.txt", "foo").await;
    let previous = f.version("a.txt").await;
    f.write_text("a.txt", "foobar").await;
    let file = f.fs.file(f.url("a.txt")).unwrap();
    let refs = [
        file.clone(),
        file.slice(Some(1), Some(2)),
        file.slice(Some(-2), None),
        file.slice(Some(0), Some(0)),
    ];
    for r in refs {
        let mut s = r.stream(Some(previous.clone())).unwrap();
        let first = s.next().await.expect("expected error item");
        assert_code(first, &[FsErrorCode::VersionMismatch]);
    }
}

pub async fn conditional_fails_to_read_directory_or_missing_with_version(
    h: &dyn ConformanceHarness,
) {
    let f = h.setup().await;
    if !f.capabilities.conditional.read {
        return;
    }
    f.write_text("a.txt", "foo").await;
    let current = f.version("a.txt").await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    assert_code(
        f.fs.file(f.url("dir"))
            .unwrap()
            .text(Some(current.clone()))
            .await,
        &[FsErrorCode::VersionMismatch],
    );
    assert_code(
        f.fs.file(f.url("missing.txt"))
            .unwrap()
            .text(Some(current))
            .await,
        &[FsErrorCode::NotFound, FsErrorCode::VersionMismatch],
    );
}

pub async fn conditional_replaces_file_of_version(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let modes = conditional_write_modes(f.capabilities.conditional);
    if modes.is_empty() {
        return;
    }
    for mut opts in modes {
        f.write_text("a.txt", "foo").await;
        opts.if_match = Some(f.version("a.txt").await);
        let result =
            f.fs.file(f.url("a.txt"))
                .unwrap()
                .write("foobar", opts)
                .await
                .unwrap();
        assert_eq!(f.text("a.txt").await, "foobar");
        if let Some(ver) = result.version {
            assert_eq!(f.version("a.txt").await, ver);
        }
    }
}

pub async fn conditional_keeps_file_of_other_version(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let modes = conditional_write_modes(f.capabilities.conditional);
    if modes.is_empty() {
        return;
    }
    for mut opts in modes {
        f.write_text("a.txt", "foo").await;
        let previous = f.version("a.txt").await;
        f.write_text("a.txt", "foobar").await;
        opts.if_match = Some(previous);
        assert_code(
            f.fs.file(f.url("a.txt")).unwrap().write("baz", opts).await,
            &[FsErrorCode::VersionMismatch],
        );
        assert_eq!(f.text("a.txt").await, "foobar");
        assert_eq!(
            f.names("").await,
            vec![("a.txt".to_owned(), EntryType::File)]
        );
    }
}

pub async fn conditional_does_not_create_missing_file_or_removed_parent(
    h: &dyn ConformanceHarness,
) {
    let f = h.setup().await;
    let modes = conditional_write_modes(f.capabilities.conditional);
    if modes.is_empty() {
        return;
    }
    for opts in modes {
        f.write_text("dir/a.txt", "foo").await;
        let previous = f.version("dir/a.txt").await;
        let mut o = opts.clone();
        o.if_match = Some(previous.clone());
        assert_code(
            f.fs.file(f.url("dir/b.txt"))
                .unwrap()
                .write("bar", o.clone())
                .await,
            &[FsErrorCode::VersionMismatch],
        );
        f.fs.remove(f.url("dir/a.txt"), RemoveOptions::default())
            .await
            .unwrap();
        assert_code(
            f.fs.file(f.url("dir/a.txt"))
                .unwrap()
                .write("bar", o.clone())
                .await,
            &[FsErrorCode::VersionMismatch],
        );
        f.fs.remove(f.url("dir"), RemoveOptions::default())
            .await
            .unwrap();
        assert_code(
            f.fs.file(f.url("dir/a.txt")).unwrap().write("bar", o).await,
            &[FsErrorCode::VersionMismatch],
        );
        assert_eq!(f.names("").await, vec![]);
    }
}

pub async fn conditional_does_not_replace_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let modes = conditional_write_modes(f.capabilities.conditional);
    if modes.is_empty() {
        return;
    }
    f.write_text("a.txt", "foo").await;
    let current = f.version("a.txt").await;
    f.fs.mkdir(f.url("dir"), MkdirOptions::default())
        .await
        .unwrap();
    for mut opts in modes {
        opts.if_match = Some(current.clone());
        assert_code(
            f.fs.file(f.url("dir")).unwrap().write("bar", opts).await,
            &[FsErrorCode::VersionMismatch],
        );
        assert_eq!(
            f.fs.stat(f.url("dir"), StatOptions::default())
                .await
                .unwrap()
                .entry_type,
            EntryType::Directory
        );
    }
}

pub async fn conditional_does_not_match_version_after_rename(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.conditional.any() {
        return;
    }
    f.write_text("a.txt", "foo").await;
    let previous = f.version("a.txt").await;
    f.write_text("b.txt", "foobar").await;
    f.fs.rename(f.url("b.txt"), f.url("a.txt")).await.unwrap();
    assert_ne!(f.version("a.txt").await, previous);
    if f.capabilities.conditional.read {
        assert_code(
            f.fs.file(f.url("a.txt"))
                .unwrap()
                .text(Some(previous.clone()))
                .await,
            &[FsErrorCode::VersionMismatch],
        );
    }
    for mut opts in conditional_write_modes(f.capabilities.conditional) {
        opts.if_match = Some(previous.clone());
        assert_code(
            f.fs.file(f.url("a.txt")).unwrap().write("baz", opts).await,
            &[FsErrorCode::VersionMismatch],
        );
    }
    assert_eq!(f.text("a.txt").await, "foobar");
}
