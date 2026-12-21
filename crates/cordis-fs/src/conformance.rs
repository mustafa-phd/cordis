//! Parameterized conformance test harness for any [`crate::FsProvider`] implementation.
//!
//! Ports all 14 `describe` suites (94 `it` cases) from `packages/fs/conformance/src/index.ts`
//! with capability-based parameterization.

use cordis_core::lock::lock;
use std::collections::BTreeMap;

use crate::{
    AccessMode, BoxFuture, ByteStream, CopyOptions, DirEntryRef, EntryType, Fs, FsError,
    FsErrorCode, FsResult, GlobOptions, MkdirOptions, RemoveOptions, StatOptions, WalkOptions,
    WriteOptions,
};
use futures_util::{StreamExt, future, stream};
use serde::{Deserialize, Serialize};
use url::Url;

/// Conditional versioning capabilities tested by the conformance suite.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceConditional {
    pub stat: bool,
    pub read: bool,
    pub write: bool,
    pub atomic_write: bool,
}

impl ConformanceConditional {
    pub fn any(self) -> bool {
        self.stat || self.read || self.write || self.atomic_write
    }
}

/// Capabilities declared by a provider under conformance testing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceCapabilities {
    pub symlink: bool,
    pub exclusive: bool,
    pub atomic: bool,
    pub conditional: ConformanceConditional,
    pub windows: bool,
}

type VersionLookupFn = Box<dyn Fn(&Fs, Url) -> BoxFuture<'static, FsResult<String>> + Send + Sync>;

/// Active test fixture returned by [`ConformanceHarness::setup`].
pub struct ConformanceFixture {
    pub fs: Fs,
    pub base: Url,
    pub capabilities: ConformanceCapabilities,
    version_fn: Option<VersionLookupFn>,
    teardown: Option<Box<dyn FnOnce() + Send>>,
}

impl ConformanceFixture {
    /// Create a new fixture with default `stat()`-based version lookup.
    pub fn new(fs: Fs, base: Url, capabilities: ConformanceCapabilities) -> Self {
        Self {
            fs,
            base,
            capabilities,
            version_fn: None,
            teardown: None,
        }
    }

    /// Provide a custom version lookup (e.g. from `provider.read()` when `stat()` reports no version).
    pub fn with_version_fn(
        mut self,
        f: impl Fn(&Fs, Url) -> BoxFuture<'static, FsResult<String>> + Send + Sync + 'static,
    ) -> Self {
        self.version_fn = Some(Box::new(f));
        self
    }

    /// Provide a teardown callback invoked when the fixture is dropped.
    pub fn with_teardown(mut self, f: impl FnOnce() + Send + 'static) -> Self {
        self.teardown = Some(Box::new(f));
        self
    }

    pub fn url(&self, path: &str) -> Url {
        self.base
            .join(path)
            .expect("valid conformance relative URL")
    }

    pub fn below_file_codes(&self) -> &'static [FsErrorCode] {
        if self.capabilities.windows {
            &[FsErrorCode::NotADirectory, FsErrorCode::NotFound]
        } else {
            &[FsErrorCode::NotADirectory]
        }
    }

    pub async fn write_bytes(&self, path: &str, content: Vec<u8>) {
        let target = self.url(path);
        let parent = target.join(".").expect("valid parent URL");
        self.fs
            .mkdir(parent, MkdirOptions { recursive: true })
            .await
            .expect("mkdir parent");
        self.fs
            .file(target)
            .expect("file ref")
            .write(content, WriteOptions::default())
            .await
            .expect("write file");
    }

    pub async fn write_text(&self, path: &str, content: &str) {
        self.write_bytes(path, content.as_bytes().to_vec()).await;
    }

    pub async fn text(&self, path: &str) -> String {
        self.fs
            .file(self.url(path))
            .expect("file ref")
            .text(None)
            .await
            .expect("read text")
    }

    pub async fn list(&self, path: &str) -> Vec<DirEntryRef> {
        self.fs
            .dir(self.url(path))
            .expect("dir ref")
            .list()
            .await
            .expect("list dir")
    }

    pub async fn names(&self, path: &str) -> Vec<(String, EntryType)> {
        let mut entries: Vec<(String, EntryType)> = self
            .list(path)
            .await
            .into_iter()
            .map(|e| (e.name(), e.entry_type()))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    }

    pub async fn version(&self, path: &str) -> String {
        let target = self.url(path);
        if let Some(ref f) = self.version_fn {
            return f(&self.fs, target).await.expect("custom version lookup");
        }
        let stats = self
            .fs
            .stat(target, StatOptions::default())
            .await
            .expect("stat for version");
        stats
            .version
            .expect("provider with conditional.stat must report Stats.version")
    }
}

impl Drop for ConformanceFixture {
    fn drop(&mut self) {
        if let Some(teardown) = self.teardown.take() {
            teardown();
        }
    }
}

/// Trait implemented by provider test harnesses to supply fresh isolated fixtures.
pub trait ConformanceHarness: Send + Sync {
    fn setup(&self) -> BoxFuture<'_, ConformanceFixture>;
}

fn assert_code<T: std::fmt::Debug>(res: FsResult<T>, expected: &[FsErrorCode]) -> FsError {
    match res {
        Ok(val) => panic!("expected FsError in {expected:?}, got Ok({val:?})"),
        Err(err) => {
            assert!(
                expected.contains(&err.code),
                "expected FsError code in {expected:?}, got {:?} ({})",
                err.code,
                err.message
            );
            err
        }
    }
}

fn blob_slice(content: &[u8], start: Option<i64>, end: Option<i64>) -> Vec<u8> {
    let len = content.len() as i128;
    let clamp = |v: i64| -> usize {
        let v = v as i128;
        let r = if v < 0 { (len + v).max(0) } else { v.min(len) };
        r as usize
    };
    let from = start.map(clamp).unwrap_or(0);
    let to = end.map(clamp).unwrap_or(content.len());
    if from >= to {
        Vec::new()
    } else {
        content[from..to].to_vec()
    }
}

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
    assert_code(
        f.fs.access(f.url("missing.txt"), AccessMode::Write).await,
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

/// Generate all 94 conformance `#[tokio::test]` functions inside a module for any [`ConformanceHarness`].
#[macro_export]
macro_rules! define_conformance_tests {
    ($mod_name:ident, $harness_expr:expr) => {
        mod $mod_name {
            use super::*;

            fn harness() -> impl $crate::conformance::ConformanceHarness {
                $harness_expr
            }

            macro_rules! conformance_case {
                ($fn_name:ident) => {
                    #[tokio::test]
                    async fn $fn_name() {
                        let h = harness();
                        $crate::conformance::$fn_name(&h).await;
                    }
                };
            }

            // 1. file (9)
            conformance_case!(file_reads_current_content);
            conformance_case!(file_reads_and_writes_multi_chunk_content);
            conformance_case!(file_allows_one_exclusive_creator_across_write_and_copy);
            conformance_case!(file_does_not_create_parent_directory);
            conformance_case!(file_rejects_write_with_stream_error);
            conformance_case!(file_fails_to_read_missing_file_with_location);
            conformance_case!(file_fails_to_read_or_write_directory);
            conformance_case!(file_fails_to_read_or_write_trailing_separator);
            conformance_case!(file_fails_to_read_below_file);

            // 2. atomic write (8)
            conformance_case!(atomic_replaces_existing_and_creates_missing);
            conformance_case!(atomic_keeps_previous_content_readable_until_stream_ends);
            conformance_case!(atomic_keeps_previous_content_and_no_temp_file_on_stream_error);
            conformance_case!(atomic_copies_file_and_rejects_directory_before_changing_dest);
            conformance_case!(atomic_copies_link_target_only_when_dereferencing);
            conformance_case!(atomic_does_not_create_parent_directory);
            conformance_case!(atomic_fails_to_write_directory_or_trailing_separator);
            conformance_case!(atomic_writes_through_symlinks_including_dangling);

            // 3. conditional (9)
            conformance_case!(conditional_reports_version_changing_with_content);
            conformance_case!(conditional_reads_file_and_slices_of_version);
            conformance_case!(conditional_fails_to_read_other_version_before_any_byte);
            conformance_case!(conditional_fails_to_read_directory_or_missing_with_version);
            conformance_case!(conditional_replaces_file_of_version);
            conformance_case!(conditional_keeps_file_of_other_version);
            conformance_case!(conditional_does_not_create_missing_file_or_removed_parent);
            conformance_case!(conditional_does_not_replace_directory);
            conformance_case!(conditional_does_not_match_version_after_rename);

            // 4. access (2)
            conformance_case!(access_resolves_for_existing_entry);
            conformance_case!(access_rejects_missing_entry);

            // 5. stat (4)
            conformance_case!(stat_reports_file_with_length);
            conformance_case!(stat_reports_directory);
            conformance_case!(stat_fails_on_missing_location);
            conformance_case!(stat_requires_directory_before_trailing_separator_or_child);

            // 6. exists (2)
            conformance_case!(exists_resolves_to_whether_entry_exists);
            conformance_case!(exists_resolves_false_below_file);

            // 7. list (5)
            conformance_case!(list_names_types_and_locations);
            conformance_case!(list_entries_of_listed_directory);
            conformance_case!(list_empty_directory);
            conformance_case!(list_entry_with_url_special_characters);
            conformance_case!(list_fails_on_file_or_missing_location);

            // 8. mkdir (6)
            conformance_case!(mkdir_creates_directory);
            conformance_case!(mkdir_fails_on_existing_entry);
            conformance_case!(mkdir_fails_on_missing_parent);
            conformance_case!(mkdir_creates_missing_parents_recursively);
            conformance_case!(mkdir_accepts_existing_directory_recursively);
            conformance_case!(mkdir_fails_on_existing_non_directory_recursively);

            // 9. rename (8)
            conformance_case!(rename_replaces_existing_file);
            conformance_case!(rename_moves_directory_with_entries);
            conformance_case!(rename_replaces_empty_directory);
            conformance_case!(rename_fails_on_non_empty_directory);
            conformance_case!(rename_fails_between_file_and_directory);
            conformance_case!(rename_requires_directory_for_trailing_separator_of_dest);
            conformance_case!(rename_does_not_move_directory_into_itself);
            conformance_case!(rename_fails_on_missing_source_or_missing_dest_parent);

            // 10. remove (6)
            conformance_case!(remove_file_or_empty_directory);
            conformance_case!(remove_fails_on_non_empty_directory);
            conformance_case!(remove_directory_recursively);
            conformance_case!(remove_file_recursively);
            conformance_case!(remove_requires_directory_for_trailing_separator);
            conformance_case!(remove_fails_on_missing_unless_forced);

            // 11. copy (9)
            conformance_case!(copy_file_and_replace_existing);
            conformance_case!(copy_keeps_existing_file_with_exclusive);
            conformance_case!(copy_directory_recursively);
            conformance_case!(copy_merges_directory_into_existing);
            conformance_case!(copy_keeps_existing_files_of_merge_with_exclusive);
            conformance_case!(copy_fails_between_file_and_directory);
            conformance_case!(copy_fails_on_dest_at_or_below_source);
            conformance_case!(copy_does_not_create_dest_parent);
            conformance_case!(copy_fails_on_missing_source);

            // 12. symlink (20)
            conformance_case!(symlink_stores_target_relative_to_link_dir);
            conformance_case!(symlink_creates_link_to_directory);
            conformance_case!(symlink_fails_on_existing_entry);
            conformance_case!(symlink_readlink_fails_on_non_link);
            conformance_case!(symlink_stat_reports_link_with_follow_false);
            conformance_case!(symlink_reports_dangling_link_only_with_follow_false);
            conformance_case!(symlink_lists_link_with_own_type);
            conformance_case!(symlink_mkdir_recursive_accepts_existing_dir_through_link);
            conformance_case!(symlink_removes_link_without_target);
            conformance_case!(symlink_removes_link_recursively_and_trailing_sep);
            conformance_case!(symlink_removes_links_below_dir_recursively_without_targets);
            conformance_case!(symlink_removes_link_with_trailing_sep_without_target);
            conformance_case!(symlink_keeps_link_to_file_with_trailing_sep);
            conformance_case!(symlink_renames_link_with_trailing_sep_without_target);
            conformance_case!(symlink_does_not_replace_target_of_link_with_trailing_sep);
            conformance_case!(symlink_copies_link_as_link);
            conformance_case!(symlink_exclusively_creates_file_at_dangling_dest_link);
            conformance_case!(symlink_copies_file_through_dangling_link_with_exclusive);
            conformance_case!(symlink_copies_target_with_dereference);
            conformance_case!(symlink_not_supported_when_disabled);

            // 13. slice (5)
            conformance_case!(slice_reads_range_with_blob_semantics);
            conformance_case!(slice_reads_slice_of_slice);
            conformance_case!(slice_reads_range_of_multi_chunk_content);
            conformance_case!(slice_fails_on_missing_file_or_directory);
            conformance_case!(slice_rejects_write_to_slice);

            // 14. location (1)
            conformance_case!(location_does_not_apply_directory_ops_to_file);

            // 15. append (3)
            conformance_case!(append_creates_missing_and_appends_multiple_writes);
            conformance_case!(append_rejects_atomic_sliced_and_directory);
            conformance_case!(append_supports_conditional_if_match);

            // 16. walk and glob (3)
            conformance_case!(walk_streams_nested_entries_with_depth_and_entry_caps);
            conformance_case!(glob_matches_include_exclude_dotfiles_and_percent_encoded_names);
            conformance_case!(walk_and_glob_symlink_default_and_cycle_detection);
        }
    };
}
