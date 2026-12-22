//! Parameterized conformance test harness for any [`cordis_fs::FsProvider`] implementation.
//!
//! Ports all 16 suites (94 cases) with capability-based parameterization.

#![allow(dead_code)]

use cordis_core::lock::lock;
use futures_util::{StreamExt, future, stream};
use serde::{Deserialize, Serialize};
use url::Url;

use cordis_fs::{
    BoxFuture, ByteStream, EntryType, FileRef, Fs, FsError, FsErrorCode, FsResult, MkdirOptions,
    ReaddirEntry, RemoveOptions, StatOptions, Stats, WriteOptions,
};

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
        self.file(path).text(None).await.expect("read text")
    }

    pub async fn list(&self, path: &str) -> Vec<ReaddirEntry> {
        self.fs.readdir(self.url(path)).await.expect("list dir")
    }

    pub async fn names(&self, path: &str) -> Vec<(String, EntryType)> {
        let mut entries: Vec<_> = self
            .list(path)
            .await
            .into_iter()
            .map(|e| (e.name().to_owned(), e.entry_type()))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    }

    pub async fn version(&self, path: &str) -> String {
        let target = self.url(path);
        if let Some(ref f) = self.version_fn {
            return f(&self.fs, target).await.expect("custom version lookup");
        }
        self.fs
            .stat(target, StatOptions::default())
            .await
            .expect("stat for version")
            .version
            .expect("provider with conditional.stat must report Stats.version")
    }

    fn file(&self, path: &str) -> FileRef {
        self.fs.file(self.url(path)).expect("file ref")
    }

    async fn mkdir(&self, path: &str) {
        self.fs
            .mkdir(self.url(path), MkdirOptions::default())
            .await
            .unwrap();
    }

    async fn exists(&self, path: &str) -> bool {
        self.fs.exists(self.url(path)).await.unwrap()
    }

    async fn stat(&self, path: &str) -> Stats {
        self.fs
            .stat(self.url(path), StatOptions::default())
            .await
            .unwrap()
    }

    async fn rm(&self, path: &str, opts: RemoveOptions) {
        self.fs.remove(self.url(path), opts).await.unwrap();
    }

    async fn mv(&self, src: &str, dst: &str) {
        self.fs.rename(self.url(src), self.url(dst)).await.unwrap();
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
        (if v < 0 { (len + v).max(0) } else { v.min(len) }) as usize
    };
    let (from, to) = (
        start.map(clamp).unwrap_or(0),
        end.map(clamp).unwrap_or(content.len()),
    );
    if from >= to {
        Vec::new()
    } else {
        content[from..to].to_vec()
    }
}

fn names_vec(items: &[(&str, EntryType)]) -> Vec<(String, EntryType)> {
    items.iter().map(|&(n, t)| (n.to_owned(), t)).collect()
}

fn atomic_write() -> WriteOptions {
    WriteOptions {
        atomic: true,
        ..Default::default()
    }
}

fn rm_rec() -> RemoveOptions {
    RemoveOptions {
        recursive: true,
        force: false,
    }
}

fn conditional_write_modes(cond: ConformanceConditional) -> Vec<WriteOptions> {
    let mut out = Vec::new();
    if cond.write {
        out.push(WriteOptions::default());
    }
    if cond.atomic_write {
        out.push(atomic_write());
    }
    out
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
    assert_eq!(f.file("a.bin").bytes(None).await.unwrap(), content);
    let s = f.file("a.bin").stream(None).unwrap();
    f.file("b.bin")
        .write(s, WriteOptions::default())
        .await
        .unwrap();
    assert_eq!(f.file("b.bin").bytes(None).await.unwrap(), content);
}

pub async fn file_allows_one_exclusive_creator_across_concurrent_writes(
    h: &dyn ConformanceHarness,
) {
    let f = h.setup().await;
    if !f.capabilities.exclusive {
        return;
    }
    let dest = f.file("dest");
    let opts = WriteOptions {
        exclusive: true,
        ..Default::default()
    };
    let (r1, r2) = future::join(
        dest.write("first", opts.clone()),
        dest.write("second", opts),
    )
    .await;
    match (r1, r2) {
        (Ok(_), Err(err)) => {
            assert_eq!(err.code, FsErrorCode::AlreadyExists);
            assert_eq!(dest.text(None).await.unwrap(), "first");
        }
        (Err(err), Ok(_)) => {
            assert_eq!(err.code, FsErrorCode::AlreadyExists);
            assert_eq!(dest.text(None).await.unwrap(), "second");
        }
        (a, b) => panic!("expected exactly one winner and one AlreadyExists, got ({a:?}, {b:?})"),
    }
}

pub async fn file_does_not_create_parent_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    assert_code(
        f.file("missing/a.txt")
            .write("foo", WriteOptions::default())
            .await,
        &[FsErrorCode::NotFound],
    );
    assert!(!f.exists("missing").await);
}

pub async fn file_rejects_write_with_stream_error(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let body: ByteStream = Box::pin(stream::iter(vec![
        Ok(b"foo".to_vec()),
        Err(FsError::new(FsErrorCode::Unknown, None, "aborted")),
    ]));
    let err = f
        .file("a.txt")
        .write(body, WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.message, "aborted");
}

pub async fn file_fails_to_read_missing_file_with_location(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let file = f.file("missing.txt");
    let err = assert_code(file.text(None).await, &[FsErrorCode::NotFound]);
    assert_eq!(err.url().map(Url::as_str), Some(file.url().as_str()));
}

pub async fn file_fails_to_read_or_write_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.mkdir("dir").await;
    assert_code(f.file("dir").text(None).await, &[FsErrorCode::IsADirectory]);
    assert_code(
        f.file("dir").write("foo", WriteOptions::default()).await,
        &[FsErrorCode::IsADirectory],
    );
}

pub async fn file_fails_to_read_or_write_trailing_separator(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.mkdir("dir").await;
    assert_code(
        f.file("dir/").text(None).await,
        &[FsErrorCode::IsADirectory],
    );
    assert_code(
        f.file("missing/")
            .write("foo", WriteOptions::default())
            .await,
        &[FsErrorCode::IsADirectory],
    );
    assert!(!f.exists("missing").await);
}

pub async fn file_fails_to_read_below_file(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    assert_code(f.file("a.txt/b.txt").text(None).await, f.below_file_codes());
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
    f.file("a.txt").write("bar", atomic_write()).await.unwrap();
    f.file("b.txt").write("baz", atomic_write()).await.unwrap();
    assert_eq!(f.text("a.txt").await, "bar");
    assert_eq!(f.text("b.txt").await, "baz");
    assert_eq!(
        f.names("").await,
        names_vec(&[("a.txt", EntryType::File), ("b.txt", EntryType::File)])
    );
}

pub async fn atomic_keeps_previous_content_readable_until_stream_ends(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.atomic {
        return;
    }
    f.write_text("a", "old").await;
    let (consumed, finish) = (NotifySignal::default(), NotifySignal::default());
    let (consumed_tx, finish_rx) = (consumed.clone(), finish.clone());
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
    let file = f.file("a");
    let (write_res, ()) = future::join(file.write(body, atomic_write()), async {
        consumed.wait().await;
        assert_eq!(f.text("a").await, "old");
        finish.trigger();
    })
    .await;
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
    let err = f
        .file("a.txt")
        .write(body, atomic_write())
        .await
        .unwrap_err();
    assert_eq!(err.message, "aborted");
    assert_eq!(f.text("a.txt").await, "foo");
    assert_eq!(f.names("").await, names_vec(&[("a.txt", EntryType::File)]));
}

pub async fn atomic_does_not_create_parent_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.atomic {
        return;
    }
    assert_code(
        f.file("missing/a.txt").write("foo", atomic_write()).await,
        &[FsErrorCode::NotFound],
    );
    assert!(!f.exists("missing").await);
}

pub async fn atomic_fails_to_write_directory_or_trailing_separator(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.atomic {
        return;
    }
    f.mkdir("dir").await;
    assert_code(
        f.file("dir").write("foo", atomic_write()).await,
        &[FsErrorCode::IsADirectory],
    );
    assert_code(
        f.file("missing/").write("foo", atomic_write()).await,
        &[FsErrorCode::IsADirectory],
    );
    assert_eq!(
        f.names("").await,
        names_vec(&[("dir", EntryType::Directory)])
    );
}

// ============================================================================
// 3. conditional
// ============================================================================

pub async fn conditional_reports_version_changing_with_content(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.conditional.stat {
        return;
    }
    f.write_text("a.txt", "foo").await;
    let before = f.stat("a.txt").await.version.expect("version present");
    assert_eq!(
        f.stat("a.txt").await.version.as_deref(),
        Some(before.as_str())
    );
    f.write_text("a.txt", "foobar").await;
    let after = f.stat("a.txt").await.version.expect("version present");
    assert_ne!(after, before);
}

pub async fn conditional_reads_file_and_slices_of_version(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.conditional.read {
        return;
    }
    f.write_text("a.txt", "0123456789").await;
    let file = f.file("a.txt");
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
            .text(Some(current))
            .await
            .unwrap(),
        "789"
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
    let file = f.file("a.txt");
    for r in [
        file.clone(),
        file.slice(Some(1), Some(2)),
        file.slice(Some(-2), None),
        file.slice(Some(0), Some(0)),
    ] {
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
    f.mkdir("dir").await;
    assert_code(
        f.file("dir").text(Some(current.clone())).await,
        &[FsErrorCode::VersionMismatch],
    );
    assert_code(
        f.file("missing.txt").text(Some(current)).await,
        &[FsErrorCode::NotFound, FsErrorCode::VersionMismatch],
    );
}

pub async fn conditional_replaces_file_of_version(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    for mut opts in conditional_write_modes(f.capabilities.conditional) {
        f.write_text("a.txt", "foo").await;
        opts.if_match = Some(f.version("a.txt").await);
        let result = f.file("a.txt").write("foobar", opts).await.unwrap();
        assert_eq!(f.text("a.txt").await, "foobar");
        if let Some(ver) = result.version {
            assert_eq!(f.version("a.txt").await, ver);
        }
    }
}

pub async fn conditional_keeps_file_of_other_version(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    for mut opts in conditional_write_modes(f.capabilities.conditional) {
        f.write_text("a.txt", "foo").await;
        let previous = f.version("a.txt").await;
        f.write_text("a.txt", "foobar").await;
        opts.if_match = Some(previous);
        assert_code(
            f.file("a.txt").write("baz", opts).await,
            &[FsErrorCode::VersionMismatch],
        );
        assert_eq!(f.text("a.txt").await, "foobar");
        assert_eq!(f.names("").await, names_vec(&[("a.txt", EntryType::File)]));
    }
}

pub async fn conditional_does_not_create_missing_file_or_removed_parent(
    h: &dyn ConformanceHarness,
) {
    let f = h.setup().await;
    for mut opts in conditional_write_modes(f.capabilities.conditional) {
        f.write_text("dir/a.txt", "foo").await;
        opts.if_match = Some(f.version("dir/a.txt").await);
        assert_code(
            f.file("dir/b.txt").write("bar", opts.clone()).await,
            &[FsErrorCode::VersionMismatch],
        );
        f.rm("dir/a.txt", RemoveOptions::default()).await;
        assert_code(
            f.file("dir/a.txt").write("bar", opts.clone()).await,
            &[FsErrorCode::VersionMismatch],
        );
        f.rm("dir", RemoveOptions::default()).await;
        assert_code(
            f.file("dir/a.txt").write("bar", opts).await,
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
    f.mkdir("dir").await;
    for mut opts in modes {
        opts.if_match = Some(current.clone());
        assert_code(
            f.file("dir").write("bar", opts).await,
            &[FsErrorCode::VersionMismatch],
        );
        assert_eq!(f.stat("dir").await.entry_type, EntryType::Directory);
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
    f.mv("b.txt", "a.txt").await;
    assert_ne!(f.version("a.txt").await, previous);
    if f.capabilities.conditional.read {
        assert_code(
            f.file("a.txt").text(Some(previous.clone())).await,
            &[FsErrorCode::VersionMismatch],
        );
    }
    for mut opts in conditional_write_modes(f.capabilities.conditional) {
        opts.if_match = Some(previous.clone());
        assert_code(
            f.file("a.txt").write("baz", opts).await,
            &[FsErrorCode::VersionMismatch],
        );
    }
    assert_eq!(f.text("a.txt").await, "foobar");
}

// ============================================================================
// 4. metadata
// ============================================================================

pub async fn set_permissions_updates_mode_and_rejects_missing(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let url = f.url("script.sh");
    f.write_text("script.sh", "#!/bin/sh\necho hi\n").await;
    if !f.capabilities.windows {
        f.fs.set_permissions(url.clone(), 0o755).await.unwrap();
        assert_eq!(f.stat("script.sh").await.mode, Some(0o755));

        f.fs.set_permissions(url.clone(), 0o444).await.unwrap();
        assert_eq!(f.stat("script.sh").await.mode, Some(0o444));
        f.fs.set_permissions(url, 0o644).await.unwrap();
    }
    assert_code(
        f.fs.set_permissions(f.url("missing.txt"), 0o644).await,
        &[FsErrorCode::NotFound],
    );
}

// ============================================================================
// 5. stat & 6. exists
// ============================================================================

pub async fn stat_reports_file_with_length(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    let stats = f.stat("a.txt").await;
    assert_eq!(stats.entry_type, EntryType::File);
    assert_eq!(stats.size, 3);
}

pub async fn stat_reports_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.mkdir("dir").await;
    assert_eq!(f.stat("dir").await.entry_type, EntryType::Directory);
    assert_eq!(f.stat("dir/").await.entry_type, EntryType::Directory);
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

pub async fn exists_resolves_to_whether_entry_exists(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    f.mkdir("dir").await;
    assert!(f.exists("a.txt").await);
    assert!(f.exists("dir").await);
    assert!(f.exists("dir/").await);
    assert!(!f.exists("missing.txt").await);
    assert!(!f.exists("missing/a.txt").await);
}

pub async fn exists_resolves_false_below_file(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    assert!(!f.exists("a.txt/").await);
    assert!(!f.exists("a.txt/b.txt").await);
}

// ============================================================================
// 7. list & 8. mkdir
// ============================================================================

pub async fn list_names_types_and_locations(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("dir/a.txt", "").await;
    f.mkdir("dir/sub").await;
    assert_eq!(
        f.names("dir").await,
        names_vec(&[("a.txt", EntryType::File), ("sub", EntryType::Directory)])
    );
    assert_eq!(
        f.names("dir/").await,
        names_vec(&[("a.txt", EntryType::File), ("sub", EntryType::Directory)])
    );
}

pub async fn list_empty_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.mkdir("dir").await;
    assert!(f.list("dir").await.is_empty());
}

pub async fn list_entry_with_url_special_characters(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("dir/a%20%23%25b.txt", "foo").await;
    let entries = f.list("dir").await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name(), "a #%b.txt");
    assert_eq!(f.text("dir/a%20%23%25b.txt").await, "foo");
}

pub async fn list_fails_on_file_or_missing_location(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    assert_code(
        f.fs.readdir(f.url("a.txt")).await.map(|_| ()),
        &[FsErrorCode::NotADirectory],
    );
    assert_code(
        f.fs.readdir(f.url("missing")).await.map(|_| ()),
        &[FsErrorCode::NotFound],
    );
}

pub async fn mkdir_creates_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.mkdir("dir").await;
    f.mkdir("dir/sub/").await;
    assert_eq!(f.stat("dir/sub").await.entry_type, EntryType::Directory);
}

pub async fn mkdir_fails_on_existing_entry(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.mkdir("dir").await;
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
    assert!(!f.exists("missing").await);
}

pub async fn mkdir_creates_missing_parents_recursively(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.fs.mkdir(f.url("a/b/c"), MkdirOptions { recursive: true })
        .await
        .unwrap();
    assert_eq!(f.stat("a/b/c").await.entry_type, EntryType::Directory);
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
// 9. rename & 10. remove
// ============================================================================

pub async fn rename_replaces_existing_file(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    f.write_text("b.txt", "bar").await;
    f.mv("a.txt", "b.txt").await;
    assert!(!f.exists("a.txt").await);
    assert_eq!(f.text("b.txt").await, "foo");
}

pub async fn rename_moves_directory_with_entries(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("src/a.txt", "foo").await;
    f.mv("src", "dest/").await;
    assert_eq!(f.text("dest/a.txt").await, "foo");
    assert!(!f.exists("src").await);
}

pub async fn rename_replaces_empty_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if f.capabilities.windows {
        return;
    }
    f.write_text("src/a.txt", "foo").await;
    f.mkdir("dest").await;
    f.mv("src", "dest/").await;
    assert_eq!(f.text("dest/a.txt").await, "foo");
    assert!(!f.exists("src").await);
}

pub async fn rename_fails_on_non_empty_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if f.capabilities.windows {
        return;
    }
    f.mkdir("a").await;
    f.write_text("b/c.txt", "").await;
    assert_code(
        f.fs.rename(f.url("a"), f.url("b")).await,
        &[FsErrorCode::DirectoryNotEmpty],
    );
    assert!(f.exists("b/c.txt").await);
}

pub async fn rename_fails_between_file_and_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if f.capabilities.windows {
        return;
    }
    f.write_text("a.txt", "foo").await;
    f.mkdir("dir").await;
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
    f.mkdir("src").await;
    f.mv("src", "b/").await;
    assert_eq!(f.stat("b").await.entry_type, EntryType::Directory);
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

pub async fn remove_file_or_empty_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    f.mkdir("dir").await;
    f.rm("a.txt", RemoveOptions::default()).await;
    f.rm("dir", RemoveOptions::default()).await;
    assert!(!f.exists("a.txt").await);
    assert!(!f.exists("dir").await);
}

pub async fn remove_fails_on_non_empty_directory(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("dir/a.txt", "").await;
    assert_code(
        f.fs.remove(f.url("dir"), RemoveOptions::default()).await,
        &[FsErrorCode::DirectoryNotEmpty],
    );
    assert!(f.exists("dir/a.txt").await);
}

pub async fn remove_directory_recursively(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("dir/a.txt", "").await;
    f.write_text("dir/sub/b.txt", "").await;
    f.write_text("c.txt", "").await;
    f.rm("dir", rm_rec()).await;
    assert!(!f.exists("dir").await);
    assert_eq!(f.names(".").await, names_vec(&[("c.txt", EntryType::File)]));
}

pub async fn remove_file_recursively(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    f.rm("a.txt", rm_rec()).await;
    assert!(!f.exists("a.txt").await);
}

pub async fn remove_requires_directory_for_trailing_separator(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    assert_code(
        f.fs.remove(f.url("a.txt/"), RemoveOptions::default()).await,
        &[FsErrorCode::NotADirectory],
    );
    assert_code(
        f.fs.remove(f.url("a.txt/"), rm_rec()).await,
        &[FsErrorCode::NotADirectory],
    );
    assert!(f.exists("a.txt").await);
}

pub async fn remove_fails_on_missing_unless_forced(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    assert_code(
        f.fs.remove(f.url("missing.txt"), RemoveOptions::default())
            .await,
        &[FsErrorCode::NotFound],
    );
    assert_code(
        f.fs.remove(f.url("missing"), rm_rec()).await,
        &[FsErrorCode::NotFound],
    );
    f.rm(
        "missing.txt",
        RemoveOptions {
            recursive: false,
            force: true,
        },
    )
    .await;
    f.rm(
        "missing",
        RemoveOptions {
            recursive: true,
            force: true,
        },
    )
    .await;
}

// ============================================================================
// 11. slice, 12. location, 13. append
// ============================================================================

pub async fn slice_reads_range_with_blob_semantics(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let content = "0123456789";
    f.write_text("a.txt", content).await;
    let file = f.file("a.txt");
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
        assert_eq!(
            file.slice(start, end).bytes(None).await.unwrap(),
            blob_slice(content.as_bytes(), start, end),
            "slice({start:?}, {end:?})"
        );
    }
}

pub async fn slice_reads_range_of_multi_chunk_content(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let bytes: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
    f.write_bytes("a.bin", bytes.clone()).await;
    let file = f.file("a.bin");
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
    f.mkdir("dir").await;
    for (start, end) in [(Some(1), Some(2)), (Some(0), Some(0)), (Some(-2), None)] {
        assert_code(
            f.file("missing.txt").slice(start, end).text(None).await,
            &[FsErrorCode::NotFound],
        );
        assert_code(
            f.file("dir").slice(start, end).text(None).await,
            &[FsErrorCode::IsADirectory],
        );
    }
}

pub async fn slice_rejects_write_to_slice(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "0123456789").await;
    assert_code(
        f.file("a.txt")
            .slice(Some(1), None)
            .write("foo", WriteOptions::default())
            .await,
        &[FsErrorCode::InvalidPath],
    );
    assert_eq!(f.text("a.txt").await, "0123456789");
}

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
        f.fs.stat(dir.clone(), StatOptions::default()).await,
        &[FsErrorCode::NotADirectory],
    );
    assert_code(
        f.fs.readdir(dir.clone()).await.map(|_| ()),
        &[FsErrorCode::NotADirectory],
    );
    assert_code(
        f.fs.rename(dir.clone(), f.url("b.txt")).await,
        &[FsErrorCode::NotADirectory],
    );
    assert_code(
        f.fs.remove(dir, RemoveOptions::default()).await,
        &[FsErrorCode::NotADirectory],
    );
    assert_eq!(f.text("a.txt").await, "foo");
}

pub async fn append_creates_missing_and_appends_multiple_writes(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let file = f.file("log.txt");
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
    f.mkdir("dir").await;
    assert_code(
        f.fs.append_file(f.url("a.txt"), "def", atomic_write())
            .await,
        &[FsErrorCode::InvalidPath],
    );
    assert_code(
        f.file("a.txt")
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
    let opts = WriteOptions {
        if_match: Some(v1),
        ..WriteOptions::default()
    };
    f.fs.append_file(f.url("ver.txt"), "line2\n", opts.clone())
        .await
        .unwrap();
    assert_eq!(f.text("ver.txt").await, "line1\nline2\n");
    assert_code(
        f.fs.append_file(f.url("ver.txt"), "line3\n", opts).await,
        &[FsErrorCode::VersionMismatch],
    );
    assert_eq!(f.text("ver.txt").await, "line1\nline2\n");
}

/// Generate all conformance `#[tokio::test]` functions inside a module for any [`ConformanceHarness`].
macro_rules! define_conformance_tests {
    (@cases $($fn_name:ident),* $(,)?) => {
        $(
            #[tokio::test]
            async fn $fn_name() {
                let h = harness();
                crate::conformance::$fn_name(&h).await;
            }
        )*
    };
    ($mod_name:ident, $harness_expr:expr) => {
        mod $mod_name {
            use super::*;

            fn harness() -> impl crate::conformance::ConformanceHarness {
                $harness_expr
            }

            define_conformance_tests!(@cases
                // 1. file (9)
                file_reads_current_content,
                file_reads_and_writes_multi_chunk_content,
                file_allows_one_exclusive_creator_across_concurrent_writes,
                file_does_not_create_parent_directory,
                file_rejects_write_with_stream_error,
                file_fails_to_read_missing_file_with_location,
                file_fails_to_read_or_write_directory,
                file_fails_to_read_or_write_trailing_separator,
                file_fails_to_read_below_file,
                // 2. atomic write (5)
                atomic_replaces_existing_and_creates_missing,
                atomic_keeps_previous_content_readable_until_stream_ends,
                atomic_keeps_previous_content_and_no_temp_file_on_stream_error,
                atomic_does_not_create_parent_directory,
                atomic_fails_to_write_directory_or_trailing_separator,
                // 3. conditional (9)
                conditional_reports_version_changing_with_content,
                conditional_reads_file_and_slices_of_version,
                conditional_fails_to_read_other_version_before_any_byte,
                conditional_fails_to_read_directory_or_missing_with_version,
                conditional_replaces_file_of_version,
                conditional_keeps_file_of_other_version,
                conditional_does_not_create_missing_file_or_removed_parent,
                conditional_does_not_replace_directory,
                conditional_does_not_match_version_after_rename,
                // 4. metadata (1)
                set_permissions_updates_mode_and_rejects_missing,
                // 5. stat (4)
                stat_reports_file_with_length,
                stat_reports_directory,
                stat_fails_on_missing_location,
                stat_requires_directory_before_trailing_separator_or_child,
                // 6. exists (2)
                exists_resolves_to_whether_entry_exists,
                exists_resolves_false_below_file,
                // 7. list (4)
                list_names_types_and_locations,
                list_empty_directory,
                list_entry_with_url_special_characters,
                list_fails_on_file_or_missing_location,
                // 8. mkdir (6)
                mkdir_creates_directory,
                mkdir_fails_on_existing_entry,
                mkdir_fails_on_missing_parent,
                mkdir_creates_missing_parents_recursively,
                mkdir_accepts_existing_directory_recursively,
                mkdir_fails_on_existing_non_directory_recursively,
                // 9. rename (8)
                rename_replaces_existing_file,
                rename_moves_directory_with_entries,
                rename_replaces_empty_directory,
                rename_fails_on_non_empty_directory,
                rename_fails_between_file_and_directory,
                rename_requires_directory_for_trailing_separator_of_dest,
                rename_does_not_move_directory_into_itself,
                rename_fails_on_missing_source_or_missing_dest_parent,
                // 10. remove (6)
                remove_file_or_empty_directory,
                remove_fails_on_non_empty_directory,
                remove_directory_recursively,
                remove_file_recursively,
                remove_requires_directory_for_trailing_separator,
                remove_fails_on_missing_unless_forced,
                // 11. slice (4)
                slice_reads_range_with_blob_semantics,
                slice_reads_range_of_multi_chunk_content,
                slice_fails_on_missing_file_or_directory,
                slice_rejects_write_to_slice,
                // 12. location (1)
                location_does_not_apply_directory_ops_to_file,
                // 13. append (3)
                append_creates_missing_and_appends_multiple_writes,
                append_rejects_atomic_sliced_and_directory,
                append_supports_conditional_if_match,
            );
        }
    };
}
