use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    BoxFuture, DirEntryRef, EntryType, Fs, FsError, FsErrorCode, FsResult, MkdirOptions,
    StatOptions, WriteOptions,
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

pub(super) fn assert_code<T: std::fmt::Debug>(
    res: FsResult<T>,
    expected: &[FsErrorCode],
) -> FsError {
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

pub(super) fn blob_slice(content: &[u8], start: Option<i64>, end: Option<i64>) -> Vec<u8> {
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
