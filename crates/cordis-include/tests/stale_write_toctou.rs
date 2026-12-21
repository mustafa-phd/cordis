#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::{Component, Context, EffectOutput};
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{
    AccessMode, BoxFuture, Fs, FsProvider, FsResult, PathInput, ReadOptions, ReadResult, Stats,
    TransferOptions, WriteResult, bytes_stream,
};
use cordis_include::{ChangeValue, ParentTarget};
use cordis_include::{ComponentMap, Include, IncludeConfig};
use cordis_spec::ConfigValue;
use url::Url;

/// Mock [`FsProvider`] where `supports_versioned_stat` is true (inherited from [`MemoryFs`]),
/// `read()` strips the returned version (`version: None`), and an external edit `C1 -> C2`
/// occurs immediately after the first `read()` of `target` (the exact window between `read()`
/// and a post-read `stat()`).
struct UnversionedReadToctouFs {
    inner: Arc<MemoryFs>,
    target: Url,
    external_content: String,
    reads: AtomicUsize,
    stats: AtomicUsize,
    injected: AtomicUsize,
}

impl UnversionedReadToctouFs {
    fn new(inner: Arc<MemoryFs>, target: Url, external_content: String) -> Self {
        Self {
            inner,
            target,
            external_content,
            reads: AtomicUsize::new(0),
            stats: AtomicUsize::new(0),
            injected: AtomicUsize::new(0),
        }
    }

    fn stat_count(&self) -> usize {
        self.stats.load(Ordering::SeqCst)
    }
}

impl FsProvider for UnversionedReadToctouFs {
    fn capabilities(&self) -> cordis_fs::Capabilities {
        self.inner.capabilities()
    }

    fn supported_ops(&self) -> cordis_fs::SupportedOps {
        self.inner.supported_ops()
    }

    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let should_inject = url == self.target && self.injected.fetch_add(1, Ordering::SeqCst) == 0;
        Box::pin(async move {
            let mut res = self.inner.read(url, options).await?;
            // Simulate a provider whose read() does not report a version token even though
            // stat() reports versions and write() honors if_match.
            res.version = None;
            if should_inject {
                // External write C1 (V1) -> C2 (V2) immediately after read() samples C1.
                self.inner
                    .write(
                        self.target.clone(),
                        bytes_stream(self.external_content.as_bytes().to_vec()),
                        TransferOptions::default(),
                    )
                    .await?;
            }
            Ok(res)
        })
    }

    fn write(
        &self,
        url: Url,
        data: cordis_fs::ByteStream,
        options: TransferOptions,
    ) -> BoxFuture<'_, FsResult<WriteResult>> {
        self.inner.write(url, data, options)
    }

    fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        self.inner.remove(url, recursive)
    }

    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
        self.inner.rename(src, dest)
    }

    fn access(&self, url: Url, mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
        self.inner.access(url, mode)
    }

    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        self.stats.fetch_add(1, Ordering::SeqCst);
        self.inner.stat(url, follow)
    }
}

/// Counting wrapper over [`MemoryFs`] that preserves `ReadResult::version = Some(...)` to
/// verify the single-wave fast path issues zero `stat()` calls and zero pre-write reads.
struct VersionedReadCountingFs {
    inner: Arc<MemoryFs>,
    reads: AtomicUsize,
    stats: AtomicUsize,
}

impl VersionedReadCountingFs {
    fn new(inner: Arc<MemoryFs>) -> Self {
        Self {
            inner,
            reads: AtomicUsize::new(0),
            stats: AtomicUsize::new(0),
        }
    }

    fn reset_counts(&self) {
        self.reads.store(0, Ordering::SeqCst);
        self.stats.store(0, Ordering::SeqCst);
    }

    fn read_count(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn stat_count(&self) -> usize {
        self.stats.load(Ordering::SeqCst)
    }
}

impl FsProvider for VersionedReadCountingFs {
    fn capabilities(&self) -> cordis_fs::Capabilities {
        self.inner.capabilities()
    }

    fn supported_ops(&self) -> cordis_fs::SupportedOps {
        self.inner.supported_ops()
    }

    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.read(url, options)
    }

    fn write(
        &self,
        url: Url,
        data: cordis_fs::ByteStream,
        options: TransferOptions,
    ) -> BoxFuture<'_, FsResult<WriteResult>> {
        self.inner.write(url, data, options)
    }

    fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        self.inner.remove(url, recursive)
    }

    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
        self.inner.rename(src, dest)
    }

    fn access(&self, url: Url, mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
        self.inner.access(url, mode)
    }

    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        self.stats.fetch_add(1, Ordering::SeqCst);
        self.inner.stat(url, follow)
    }
}

#[tokio::test]
async fn unversioned_read_does_not_pair_stale_content_with_post_read_stat_version() {
    let yaml_c1 = "- id: a\n  name: demo\n  config:\n    value: 1\n- id: b\n  name: demo\n  config:\n    value: 2\n";
    let yaml_c2 = "- id: a\n  name: demo\n  config:\n    value: 77\n- id: b\n  name: demo\n  config:\n    value: 2\n";

    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<String, MemoryTree> = [("cordis.yml".to_owned(), MemoryTree::text(yaml_c1))]
        .into_iter()
        .collect();
    mem.populate("memory:///", &tree).unwrap();

    let target = Url::parse("memory:///cordis.yml").unwrap();
    let provider = Arc::new(UnversionedReadToctouFs::new(
        Arc::clone(&mem),
        target,
        yaml_c2.to_owned(),
    ));
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::clone(&provider) as Arc<dyn FsProvider>);
    std::mem::forget(_guard);

    assert!(
        fs.supports_versioned_stat(PathInput::from("memory:///cordis.yml"))
            .unwrap(),
        "test provider must advertise versioned stat support"
    );

    let components = ComponentMap::new();
    components.register(
        "demo",
        Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("demo"),
    );

    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    assert_eq!(
        provider.stat_count(),
        0,
        "read_and_reconcile must not call post-read stat() when read() returns version: None"
    );

    // Mutate entry `b`; write_pending_journal must detect that disk changed from C1 to C2
    // via the content-digest check instead of overwriting C2 with a stale post-read stat version.
    include
        .update(
            "b",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(88),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    include.settle().await.unwrap();

    assert_eq!(
        include.stale_write_retries(),
        1,
        "write_pending_journal must detect stale write and retry against C2"
    );

    let persisted = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(
        persisted.contains("value: 77"),
        "external edit C2 must be preserved:\n{persisted}"
    );
    assert!(
        persisted.contains("value: 88"),
        "local journal update must be preserved:\n{persisted}"
    );
    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn versioned_read_fast_path_uses_zero_stat_calls_and_zero_pre_write_reads() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";

    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<String, MemoryTree> = [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
        .into_iter()
        .collect();
    mem.populate("memory:///", &tree).unwrap();

    let provider = Arc::new(VersionedReadCountingFs::new(Arc::clone(&mem)));
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::clone(&provider) as Arc<dyn FsProvider>);
    std::mem::forget(_guard);

    let components = ComponentMap::new();
    components.register(
        "demo",
        Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("demo"),
    );

    let ctx = Context::new();
    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    assert_eq!(
        provider.stat_count(),
        0,
        "versioned-read provider must not issue stat() during single-wave read_and_reconcile"
    );

    provider.reset_counts();
    include
        .update(
            "a",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(42),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    include.flush().await.unwrap();

    assert_eq!(
        provider.read_count(),
        0,
        "versioned-read fast path must perform zero pre-write reads on flush"
    );
    assert_eq!(
        provider.stat_count(),
        0,
        "versioned-read fast path must perform zero stat calls on flush"
    );
    assert_eq!(include.stale_write_retries(), 0);

    let persisted = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(persisted.contains("value: 42"), "persisted:\n{persisted}");
    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
}

/// Mock [`FsProvider`] whose `write()` returns `WriteResult { version: None }` (matching
/// `LocalFs` atomic writes) while `stat()` returns a newer version after a concurrent external
/// edit `W1 -> E2` occurs immediately after the first `write()` of `target`.
struct UnversionedWriteToctouFs {
    inner: Arc<MemoryFs>,
    target: Url,
    external_content: String,
    writes: AtomicUsize,
    stats: AtomicUsize,
    injected: AtomicUsize,
}

impl UnversionedWriteToctouFs {
    fn new(inner: Arc<MemoryFs>, target: Url, external_content: String) -> Self {
        Self {
            inner,
            target,
            external_content,
            writes: AtomicUsize::new(0),
            stats: AtomicUsize::new(0),
            injected: AtomicUsize::new(0),
        }
    }

    fn stat_count(&self) -> usize {
        self.stats.load(Ordering::SeqCst)
    }
}

impl FsProvider for UnversionedWriteToctouFs {
    fn capabilities(&self) -> cordis_fs::Capabilities {
        self.inner.capabilities()
    }

    fn supported_ops(&self) -> cordis_fs::SupportedOps {
        self.inner.supported_ops()
    }

    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        self.inner.read(url, options)
    }

    fn write(
        &self,
        url: Url,
        data: cordis_fs::ByteStream,
        options: TransferOptions,
    ) -> BoxFuture<'_, FsResult<WriteResult>> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        let should_inject = url == self.target && self.injected.fetch_add(1, Ordering::SeqCst) == 0;
        Box::pin(async move {
            let mut res = self.inner.write(url, data, options).await?;
            // Simulate a provider (like LocalFs) whose atomic write returns version: None
            // while stat() returns a version token and write() honors if_match.
            res.version = None;
            if should_inject {
                // Concurrent external write W1 -> E2 right after write() completes.
                self.inner
                    .write(
                        self.target.clone(),
                        bytes_stream(self.external_content.as_bytes().to_vec()),
                        TransferOptions::default(),
                    )
                    .await?;
            }
            Ok(res)
        })
    }

    fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        self.inner.remove(url, recursive)
    }

    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
        self.inner.rename(src, dest)
    }

    fn access(&self, url: Url, mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
        self.inner.access(url, mode)
    }

    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        self.stats.fetch_add(1, Ordering::SeqCst);
        self.inner.stat(url, follow)
    }
}

#[tokio::test]
async fn unversioned_write_does_not_pair_stale_content_with_post_write_stat_version() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
    let yaml_external_e2 = "- id: a\n  name: demo\n  config:\n    value: 99\n";

    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<String, MemoryTree> = [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
        .into_iter()
        .collect();
    mem.populate("memory:///", &tree).unwrap();

    let target = Url::parse("memory:///cordis.yml").unwrap();
    let provider = Arc::new(UnversionedWriteToctouFs::new(
        Arc::clone(&mem),
        target,
        yaml_external_e2.to_owned(),
    ));
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::clone(&provider) as Arc<dyn FsProvider>);
    std::mem::forget(_guard);

    let components = ComponentMap::new();
    components.register(
        "demo",
        Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("demo"),
    );

    let include = Include::start(
        Context::new(),
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    // First local write W1 (value: 2); provider returns WriteResult { version: None } and
    // immediately injects external edit E2 (value: 99) on disk.
    include
        .update(
            "a",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(2),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    include.settle().await.unwrap();

    assert_eq!(
        provider.stat_count(),
        0,
        "write_pending_journal must not call post-write stat() when write_atomic returns version: None"
    );

    // Second local write (value: 3) on the same entry: without a post-write stat fallback,
    // cached_version stays None so write_atomic verifies the BLAKE3 digest against W1,
    // detects E2 as a stale write, reloads E2, and records a Conflict (file wins) instead of
    // silently overwriting E2.
    include
        .update(
            "a",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(3),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    include.settle().await.unwrap();

    assert_eq!(
        include.stale_write_retries(),
        1,
        "subsequent flush must detect concurrent external edit E2 via BLAKE3 digest check"
    );
    assert!(
        !include.conflicts().is_empty(),
        "reconciling conflicting local edit against external edit E2 must emit a Conflict"
    );

    let persisted = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(
        persisted.contains("value: 99"),
        "external edit E2 must be preserved rather than overwritten:\n{persisted}"
    );
    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
}
