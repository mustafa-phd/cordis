use super::*;

struct InjectingFs {
    inner: Arc<MemoryFs>,
    injected: AtomicUsize,
    target: Url,
    concurrent_content: String,
}

impl FsProvider for InjectingFs {
    fn capabilities(&self) -> cordis_fs::Capabilities {
        self.inner.capabilities()
    }
    fn supported_ops(&self) -> cordis_fs::SupportedOps {
        self.inner.supported_ops()
    }
    fn read(
        &self,
        url: Url,
        options: cordis_fs::ReadOptions,
    ) -> BoxFuture<'_, FsResult<cordis_fs::ReadResult>> {
        self.inner.read(url, options)
    }
    fn write(
        &self,
        url: Url,
        data: cordis_fs::ByteStream,
        options: cordis_fs::TransferOptions,
    ) -> BoxFuture<'_, FsResult<cordis_fs::WriteResult>> {
        self.inner.write(url, data, options)
    }
    fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        self.inner.remove(url, recursive)
    }
    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
        self.inner.rename(src, dest)
    }
    fn access(&self, url: Url, mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
        let should_inject = mode == AccessMode::Write
            && url == self.target
            && self.injected.fetch_add(1, Ordering::SeqCst) == 0;
        Box::pin(async move {
            self.inner.access(url, mode).await?;
            if should_inject {
                self.inner
                    .write(
                        self.target.clone(),
                        cordis_fs::bytes_stream(self.concurrent_content.as_bytes().to_vec()),
                        cordis_fs::TransferOptions::default(),
                    )
                    .await?;
            }
            Ok(())
        })
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<cordis_fs::Stats>> {
        self.inner.stat(url, follow)
    }
}

#[tokio::test]
async fn atomic_write_detects_mid_flight_stale_write_and_retries() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n- id: b\n  name: demo\n  config:\n    value: 2\n";
    let yaml_concurrent = "- id: a\n  name: demo\n  config:\n    value: 77\n- id: b\n  name: demo\n  config:\n    value: 2\n";
    let tree: BTreeMap<String, MemoryTree> = [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
        .into_iter()
        .collect();
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let target = Url::parse("memory:///cordis.yml").unwrap();
    let injecting = Arc::new(InjectingFs {
        inner: Arc::clone(&mem),
        injected: AtomicUsize::new(0),
        target: target.clone(),
        concurrent_content: yaml_concurrent.to_owned(),
    });
    let fs = Fs::new();
    let _guard = fs.mount("memory:", injecting as Arc<dyn FsProvider>);
    std::mem::forget(_guard);

    let seen = Arc::new(Mutex::new(Vec::new()));
    let components = ComponentMap::new();
    components.register("demo", recorder_component("demo", Arc::clone(&seen)));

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
    assert_eq!(include.stale_write_retries(), 1);
    let text = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(text.contains("77"), "concurrent edit preserved: {text}");
    assert!(text.contains("88"), "retried edit preserved: {text}");
    include.dispose().await.unwrap();
}

/// Wrapper provider that records `TransferOptions` passed to `write()` and can optionally
/// reject conditional `if_match` writes with `FsErrorCode::NotSupported` (plus optionally
/// inject a concurrent modification to test the content-based fallback stale check).
struct RecordingFs {
    inner: Arc<MemoryFs>,
    recorded_writes: Mutex<Vec<cordis_fs::TransferOptions>>,
    reject_if_match: bool,
    inject_before_fallback_write: AtomicUsize,
    target: Url,
    concurrent_content: Option<String>,
}

impl FsProvider for RecordingFs {
    fn capabilities(&self) -> cordis_fs::Capabilities {
        self.inner.capabilities()
    }
    fn supported_ops(&self) -> cordis_fs::SupportedOps {
        self.inner.supported_ops()
    }
    fn read(
        &self,
        url: Url,
        options: cordis_fs::ReadOptions,
    ) -> BoxFuture<'_, FsResult<cordis_fs::ReadResult>> {
        self.inner.read(url, options)
    }
    fn write(
        &self,
        url: Url,
        data: cordis_fs::ByteStream,
        options: cordis_fs::TransferOptions,
    ) -> BoxFuture<'_, FsResult<cordis_fs::WriteResult>> {
        lock(&self.recorded_writes).push(options.clone());
        if self.reject_if_match && options.if_match.is_some() {
            return Box::pin(async move {
                Err(FsError::new(
                    FsErrorCode::NotSupported,
                    Some(url),
                    "conditional write not supported",
                ))
            });
        }
        self.inner.write(url, data, options)
    }
    fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        self.inner.remove(url, recursive)
    }
    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
        self.inner.rename(src, dest)
    }
    fn access(&self, url: Url, mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
        let should_inject = self.concurrent_content.is_some()
            && mode == AccessMode::Write
            && url == self.target
            && self
                .inject_before_fallback_write
                .fetch_add(1, Ordering::SeqCst)
                == 0;
        Box::pin(async move {
            self.inner.access(url, mode).await?;
            if should_inject && let Some(ref content) = self.concurrent_content {
                self.inner
                    .write(
                        self.target.clone(),
                        cordis_fs::bytes_stream(content.as_bytes().to_vec()),
                        cordis_fs::TransferOptions::default(),
                    )
                    .await?;
            }
            Ok(())
        })
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<cordis_fs::Stats>> {
        self.inner.stat(url, follow)
    }
}

#[tokio::test]
async fn atomic_write_delegates_to_cordis_fs_atomic_and_if_match() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<String, MemoryTree> = [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
        .into_iter()
        .collect();
    mem.populate("memory:///", &tree).unwrap();
    let target = Url::parse("memory:///cordis.yml").unwrap();
    let recorder = Arc::new(RecordingFs {
        inner: Arc::clone(&mem),
        recorded_writes: Mutex::new(Vec::new()),
        reject_if_match: false,
        inject_before_fallback_write: AtomicUsize::new(0),
        target,
        concurrent_content: None,
    });
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::clone(&recorder) as Arc<dyn FsProvider>);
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
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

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

    {
        let writes = lock(&recorder.recorded_writes);
        assert_eq!(writes.len(), 1, "expected a single atomic cordis-fs write");
        assert!(writes[0].atomic, "write must set atomic: true");
        assert!(
            writes[0].if_match.is_some(),
            "write must pass if_match version tag"
        );
    }
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn atomic_write_falls_back_cleanly_when_conditional_write_not_supported() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n- id: b\n  name: demo\n  config:\n    value: 2\n";
    let yaml_concurrent = "- id: a\n  name: demo\n  config:\n    value: 55\n- id: b\n  name: demo\n  config:\n    value: 2\n";
    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<String, MemoryTree> = [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
        .into_iter()
        .collect();
    mem.populate("memory:///", &tree).unwrap();
    let target = Url::parse("memory:///cordis.yml").unwrap();
    let recorder = Arc::new(RecordingFs {
        inner: Arc::clone(&mem),
        recorded_writes: Mutex::new(Vec::new()),
        reject_if_match: true,
        inject_before_fallback_write: AtomicUsize::new(0),
        target,
        concurrent_content: Some(yaml_concurrent.to_owned()),
    });
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::clone(&recorder) as Arc<dyn FsProvider>);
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

    include
        .update(
            "b",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(66),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    include.settle().await.unwrap();

    assert_eq!(include.stale_write_retries(), 1);
    let text = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(text.contains("55"), "concurrent edit preserved: {text}");
    assert!(
        text.contains("66"),
        "fallback atomic write preserved: {text}"
    );

    {
        let writes = lock(&recorder.recorded_writes);
        assert!(
            writes.iter().any(|w| w.atomic && w.if_match.is_none()),
            "fallback must write with atomic: true and if_match: None"
        );
    }
    include.dispose().await.unwrap();
}

/// Counting wrapper over [`MemoryFs`] for verifying read counts per flush,
/// `if_match` fallback behavior, and unversioned provider fallback.
struct CountingFs {
    inner: Arc<MemoryFs>,
    reads: AtomicUsize,
    writes: AtomicUsize,
    reject_if_match: bool,
    strip_version: bool,
}

impl CountingFs {
    fn new(inner: Arc<MemoryFs>, reject_if_match: bool, strip_version: bool) -> Self {
        Self {
            inner,
            reads: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            reject_if_match,
            strip_version,
        }
    }

    fn reset_counts(&self) {
        self.reads.store(0, Ordering::SeqCst);
        self.writes.store(0, Ordering::SeqCst);
    }

    fn read_count(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn write_count(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }
}

impl FsProvider for CountingFs {
    fn capabilities(&self) -> cordis_fs::Capabilities {
        self.inner.capabilities()
    }
    fn supported_ops(&self) -> cordis_fs::SupportedOps {
        self.inner.supported_ops()
    }
    fn read(
        &self,
        url: Url,
        options: cordis_fs::ReadOptions,
    ) -> BoxFuture<'_, FsResult<cordis_fs::ReadResult>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let strip = self.strip_version;
        Box::pin(async move {
            let mut res = self.inner.read(url, options).await?;
            if strip {
                res.version = None;
            }
            Ok(res)
        })
    }
    fn write(
        &self,
        url: Url,
        data: cordis_fs::ByteStream,
        options: cordis_fs::TransferOptions,
    ) -> BoxFuture<'_, FsResult<cordis_fs::WriteResult>> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        if self.reject_if_match && options.if_match.is_some() {
            return Box::pin(async move {
                Err(FsError::new(
                    FsErrorCode::NotSupported,
                    Some(url),
                    "conditional write not supported",
                ))
            });
        }
        let strip = self.strip_version;
        Box::pin(async move {
            let mut res = self.inner.write(url, data, options).await?;
            if strip {
                res.version = None;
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
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<cordis_fs::Stats>> {
        let strip = self.strip_version;
        Box::pin(async move {
            let mut stats = self.inner.stat(url, follow).await?;
            if strip {
                stats.version = None;
            }
            Ok(stats)
        })
    }
}

#[tokio::test]
async fn optimistic_flush_performs_zero_pre_write_reads_when_if_match_supported() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<String, MemoryTree> = [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
        .into_iter()
        .collect();
    mem.populate("memory:///", &tree).unwrap();
    let counting = Arc::new(CountingFs::new(Arc::clone(&mem), false, false));
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::clone(&counting) as Arc<dyn FsProvider>);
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

    counting.reset_counts();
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
        counting.read_count(),
        0,
        "optimistic conditional flush must execute zero pre-write reads"
    );
    assert_eq!(counting.write_count(), 1);
    include.verify_ledger().unwrap();
    assert_eq!(include.stale_write_retries(), 0);

    let persisted = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(persisted.contains("value: 42"), "persisted:\n{persisted}");
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn fallback_flush_performs_at_most_one_read_on_not_supported_and_unversioned_providers() {
    for (reject_if_match, strip_version) in [(true, false), (false, true)] {
        let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
        let mem = Arc::new(MemoryFs::new());
        let tree: BTreeMap<String, MemoryTree> =
            [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
                .into_iter()
                .collect();
        mem.populate("memory:///", &tree).unwrap();
        let counting = Arc::new(CountingFs::new(
            Arc::clone(&mem),
            reject_if_match,
            strip_version,
        ));
        let fs = Fs::new();
        let _guard = fs.mount("memory:", Arc::clone(&counting) as Arc<dyn FsProvider>);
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

        counting.reset_counts();
        include
            .update(
                "a",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(7),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();
        include.flush().await.unwrap();

        assert_eq!(
            counting.read_count(),
            1,
            "fallback flush (reject_if_match={reject_if_match}, strip_version={strip_version}) must execute at most one read"
        );
        include.verify_ledger().unwrap();
        include.dispose().await.unwrap();
    }
}

#[tokio::test]
async fn optimistic_flush_preserves_journal_when_config_file_is_deleted() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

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

    include
        .update(
            "a",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(123),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();

    // Externally delete the config file before flushing.
    fs.remove(
        PathInput::from("memory:///cordis.yml"),
        cordis_fs::RemoveOptions::default(),
    )
    .await
    .unwrap();

    // Flush must not panic or corrupt the journal on NotFound.
    include.flush().await.unwrap();
    include.verify_ledger().unwrap();
    let exported = include.export_journal_postcard().unwrap();
    let restored = Journal::from_postcard(&exported).unwrap();
    assert!(
        restored.get("a").is_some(),
        "pending journal entry must remain intact after NotFound flush"
    );

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn optimistic_flush_recovers_from_external_edit_via_version_mismatch() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n- id: b\n  name: demo\n  config:\n    value: 2\n";
    let yaml_external = "- id: a\n  name: demo\n  config:\n    value: 500\n- id: b\n  name: demo\n  config:\n    value: 2\n";
    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<String, MemoryTree> = [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
        .into_iter()
        .collect();
    mem.populate("memory:///", &tree).unwrap();
    let counting = Arc::new(CountingFs::new(Arc::clone(&mem), false, false));
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::clone(&counting) as Arc<dyn FsProvider>);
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

    // External edit directly on backing MemoryFs bumps file version without notifying Include.
    mem.write(
        Url::parse("memory:///cordis.yml").unwrap(),
        cordis_fs::bytes_stream(yaml_external.as_bytes().to_vec()),
        cordis_fs::TransferOptions::default(),
    )
    .await
    .unwrap();

    counting.reset_counts();
    include
        .update(
            "b",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(600),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();

    include.settle().await.unwrap();
    assert_eq!(include.stale_write_retries(), 1);
    // Only the single-wave reconciliation after VersionMismatch should have occurred
    // (1 base read + 1 `.local.yml` overlay read, with zero pre-write reads).
    assert_eq!(counting.read_count(), 2);

    let persisted = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(
        persisted.contains("value: 500"),
        "external edit preserved:\n{persisted}"
    );
    assert!(
        persisted.contains("value: 600"),
        "retried edit preserved:\n{persisted}"
    );
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn cache_hit_read_empty_flush_and_sequential_updates_preserve_full_ledger_integrity() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<String, MemoryTree> = [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
        .into_iter()
        .collect();
    mem.populate("memory:///", &tree).unwrap();
    let counting = Arc::new(CountingFs::new(Arc::clone(&mem), false, false));
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::clone(&counting) as Arc<dyn FsProvider>);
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

    // Empty flush returns immediately with zero disk writes and leaves ledger unchanged.
    counting.reset_counts();
    let ledger_len_before = include.ledger_snapshot().len();
    include.flush().await.unwrap();
    assert_eq!(counting.write_count(), 0);
    assert_eq!(include.ledger_snapshot().len(), ledger_len_before);
    include.verify_ledger().unwrap();

    // Repeated cache-hit read_and_reconcile on unchanged file leaves ledger unchanged.
    for _ in 0..5 {
        include.read_and_reconcile().await.unwrap();
    }
    assert_eq!(include.ledger_snapshot().len(), ledger_len_before);
    include.verify_ledger().unwrap();

    // Sequential updates + flush + cache-hit read all preserve full ledger integrity.
    for val in 2..=25i64 {
        include
            .update(
                "a",
                vec![(
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(val),
                    )])),
                )],
                ParentTarget::Unchanged,
                None,
            )
            .unwrap();
    }
    // Cache-hit read with a populated pending journal also uses O(1) head verification.
    include.read_and_reconcile().await.unwrap();
    include.flush().await.unwrap();
    include.verify_ledger().unwrap();

    let persisted = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(persisted.contains("value: 25"), "persisted:\n{persisted}");
    include.dispose().await.unwrap();
}
