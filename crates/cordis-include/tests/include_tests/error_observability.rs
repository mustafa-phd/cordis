use std::time::Duration;

use cordis_core::EventOptions;
use cordis_fs::{WatchDisposer, Watcher};

use super::*;

struct ReadOnlyWriteFs {
    inner: Arc<MemoryFs>,
    target: Url,
    read_only: Arc<AtomicBool>,
}

impl FsProvider for ReadOnlyWriteFs {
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
        if self.read_only.load(Ordering::SeqCst) && url == self.target {
            return Box::pin(async move {
                Err(FsError::new(
                    FsErrorCode::PermissionDenied,
                    Some(url),
                    "target config file is read-only",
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
        if self.read_only.load(Ordering::SeqCst) && mode == AccessMode::Write && url == self.target
        {
            return Box::pin(async move {
                Err(FsError::new(
                    FsErrorCode::PermissionDenied,
                    Some(url),
                    "target config file is read-only",
                ))
            });
        }
        self.inner.access(url, mode)
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<cordis_fs::Stats>> {
        self.inner.stat(url, follow)
    }
    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
        self.inner.watch(watcher)
    }
}

async fn wait_until<F>(mut predicate: F, timeout: Duration) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if predicate() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn watch_invalid_yaml_records_error_emits_event_does_not_spin_and_recovers() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
    let invalid_yaml = "- id: a\n  name: demo\n  config: [unterminated\n";
    let yaml_v2 = "- id: a\n  name: demo\n  config:\n    value: 42\n";
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

    let seen = Arc::new(Mutex::new(Vec::new()));
    let components = ComponentMap::new();
    components.register("demo", recorder_component("demo", Arc::clone(&seen)));

    let ctx = Context::new();
    let events: Arc<Mutex<Vec<IncludeErrorSnapshot>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    let _sub = ctx
        .on::<IncludeErrorEvent, _>(
            move |snapshot| {
                lock(&events_cb).push(snapshot.clone());
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: true,
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();

    include.settle().await.unwrap();
    assert_eq!(*lock(&seen), vec![1]);
    assert!(include.last_error().is_none());
    assert_eq!(include.error_count(), 0);

    // Write invalid YAML to the watched file.
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(invalid_yaml, WriteOptions::default())
        .await
        .unwrap();

    // Background watch loop should record the error, increment error_count, and emit IncludeErrorEvent.
    assert!(
        wait_until(|| include.error_count() >= 1, Duration::from_secs(2)).await,
        "expected background watch loop to record invalid YAML error"
    );

    // Wait briefly to confirm the watch loop does NOT spin on repeated errors while dirty_read stays true.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        include.error_count(),
        1,
        "watch loop must not double-record or spin on repeated errors"
    );
    assert!(
        include.has_pending_read(),
        "dirty_read must stay true after failed reload"
    );

    let snapshot = include
        .last_error()
        .expect("last_error must be Some after invalid YAML reload");
    assert_eq!(snapshot.url, "memory:///cordis.yml");
    assert_eq!(snapshot.kind, IncludeErrorKind::LoadReconcile);
    assert_eq!(snapshot.count, 1);
    assert!(!snapshot.message.is_empty());

    {
        let recorded = lock(&events);
        assert_eq!(
            recorded.len(),
            1,
            "IncludeErrorEvent must be emitted exactly once without double-emission"
        );
        assert_eq!(recorded[0], snapshot);
    }

    // Saving valid YAML after a failed reload should converge via the watch loop and clear last_error.
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v2, WriteOptions::default())
        .await
        .unwrap();

    assert!(
        wait_until(
            || include.last_error().is_none()
                && !include.has_pending_read()
                && *lock(&seen) == vec![1, 42],
            Duration::from_secs(2),
        )
        .await,
        "expected valid YAML save to converge and clear last_error"
    );

    assert_eq!(include.error_count(), 1);
    assert!(include.last_error().is_none());
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn flush_read_and_reconcile_failure_records_error_and_preserves_dirty_read() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
    let invalid_yaml = "- id: a\n  name: demo\n  config: {broken\n";
    let yaml_v2 = "- id: a\n  name: demo\n  config:\n    value: 7\n";
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml_v1)]);

    let seen = Arc::new(Mutex::new(Vec::new()));
    let components = ComponentMap::new();
    components.register("demo", recorder_component("demo", Arc::clone(&seen)));

    let ctx = Context::new();
    let events: Arc<Mutex<Vec<IncludeErrorSnapshot>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    let _sub = ctx
        .on::<IncludeErrorEvent, _>(
            move |snapshot| {
                lock(&events_cb).push(snapshot.clone());
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    // Disable background watch so we explicitly drive Include::flush().
    let include = Include::start(
        ctx,
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(invalid_yaml, WriteOptions::default())
        .await
        .unwrap();

    let err = include
        .refresh()
        .await
        .expect_err("refresh/flush must fail on invalid YAML");
    assert_eq!(err.kind(), IncludeErrorKind::LoadReconcile);
    assert!(
        include.has_pending_read(),
        "dirty_read must be restored to true when read_and_reconcile fails"
    );
    assert_eq!(include.error_count(), 1);

    let snapshot = include.last_error().expect("last_error must be recorded");
    assert_eq!(snapshot.kind, IncludeErrorKind::LoadReconcile);
    assert_eq!(snapshot.count, 1);
    assert_eq!(lock(&events).as_slice(), std::slice::from_ref(&snapshot));

    // take_last_error clears the stored snapshot in O(1) without resetting error_count.
    assert_eq!(include.take_last_error(), Some(snapshot));
    assert!(include.last_error().is_none());
    assert_eq!(include.error_count(), 1);

    // Another flush while still invalid fails again and increments error_count.
    assert!(include.flush().await.is_err());
    assert!(include.has_pending_read());
    assert_eq!(include.error_count(), 2);
    assert_eq!(include.last_error().unwrap().count, 2);

    // Fixing the file allows flush() to succeed and clears last_error.
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v2, WriteOptions::default())
        .await
        .unwrap();
    include.flush().await.unwrap();
    assert!(!include.has_pending_read());
    assert!(include.last_error().is_none());
    assert_eq!(*lock(&seen), vec![1, 7]);

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn dispose_with_unwritable_file_completes_teardown_and_returns_fs_error() {
    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n";
    let tree: BTreeMap<String, MemoryTree> = [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
        .into_iter()
        .collect();
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let target = Url::parse("memory:///cordis.yml").unwrap();
    let read_only = Arc::new(AtomicBool::new(false));
    let provider = Arc::new(ReadOnlyWriteFs {
        inner: Arc::clone(&mem),
        target,
        read_only: Arc::clone(&read_only),
    });

    let fs = Fs::new();
    let _guard = fs.mount("memory:", provider as Arc<dyn FsProvider>);
    std::mem::forget(_guard);

    let disposed_flag = Arc::new(AtomicBool::new(false));
    let disposed_cb = Arc::clone(&disposed_flag);
    let components = ComponentMap::new();
    components.register(
        "demo",
        Component::with_config::<ConfigValue, _>(move |_ctx, _cfg| {
            let disposed_cb = Arc::clone(&disposed_cb);
            Ok(EffectOutput::sync(move || {
                disposed_cb.store(true, Ordering::SeqCst);
                Ok(())
            }))
        })
        .with_name("demo"),
    );

    let ctx = Context::new();
    let events: Arc<Mutex<Vec<IncludeErrorSnapshot>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    let _sub = ctx
        .on::<IncludeErrorEvent, _>(
            move |snapshot| {
                lock(&events_cb).push(snapshot.clone());
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let include = Include::start(
        ctx,
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: true,
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    let watcher = include
        .watcher_handle()
        .expect("watch: true must attach a watcher");
    assert!(!watcher.is_closed());
    assert_eq!(include.children().len(), 1);

    // Make the target file read-only, then enqueue a pending journal mutation.
    read_only.store(true, Ordering::SeqCst);
    include
        .update(
            "a",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(99),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    assert!(include.has_pending_write());

    // dispose() must attempt flush, fail with IncludeError::Fs(PermissionDenied),
    // yet STILL finish watcher and managed group teardown.
    let err = include
        .dispose()
        .await
        .expect_err("dispose must propagate flush FsError on read-only file");
    match err {
        IncludeError::Fs(fs_err) => {
            assert_eq!(fs_err.code, FsErrorCode::PermissionDenied);
        }
        other => panic!("expected IncludeError::Fs, got {other:?}"),
    }

    assert!(
        watcher.is_closed(),
        "watcher must be disposed even when flush fails during dispose"
    );
    assert!(
        include.watcher_handle().is_none(),
        "watcher handle must be cleared during dispose"
    );
    assert!(
        disposed_flag.load(Ordering::SeqCst),
        "managed group child fiber must be disposed even when flush fails"
    );
    assert!(
        include.children().is_empty(),
        "managed group children must be cleared after dispose"
    );
    assert!(
        include.has_pending_write(),
        "dirty_write must remain true when journal write fails"
    );
    assert_eq!(include.error_count(), 1);
    assert_eq!(include.last_error().unwrap().kind, IncludeErrorKind::Fs);
    assert_eq!(lock(&events).len(), 1);
}

#[test]
fn include_error_snapshot_postcard_round_trip() {
    let kinds = [
        IncludeErrorKind::UnsupportedExtension,
        IncludeErrorKind::Fs,
        IncludeErrorKind::LoadReconcile,
        IncludeErrorKind::Host,
        IncludeErrorKind::Core,
        IncludeErrorKind::Aggregate,
        IncludeErrorKind::NotFound,
        IncludeErrorKind::StaleWrite,
        IncludeErrorKind::InvalidConfig,
        IncludeErrorKind::Integrity,
    ];

    for (idx, kind) in kinds.into_iter().enumerate() {
        let snapshot = IncludeErrorSnapshot {
            url: "file:///workspace/cordis.yml".to_owned(),
            kind,
            message: format!("synthetic error for {kind:?}"),
            count: (idx as u64) + 1,
        };
        let bytes = postcard::to_allocvec(&snapshot).expect("postcard encode must succeed");
        let decoded: IncludeErrorSnapshot =
            postcard::from_bytes(&bytes).expect("postcard decode must succeed");
        assert_eq!(decoded, snapshot);
    }
}

#[tokio::test]
async fn patch_routed_reconcile_failure_rolls_back_patches_and_journal_and_retries() {
    let base_yaml = "- id: a\n  name: demo\n  config:\n    value: 1\n";
    let overlay_yaml = "- id: a\n  config:\n    overlay_tag: true\n";
    let (fs, _mem) = setup_memory_fs(vec![
        ("cordis.yml", base_yaml),
        ("cordis.local.yml", overlay_yaml),
    ]);

    let components = ComponentMap::new();
    components.register(
        "demo",
        Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("demo"),
    );

    let initial_prog_patch = PatchOptions {
        id: Some("a".to_owned()),
        insert: None,
        name: None,
        overrides: vec![
            ("name".to_owned(), ConfigValue::String("demo".to_owned())),
            (
                "config".to_owned(),
                ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(10))]),
            ),
        ]
        .into(),
    };

    let initial_env = Arc::new(HashMap::from([(
        "PLUGIN_NAME".to_owned(),
        "demo".to_owned(),
    )]));
    let include = Include::start(
        Context::new(),
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            patches: vec![initial_prog_patch],
            ..IncludeConfig::default()
        }
        .with_env(Arc::clone(&initial_env)),
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    let (_base_before, patches_before, journal_before) = include.engine_snapshot();
    assert!(journal_before.is_empty());
    assert_eq!(
        patches_before.len(),
        2,
        "expected overlay + programmatic patch"
    );

    // Mutate patch-owned keys (`name` and `config`) while `PLUGIN_NAME` resolves to
    // the registered `demo` component so the journal entry is queued and `dirty_write` is armed.
    include
        .update(
            "a",
            vec![
                (
                    "name".to_owned(),
                    ChangeValue::Set(ConfigValue::String("${PLUGIN_NAME}".to_owned())),
                ),
                (
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(20),
                    )])),
                ),
            ],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    assert!(include.has_pending_write());

    // Point `PLUGIN_NAME` at an unregistered component so interpolation succeeds
    // and `reapply_patches_and_reconcile` fails synchronously in `host.apply_group_actions`
    // with `MODULE_NOT_FOUND` after patches have been mutated.
    include.set_env(Arc::new(HashMap::from([(
        "PLUGIN_NAME".to_owned(),
        "missing_component".to_owned(),
    )])));
    let err = include
        .flush()
        .await
        .expect_err("flush must fail when host reconciliation rejects unregistered component");
    assert_eq!(err.kind(), IncludeErrorKind::LoadReconcile);

    // PendingJournalGuard must restore patches + journal, and Include::flush must keep
    // `dirty_write` armed for retry.
    assert!(
        include.has_pending_write(),
        "dirty_write must remain armed after reconcile failure"
    );
    let (_base_after_err, patches_after_err, journal_after_err) = include.engine_snapshot();
    assert_eq!(
        patches_after_err, patches_before,
        "overlay and programmatic patches must be rolled back on reconcile error"
    );
    assert!(
        !journal_after_err.is_empty() && journal_after_err.get("a").is_some(),
        "drained journal entry must be restored on reconcile error"
    );

    // Restore a valid component name in env and flush again: queued edit must commit cleanly.
    include.set_env(initial_env);
    include.flush().await.unwrap();
    include.settle().await.unwrap();

    assert!(!include.has_pending_write());
    let (_base_after_ok, patches_after_ok, journal_after_ok) = include.engine_snapshot();
    assert!(journal_after_ok.is_empty());
    assert_ne!(
        patches_after_ok, patches_before,
        "subsequent flush must commit routed patch updates"
    );
    assert_eq!(
        include.effective_tree()[0].get("name"),
        Some(&ConfigValue::String("demo".to_owned()))
    );
    assert_eq!(
        include.effective_tree()[0]
            .get("config")
            .and_then(|c| c.get("value")),
        Some(&ConfigValue::Int(20))
    );

    let disk_text = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert_eq!(disk_text, base_yaml, "base file must stay untouched");

    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn failed_flush_rollback_merges_concurrent_journal_entries() {
    struct PausingFailWriteFs {
        inner: Arc<MemoryFs>,
        write_started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        allow_write: Arc<tokio::sync::Notify>,
        fail_next_write: Arc<AtomicBool>,
    }

    impl FsProvider for PausingFailWriteFs {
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
            let should_fail = self.fail_next_write.swap(false, Ordering::SeqCst);
            let tx = if should_fail {
                lock(&self.write_started).take()
            } else {
                None
            };
            let allow_write = Arc::clone(&self.allow_write);
            Box::pin(async move {
                if should_fail {
                    if let Some(tx) = tx {
                        let _ = tx.send(());
                    }
                    allow_write.notified().await;
                    return Err(FsError::new(
                        FsErrorCode::PermissionDenied,
                        Some(url),
                        "simulated write failure",
                    ));
                }
                self.inner.write(url, data, options).await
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
            self.inner.stat(url, follow)
        }
    }

    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n- id: b\n  name: demo\n  config:\n    value: 2\n";
    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<String, MemoryTree> = [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
        .into_iter()
        .collect();
    mem.populate("memory:///", &tree).unwrap();

    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let allow_write = Arc::new(tokio::sync::Notify::new());
    let fail_next_write = Arc::new(AtomicBool::new(true));
    let provider = Arc::new(PausingFailWriteFs {
        inner: Arc::clone(&mem),
        write_started: Mutex::new(Some(started_tx)),
        allow_write: Arc::clone(&allow_write),
        fail_next_write: Arc::clone(&fail_next_write),
    });
    let fs = Fs::new();
    let _guard = fs.mount("memory:", provider as Arc<dyn FsProvider>);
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

    // Queue edit to `a` and start flushing.
    include
        .update(
            "a",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(10),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();

    let include_for_flush = include.clone();
    let flush_task = tokio::spawn(async move { include_for_flush.flush().await });
    started_rx.await.unwrap();

    // While write_atomic is awaiting I/O, queue concurrent edits to `b` and `c`.
    include
        .update(
            "b",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(20),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    include
        .create(
            "c",
            vec![
                (
                    "name".to_owned(),
                    ChangeValue::Set(ConfigValue::String("demo".to_owned())),
                ),
                (
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(30),
                    )])),
                ),
            ],
            ParentTarget::Root,
            None,
        )
        .unwrap();

    // Unblock the write so it fails with PermissionDenied.
    allow_write.notify_one();
    let err = flush_task
        .await
        .unwrap()
        .expect_err("flush must propagate write failure");
    assert_eq!(err.kind(), IncludeErrorKind::Fs);
    assert!(include.has_pending_write());

    // PendingJournalGuard::drop must restore `a` AND merge concurrent `b` and `c`.
    let (_base, _patches, journal) = include.engine_snapshot();
    assert!(
        journal.get("a").is_some(),
        "drained edit `a` must be restored"
    );
    assert!(
        journal.get("b").is_some(),
        "concurrent edit `b` must be merged"
    );
    assert!(
        journal.get("c").is_some(),
        "concurrent create `c` must be merged"
    );

    // Next flush succeeds and persists all three edits to disk.
    include.flush().await.unwrap();
    include.settle().await.unwrap();
    assert!(!include.has_pending_write());

    let persisted = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(persisted.contains("value: 10"), "persisted:\n{persisted}");
    assert!(persisted.contains("value: 20"), "persisted:\n{persisted}");
    assert!(persisted.contains("value: 30"), "persisted:\n{persisted}");

    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn stale_write_retry_preserves_drained_and_concurrent_journal_entries() {
    struct StaleWithPauseFs {
        inner: Arc<MemoryFs>,
        target: Url,
        external_yaml: String,
        write_started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        allow_write: Arc<tokio::sync::Notify>,
        injected_once: AtomicBool,
    }

    impl FsProvider for StaleWithPauseFs {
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
            let should_inject =
                url == self.target && !self.injected_once.swap(true, Ordering::SeqCst);
            let tx = if should_inject {
                lock(&self.write_started).take()
            } else {
                None
            };
            let allow_write = Arc::clone(&self.allow_write);
            Box::pin(async move {
                if should_inject {
                    // Simulate an external writer modifying the file mid-flight.
                    self.inner
                        .write(
                            self.target.clone(),
                            cordis_fs::bytes_stream(self.external_yaml.as_bytes().to_vec()),
                            cordis_fs::TransferOptions::default(),
                        )
                        .await?;
                    if let Some(tx) = tx {
                        let _ = tx.send(());
                    }
                    allow_write.notified().await;
                }
                self.inner.write(url, data, options).await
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
            self.inner.stat(url, follow)
        }
    }

    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n- id: b\n  name: demo\n  config:\n    value: 2\n- id: c\n  name: demo\n  config:\n    value: 3\n";
    let yaml_external = "- id: a\n  name: demo\n  config:\n    value: 77\n- id: b\n  name: demo\n  config:\n    value: 2\n- id: c\n  name: demo\n  config:\n    value: 3\n";
    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<String, MemoryTree> = [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
        .into_iter()
        .collect();
    mem.populate("memory:///", &tree).unwrap();

    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let allow_write = Arc::new(tokio::sync::Notify::new());
    let provider = Arc::new(StaleWithPauseFs {
        inner: Arc::clone(&mem),
        target: Url::parse("memory:///cordis.yml").unwrap(),
        external_yaml: yaml_external.to_owned(),
        write_started: Mutex::new(Some(started_tx)),
        allow_write: Arc::clone(&allow_write),
        injected_once: AtomicBool::new(false),
    });
    let fs = Fs::new();
    let _guard = fs.mount("memory:", provider as Arc<dyn FsProvider>);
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

    let include_for_flush = include.clone();
    let flush_task = tokio::spawn(async move { include_for_flush.flush().await });
    started_rx.await.unwrap();

    // Queue a concurrent edit to `c` before the stale write returns `StaleWrite`.
    include
        .update(
            "c",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(99),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();

    allow_write.notify_one();
    flush_task.await.unwrap().unwrap();
    include.settle().await.unwrap();

    assert_eq!(include.stale_write_retries(), 1);
    let persisted = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(
        persisted.contains("value: 77"),
        "external edit lost:\n{persisted}"
    );
    assert!(
        persisted.contains("value: 88"),
        "drained edit lost:\n{persisted}"
    );
    assert!(
        persisted.contains("value: 99"),
        "concurrent edit lost:\n{persisted}"
    );

    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn cancelled_flush_future_restores_drained_journal_batch() {
    struct BlockingFirstWriteFs {
        inner: Arc<MemoryFs>,
        write_started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        paused_once: AtomicBool,
    }

    impl FsProvider for BlockingFirstWriteFs {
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
            let should_block = !self.paused_once.swap(true, Ordering::SeqCst);
            let tx = if should_block {
                lock(&self.write_started).take()
            } else {
                None
            };
            Box::pin(async move {
                if should_block {
                    if let Some(tx) = tx {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                }
                self.inner.write(url, data, options).await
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
            self.inner.stat(url, follow)
        }
    }

    let yaml_v1 = "- id: a\n  name: demo\n  config:\n    value: 1\n- id: b\n  name: demo\n  config:\n    value: 2\n";
    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<String, MemoryTree> = [("cordis.yml".to_owned(), MemoryTree::text(yaml_v1))]
        .into_iter()
        .collect();
    mem.populate("memory:///", &tree).unwrap();

    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let provider = Arc::new(BlockingFirstWriteFs {
        inner: Arc::clone(&mem),
        write_started: Mutex::new(Some(started_tx)),
        paused_once: AtomicBool::new(false),
    });
    let fs = Fs::new();
    let _guard = fs.mount("memory:", provider as Arc<dyn FsProvider>);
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

    include
        .update(
            "a",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(55),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();

    // Cancel the flush future while suspended at `write_atomic().await`.
    tokio::select! {
        _ = include.flush() => panic!("first write should stay pending until cancelled"),
        res = started_rx => res.unwrap(),
    }

    // PendingJournalGuard::drop must have restored the drained batch on cancellation.
    let (_base, _patches, journal) = include.engine_snapshot();
    assert!(
        journal.get("a").is_some(),
        "cancelled flush future must restore drained journal entry for `a`"
    );

    // A subsequent edit + flush must persist both the restored `a` edit and the new `b` edit.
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
    include.flush().await.unwrap();
    include.settle().await.unwrap();

    let persisted = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(
        persisted.contains("value: 55"),
        "restored edit lost:\n{persisted}"
    );
    assert!(
        persisted.contains("value: 66"),
        "subsequent edit lost:\n{persisted}"
    );

    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn update_to_forbidden_native_library_or_unregistered_component_fails_synchronously_without_mutating_group()
 {
    let yaml = "\
- id: a
  name: demo
  config:
    value: 1
- id: g
  name: \"@cordisjs/group\"
  config:
    - id: nested
      name: demo
      config:
        value: 2
";
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);

    let seen = Arc::new(Mutex::new(Vec::new()));
    let components = ComponentMap::new();
    components.register("demo", recorder_component("demo", Arc::clone(&seen)));
    components.register(
        "registered.wasm",
        Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("registered.wasm"),
    );

    let valid_env = Arc::new(HashMap::from([
        ("TARGET".to_owned(), "demo".to_owned()),
        ("NESTED_TARGET".to_owned(), "demo".to_owned()),
    ]));
    let include = Include::start(
        Context::new(),
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            ..IncludeConfig::default()
        }
        .with_env(Arc::clone(&valid_env)),
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();
    assert_eq!(*lock(&seen), vec![1, 2]);

    // Queue updates referencing env variables while they still resolve to `demo`.
    include
        .update(
            "a",
            vec![
                (
                    "name".to_owned(),
                    ChangeValue::Set(ConfigValue::String("${TARGET}".to_owned())),
                ),
                (
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(10),
                    )])),
                ),
            ],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    include.flush().await.unwrap();
    include.settle().await.unwrap();
    assert_eq!(*lock(&seen), vec![1, 2, 10]);
    // Queue another edit so `flush()` runs reconciliation with the updated env.
    include
        .update(
            "a",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(20),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    let tree_before = include.effective_tree();

    // 1. Updating an existing declaration to a forbidden `.so` library must fail synchronously
    //    in `flush()` with `NATIVE_MODULE_REJECTED` without mutating live group config.
    include.set_env(Arc::new(HashMap::from([
        ("TARGET".to_owned(), "./evil.so".to_owned()),
        ("NESTED_TARGET".to_owned(), "demo".to_owned()),
    ])));
    let err = include
        .flush()
        .await
        .expect_err("flush must reject update to forbidden native dynamic library");
    assert_eq!(err.kind(), IncludeErrorKind::LoadReconcile);
    assert!(
        err.to_string().contains("NATIVE_MODULE_REJECTED"),
        "expected NATIVE_MODULE_REJECTED, got: {err}"
    );
    assert_eq!(include.effective_tree(), tree_before);

    // 2. Updating an existing declaration to an unregistered component must fail synchronously
    //    in `flush()` with `MODULE_NOT_FOUND` without mutating live group config.
    include.set_env(Arc::new(HashMap::from([
        ("TARGET".to_owned(), "missing_component".to_owned()),
        ("NESTED_TARGET".to_owned(), "demo".to_owned()),
    ])));
    let err = include
        .flush()
        .await
        .expect_err("flush must reject update to unregistered component");
    assert_eq!(err.kind(), IncludeErrorKind::LoadReconcile);
    assert!(
        err.to_string().contains("MODULE_NOT_FOUND"),
        "expected MODULE_NOT_FOUND, got: {err}"
    );
    assert_eq!(include.effective_tree(), tree_before);

    // Restore valid env and commit the queued edit cleanly.
    include.set_env(Arc::clone(&valid_env));
    include.flush().await.unwrap();
    include.settle().await.unwrap();
    assert_eq!(*lock(&seen), vec![1, 2, 10, 20]);

    // 3. Even when disabled, a forbidden `.so` library inside a nested group must still be rejected.
    include
        .update(
            "nested",
            vec![
                (
                    "name".to_owned(),
                    ChangeValue::Set(ConfigValue::String("${NESTED_TARGET}".to_owned())),
                ),
                (
                    "disabled".to_owned(),
                    ChangeValue::Set(ConfigValue::Bool(true)),
                ),
            ],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    include.flush().await.unwrap();
    include.settle().await.unwrap();

    include
        .update(
            "nested",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![(
                    "value".to_owned(),
                    ConfigValue::Int(30),
                )])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    let tree_before_nested = include.effective_tree();
    include.set_env(Arc::new(HashMap::from([
        ("TARGET".to_owned(), "demo".to_owned()),
        ("NESTED_TARGET".to_owned(), "./nested_evil.so".to_owned()),
    ])));
    let err = include
        .flush()
        .await
        .expect_err("flush must reject disabled nested native dynamic library");
    assert_eq!(err.kind(), IncludeErrorKind::LoadReconcile);
    assert!(
        err.to_string().contains("NATIVE_MODULE_REJECTED"),
        "expected NATIVE_MODULE_REJECTED, got: {err}"
    );
    assert_eq!(include.effective_tree(), tree_before_nested);

    // 4. Disabled unregistered components and registered `.wasm`-named components remain allowed.
    include.set_env(Arc::new(HashMap::from([
        ("TARGET".to_owned(), "registered.wasm".to_owned()),
        ("NESTED_TARGET".to_owned(), "missing_component".to_owned()),
    ])));
    include.flush().await.unwrap();
    include.settle().await.unwrap();

    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
}

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
#[tokio::test]
async fn unconfined_missing_wasm_update_defers_compile_failure_asynchronously() {
    let yaml = "- id: a\n  name: demo\n  config:\n    value: 1\n";
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", yaml)]);

    let components = ComponentMap::new();
    components.register(
        "demo",
        Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("demo"),
    );

    let include = Include::start(
        Context::new(),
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
                "name".to_owned(),
                ChangeValue::Set(ConfigValue::String("./missing_plugin.wasm".to_owned())),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();

    // Under `wasm-host` with an unconfined `memory:///` config path, updating to a missing
    // `.wasm` specifier must not block `flush()`; compilation failure is reported asynchronously
    // when settling the background fiber.
    include
        .flush()
        .await
        .expect("flush must succeed synchronously for unconfined .wasm update under wasm-host");

    let settle_err = include
        .settle()
        .await
        .expect_err("settle must surface asynchronous WASM_COMPILE_FAILED error");
    assert!(
        settle_err.to_string().contains("WASM_COMPILE_FAILED"),
        "expected WASM_COMPILE_FAILED, got: {settle_err}"
    );

    include.dispose().await.unwrap();
}
