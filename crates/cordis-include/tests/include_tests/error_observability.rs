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
