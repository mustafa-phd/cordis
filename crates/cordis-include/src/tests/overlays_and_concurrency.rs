use super::*;

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn concurrent_mutations_during_inflight_flush_are_preserved_after_direct_commit() {
    /// Provider that pauses the first `write()` so a concurrent task can issue
    /// `Include::create`, `Include::update`, and `Include::remove` while `write_atomic`
    /// is awaiting I/O.
    struct PausingWriteFs {
        inner: Arc<MemoryFs>,
        write_started: Arc<tokio::sync::Notify>,
        allow_write: Arc<tokio::sync::Notify>,
        paused_once: AtomicBool,
    }

    impl FsProvider for PausingWriteFs {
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
            let should_pause = !self.paused_once.swap(true, Ordering::SeqCst);
            let write_started = Arc::clone(&self.write_started);
            let allow_write = Arc::clone(&self.allow_write);
            Box::pin(async move {
                if should_pause {
                    write_started.notify_one();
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

    let yaml_v1 = [
        "- id: a",
        "  name: demo",
        "  config:",
        "    value: 1",
        "- id: b",
        "  name: demo",
        "  config:",
        "    value: 2",
        "- id: c",
        "  name: demo",
        "  config:",
        "    value: 3",
        "",
    ]
    .join("\n");
    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<String, MemoryTree> =
        [("cordis.yml".to_owned(), MemoryTree::text(&yaml_v1))]
            .into_iter()
            .collect();
    mem.populate("memory:///", &tree).unwrap();
    let write_started = Arc::new(tokio::sync::Notify::new());
    let allow_write = Arc::new(tokio::sync::Notify::new());
    let pausing = Arc::new(PausingWriteFs {
        inner: Arc::clone(&mem),
        write_started: Arc::clone(&write_started),
        allow_write: Arc::clone(&allow_write),
        paused_once: AtomicBool::new(false),
    });
    let fs = Fs::new();
    let _guard = fs.mount("memory:", pausing as Arc<dyn FsProvider>);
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

    // Trigger an initial mutation that will pause mid-write.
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

    // Wait until `write_atomic` is awaiting I/O.
    write_started.notified().await;

    // Issue concurrent create, update, and remove while the flush write is in-flight.
    include
        .create(
            "d",
            vec![
                (
                    "name".to_owned(),
                    ChangeValue::Set(ConfigValue::String("demo".to_owned())),
                ),
                (
                    "config".to_owned(),
                    ChangeValue::Set(ConfigValue::object(vec![(
                        "value".to_owned(),
                        ConfigValue::Int(40),
                    )])),
                ),
            ],
            ParentTarget::Root,
            None,
        )
        .unwrap();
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
    include.remove("c").unwrap();

    // Resume the in-flight write and wait for flush to converge.
    allow_write.notify_one();
    flush_task.await.unwrap().unwrap();
    include.settle().await.unwrap();

    let tree = include.effective_tree();
    let ids: Vec<&str> = tree
        .iter()
        .filter_map(|e| e.get("id").and_then(ConfigValue::as_str))
        .collect();
    assert_eq!(ids, vec!["a", "b", "d"]);

    let persisted = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(persisted.contains("value: 10"), "persisted:\n{persisted}");
    assert!(persisted.contains("value: 20"), "persisted:\n{persisted}");
    assert!(persisted.contains("value: 40"), "persisted:\n{persisted}");
    assert!(
        !persisted.contains("id: c"),
        "removed entry must stay removed:\n{persisted}"
    );
    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn locate_expr_returns_accurate_location_after_direct_commit_flush() {
    let yaml_v1 = [
        "- id: a",
        "  name: demo",
        "  config:",
        "    value: 1",
        "- id: b",
        "  name: demo",
        "  config:",
        "    expr: !!js \"1 + 2\"",
        "",
    ]
    .join("\n");
    let (fs, _mem) = setup_memory_fs(vec![("cordis.yml", &yaml_v1)]);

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

    // Mutate entry `a` and flush to trigger direct in-memory commit (clearing AST caches).
    include
        .update(
            "a",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![
                    ("value".to_owned(), ConfigValue::Int(2)),
                    ("extra".to_owned(), ConfigValue::Int(3)),
                ])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    include.flush().await.unwrap();

    // Verify locate_expr lazily parses the newly committed YAML and returns an accurate location.
    let path = vec![
        cordis_config_core::PathSegment::Index(1),
        cordis_config_core::PathSegment::Key("config".into()),
        cordis_config_core::PathSegment::Key("expr".into()),
    ];
    let loc = {
        let inner = lock(&include.state.inner);
        inner.engine.locate_expr(&path, "1 + 2", 0)
    };
    let loc = loc.expect("locate_expr must lazily parse after direct commit");
    assert_eq!(loc.filename, "memory:///cordis.yml");
    assert!(loc.line >= 8, "expected updated line number, got {loc:?}");

    // Compare against a freshly parsed reference engine on the exact persisted YAML.
    let persisted = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    let mut reference_engine = ConfigEngine::new("memory:///cordis.yml");
    struct NoopHost;
    impl cordis_config_core::SpecHostBoundary for NoopHost {
        fn evaluate_expr(
            &mut self,
            _expr: &str,
            _path: &[cordis_config_core::PathSegment],
            _location: Option<&cordis_config_core::SourceLocation>,
        ) -> Result<ConfigValue, HostError> {
            Ok(ConfigValue::Null)
        }
        fn import_module(
            &mut self,
            specifier: &str,
            _base_url: Option<&str>,
        ) -> Result<cordis_config_core::ModuleHandle, HostError> {
            Ok(cordis_config_core::ModuleHandle {
                id: specifier.to_owned(),
                resolved_specifier: specifier.to_owned(),
            })
        }
        fn apply_group_actions(
            &mut self,
            _actions: &[cordis_config_core::GroupAction],
        ) -> Result<(), HostError> {
            Ok(())
        }
        fn apply_isolate_plan(
            &mut self,
            _plan: &cordis_config_core::IsolatePlan,
        ) -> Result<(), HostError> {
            Ok(())
        }
        fn report_warning(&mut self, _warning: &DiagnosticWarning) {}
    }
    reference_engine
        .load_and_reconcile(&persisted, &mut NoopHost)
        .unwrap();
    let expected_loc = reference_engine.locate_expr(&path, "1 + 2", 0).unwrap();
    assert_eq!(loc, expected_loc);

    include.dispose().await.unwrap();
}

#[tokio::test]
async fn mode_overlays_merge_in_vite_order_and_programmatic_patches_apply_last() {
    let base_yaml = "- id: app\n  name: demo\n  config:\n    value: 1\n    base_only: true\n";
    let local_yaml = "- id: app\n  config:\n    value: 2\n    from_local: true\n";
    let staging_yaml = "- id: app\n  config:\n    value: 3\n    from_staging: true\n- id: extra\n  name: demo\n  config:\n    value: 30\n";
    let staging_local_yaml = "- id: app\n  config:\n    value: 4\n    from_staging_local: true\n- id: extra\n  config:\n    value: 40\n";

    let (fs, _mem) = setup_memory_fs(vec![
        ("cordis.yml", base_yaml),
        ("cordis.local.yml", local_yaml),
        ("cordis.staging.yml", staging_yaml),
        ("cordis.staging.local.yml", staging_local_yaml),
    ]);

    let seen = Arc::new(Mutex::new(Vec::new()));
    let components = ComponentMap::new();
    components.register("demo", recorder_component("demo", Arc::clone(&seen)));

    // Programmatic patch overrides `extra` AFTER all 3 file overlays.
    let prog_patch = PatchOptions {
        id: Some("extra".to_owned()),
        insert: None,
        name: None,
        overrides: vec![(
            "config".to_owned(),
            ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(99))]),
        )]
        .into(),
    };

    let include = Include::start(
        Context::new(),
        fs,
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            mode: Some("staging".to_owned()),
            patches: vec![prog_patch],
            watch: false,
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    let tree = include.effective_tree();
    assert_eq!(tree.len(), 2);
    let app_cfg = tree[0].get("config").unwrap();
    assert_eq!(app_cfg.get("value"), Some(&ConfigValue::Int(4)));
    assert_eq!(app_cfg.get("base_only"), Some(&ConfigValue::Bool(true)));
    assert_eq!(app_cfg.get("from_local"), Some(&ConfigValue::Bool(true)));
    assert_eq!(app_cfg.get("from_staging"), Some(&ConfigValue::Bool(true)));
    assert_eq!(
        app_cfg.get("from_staging_local"),
        Some(&ConfigValue::Bool(true))
    );

    let extra_cfg = tree[1].get("config").unwrap();
    assert_eq!(extra_cfg.get("value"), Some(&ConfigValue::Int(99)));
    assert_eq!(*lock(&seen), vec![4, 99]);

    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn mode_overlays_skip_missing_files_and_reject_invalid_modes() {
    let base_yaml = "- id: app\n  name: demo\n  config:\n    value: 1\n";
    let staging_yaml = "- id: app\n  config:\n    value: 7\n";
    // Only base and .staging exist; .local and .staging.local are missing.
    let (fs, _mem) = setup_memory_fs(vec![
        ("cordis.yml", base_yaml),
        ("cordis.staging.yml", staging_yaml),
    ]);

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
            mode: Some("staging".to_owned()),
            ..IncludeConfig::default()
        },
        components.clone(),
    )
    .await
    .unwrap();
    include.settle().await.unwrap();
    assert_eq!(
        include.effective_tree()[0]
            .get("config")
            .and_then(|c| c.get("value")),
        Some(&ConfigValue::Int(7))
    );
    include.dispose().await.unwrap();

    // Invalid mode names must be rejected before resolving paths.
    for bad_mode in ["../prod", "a/b", "a\\b", "..", "prod\0x"] {
        let err = Include::start(
            Context::new(),
            fs.clone(),
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                mode: Some(bad_mode.to_owned()),
                ..IncludeConfig::default()
            },
            components.clone(),
        )
        .await
        .err()
        .expect("invalid mode must be rejected");
        assert!(
            matches!(err, IncludeError::InvalidConfig(_)),
            "expected InvalidConfig for {bad_mode:?}, got {err:?}"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn mode_overlays_watch_triggers_reconciliation_on_create_edit_and_delete() {
    let dir = std::env::temp_dir().join(format!(
        "cordis-include-overlay-watch-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let base_path = dir.join("cordis.yml");
    let overlay_path = dir.join("cordis.staging.yml");
    std::fs::write(
        &base_path,
        "- id: app\n  name: demo\n  config:\n    value: 1\n",
    )
    .unwrap();

    let fs = Fs::new();
    let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new()));
    let base_url = Url::from_file_path(&base_path).unwrap();

    let seen = Arc::new(Mutex::new(Vec::new()));
    let components = ComponentMap::new();
    components.register("demo", recorder_component("demo", Arc::clone(&seen)));

    let include = Include::start(
        Context::new(),
        fs.clone(),
        IncludeConfig {
            path: base_url.as_str().to_owned(),
            mode: Some("staging".to_owned()),
            watch: true,
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();
    assert_eq!(*lock(&seen), vec![1]);

    let digest_base_only = include.cached_digest().unwrap();

    // 1. Create overlay file -> watcher triggers reconciliation.
    std::fs::write(&overlay_path, "- id: app\n  config:\n    value: 10\n").unwrap();
    for _ in 0..100 {
        if lock(&seen).last() == Some(&10) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(lock(&seen).last(), Some(&10));
    let digest_with_overlay = include.cached_digest().unwrap();
    assert_ne!(digest_with_overlay, digest_base_only);

    // 2. Edit overlay file -> watcher triggers reconciliation.
    std::fs::write(&overlay_path, "- id: app\n  config:\n    value: 20\n").unwrap();
    for _ in 0..100 {
        if lock(&seen).last() == Some(&20) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(lock(&seen).last(), Some(&20));

    // 3. Delete overlay file -> watcher triggers reconciliation back to base value.
    std::fs::remove_file(&overlay_path).unwrap();
    for _ in 0..100 {
        if lock(&seen).last() == Some(&1) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(lock(&seen).last(), Some(&1));
    assert_eq!(include.cached_digest(), Some(digest_base_only));

    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mode_overlays_ledger_verifies_and_journal_writes_only_modify_base_file() {
    let base_yaml = "- id: base_svc\n  name: demo\n  config:\n    value: 1\n- id: overlaid_svc\n  name: demo\n  config:\n    value: 10\n";
    let overlay_yaml = "- id: overlaid_svc\n  config:\n    value: 50\n";
    let (fs, _mem) = setup_memory_fs(vec![
        ("cordis.yml", base_yaml),
        ("cordis.production.yml", overlay_yaml),
    ]);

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
            mode: Some("production".to_owned()),
            watch: false,
            ..IncludeConfig::default()
        },
        components,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    // Ledger verifies before journal flush and composite digest differs from raw base hash.
    include.verify_ledger().unwrap();
    assert_ne!(
        include.cached_digest(),
        Some(blake3_hash(base_yaml.as_bytes()))
    );

    // Mutate the file-owned base_svc via runtime journal and flush.
    include
        .update(
            "base_svc",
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
    include.settle().await.unwrap();

    // Ledger still verifies cleanly after journal flush.
    include.verify_ledger().unwrap();
    assert!(
        include
            .ledger_snapshot()
            .entries()
            .iter()
            .any(|e| e.kind == "include.write")
    );

    // Base file received the runtime write; overlay file stayed completely untouched on disk.
    let base_after = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    let overlay_after = fs
        .file(PathInput::from("memory:///cordis.production.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert!(base_after.contains("value: 42"), "base:\n{base_after}");
    assert_eq!(overlay_after, overlay_yaml);
    assert_eq!(
        include.effective_tree()[1]
            .get("config")
            .and_then(|c| c.get("value")),
        Some(&ConfigValue::Int(50))
    );

    include.dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn overlay_files_are_fetched_concurrently_during_reload() {
    /// Provider that places a 4-party barrier on `read()` calls (base + 3 overlays)
    /// and counts every `stat()` and `read()` operation.
    /// Sequential stages or missing concurrency would deadlock and time out;
    /// single-wave concurrent reads reach the barrier together and complete with
    /// zero `stat()` calls.
    struct BarrierOverlayFs {
        inner: Arc<MemoryFs>,
        read_barrier: Arc<tokio::sync::Barrier>,
        reads_started: AtomicUsize,
        stats_started: AtomicUsize,
    }

    impl FsProvider for BarrierOverlayFs {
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
            self.reads_started.fetch_add(1, Ordering::SeqCst);
            let barrier = Arc::clone(&self.read_barrier);
            Box::pin(async move {
                barrier.wait().await;
                self.inner.read(url, options).await
            })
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
            self.inner.access(url, mode)
        }
        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<cordis_fs::Stats>> {
            self.stats_started.fetch_add(1, Ordering::SeqCst);
            self.inner.stat(url, follow)
        }
    }

    let mem = Arc::new(MemoryFs::new());
    let tree: BTreeMap<String, MemoryTree> = [
        (
            "cordis.yml".to_owned(),
            MemoryTree::text("- id: app\n  name: demo\n  config:\n    value: 1\n"),
        ),
        (
            "cordis.local.yml".to_owned(),
            MemoryTree::text("- id: app\n  config:\n    from_local: true\n    value: 2\n"),
        ),
        (
            "cordis.staging.yml".to_owned(),
            MemoryTree::text("- id: app\n  config:\n    from_staging: true\n    value: 3\n"),
        ),
        (
            "cordis.staging.local.yml".to_owned(),
            MemoryTree::text("- id: app\n  config:\n    from_staging_local: true\n    value: 4\n"),
        ),
    ]
    .into_iter()
    .collect();
    mem.populate("memory:///", &tree).unwrap();

    let barrier_fs = Arc::new(BarrierOverlayFs {
        inner: Arc::clone(&mem),
        read_barrier: Arc::new(tokio::sync::Barrier::new(4)),
        reads_started: AtomicUsize::new(0),
        stats_started: AtomicUsize::new(0),
    });
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::clone(&barrier_fs) as Arc<dyn FsProvider>);
    std::mem::forget(_guard);

    let components = ComponentMap::new();
    components.register(
        "demo",
        Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name("demo"),
    );

    let include = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        Include::start(
            Context::new(),
            fs,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                mode: Some("staging".to_owned()),
                ..IncludeConfig::default()
            },
            components,
        ),
    )
    .await
    .expect("single-wave concurrent base and overlay reads must not deadlock")
    .unwrap();
    include.settle().await.unwrap();

    assert_eq!(barrier_fs.reads_started.load(Ordering::SeqCst), 4);
    assert_eq!(
        barrier_fs.stats_started.load(Ordering::SeqCst),
        0,
        "versioned providers must perform zero stat calls during start"
    );

    // Reload via refresh() also executes in one 4-way concurrent read wave with zero stat calls.
    barrier_fs.reads_started.store(0, Ordering::SeqCst);
    barrier_fs.stats_started.store(0, Ordering::SeqCst);
    tokio::time::timeout(std::time::Duration::from_secs(5), include.refresh())
        .await
        .expect("single-wave concurrent reload must not deadlock")
        .unwrap();
    assert_eq!(barrier_fs.reads_started.load(Ordering::SeqCst), 4);
    assert_eq!(
        barrier_fs.stats_started.load(Ordering::SeqCst),
        0,
        "versioned providers must perform zero stat calls during reload"
    );

    let tree = include.effective_tree();
    let cfg = tree[0].get("config").unwrap();
    assert_eq!(cfg.get("value"), Some(&ConfigValue::Int(4)));
    assert_eq!(cfg.get("from_local"), Some(&ConfigValue::Bool(true)));
    assert_eq!(cfg.get("from_staging"), Some(&ConfigValue::Bool(true)));
    assert_eq!(
        cfg.get("from_staging_local"),
        Some(&ConfigValue::Bool(true))
    );
    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn unversioned_read_falls_back_to_single_base_stat_only_when_conditional_stat_supported() {
    struct CustomVersionlessReadFs {
        inner: Arc<MemoryFs>,
        conditional_stat: bool,
        reads: AtomicUsize,
        base_stats: AtomicUsize,
        overlay_stats: AtomicUsize,
    }

    impl FsProvider for CustomVersionlessReadFs {
        fn capabilities(&self) -> cordis_fs::Capabilities {
            let mut caps = self.inner.capabilities();
            caps.conditional.stat = self.conditional_stat;
            caps.conditional.read = false;
            caps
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
            Box::pin(async move {
                let mut res = self.inner.read(url, options).await?;
                res.version = None;
                Ok(res)
            })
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
            self.inner.access(url, mode)
        }
        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<cordis_fs::Stats>> {
            if url.path().ends_with("/cordis.yml") {
                self.base_stats.fetch_add(1, Ordering::SeqCst);
            } else {
                self.overlay_stats.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.stat(url, follow)
        }
    }

    for (conditional_stat, expected_base_stats) in [(true, 1usize), (false, 0usize)] {
        let mem = Arc::new(MemoryFs::new());
        let tree: BTreeMap<String, MemoryTree> = [
            (
                "cordis.yml".to_owned(),
                MemoryTree::text("- id: app\n  name: demo\n  config:\n    value: 1\n"),
            ),
            (
                "cordis.local.yml".to_owned(),
                MemoryTree::text("- id: app\n  config:\n    value: 2\n"),
            ),
        ]
        .into_iter()
        .collect();
        mem.populate("memory:///", &tree).unwrap();

        let provider = Arc::new(CustomVersionlessReadFs {
            inner: Arc::clone(&mem),
            conditional_stat,
            reads: AtomicUsize::new(0),
            base_stats: AtomicUsize::new(0),
            overlay_stats: AtomicUsize::new(0),
        });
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
            fs,
            IncludeConfig {
                path: "memory:///cordis.yml".to_owned(),
                mode: Some("staging".to_owned()),
                ..IncludeConfig::default()
            },
            components,
        )
        .await
        .unwrap();
        include.settle().await.unwrap();

        assert_eq!(provider.reads.load(Ordering::SeqCst), 4);
        assert_eq!(
            provider.base_stats.load(Ordering::SeqCst),
            expected_base_stats,
            "conditional_stat={conditional_stat}"
        );
        assert_eq!(
            provider.overlay_stats.load(Ordering::SeqCst),
            0,
            "overlay stat calls must always be 0 (conditional_stat={conditional_stat})"
        );

        include.dispose().await.unwrap();
    }
}

#[tokio::test]
async fn off_lock_single_parse_overlay_reload_preserves_locate_expr_and_digest_short_circuit() {
    let base_yaml = [
        "- id: app",
        "  name: demo",
        "  config:",
        "    value: 1",
        "    expr: !!js \"10 + 20\"",
        "",
    ]
    .join("\n");
    let overlay_v1 = "- id: app\n  config:\n    value: 2\n";
    let (fs, _mem) = setup_memory_fs(vec![
        ("cordis.yml", &base_yaml),
        ("cordis.local.yml", overlay_v1),
    ]);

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

    let ledger_len_after_start = include.ledger_snapshot().entries().len();
    let digest_v1 = include.cached_digest().unwrap();

    // Unchanged refresh must short-circuit on the early digest check without appending ledger entries.
    include.refresh().await.unwrap();
    assert_eq!(
        include.ledger_snapshot().entries().len(),
        ledger_len_after_start
    );
    assert_eq!(include.cached_digest(), Some(digest_v1));

    // Update overlay file and refresh -> single-parse off-lock reload commits new effective tree
    // and preserves accurate source location metadata from the pre-parsed base AST.
    fs.file(PathInput::from("memory:///cordis.local.yml"))
        .unwrap()
        .write(
            "- id: app\n  config:\n    value: 99\n",
            WriteOptions::default(),
        )
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();

    assert_ne!(include.cached_digest(), Some(digest_v1));
    assert_eq!(
        include.effective_tree()[0]
            .get("config")
            .and_then(|c| c.get("value")),
        Some(&ConfigValue::Int(99))
    );

    let path = vec![
        cordis_config_core::PathSegment::Index(0),
        cordis_config_core::PathSegment::Key("config".into()),
        cordis_config_core::PathSegment::Key("expr".into()),
    ];
    let loc = lock(&include.state.inner)
        .engine
        .locate_expr(&path, "10 + 20", 0)
        .expect("locate_expr should resolve from pre-parsed base AST");
    assert_eq!(loc.filename, "memory:///cordis.yml");
    assert_eq!(loc.line, 5);

    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
}

#[tokio::test]
async fn set_patches_and_unchanged_patched_flush_reapply_in_memory_without_reparsing() {
    let base_yaml = [
        "- id: app",
        "  name: demo",
        "  config:",
        "    value: 1",
        "    keep: true",
        "",
    ]
    .join("\n");
    let overlay_yaml = "- id: app\n  config:\n    from_overlay: true\n";
    let (fs, _mem) = setup_memory_fs(vec![
        ("cordis.yml", &base_yaml),
        ("cordis.local.yml", overlay_yaml),
    ]);

    let seen = Arc::new(Mutex::new(Vec::new()));
    let components = ComponentMap::new();
    components.register("demo", recorder_component("demo", Arc::clone(&seen)));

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

    // 1. Update programmatic patches via set_patches() (zero YAML parse path).
    let prog_patch = PatchOptions {
        id: Some("app".to_owned()),
        insert: None,
        name: None,
        overrides: vec![(
            "config".to_owned(),
            ConfigValue::object(vec![
                ("value".to_owned(), ConfigValue::Int(42)),
                ("from_prog".to_owned(), ConfigValue::Bool(true)),
            ]),
        )]
        .into(),
    };
    include.set_patches(vec![prog_patch]).unwrap();
    include.settle().await.unwrap();

    let cfg_after_set = include.effective_tree()[0].get("config").unwrap().clone();
    assert_eq!(cfg_after_set.get("value"), Some(&ConfigValue::Int(42)));
    assert_eq!(
        cfg_after_set.get("from_prog"),
        Some(&ConfigValue::Bool(true))
    );
    assert_eq!(lock(&seen).last(), Some(&42));

    // 2. Mutate the patch-owned `config` key via runtime journal and flush ->
    // `write_pending_journal` takes the `unchanged && patched` branch, routing the
    // update into patches in memory without rewriting disk or re-parsing YAML.
    include
        .update(
            "app",
            vec![(
                "config".to_owned(),
                ChangeValue::Set(ConfigValue::object(vec![
                    ("value".to_owned(), ConfigValue::Int(77)),
                    ("from_prog".to_owned(), ConfigValue::Bool(true)),
                ])),
            )],
            ParentTarget::Unchanged,
            None,
        )
        .unwrap();
    include.flush().await.unwrap();
    include.settle().await.unwrap();

    assert_eq!(
        include.effective_tree()[0]
            .get("config")
            .and_then(|c| c.get("value")),
        Some(&ConfigValue::Int(77))
    );
    assert_eq!(lock(&seen).last(), Some(&77));

    // Base file on disk must remain untouched because `route.data == base_data`.
    let base_on_disk = fs
        .file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .text(None)
        .await
        .unwrap();
    assert_eq!(base_on_disk, base_yaml);

    include.verify_ledger().unwrap();
    include.dispose().await.unwrap();
}
