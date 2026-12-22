use super::common;
use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_fs::memory::MemoryFs;
use cordis_fs::{Fs, WriteOptions, WriteSource};
use cordis_package_wasm::{
    WasmFsScope, WasmHostError, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver,
    WasmTrustPolicy,
};
use std::sync::Arc;
use url::Url;

#[tokio::test]
async fn compile_bytes_async_and_compile_file_async_cache_and_validate_inputs() {
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    assert_eq!(loader.cached_component_count(), 0);

    // 1. Valid bytes compile asynchronously and populate the content-addressed cache.
    let wasm_a = common::build_static_plugin_wasm(&[1, 2, 3], &[4, 5, 6]);
    let compiled_a1 = loader
        .compile_bytes_async("plugin-a-1", wasm_a.clone())
        .await
        .expect("valid component bytes must compile");
    assert_eq!(compiled_a1.name(), "plugin-a-1");
    assert_eq!(loader.cached_component_count(), 1);

    // Re-compiling identical bytes (under a different name or from disk) hits the cache.
    let compiled_a2 = loader
        .compile_bytes_async("plugin-a-2", wasm_a.clone())
        .await
        .expect("cached component bytes must succeed");
    assert_eq!(compiled_a2.name(), "plugin-a-2");
    assert_eq!(loader.cached_component_count(), 1);

    let tmp_dir = std::env::temp_dir().join(format!(
        "cordis-wasm-async-cache-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let wasm_path = tmp_dir.join("cached_plugin.wasm");
    std::fs::write(&wasm_path, &wasm_a).unwrap();

    let compiled_file = loader
        .compile_file_async(&wasm_path)
        .await
        .expect("compile_file_async must hit cache for identical bytes");
    assert_eq!(compiled_file.name(), "cached_plugin");
    assert_eq!(loader.cached_component_count(), 1);

    // Distinct bytes add a second cache entry.
    let wasm_b = common::build_static_plugin_wasm(&[9, 8, 7], &[6, 5, 4]);
    let compiled_b = loader
        .compile_bytes_async("plugin-b", wasm_b)
        .await
        .expect("distinct valid bytes must compile");
    assert_eq!(compiled_b.name(), "plugin-b");
    assert_eq!(loader.cached_component_count(), 2);

    // 2. Malformed bytes return a contextualized Wasmtime error without polluting the cache.
    let bad_err = loader
        .compile_bytes_async("malformed", b"\0asm\x0d\x00\x01\x00invalid".to_vec())
        .await
        .err()
        .expect("malformed bytes must fail compilation");
    assert!(
        bad_err.is_wasmtime(),
        "expected Wasmtime-backed error, got: {bad_err:?}"
    );
    assert_eq!(bad_err.plugin_name(), Some("malformed"));
    assert_eq!(
        bad_err.stage(),
        Some(cordis_package_wasm::WasmLifecycleStage::Compile)
    );
    assert!(
        std::error::Error::source(&bad_err).is_some(),
        "expected Error::source to be Some"
    );
    assert_eq!(loader.cached_component_count(), 2);

    // 3. Pre-compile checks on compile_file_async reject native addons, non-.wasm, and bad magic.
    let native_err = loader
        .compile_file_async(tmp_dir.join("bad.so"))
        .await
        .err()
        .expect("native addon must be rejected");
    assert!(matches!(
        native_err,
        WasmHostError::NativeAddonForbidden { .. }
    ));

    let bad_ext_path = tmp_dir.join("not_wasm.bin");
    std::fs::write(&bad_ext_path, b"\0asm").unwrap();
    let bad_ext_err = loader
        .compile_file_async(&bad_ext_path)
        .await
        .err()
        .expect("non-.wasm extension must be rejected");
    assert!(matches!(bad_ext_err, WasmHostError::InvalidArtifact { .. }));

    let bad_magic_path = tmp_dir.join("bad_magic.wasm");
    std::fs::write(&bad_magic_path, b"not-a-wasm-binary").unwrap();
    let bad_magic_err = loader
        .compile_file_async(&bad_magic_path)
        .await
        .err()
        .expect("missing \\0asm magic header must be rejected");
    assert!(matches!(
        bad_magic_err,
        WasmHostError::InvalidArtifact { .. }
    ));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "current_thread")]
async fn compile_file_async_offloads_jit_without_stalling_current_thread_timer() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    let tmp_dir = std::env::temp_dir().join(format!(
        "cordis-wasm-jit-offload-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // Generate a multi-function component large enough that Cranelift compilation takes
    // many milliseconds, so a 1ms interval on a single-threaded Tokio runtime can only
    // keep ticking if compilation runs on the blocking pool.
    let heavy_wasm = common::build_heavy_compile_plugin_wasm(400);
    let wasm_path = tmp_dir.join("heavy_component.wasm");
    std::fs::write(&wasm_path, &heavy_wasm).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let done = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicUsize::new(0));

    let done_for_timer = Arc::clone(&done);
    let ticks_for_timer = Arc::clone(&ticks);
    let timer_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so subsequent ticks prove real elapsed scheduling.
        interval.tick().await;
        while !done_for_timer.load(Ordering::Acquire) {
            interval.tick().await;
            ticks_for_timer.fetch_add(1, Ordering::Relaxed);
        }
    });

    // Yield once so the timer task starts waiting on its 1ms interval before compilation begins.
    tokio::task::yield_now().await;

    let compiled = loader
        .compile_file_async(&wasm_path)
        .await
        .expect("heavy component must compile via spawn_blocking");
    assert_eq!(compiled.name(), "heavy_component");

    done.store(true, Ordering::Release);
    timer_task.await.unwrap();

    let observed_ticks = ticks.load(Ordering::Relaxed);
    assert!(
        observed_ticks >= 3,
        "expected 1ms current_thread timer to keep ticking during compile_file_async, observed only {observed_ticks} ticks"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn read_file_enforces_max_payload_bytes_via_stat_and_bounded_streaming() {
    use cordis_fs::{
        EntryType, FsProvider, FsResult, MkdirOptions, ReadOptions, ReadResult, RealpathResult,
        Stats, SupportedOps,
    };
    use cordis_package_wasm::WasmResourceLimits;
    use futures_util::future::BoxFuture;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. MemoryFs: file <= max_payload_bytes succeeds; 65536-byte large.bin fails.
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
    fs.mkdir(
        Url::parse("memory:///sandbox").unwrap(),
        MkdirOptions { recursive: true },
    )
    .await
    .unwrap();

    fs.file(Url::parse("memory:///sandbox/exact.bin").unwrap())
        .unwrap()
        .write(
            WriteSource::Bytes(vec![0xAB; 1024]),
            WriteOptions::default(),
        )
        .await
        .unwrap();
    fs.file(Url::parse("memory:///sandbox/large.bin").unwrap())
        .unwrap()
        .write(
            WriteSource::Bytes(vec![0xCD; 65_536]),
            WriteOptions::default(),
        )
        .await
        .unwrap();

    let scope = WasmFsScope::new(fs, Url::parse("memory:///sandbox/").unwrap()).unwrap();
    let limits = WasmResourceLimits {
        max_payload_bytes: 1024,
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits.clone())
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(scope);

    let ctx = Context::new();
    let exact_wasm = common::build_fs_reader_plugin_wasm("exact.bin");
    let exact_observer = WasmPluginObserver::new();
    let exact_fiber = ctx
        .components()
        .use_component_with(
            loader.into_component_with_observer(
                loader.compile_bytes("exact-reader", &exact_wasm).unwrap(),
                Inject::empty(),
                Some(exact_observer.clone()),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(exact_fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(
        exact_observer
            .latest_handle()
            .unwrap()
            .init_output_bytes()
            .len(),
        1024
    );
    exact_fiber.dispose().await.unwrap();

    let large_wasm = common::build_fs_reader_plugin_wasm("large.bin");
    let large_fiber = ctx
        .components()
        .use_component_with(
            loader.into_component(
                loader.compile_bytes("large-reader", &large_wasm).unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match large_fiber.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("exceeds maximum allowed"),
            "expected max_payload_bytes rejection for large.bin, got: {reason}"
        ),
        other => panic!("expected Failed snapshot for large.bin, got {other:?}"),
    }

    // 2. Virtual/TOCTOU file where `stat` reports size 0 but stream emits 128 x 512-byte chunks:
    //    streaming read must reject as soon as accumulated bytes exceed 1024 and stop polling early.
    struct SpoofedZeroStatFs {
        chunks_yielded: Arc<AtomicUsize>,
    }

    impl FsProvider for SpoofedZeroStatFs {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                read: true,
                stat: true,
                realpath: true,
                ..SupportedOps::default()
            }
        }

        fn stat(&self, _url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            Box::pin(async {
                Ok(Stats {
                    entry_type: EntryType::File,
                    size: 0,
                    mtime_ms: 0,
                    mode: None,
                    ino: None,
                    dev: None,
                    version: None,
                })
            })
        }

        fn read(&self, _url: Url, _options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
            let counter = Arc::clone(&self.chunks_yielded);
            Box::pin(async move {
                let stream =
                    futures_util::stream::unfold((0usize, counter), |(idx, counter)| async move {
                        if idx >= 128 {
                            return None;
                        }
                        counter.fetch_add(1, Ordering::SeqCst);
                        Some((Ok(vec![0xEF; 512]), (idx + 1, counter)))
                    });
                Ok(ReadResult {
                    stream: Box::pin(stream),
                    version: None,
                })
            })
        }

        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
            Box::pin(async move { Ok(RealpathResult { url }) })
        }
    }

    let chunks_yielded = Arc::new(AtomicUsize::new(0));
    let spoof_fs = Fs::new();
    let _spoof_guard = spoof_fs
        .mount(
            "spoof:",
            Arc::new(SpoofedZeroStatFs {
                chunks_yielded: Arc::clone(&chunks_yielded),
            }),
        )
        .unwrap();
    let spoof_scope = WasmFsScope::new(spoof_fs, Url::parse("spoof:///sandbox/").unwrap()).unwrap();
    let spoof_loader = WasmPluginLoader::new(limits)
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_fs_scope(spoof_scope);

    let toctou_wasm = common::build_fs_reader_plugin_wasm("virtual.bin");
    let toctou_fiber = ctx
        .components()
        .use_component_with(
            spoof_loader.into_component(
                spoof_loader
                    .compile_bytes("toctou-reader", &toctou_wasm)
                    .unwrap(),
                Inject::empty(),
            ),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    match toctou_fiber.settle().await {
        FiberSnapshot::Failed { reason } => assert!(
            reason.contains("exceeds maximum allowed"),
            "expected streaming byte cap rejection, got: {reason}"
        ),
        other => panic!("expected Failed snapshot for virtual.bin, got {other:?}"),
    }
    assert!(
        chunks_yielded.load(Ordering::SeqCst) <= 3,
        "streaming read must stop immediately after exceeding 1024 bytes, yielded {} chunks",
        chunks_yielded.load(Ordering::SeqCst)
    );
}
