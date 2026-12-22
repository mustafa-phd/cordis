#![cfg(not(target_arch = "wasm32"))]

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::integrity::{MlDsa65Keypair, blake3_hash};
use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
use cordis_fs::{
    Capabilities, Fs, FsProvider, FsResult, PathInput, SupportedOps, WatchDisposer, Watcher,
};
use cordis_hmr::protocol::{HmrConfig, ReloadErrorPhase, ReloadEvent};
use cordis_hmr::watcher::{WasmHmr, canonicalize_best_effort};
use cordis_package_wasm::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmSignatureEnvelope, WasmTrustPolicy,
    WasmTrustStore,
};
use url::Url;

#[cfg(feature = "ntex")]
#[test]
fn shared_hmr_event_caches_each_format_lazily_at_most_once() {
    use cordis_hmr::protocol::HmrEventEnvelope;
    use cordis_hmr::watcher::SharedHmrEvent;
    use ntex::util::Bytes;

    let shared = Arc::new(SharedHmrEvent::new(HmrEventEnvelope {
        seq: 42,
        timestamp_ms: 1_700_000_000_000,
        event: ReloadEvent::Reloaded {
            path: "/plugins/demo.wasm".to_owned(),
            plugin_name: "demo".to_owned(),
            replaced_fibers: 1,
        },
    }));

    assert!(!shared.has_cached_sse());
    assert!(!shared.has_cached_postcard());

    let sse_encodes = Arc::new(AtomicUsize::new(0));
    let postcard_encodes = Arc::new(AtomicUsize::new(0));

    // 16 concurrent threads requesting SSE frames must encode at most once.
    let mut handles = Vec::with_capacity(16);
    for _ in 0..16 {
        let ev = Arc::clone(&shared);
        let counter = Arc::clone(&sse_encodes);
        handles.push(std::thread::spawn(move || {
            ev.sse_frame(|env| {
                counter.fetch_add(1, Ordering::SeqCst);
                Bytes::from(format!("id: {}\n\n", env.seq))
            })
        }));
    }
    let mut results = Vec::with_capacity(16);
    for h in handles {
        results.push(h.join().unwrap());
    }
    for frame in &results {
        assert_eq!(frame.as_ref(), b"id: 42\n\n");
    }
    assert_eq!(sse_encodes.load(Ordering::SeqCst), 1);
    assert!(shared.has_cached_sse());
    assert!(
        !shared.has_cached_postcard(),
        "unused postcard format must never encode"
    );
    assert_eq!(postcard_encodes.load(Ordering::SeqCst), 0);

    // Requesting postcard format twice encodes once and reuses cached Bytes.
    let p1 = shared.postcard_frame(|env| {
        postcard_encodes.fetch_add(1, Ordering::SeqCst);
        Bytes::from(cordis_hmr::protocol::encode_postcard_frame(env).unwrap())
    });
    let p2 = shared.postcard_frame(|env| {
        postcard_encodes.fetch_add(1, Ordering::SeqCst);
        Bytes::from(cordis_hmr::protocol::encode_postcard_frame(env).unwrap())
    });
    assert_eq!(p1, p2);
    assert_eq!(postcard_encodes.load(Ordering::SeqCst), 1);
    assert!(shared.has_cached_postcard());
}

struct CountingFileFs {
    watch_calls: AtomicUsize,
    dispose_calls: Arc<AtomicUsize>,
}

impl CountingFileFs {
    fn new() -> Self {
        Self {
            watch_calls: AtomicUsize::new(0),
            dispose_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl FsProvider for CountingFileFs {
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    fn supported_ops(&self) -> SupportedOps {
        SupportedOps {
            watch: true,
            ..SupportedOps::default()
        }
    }

    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
        self.watch_calls.fetch_add(1, Ordering::SeqCst);
        watcher.emit_ready();
        let disposed = Arc::clone(&self.dispose_calls);
        Ok(Box::new(move || {
            disposed.fetch_add(1, Ordering::SeqCst);
        }))
    }
}

#[tokio::test]
async fn shared_dir_watcher_map_reuses_one_watcher_and_one_debounce_task() {
    let temp_dir =
        std::env::temp_dir().join(format!("cordis-hmr-unit-shared-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::with_defaults(ctx, loader);

    let provider = Arc::new(CountingFileFs::new());
    let fs = Fs::new();
    let guard = fs.mount("file:", Arc::clone(&provider) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let mut paths = Vec::with_capacity(50);
    let mut first_watcher: Option<Arc<Watcher>> = None;
    for i in 0..50 {
        let p = temp_dir.join(format!("mod_{i}.wasm"));
        std::fs::write(&p, b"").unwrap();
        let url = Url::from_file_path(&p).unwrap();
        let w = hmr.watch_file(&fs, PathInput::from(url)).unwrap();
        if let Some(ref first) = first_watcher {
            assert!(
                Arc::ptr_eq(first, &w),
                "all 50 files in the same directory must share one Arc<Watcher>"
            );
        } else {
            first_watcher = Some(w);
        }
        paths.push(canonicalize_best_effort(&p));
    }

    assert_eq!(provider.watch_calls.load(Ordering::SeqCst), 1);
    assert_eq!(hmr.watched_file_count(), 50);
    let (dirs_len, file_parents_len, _, has_debounce) = hmr.debug_shared_watch_state();
    assert_eq!(dirs_len, 1);
    assert_eq!(file_parents_len, 50);
    assert!(has_debounce);

    // Unregister first 49 files: shared watcher remains open.
    for p in &paths[..49] {
        assert!(hmr.unregister(p));
    }
    assert_eq!(hmr.watched_file_count(), 1);
    assert!(!first_watcher.as_ref().unwrap().is_closed());

    // Unregister final file: shared watcher is disposed and directory entry removed.
    assert!(hmr.unregister(&paths[49]));
    assert_eq!(hmr.watched_file_count(), 0);
    assert!(first_watcher.as_ref().unwrap().is_closed());
    let (dirs_len, file_parents_len, _, _) = hmr.debug_shared_watch_state();
    assert_eq!(dirs_len, 0);
    assert_eq!(file_parents_len, 0);

    assert_eq!(provider.dispose_calls.load(Ordering::SeqCst), 1);
    hmr.dispose();
    let _ = std::fs::remove_dir_all(&temp_dir);
}

type OnWatchHook = Box<dyn FnOnce() + Send>;

struct RecordingFileFs {
    watched_urls: Mutex<Vec<Url>>,
    dispose_calls: Arc<AtomicUsize>,
    on_first_watch: Mutex<Option<OnWatchHook>>,
}

impl RecordingFileFs {
    fn new(on_first_watch: Option<OnWatchHook>) -> Self {
        Self {
            watched_urls: Mutex::new(Vec::new()),
            dispose_calls: Arc::new(AtomicUsize::new(0)),
            on_first_watch: Mutex::new(on_first_watch),
        }
    }
}

impl FsProvider for RecordingFileFs {
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    fn supported_ops(&self) -> SupportedOps {
        SupportedOps {
            watch: true,
            ..SupportedOps::default()
        }
    }

    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
        self.watched_urls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(watcher.url().clone());
        if let Some(hook) = self
            .on_first_watch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            hook();
        }
        watcher.emit_ready();
        let disposed = Arc::clone(&self.dispose_calls);
        Ok(Box::new(move || {
            disposed.fetch_add(1, Ordering::SeqCst);
        }))
    }
}

#[cfg(unix)]
#[tokio::test]
async fn symlinked_wasm_plugin_watches_canonical_parent_dir_and_fires_reload() {
    use std::os::unix::fs::symlink;

    let base_dir =
        std::env::temp_dir().join(format!("cordis-hmr-unit-symlink-{}", std::process::id()));
    let real_dir = base_dir.join("real");
    let link_dir = base_dir.join("links");
    let _ = std::fs::remove_dir_all(&base_dir);
    std::fs::create_dir_all(&real_dir).unwrap();
    std::fs::create_dir_all(&link_dir).unwrap();

    let target_wasm = real_dir.join("target.wasm");
    std::fs::write(&target_wasm, b"").unwrap();
    let link_wasm = link_dir.join("alias.wasm");
    symlink(&target_wasm, &link_wasm).unwrap();

    let canonical_real_dir = canonicalize_best_effort(&real_dir);
    let canonical_target = canonicalize_best_effort(&target_wasm);

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let config = HmrConfig {
        debounce: Duration::from_millis(10),
        ..HmrConfig::default()
    };
    let hmr = WasmHmr::new(ctx, loader, config);
    let mut events = hmr.subscribe();

    let provider = Arc::new(RecordingFileFs::new(None));
    let fs = Fs::new();
    let guard = fs.mount("file:", Arc::clone(&provider) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let link_url = Url::from_file_path(&link_wasm).unwrap();
    let watcher = hmr.watch_file(&fs, PathInput::from(link_url)).unwrap();

    let watched_urls = provider
        .watched_urls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert_eq!(watched_urls.len(), 1);
    let watched_path = watched_urls[0].to_file_path().unwrap();
    assert_eq!(
        canonicalize_best_effort(&watched_path),
        canonical_real_dir,
        "fs.watch must watch the canonical parent directory of the symlink target"
    );

    let target_url = Url::from_file_path(&canonical_target).unwrap();
    watcher.emit_change(target_url);

    let envelope = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("reload event should fire for symlink target change")
        .expect("event channel should stay open");
    let event_path = match envelope.event {
        ReloadEvent::Skipped { path, .. }
        | ReloadEvent::Reloaded { path, .. }
        | ReloadEvent::Failed { path, .. } => path,
        other => panic!("unexpected reload event: {other:?}"),
    };
    assert_eq!(
        event_path,
        canonical_target.to_string_lossy(),
        "reload event should reference canonical target wasm path"
    );

    hmr.dispose();
    let _ = std::fs::remove_dir_all(&base_dir);
}

#[tokio::test]
async fn concurrent_dispose_during_watch_file_slow_path_leaves_no_stale_entry_and_recovers() {
    let temp_dir = std::env::temp_dir().join(format!(
        "cordis-hmr-unit-dispose-race-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let plugin_wasm = temp_dir.join("plugin.wasm");
    std::fs::write(&plugin_wasm, b"").unwrap();
    let canonical_plugin = canonicalize_best_effort(&plugin_wasm);

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let config = HmrConfig {
        debounce: Duration::from_millis(10),
        ..HmrConfig::default()
    };
    let hmr = WasmHmr::new(ctx, loader, config);
    let mut events = hmr.subscribe();

    // Deterministically invoke `hmr.dispose()` while `fs.watch` is in flight on the slow path.
    let hmr_for_hook = hmr.clone();
    let provider = Arc::new(RecordingFileFs::new(Some(Box::new(move || {
        hmr_for_hook.dispose();
    }))));
    let fs = Fs::new();
    let guard = fs.mount("file:", Arc::clone(&provider) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let plugin_url = Url::from_file_path(&plugin_wasm).unwrap();
    let w1 = hmr
        .watch_file(&fs, PathInput::from(plugin_url.clone()))
        .unwrap();

    assert!(
        w1.is_closed(),
        "in-flight watcher must be disposed when dispose() raced with slow-path fs.watch"
    );
    assert_eq!(
        provider.dispose_calls.load(Ordering::SeqCst),
        1,
        "provider disposer must be called once outside locks"
    );
    assert_eq!(hmr.watched_file_count(), 0);
    let (dirs_len, file_parents_len, dispose_epoch, _) = hmr.debug_shared_watch_state();
    assert_eq!(
        dirs_len, 0,
        "no stale DirWatchEntry may remain cached after concurrent dispose"
    );
    assert_eq!(file_parents_len, 0);
    assert_eq!(dispose_epoch, 1);

    // Subsequent `watch_file` creates a fresh watcher and routes reload events on a live channel.
    let w2 = hmr
        .watch_file(&fs, PathInput::from(plugin_url.clone()))
        .unwrap();
    assert!(!w2.is_closed());
    assert_eq!(hmr.watched_file_count(), 1);

    let canonical_url = Url::from_file_path(&canonical_plugin).unwrap();
    w2.emit_change(canonical_url.clone());

    let envelope = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("reload event should fire after recovery watch_file")
        .expect("event channel should stay open");
    let event_path = match envelope.event {
        ReloadEvent::Skipped { path, .. }
        | ReloadEvent::Reloaded { path, .. }
        | ReloadEvent::Failed { path, .. } => path,
        other => panic!("unexpected reload event: {other:?}"),
    };
    assert_eq!(event_path, canonical_plugin.to_string_lossy());

    // Even if the cached shared_debounce task is aborted/cleared, the live on_change lookup
    // refreshes the debounce channel and still delivers reload events.
    hmr.abort_shared_debounce_for_test();
    w2.emit_change(canonical_url);

    let envelope2 = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("reload event should fire after refreshing closed shared_debounce")
        .expect("event channel should stay open");
    let event_path2 = match envelope2.event {
        ReloadEvent::Skipped { path, .. }
        | ReloadEvent::Reloaded { path, .. }
        | ReloadEvent::Failed { path, .. } => path,
        other => panic!("unexpected reload event: {other:?}"),
    };
    assert_eq!(event_path2, canonical_plugin.to_string_lossy());

    hmr.dispose();
    let _ = std::fs::remove_dir_all(&temp_dir);
}

fn minimal_component_wasm(tag: u8) -> Vec<u8> {
    let wat = format!(
        r#"
(component
  (core module $m
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))
    (func (export "init") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const {tag}))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )
  (core instance $i (instantiate $m))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "realloc" (core func $realloc))
  (func $init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $i "init") (memory $mem) (realloc $realloc)))
  (func $on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
  (func $dispose (result (result (error string)))
    (canon lift (core func $i "dispose") (memory $mem) (realloc $realloc)))
  (instance $lc
    (export "init" (func $init))
    (export "on-event" (func $on_event))
    (export "dispose" (func $dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lc))
)
"#
    );
    wat::parse_str(&wat).expect("valid minimal component WAT")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_batch_locked_precheck_preserves_order_skips_unchanged_and_reloads_zero_digest() {
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("cordis-hmr-reload-precheck-{pid}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let mut store = WasmTrustStore::new();
    store.insert(kp.public_key().clone());

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);
    let ctx = Context::new();
    let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());

    let names = ["alpha", "beta", "gamma", "delta"];
    let mut paths = Vec::new();
    let mut canonicals = Vec::new();
    let mut fibers = Vec::new();

    for (idx, name) in names.iter().enumerate() {
        let path = dir.join(format!("{name}.wasm"));
        let sig_path = WasmSignatureEnvelope::sidecar_path_for(&path);
        let bytes = minimal_component_wasm((idx as u8) + 1);
        let digest = blake3_hash(&bytes);
        let env =
            WasmSignatureEnvelope::sign(kp.secret_key(), &bytes, Some((*name).to_owned())).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        std::fs::write(&sig_path, env.to_postcard().unwrap()).unwrap();

        let compiled = loader.compile_file(&path).unwrap();
        let comp = loader.into_component_with_observer(compiled, Inject::empty(), None);
        let fiber = ctx
            .components()
            .use_component_with(
                comp.clone(),
                Arc::new(WasmPluginConfig::empty()),
                FiberOptions::default(),
            )
            .unwrap();
        assert_eq!(fiber.settle().await, FiberSnapshot::Active);

        let canonical = if *name == "delta" {
            // Register `delta` with Blake3Hash::ZERO via `register`.
            hmr.register(&path, comp, WasmPluginManifest::new(*name), None)
                .unwrap()
        } else {
            hmr.register_with_digest(&path, comp, WasmPluginManifest::new(*name), None, digest)
                .unwrap()
        };

        paths.push(path);
        canonicals.push(canonical);
        fibers.push(fiber);
    }

    // Evict compile cache while keeping valid `.wasm.sig` for unchanged `alpha` and `gamma`
    // so trust reverification succeeds and Cranelift JIT compilation is still skipped.
    loader.clear_component_cache();
    assert_eq!(loader.cached_component_count(), 0);

    // Modify `beta` with a valid v2 signature.
    let beta_v2 = minimal_component_wasm(42);
    let beta_v2_env =
        WasmSignatureEnvelope::sign(kp.secret_key(), &beta_v2, Some("beta".to_owned())).unwrap();
    std::fs::write(&paths[1], &beta_v2).unwrap();
    std::fs::write(
        WasmSignatureEnvelope::sidecar_path_for(&paths[1]),
        beta_v2_env.to_postcard().unwrap(),
    )
    .unwrap();

    let events = hmr.reload_batch_with_skip(paths.clone(), true).await;

    assert_eq!(events.len(), 4);
    assert_eq!(
        events[0],
        ReloadEvent::Skipped {
            path: canonicals[0].to_string_lossy().into_owned(),
            reason: "artifact digest unchanged".to_owned(),
        }
    );
    assert!(matches!(
        &events[1],
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers: 1,
        } if *path == canonicals[1].to_string_lossy() && plugin_name == "beta"
    ));
    assert_eq!(
        events[2],
        ReloadEvent::Skipped {
            path: canonicals[2].to_string_lossy().into_owned(),
            reason: "artifact digest unchanged".to_owned(),
        }
    );
    assert!(matches!(
        &events[3],
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers: 1,
        } if *path == canonicals[3].to_string_lossy() && plugin_name == "delta"
    ));

    // Only `beta` (changed) and `delta` (registered with Blake3Hash::ZERO) were compiled.
    assert_eq!(loader.cached_component_count(), 2);

    // Deleting `alpha.wasm.sig` or replacing `gamma.wasm.sig` with an untrusted/revoked key
    // MUST fail closed even with `skip_unchanged = true` and unchanged `.wasm` bytes.
    std::fs::remove_file(WasmSignatureEnvelope::sidecar_path_for(&paths[0])).unwrap();
    let revoked_kp = MlDsa65Keypair::generate().unwrap();
    let gamma_bytes = std::fs::read(&paths[2]).unwrap();
    let revoked_gamma_env = WasmSignatureEnvelope::sign(
        revoked_kp.secret_key(),
        &gamma_bytes,
        Some("gamma".to_owned()),
    )
    .unwrap();
    std::fs::write(
        WasmSignatureEnvelope::sidecar_path_for(&paths[2]),
        revoked_gamma_env.to_postcard().unwrap(),
    )
    .unwrap();

    let fail_events = hmr
        .reload_batch_with_skip(vec![paths[0].clone(), paths[2].clone()], true)
        .await;

    assert_eq!(fail_events.len(), 2);
    assert!(matches!(
        &fail_events[0],
        ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
    ));
    assert!(matches!(
        &fail_events[1],
        ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
    ));
    assert_eq!(loader.cached_component_count(), 2);

    // Forced reload (`skip_unchanged = false`) on `alpha` also fails closed.
    let forced_ev = hmr.reload_path(&paths[0]).await;
    assert!(matches!(
        forced_ev,
        ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
    ));
    assert_eq!(loader.cached_component_count(), 2);

    hmr.dispose();
    for fiber in fibers {
        fiber.dispose().await.unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prepare_reload_handles_canonical_hit_symlink_alias_unregistered_and_reregister() {
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("cordis-hmr-lookup-first-{pid}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let mut store = WasmTrustStore::new();
    store.insert(kp.public_key().clone());
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);
    let ctx = Context::new();
    let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());

    let write_signed = |path: &Path, bytes: &[u8], name: &str| {
        let env =
            WasmSignatureEnvelope::sign(kp.secret_key(), bytes, Some(name.to_owned())).unwrap();
        std::fs::write(path, bytes).unwrap();
        std::fs::write(
            WasmSignatureEnvelope::sidecar_path_for(path),
            env.to_postcard().unwrap(),
        )
        .unwrap();
    };

    let plugin_path = dir.join("lookup.wasm");
    let bytes_v1 = minimal_component_wasm(1);
    let digest_v1 = blake3_hash(&bytes_v1);
    write_signed(&plugin_path, &bytes_v1, "lookup");

    let compiled = loader.compile_file(&plugin_path).unwrap();
    let comp = loader.into_component_with_observer(compiled, Inject::empty(), None);
    let fiber = ctx
        .components()
        .use_component_with(
            comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let canonical = hmr
        .register_with_digest(
            &plugin_path,
            comp.clone(),
            WasmPluginManifest::new("lookup"),
            None,
            digest_v1,
        )
        .unwrap();

    // Re-registering an already-registered canonical key updates in place in O(1).
    let reregistered = hmr
        .register_with_digest(
            &canonical,
            comp,
            WasmPluginManifest::new("lookup-v2"),
            None,
            digest_v1,
        )
        .unwrap();
    assert_eq!(reregistered, canonical);
    assert_eq!(hmr.get_manifest(&canonical).unwrap().name, "lookup-v2");

    // 1. Canonical hit: direct lookup succeeds without canonicalization.
    let bytes_v2 = minimal_component_wasm(2);
    write_signed(&canonical, &bytes_v2, "lookup-v2");
    let ev = hmr.reload_path(&canonical).await;
    assert!(matches!(
        ev,
        ReloadEvent::Reloaded {
            ref path,
            ref plugin_name,
            replaced_fibers: 1,
        } if path == &canonical.to_string_lossy() && plugin_name == "lookup-v2"
    ));

    // 2. Unregistered path: falls back to canonicalize and returns Skipped.
    let unregistered = dir.join("missing.wasm");
    std::fs::write(&unregistered, &bytes_v1).unwrap();
    let skipped = hmr.reload_path(&unregistered).await;
    let canonical_unregistered = std::fs::canonicalize(&unregistered).unwrap();
    assert_eq!(
        skipped,
        ReloadEvent::Skipped {
            path: canonical_unregistered.to_string_lossy().into_owned(),
            reason: "plugin path is not registered".to_owned(),
        }
    );

    // 3. Symlink alias fallback (Unix): misses direct lookup, resolves via async canonicalize,
    //    and reloads the registered canonical plugin.
    #[cfg(unix)]
    {
        let alias_path = dir.join("alias.wasm");
        std::os::unix::fs::symlink(&canonical, &alias_path).unwrap();
        let bytes_v3 = minimal_component_wasm(3);
        write_signed(&canonical, &bytes_v3, "lookup-v2");
        let alias_ev = hmr.reload_path(&alias_path).await;
        assert!(matches!(
            alias_ev,
            ReloadEvent::Reloaded {
                ref path,
                ref plugin_name,
                replaced_fibers: 1,
            } if path == &canonical.to_string_lossy() && plugin_name == "lookup-v2"
        ));
    }

    hmr.dispose();
    fiber.dispose().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn server_epoch_is_unique_per_instance_and_cursor_ahead_triggers_full_reload() {
    let ctx1 = Context::new();
    let loader1 = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr1 = WasmHmr::with_defaults(ctx1, loader1);

    let ctx2 = Context::new();
    let loader2 = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr2 = WasmHmr::with_defaults(ctx2, loader2);

    assert_eq!(hmr1.server_epoch().len(), 16);
    assert_eq!(hmr2.server_epoch().len(), 16);
    assert!(
        hmr1.server_epoch()
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert_ne!(hmr1.server_epoch(), hmr2.server_epoch());

    // cursor == latest_seq (0 == 0) is caught up.
    let (missed_eq, full_eq, latest_eq, _rx) = hmr1.subscribe_with_replay(Some(0));
    assert!(missed_eq.is_empty());
    assert!(!full_eq);
    assert_eq!(latest_eq, 0);

    // cursor > latest_seq (5 > 0) must signal needs_full_reload = true.
    let (missed_ahead, full_ahead, latest_ahead, _rx2) = hmr1.subscribe_with_replay(Some(5));
    assert!(missed_ahead.is_empty());
    assert!(full_ahead);
    assert_eq!(latest_ahead, 0);
}

#[test]
fn skipped_digest_unchanged_clears_active_error_while_other_skip_reasons_preserve_it() {
    use cordis_hmr::protocol::ReloadError;

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::with_defaults(ctx, loader);

    let path_a = "/plugins/alpha.wasm";
    let path_b = "/plugins/beta.wasm";

    hmr.publish_event(ReloadEvent::Failed {
        path: path_a.to_owned(),
        error: ReloadError {
            phase: ReloadErrorPhase::Compile,
            plugin_name: "alpha".to_owned(),
            path: path_a.to_owned(),
            message: "alpha broken".to_owned(),
            fiber_ids: Vec::new(),
        },
    });
    hmr.publish_event(ReloadEvent::Failed {
        path: path_b.to_owned(),
        error: ReloadError {
            phase: ReloadErrorPhase::Compile,
            plugin_name: "beta".to_owned(),
            path: path_b.to_owned(),
            message: "beta broken".to_owned(),
            fiber_ids: Vec::new(),
        },
    });
    assert_eq!(
        hmr.status()
            .last_error
            .as_ref()
            .map(|e| e.plugin_name.as_str()),
        Some("beta")
    );

    // Unrelated skip reasons must NOT clear active errors.
    for reason in [
        "non-.wasm file ignored",
        "plugin path is not registered",
        "debounced",
    ] {
        hmr.publish_event(ReloadEvent::Skipped {
            path: path_b.to_owned(),
            reason: reason.to_owned(),
        });
        assert_eq!(
            hmr.status()
                .last_error
                .as_ref()
                .map(|e| e.plugin_name.as_str()),
            Some("beta"),
            "unrelated skip reason `{reason}` must not clear active error"
        );
    }

    // Skipped with "artifact digest unchanged" clears beta and falls back to alpha.
    hmr.publish_event(ReloadEvent::Skipped {
        path: path_b.to_owned(),
        reason: "artifact digest unchanged".to_owned(),
    });
    assert_eq!(
        hmr.status()
            .last_error
            .as_ref()
            .map(|e| e.plugin_name.as_str()),
        Some("alpha")
    );

    // Skipped with "artifact digest unchanged" for alpha clears the last active error.
    hmr.publish_event(ReloadEvent::Skipped {
        path: path_a.to_owned(),
        reason: "artifact digest unchanged".to_owned(),
    });
    assert_eq!(hmr.status().last_error, None);
    assert_eq!(hmr.status().skipped_count, 5);
}

#[test]
fn server_epochs_have_expected_format_uniqueness_and_entropy_distribution() {
    use std::collections::HashSet;

    const SAMPLES: usize = 64;
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults().expect("loader");
    let mut seen = HashSet::with_capacity(SAMPLES);
    let mut nibble_counts = [0usize; 16];
    let mut ones = 0u32;

    for _ in 0..SAMPLES {
        let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
        let epoch = hmr.server_epoch().to_owned();
        assert_eq!(epoch.len(), 16);
        for b in epoch.bytes() {
            let nibble = match b {
                b'0'..=b'9' => (b - b'0') as usize,
                b'a'..=b'f' => (b - b'a' + 10) as usize,
                other => panic!("unexpected non-lowercase-hex byte in server_epoch: {other:#x}"),
            };
            nibble_counts[nibble] += 1;
            ones += (nibble as u8).count_ones();
        }
        assert!(seen.insert(epoch), "duplicate server_epoch generated");
    }

    assert_eq!(seen.len(), SAMPLES);
    for (nibble, &count) in nibble_counts.iter().enumerate() {
        assert!(
            count > 0,
            "expected all 16 hex digits to appear across {SAMPLES} server epochs, missing {nibble:x}"
        );
    }
    let total_bits = (SAMPLES * 8 * 8) as u32;
    assert!(
        (total_bits * 35 / 100..=total_bits * 65 / 100).contains(&ones),
        "unexpected bit balance across {SAMPLES} server epochs: {ones}/{total_bits} ones"
    );
}

#[tokio::test]
async fn notify_css_update_records_in_replay_buffer_without_mutating_wasm_counters() {
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::with_defaults(ctx, loader);
    let mut live_rx = hmr.subscribe();

    let env1 = hmr.notify_css_update("/public/styles/app.css", "/styles/app.css");
    let env2 = hmr.notify_css_update("/public/styles/theme.css", "/styles/theme.css");

    assert_eq!(env1.seq, 1);
    assert_eq!(env2.seq, 2);
    assert!(matches!(
        &env1.event,
        ReloadEvent::CssUpdated {
            path,
            href,
            timestamp_ms,
        } if path == "/public/styles/app.css" && href == "/styles/app.css" && *timestamp_ms > 0
    ));

    // Live subscriber receives both envelopes in sequence order.
    let recv1 = live_rx.recv().await.expect("receive css env1");
    let recv2 = live_rx.recv().await.expect("receive css env2");
    assert_eq!(recv1, env1);
    assert_eq!(recv2, env2);

    // Last-Event-ID replay recovery returns missed CssUpdated events cleanly.
    let (missed, needs_full_reload, latest_seq, _rx) = hmr.subscribe_with_replay(Some(1));
    assert!(!needs_full_reload);
    assert_eq!(latest_seq, 2);
    assert_eq!(missed, vec![env2]);

    // WASM status counters remain untouched.
    let status = hmr.status();
    assert_eq!(status.reloaded_count, 0);
    assert_eq!(status.failed_count, 0);
    assert_eq!(status.skipped_count, 0);
    assert_eq!(status.latest_seq, 2);
}

#[tokio::test]
async fn watch_dir_routes_css_changes_to_css_updated_without_invoking_wasm_compiler() {
    use cordis_fs::LocalFs;

    let temp_dir = std::env::temp_dir().join(format!(
        "cordis-hmr-unit-css-watch-dir-{}",
        std::process::id()
    ));
    let styles_dir = temp_dir.join("styles");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&styles_dir).unwrap();

    let css_path = styles_dir.join("app.css");
    std::fs::write(&css_path, "body { color: black; }\n").unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::new(
        ctx,
        loader,
        HmrConfig {
            debounce: Duration::from_millis(20),
            ..HmrConfig::default()
        },
    );
    let mut rx = hmr.subscribe();

    let fs = Fs::new();
    let guard = fs.mount("file:", Arc::new(LocalFs::new()));
    let watcher = hmr
        .watch_dir(
            &fs,
            PathInput::from(Url::from_directory_path(&temp_dir).unwrap()),
        )
        .expect("watch_dir");

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let ready_tx = Arc::new(Mutex::new(Some(ready_tx)));
    let _unsub_ready = watcher.on_ready(move || {
        if let Some(tx) = ready_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.send(());
        }
    });
    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("watcher ready timeout")
        .expect("watcher ready");

    // Modify the watched CSS file.
    std::fs::write(&css_path, "body { color: rebeccapurple; }\n").unwrap();

    let canonical_css = canonicalize_best_effort(&css_path)
        .to_string_lossy()
        .into_owned();
    let received = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("expected css-update event")
        .expect("broadcast recv");

    assert!(
        matches!(
            &received.event,
            ReloadEvent::CssUpdated {
                path,
                href,
                timestamp_ms,
            } if path == &canonical_css && href == "/styles/app.css" && *timestamp_ms > 0
        ),
        "unexpected event for watched CSS change: {:?}",
        received.event
    );

    // WASM compiler was never invoked: no reloaded, failed, or skipped counters incremented.
    let status = hmr.status();
    assert_eq!(status.reloaded_count, 0);
    assert_eq!(status.failed_count, 0);
    assert_eq!(status.skipped_count, 0);

    hmr.dispose();
    drop(guard);
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn watch_file_routes_css_changes_without_sig_sidecar_and_preserves_native_extension_guard() {
    use cordis_fs::LocalFs;

    let temp_dir = std::env::temp_dir().join(format!(
        "cordis-hmr-unit-css-watch-file-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let css_path = temp_dir.join("theme.css");
    std::fs::write(&css_path, ":root { --bg: #fff; }\n").unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::new(
        ctx,
        loader,
        HmrConfig {
            debounce: Duration::from_millis(20),
            ..HmrConfig::default()
        },
    );
    let mut rx = hmr.subscribe();

    let fs = Fs::new();
    let guard = fs.mount("file:", Arc::new(LocalFs::new()));
    let watcher = hmr
        .watch_file(
            &fs,
            PathInput::from(Url::from_file_path(&css_path).unwrap()),
        )
        .expect("watch_file");

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let ready_tx = Arc::new(Mutex::new(Some(ready_tx)));
    let _unsub_ready = watcher.on_ready(move || {
        if let Some(tx) = ready_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.send(());
        }
    });
    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("watcher ready timeout")
        .expect("watcher ready");

    std::fs::write(&css_path, ":root { --bg: #111; }\n").unwrap();

    let canonical_css = canonicalize_best_effort(&css_path)
        .to_string_lossy()
        .into_owned();
    let received = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("expected css-update event")
        .expect("broadcast recv");

    assert!(
        matches!(
            &received.event,
            ReloadEvent::CssUpdated {
                path,
                href,
                timestamp_ms,
            } if path == &canonical_css && href == "/theme.css" && *timestamp_ms > 0
        ),
        "unexpected event for watched CSS file: {:?}",
        received.event
    );

    // Forbidden native extension guard remains enforced on reload_path.
    let native_ev = hmr.reload_path(temp_dir.join("evil.so")).await;
    assert!(matches!(
        native_ev,
        ReloadEvent::Skipped { reason, .. } if reason.contains("forbidden native addon extension")
    ));

    assert!(hmr.unregister(&css_path));
    assert_eq!(hmr.watched_file_count(), 0);

    hmr.dispose();
    drop(guard);
    let _ = std::fs::remove_dir_all(&temp_dir);
}
