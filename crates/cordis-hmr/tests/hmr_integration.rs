use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_fs::local::LocalFs;
use cordis_fs::{Fs, FsProvider, PathInput};
use cordis_hmr::{
    HmrConfig, HmrError, HmrEventEnvelope, HmrReloadRequest, HmrReloadResponse, HmrStatusResponse,
    POSTCARD_CONTENT_TYPE, ReloadErrorPhase, ReloadEvent, SSE_CONTENT_TYPE, WasmHmr,
    decode_postcard, decode_postcard_frame, encode_postcard,
};
use cordis_wasm_host::{
    WasmManifestLimits, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
    WasmTrustPolicy, sha256_hex,
};
use serde::{Deserialize, Serialize};
use url::Url;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cordis-hmr-{prefix}-{pid}-{id}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "\\{b:02x}");
    }
    out
}

/// Builds a minimal Component Model `.wasm` binary implementing `cordis:plugin/lifecycle@0.1.0`
/// that returns `init_bytes` from `init` and `event_bytes` from `on-event`.
fn build_static_plugin_wasm(init_bytes: &[u8], event_bytes: &[u8]) -> Vec<u8> {
    let init_hex = escape_wat_bytes(init_bytes);
    let init_len = init_bytes.len();
    let event_hex = escape_wat_bytes(event_bytes);
    let event_len = event_bytes.len();

    let wat = format!(
        r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (data (i32.const 512) "{init_hex}")
    (data (i32.const 1536) "{event_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 512))
      (i32.store (i32.const 264) (i32.const {init_len}))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 1536))
      (i32.store (i32.const 264) (i32.const {event_len}))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
    );

    wat::parse_str(&wat).expect("valid static component WAT")
}

fn setup_local_fs() -> Fs {
    let fs = Fs::new();
    let local = Arc::new(LocalFs::new());
    let guard = fs.mount("file:", local as Arc<dyn FsProvider>);
    std::mem::forget(guard);
    fs
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginVersion {
    version: String,
    build: u32,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_hot_reloads_wasm_v1_to_v2_and_drops_v1_store() {
    let temp = TempDir::new("auto-reload");
    let plugin_path = temp.path().join("greeter.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_wasm = build_static_plugin_wasm(&v1_payload, &v1_payload);
    std::fs::write(&plugin_path, &v1_wasm).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let v1_observer = WasmPluginObserver::new();
    let v1_compiled = loader.compile_file(&plugin_path).unwrap();
    let v1_comp = loader.into_component_with_observer(
        v1_compiled,
        Inject::empty(),
        Some(v1_observer.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            v1_comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber.state(), FiberState::Active);
    assert_eq!(
        v1_observer
            .latest_handle()
            .unwrap()
            .decode_init_output::<PluginVersion>()
            .unwrap(),
        PluginVersion {
            version: "v1".to_owned(),
            build: 1,
        }
    );

    let hmr = WasmHmr::new(
        ctx.clone(),
        loader,
        HmrConfig {
            debounce: Duration::from_millis(60),
            ..HmrConfig::default()
        },
    );
    let mut events = hmr.subscribe();
    let canonical_path = hmr
        .register(
            &plugin_path,
            v1_comp,
            WasmPluginManifest::new("greeter"),
            Some(v1_observer.clone()),
        )
        .unwrap();

    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();
    let _watcher = hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    // Allow notify watcher to initialize before writing v2.
    tokio::time::sleep(Duration::from_millis(80)).await;

    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_wasm = build_static_plugin_wasm(&v2_payload, &v2_payload);
    std::fs::write(&plugin_path, &v2_wasm).unwrap();

    let envelope = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for automatic ReloadEvent")
        .expect("event channel closed");

    match envelope.event {
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers,
        } => {
            assert_eq!(PathBuf::from(path), canonical_path);
            assert_eq!(plugin_name, "greeter");
            assert_eq!(replaced_fibers, 1);
        }
        other => panic!("expected ReloadEvent::Reloaded, got: {other:?}"),
    }

    // Confirm v1's Wasmtime store dropped completely.
    assert!(
        v1_observer.drop_tracker().all_dropped(),
        "expected v1 store to be completely dropped after automatic swap"
    );

    // Confirm v2 is active and returns v2's postcard output.
    let v2_observer = hmr.latest_observer(&plugin_path).expect("v2 observer");
    let v2_handle = v2_observer.latest_handle().expect("v2 handle");
    assert_eq!(
        v2_handle.decode_init_output::<PluginVersion>().unwrap(),
        PluginVersion {
            version: "v2".to_owned(),
            build: 2,
        }
    );

    hmr.dispose();
    fiber.dispose().await.unwrap();
    assert!(v2_observer.drop_tracker().all_dropped());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupted_wasm_keeps_v1_active_and_recovers_on_valid_v2() {
    let temp = TempDir::new("fault-tolerance");
    let plugin_path = temp.path().join("resilient.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-stable".to_owned(),
        build: 10,
    })
    .unwrap();
    let v1_wasm = build_static_plugin_wasm(&v1_payload, &v1_payload);
    std::fs::write(&plugin_path, &v1_wasm).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let v1_observer = WasmPluginObserver::new();
    let v1_comp = loader.into_component_with_observer(
        loader.compile_file(&plugin_path).unwrap(),
        Inject::empty(),
        Some(v1_observer.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            v1_comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::new(
        ctx.clone(),
        loader,
        HmrConfig {
            debounce: Duration::from_millis(60),
            ..HmrConfig::default()
        },
    );
    let mut events = hmr.subscribe();
    let mut manifest = WasmPluginManifest::new("resilient");
    manifest.allowed_events.insert("ping".to_owned());
    hmr.register(&plugin_path, v1_comp, manifest, Some(v1_observer.clone()))
        .unwrap();

    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();
    let _watcher = hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Write corrupted bytes (invalid \0asm magic header).
    std::fs::write(&plugin_path, b"NOT_A_VALID_WASM_BINARY").unwrap();

    let failed_event = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for ReloadEvent::Failed")
        .expect("event channel closed")
        .event;
    assert!(
        matches!(
            &failed_event,
            ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
        ),
        "expected ReloadEvent::Failed (Compile) on corrupted bytes, got: {failed_event:?}"
    );

    // v1 must still be alive and serving valid responses.
    assert_eq!(fiber.state(), FiberState::Active);
    assert_eq!(v1_observer.drop_tracker().active_count(), 1);
    let v1_handle = v1_observer.latest_handle().unwrap();
    let v1_resp: PluginVersion = v1_handle
        .call_event_typed("ping", &())
        .await
        .expect("v1 must remain responsive after failed reload");
    assert_eq!(v1_resp.version, "v1-stable");

    // Now write a valid v2 and confirm automatic recovery.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-recovered".to_owned(),
        build: 20,
    })
    .unwrap();
    let v2_wasm = build_static_plugin_wasm(&v2_payload, &v2_payload);
    std::fs::write(&plugin_path, &v2_wasm).unwrap();

    let recovered_event = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for recovery ReloadEvent::Reloaded")
        .expect("event channel closed")
        .event;
    assert!(
        matches!(
            recovered_event,
            ReloadEvent::Reloaded {
                replaced_fibers: 1,
                ..
            }
        ),
        "expected ReloadEvent::Reloaded on valid v2, got: {recovered_event:?}"
    );

    assert!(v1_observer.drop_tracker().all_dropped());
    let v2_observer = hmr.latest_observer(&plugin_path).unwrap();
    let v2_resp: PluginVersion = v2_observer
        .latest_handle()
        .unwrap()
        .call_event_typed("ping", &())
        .await
        .unwrap();
    assert_eq!(v2_resp.version, "v2-recovered");

    hmr.dispose();
    fiber.dispose().await.unwrap();
    assert!(v2_observer.drop_tracker().all_dropped());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_forbidden_native_addon_extensions() {
    let temp = TempDir::new("security");
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::with_defaults(ctx, loader);

    let dummy_comp = cordis_core::Component::with_config::<(), _>(|_ctx, _cfg| {
        Ok(cordis_core::EffectOutput::None)
    });

    for ext in [".node", ".so", ".dylib", ".dll", ".pyd", ".sl"] {
        let evil_path = temp.path().join(format!("addon{ext}"));
        std::fs::write(&evil_path, b"native-binary-bytes").unwrap();

        let reg_err = hmr.register(
            &evil_path,
            dummy_comp.clone(),
            WasmPluginManifest::new("addon"),
            None,
        );
        assert!(
            matches!(reg_err, Err(HmrError::ForbiddenNativeExtension(_))),
            "expected ForbiddenNativeExtension for {ext}, got: {reg_err:?}"
        );

        let reload_ev = hmr.reload_path(&evil_path).await;
        assert!(
            matches!(reload_ev, ReloadEvent::Skipped { .. }),
            "expected ReloadEvent::Skipped for {ext}, got: {reload_ev:?}"
        );
    }

    assert!(hmr.watched_paths().is_empty());
    assert_eq!(hmr.status().reloaded_count, 0);
    assert_eq!(hmr.status().skipped_count, 6);
}

#[cfg(feature = "ntex")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ntex_control_endpoint_uses_postcard_framing_with_zero_json() {
    use cordis_hmr::{
        HMR_RELOAD_ROUTE, HMR_STATUS_ROUTE, HmrErrorEnvelope, HmrHttpControl, loopback_bind_addr,
    };
    use ntex::util::Bytes;
    use ntex::web::test::TestRequest;

    // Loopback-only binding check.
    let addr = loopback_bind_addr(9400);
    assert!(addr.ip().is_loopback());
    assert_eq!(addr.to_string(), "127.0.0.1:9400");

    let temp = TempDir::new("ntex-control");
    let plugin_path = temp.path().join("svc.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    std::fs::write(
        &plugin_path,
        build_static_plugin_wasm(&v1_payload, &v1_payload),
    )
    .unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let v1_observer = WasmPluginObserver::new();
    let v1_comp = loader.into_component_with_observer(
        loader.compile_file(&plugin_path).unwrap(),
        Inject::empty(),
        Some(v1_observer.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            v1_comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::with_defaults(ctx, loader);
    let canonical = hmr
        .register(
            &plugin_path,
            v1_comp,
            WasmPluginManifest::new("svc"),
            Some(v1_observer.clone()),
        )
        .unwrap();
    let control = HmrHttpControl::new(hmr.clone());
    assert_eq!(control.auth_token().len(), 64);
    let auth_header = format!("Bearer {}", control.auth_token());

    // Reject JSON content-type with 415 Unsupported Media Type (postcard error envelope).
    let json_req = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .header("content-type", "application/json")
        .to_http_request();
    let json_resp = control
        .handle_ntex_request(&json_req, Bytes::from_static(b"{}"))
        .await;
    assert_eq!(
        json_resp.status(),
        ntex::http::StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    assert_eq!(
        json_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(POSTCARD_CONTENT_TYPE)
    );
    let err_bytes = extract_body_bytes(json_resp);
    let err_env: HmrErrorEnvelope = decode_postcard(&err_bytes).unwrap();
    assert_eq!(err_env.code, "unsupported_media_type");

    // Write v2 and trigger reload via POST /hmr/reload with application/x-postcard.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-http".to_owned(),
        build: 2,
    })
    .unwrap();
    std::fs::write(
        &plugin_path,
        build_static_plugin_wasm(&v2_payload, &v2_payload),
    )
    .unwrap();

    let reload_req_bytes = encode_postcard(&HmrReloadRequest {
        paths: vec![canonical.to_string_lossy().into_owned()],
    })
    .unwrap();
    let reload_req = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .header("content-type", POSTCARD_CONTENT_TYPE)
        .to_http_request();
    let reload_resp = control
        .handle_ntex_request(&reload_req, Bytes::from(reload_req_bytes))
        .await;
    assert_eq!(reload_resp.status(), ntex::http::StatusCode::OK);
    assert_eq!(
        reload_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(POSTCARD_CONTENT_TYPE)
    );
    let reload_body = extract_body_bytes(reload_resp);
    let reload_decoded: HmrReloadResponse = decode_postcard(&reload_body).unwrap();
    assert_eq!(reload_decoded.results.len(), 1);
    assert!(matches!(
        reload_decoded.results[0],
        ReloadEvent::Reloaded {
            replaced_fibers: 1,
            ..
        }
    ));
    assert!(v1_observer.drop_tracker().all_dropped());

    // Query GET /hmr/status and verify postcard-encoded HmrStatusResponse.
    let status_req = TestRequest::get()
        .uri(HMR_STATUS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .to_http_request();
    let status_resp = control.handle_ntex_request(&status_req, Bytes::new()).await;
    assert_eq!(status_resp.status(), ntex::http::StatusCode::OK);
    assert_eq!(
        status_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(POSTCARD_CONTENT_TYPE)
    );
    let status_body = extract_body_bytes(status_resp);
    let status_decoded: HmrStatusResponse = decode_postcard(&status_body).unwrap();
    assert_eq!(status_decoded.reloaded_count, 1);
    assert_eq!(status_decoded.failed_count, 0);
    assert_eq!(
        status_decoded.watched_plugins,
        vec![canonical.to_string_lossy().into_owned()]
    );

    fiber.dispose().await.unwrap();
}

#[cfg(feature = "ntex")]
fn extract_body_bytes(resp: ntex::web::HttpResponse) -> ntex::util::Bytes {
    match resp.body() {
        ntex::http::body::ResponseBody::Body(ntex::http::body::Body::Bytes(bytes)) => bytes.clone(),
        other => panic!("expected in-memory Bytes body, got: {other:?}"),
    }
}

/// Builds a Component Model `.wasm` binary whose `lifecycle.init` traps with `unreachable`.
fn build_trapping_init_plugin_wasm() -> Vec<u8> {
    let wat = r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      unreachable
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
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

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#;
    wat::parse_str(wat).expect("valid trapping component WAT")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_dir_sets_debounce_ms_to_none() {
    let temp = TempDir::new("watch-dir-opts");
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::with_defaults(ctx, loader);
    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();

    let watcher = hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    assert_eq!(
        watcher.options().debounce_ms,
        None,
        "watch_dir must leave provider debounce_ms as None to avoid double-debouncing"
    );

    hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trapping_wasm_init_rolls_back_to_prior_component_and_emits_failed() {
    let temp = TempDir::new("rollback-trap");
    let plugin_path = temp.path().join("trappy.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-good".to_owned(),
        build: 1,
    })
    .unwrap();
    std::fs::write(
        &plugin_path,
        build_static_plugin_wasm(&v1_payload, &v1_payload),
    )
    .unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let v1_observer = WasmPluginObserver::new();
    let v1_comp = loader.into_component_with_observer(
        loader.compile_file(&plugin_path).unwrap(),
        Inject::empty(),
        Some(v1_observer.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            v1_comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::with_defaults(ctx, loader);
    let mut events = hmr.subscribe();
    let canonical = hmr
        .register(
            &plugin_path,
            v1_comp.clone(),
            WasmPluginManifest::new("trappy"),
            Some(v1_observer.clone()),
        )
        .unwrap();

    // Overwrite with a valid WASM binary whose `init` traps at runtime.
    std::fs::write(&plugin_path, build_trapping_init_plugin_wasm()).unwrap();

    let outcome = hmr.reload_path(&plugin_path).await;
    match &outcome {
        ReloadEvent::Failed { path, error } => {
            assert_eq!(PathBuf::from(path), canonical);
            assert_eq!(error.phase, ReloadErrorPhase::SettleRollback);
            assert_eq!(error.plugin_name, "trappy");
            assert!(
                !error.message.is_empty(),
                "expected non-empty error reason on rollback"
            );
            assert!(
                !error.fiber_ids.is_empty(),
                "expected failed fiber IDs on rollback"
            );
        }
        other => panic!("expected ReloadEvent::Failed on trapping init, got: {other:?}"),
    }

    let broadcast_ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("timed out waiting for broadcast ReloadEvent::Failed")
        .expect("event channel closed")
        .event;
    assert_eq!(broadcast_ev, outcome);

    // Counters: reloaded_count must stay 0, failed_count must increment to 1.
    let status = hmr.status();
    assert_eq!(status.reloaded_count, 0);
    assert_eq!(status.failed_count, 1);
    assert!(status.last_error.is_some());
    assert_eq!(
        status.last_error.as_ref().unwrap().phase,
        ReloadErrorPhase::SettleRollback
    );

    // Prior component must be restored, active, and serving v1 responses.
    assert_eq!(fiber.state(), FiberState::Active);
    assert_eq!(
        hmr.get_component(&plugin_path).map(|c| c.id()),
        Some(v1_comp.id()),
        "prior component slot must be preserved on rollback"
    );
    let restored_resp: PluginVersion = v1_observer
        .latest_handle()
        .expect("restored v1 handle")
        .call_event_typed("ping", &())
        .await
        .expect("restored v1 must remain responsive after rollback");
    assert_eq!(restored_resp.version, "v1-good");

    fiber.dispose().await.unwrap();
    assert!(v1_observer.drop_tracker().all_dropped());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_wasm_hmr_without_dispose_releases_watcher_and_stops_loop() {
    let temp = TempDir::new("drop-lifecycle");
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::with_defaults(ctx, loader);
    let mut events = hmr.subscribe();

    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();
    let watcher = hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    assert!(!watcher.is_closed());

    // Drop the last external WasmHmr handle WITHOUT calling dispose().
    drop(hmr);

    assert!(
        watcher.is_closed(),
        "dropping WasmHmr must automatically dispose its watcher"
    );
    // The broadcast sender lives in WasmHmrInner; receiving Closed proves there is no Arc cycle.
    let recv_res = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("event channel should close promptly when WasmHmrInner drops");
    assert!(
        matches!(
            recv_res,
            Err(tokio::sync::broadcast::error::RecvError::Closed)
        ),
        "expected closed event channel proving WasmHmrInner dropped, got: {recv_res:?}"
    );
}

struct MockNonFileWatchFs;

impl FsProvider for MockNonFileWatchFs {
    fn capabilities(&self) -> cordis_fs::Capabilities {
        cordis_fs::Capabilities::default()
    }

    fn supported_ops(&self) -> cordis_fs::SupportedOps {
        cordis_fs::SupportedOps {
            watch: true,
            ..cordis_fs::SupportedOps::default()
        }
    }

    fn watch(
        &self,
        watcher: Arc<cordis_fs::Watcher>,
    ) -> cordis_fs::FsResult<cordis_fs::WatchDisposer> {
        watcher.emit_ready();
        Ok(Box::new(|| {}))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_file_watch_event_emits_reload_skipped() {
    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::with_defaults(ctx, loader);
    let mut events = hmr.subscribe();

    let fs = Fs::new();
    let guard = fs.mount("mem:", Arc::new(MockNonFileWatchFs) as Arc<dyn FsProvider>);
    std::mem::forget(guard);

    let watcher = hmr
        .watch_file(&fs, PathInput::from("mem:///plugins/demo.wasm"))
        .unwrap();
    watcher.emit_change(Url::parse("mem:///plugins/demo.wasm").unwrap());

    let ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("timed out waiting for ReloadEvent::Skipped")
        .expect("event channel closed")
        .event;
    match ev {
        ReloadEvent::Skipped { path, reason } => {
            assert_eq!(path, "mem:///plugins/demo.wasm");
            assert!(
                reason.contains("non-file://"),
                "expected non-file:// reason, got: {reason}"
            );
        }
        other => panic!("expected ReloadEvent::Skipped for non-file:// URL, got: {other:?}"),
    }
    assert_eq!(hmr.status().skipped_count, 1);

    hmr.dispose();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unregister_disposes_per_file_watcher_in_o1_time() {
    let temp = TempDir::new("unregister-dispose");
    let path_a = temp.path().join("alpha.wasm");
    let path_b = temp.path().join("beta.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_wasm = build_static_plugin_wasm(&v1_payload, &v1_payload);
    std::fs::write(&path_a, &v1_wasm).unwrap();
    std::fs::write(&path_b, &v1_wasm).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let obs_a = WasmPluginObserver::new();
    let comp_a = loader.into_component_with_observer(
        loader.compile_file(&path_a).unwrap(),
        Inject::empty(),
        Some(obs_a.clone()),
    );
    let fiber_a = ctx
        .components()
        .use_component_with(
            comp_a.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);

    let obs_b = WasmPluginObserver::new();
    let comp_b = loader.into_component_with_observer(
        loader.compile_file(&path_b).unwrap(),
        Inject::empty(),
        Some(obs_b.clone()),
    );
    let fiber_b = ctx
        .components()
        .use_component_with(
            comp_b.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::new(
        ctx.clone(),
        loader,
        HmrConfig {
            debounce: Duration::from_millis(60),
            ..HmrConfig::default()
        },
    );
    let mut events = hmr.subscribe();
    let canonical_a = hmr
        .register(
            &path_a,
            comp_a,
            WasmPluginManifest::new("alpha"),
            Some(obs_a),
        )
        .unwrap();
    let canonical_b = hmr
        .register(
            &path_b,
            comp_b,
            WasmPluginManifest::new("beta"),
            Some(obs_b),
        )
        .unwrap();

    let fs = setup_local_fs();
    let watcher_a = hmr
        .watch_file(
            &fs,
            PathInput::from(Url::from_file_path(&canonical_a).unwrap()),
        )
        .unwrap();
    let watcher_b = hmr
        .watch_file(
            &fs,
            PathInput::from(Url::from_file_path(&canonical_b).unwrap()),
        )
        .unwrap();
    assert_eq!(hmr.watched_file_count(), 2);
    assert!(!watcher_a.is_closed());
    assert!(!watcher_b.is_closed());

    // Unregistering path_a must dispose its per-file watcher immediately in O(1) time.
    assert!(hmr.unregister(&canonical_a));
    assert_eq!(hmr.watched_file_count(), 1);
    assert!(
        watcher_a.is_closed(),
        "unregister must close the removed plugin's file watcher"
    );
    assert!(
        !watcher_b.is_closed(),
        "unregister must not close unrelated file watchers"
    );

    tokio::time::sleep(Duration::from_millis(80)).await;

    // Writing to the unregistered file must NOT trigger a reload.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_wasm = build_static_plugin_wasm(&v2_payload, &v2_payload);
    std::fs::write(&path_a, &v2_wasm).unwrap();
    let unexpected = tokio::time::timeout(Duration::from_millis(200), events.recv()).await;
    assert!(
        unexpected.is_err(),
        "expected no reload event for unregistered plugin, got: {unexpected:?}"
    );

    // Writing to the still-registered file must still reload normally.
    std::fs::write(&path_b, &v2_wasm).unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for path_b reload")
        .expect("event channel closed")
        .event;
    match ev {
        ReloadEvent::Reloaded { path, .. } => assert_eq!(PathBuf::from(path), canonical_b),
        other => panic!("expected ReloadEvent::Reloaded for beta, got: {other:?}"),
    }

    hmr.dispose();
    fiber_a.dispose().await.unwrap();
    fiber_b.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_reload_paths_preserves_order_and_isolates_failures_with_rollback() {
    let temp = TempDir::new("batch-reload");
    let names = ["alpha", "beta", "gamma"];
    let paths: Vec<PathBuf> = names
        .iter()
        .map(|n| temp.path().join(format!("{n}.wasm")))
        .collect();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());

    let mut fibers = Vec::new();
    let mut observers = Vec::new();
    let mut canonicals = Vec::new();

    for (idx, path) in paths.iter().enumerate() {
        let v1_payload = encode_postcard(&PluginVersion {
            version: format!("v1-{}", names[idx]),
            build: 1,
        })
        .unwrap();
        std::fs::write(path, build_static_plugin_wasm(&v1_payload, &v1_payload)).unwrap();

        let obs = WasmPluginObserver::new();
        let comp = loader.into_component_with_observer(
            loader.compile_file(path).unwrap(),
            Inject::empty(),
            Some(obs.clone()),
        );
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
            .register(
                path,
                comp,
                WasmPluginManifest::new(names[idx]),
                Some(obs.clone()),
            )
            .unwrap();
        fibers.push(fiber);
        observers.push(obs);
        canonicals.push(canonical);
    }

    // Update alpha and gamma to valid v2, but overwrite beta with a trapping init binary.
    for (idx, path) in paths.iter().enumerate() {
        if idx == 1 {
            std::fs::write(path, build_trapping_init_plugin_wasm()).unwrap();
        } else {
            let v2_payload = encode_postcard(&PluginVersion {
                version: format!("v2-{}", names[idx]),
                build: 2,
            })
            .unwrap();
            std::fs::write(path, build_static_plugin_wasm(&v2_payload, &v2_payload)).unwrap();
        }
    }

    let mut events_rx = hmr.subscribe();
    let path_strings: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let results = hmr.reload_paths(&path_strings).await;
    assert_eq!(results.len(), 3);

    // Verify deterministic input order [alpha, beta, gamma].
    match &results[0] {
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers,
        } => {
            assert_eq!(PathBuf::from(path), canonicals[0]);
            assert_eq!(plugin_name, "alpha");
            assert_eq!(*replaced_fibers, 1);
        }
        other => panic!("expected Reloaded for alpha, got: {other:?}"),
    }
    match &results[1] {
        ReloadEvent::Failed { path, error } => {
            assert_eq!(PathBuf::from(path), canonicals[1]);
            assert_eq!(error.phase, ReloadErrorPhase::SettleRollback);
            assert!(!error.message.is_empty());
        }
        other => panic!("expected Failed for beta, got: {other:?}"),
    }
    match &results[2] {
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers,
        } => {
            assert_eq!(PathBuf::from(path), canonicals[2]);
            assert_eq!(plugin_name, "gamma");
            assert_eq!(*replaced_fibers, 1);
        }
        other => panic!("expected Reloaded for gamma, got: {other:?}"),
    }

    // Broadcast events must arrive in the exact same deterministic order.
    for expected in &results {
        let ev = tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
            .await
            .expect("timed out waiting for batch broadcast event")
            .expect("event channel closed")
            .event;
        assert_eq!(&ev, expected);
    }

    // Counters reflect 2 successes and 1 rolled-back failure.
    let status = hmr.status();
    assert_eq!(status.reloaded_count, 2);
    assert_eq!(status.failed_count, 1);

    // Alpha and gamma serve v2; beta rolled back to v1 and remains Active.
    let alpha_meta: PluginVersion = hmr
        .latest_observer(&canonicals[0])
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(alpha_meta.version, "v2-alpha");

    assert_eq!(fibers[1].state(), FiberState::Active);
    let beta_meta: PluginVersion = observers[1]
        .latest_handle()
        .unwrap()
        .call_event_typed("ping", &())
        .await
        .unwrap();
    assert_eq!(beta_meta.version, "v1-beta");

    let gamma_meta: PluginVersion = hmr
        .latest_observer(&canonicals[2])
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(gamma_meta.version, "v2-gamma");

    hmr.dispose();
    for fiber in fibers {
        fiber.dispose().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn debounced_flush_pending_reloads_multiple_plugins_in_batch() {
    let temp = TempDir::new("batch-flush");
    let names = ["one", "two", "three"];
    let paths: Vec<PathBuf> = names
        .iter()
        .map(|n| temp.path().join(format!("{n}.wasm")))
        .collect();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let hmr = WasmHmr::new(
        ctx.clone(),
        loader.clone(),
        HmrConfig {
            debounce: Duration::from_millis(80),
            ..HmrConfig::default()
        },
    );

    let mut fibers = Vec::new();
    let mut v1_observers = Vec::new();
    let mut canonicals = Vec::new();

    for (idx, path) in paths.iter().enumerate() {
        let v1_payload = encode_postcard(&PluginVersion {
            version: format!("v1-{}", names[idx]),
            build: 1,
        })
        .unwrap();
        std::fs::write(path, build_static_plugin_wasm(&v1_payload, &v1_payload)).unwrap();

        let obs = WasmPluginObserver::new();
        let comp = loader.into_component_with_observer(
            loader.compile_file(path).unwrap(),
            Inject::empty(),
            Some(obs.clone()),
        );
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
            .register(
                path,
                comp,
                WasmPluginManifest::new(names[idx]),
                Some(obs.clone()),
            )
            .unwrap();
        fibers.push(fiber);
        v1_observers.push(obs);
        canonicals.push(canonical);
    }

    let mut events = hmr.subscribe();
    let fs = setup_local_fs();
    let dir_url = Url::from_directory_path(temp.path()).unwrap();
    let _watcher = hmr.watch_dir(&fs, PathInput::from(dir_url)).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Write v2 to all 3 plugins back-to-back within a single debounce window.
    for (idx, path) in paths.iter().enumerate() {
        let v2_payload = encode_postcard(&PluginVersion {
            version: format!("v2-{}", names[idx]),
            build: 2,
        })
        .unwrap();
        std::fs::write(path, build_static_plugin_wasm(&v2_payload, &v2_payload)).unwrap();
    }

    let mut reloaded_paths = std::collections::HashSet::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while reloaded_paths.len() < 3 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(remaining, events.recv())
            .await
            .expect("timed out waiting for debounced batch reload")
            .expect("event channel closed")
            .event;
        if let ReloadEvent::Reloaded { path, .. } = ev {
            reloaded_paths.insert(PathBuf::from(path));
        }
    }

    for (idx, canonical) in canonicals.iter().enumerate() {
        assert!(reloaded_paths.contains(canonical));
        assert!(v1_observers[idx].drop_tracker().all_dropped());
        let meta: PluginVersion = hmr
            .latest_observer(canonical)
            .unwrap()
            .latest_handle()
            .unwrap()
            .decode_init_output()
            .unwrap();
        assert_eq!(meta.version, format!("v2-{}", names[idx]));
    }

    hmr.dispose();
    for fiber in fibers {
        fiber.dispose().await.unwrap();
    }
}

#[tokio::test]
async fn strict_hmr_verifies_ml_dsa_65_signature_records_blake3_ledger_and_rolls_back_on_bad_sig() {
    use cordis_core::integrity::{Blake3Hash, MlDsa65Keypair, blake3_hash};
    use cordis_wasm_host::{WasmSignatureEnvelope, WasmTrustStore};

    let temp = TempDir::new("strict-sig-ledger");
    let wasm_path = temp.path().join("signed_hmr.wasm");
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);

    let kp = MlDsa65Keypair::generate().unwrap();
    let mut store = WasmTrustStore::new();
    store.insert(kp.public_key().clone());

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-signed".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_bytes = build_static_plugin_wasm(&v1_payload, &v1_payload);
    let v1_env = WasmSignatureEnvelope::sign(kp.secret_key(), &v1_bytes, None).unwrap();
    std::fs::write(&wasm_path, &v1_bytes).unwrap();
    std::fs::write(&sig_path, v1_env.to_postcard().unwrap()).unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);
    let compiled_v1 = loader.compile_file(&wasm_path).unwrap();
    let v1_digest = compiled_v1.digest();
    assert_eq!(v1_digest, blake3_hash(&v1_bytes));

    let ctx = Context::new();
    let obs_v1 = WasmPluginObserver::new();
    let comp_v1 =
        loader.into_component_with_observer(compiled_v1, Inject::empty(), Some(obs_v1.clone()));
    let fiber = ctx
        .components()
        .use_component_with(
            comp_v1.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    fiber.settle().await;
    assert_eq!(fiber.state(), FiberState::Active);

    let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
    let canonical = hmr
        .register_with_digest(
            &wasm_path,
            comp_v1,
            WasmPluginManifest::new("signed_hmr"),
            Some(obs_v1),
            v1_digest,
        )
        .unwrap();
    assert_eq!(hmr.ledger_head(), Blake3Hash::ZERO);
    assert_eq!(hmr.status().ledger_len, 0);

    // 1. Overwrite .wasm with unsigned/tampered v2 (leaving v1 .wasm.sig) -> reload MUST fail,
    //    keeping v1 active and leaving the HMR ledger untouched.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-signed".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_bytes = build_static_plugin_wasm(&v2_payload, &v2_payload);
    std::fs::write(&wasm_path, &v2_bytes).unwrap();

    let failed_ev = hmr.reload_path(&canonical).await;
    assert!(
        matches!(failed_ev, ReloadEvent::Failed { .. }),
        "expected Failed reload on tampered/mismatched signature, got: {failed_ev:?}"
    );
    assert_eq!(hmr.status().ledger_len, 0);
    assert_eq!(hmr.ledger_head(), Blake3Hash::ZERO);
    let still_v1: PluginVersion = hmr
        .latest_observer(&canonical)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(still_v1.version, "v1-signed");

    // 2. Write valid ML-DSA-65 signature for v2 -> reload succeeds and appends to BLAKE3 ledger.
    let v2_env = WasmSignatureEnvelope::sign(kp.secret_key(), &v2_bytes, None).unwrap();
    std::fs::write(&sig_path, v2_env.to_postcard().unwrap()).unwrap();

    let ok_ev = hmr.reload_path(&canonical).await;
    assert!(
        matches!(ok_ev, ReloadEvent::Reloaded { .. }),
        "expected Reloaded with valid ML-DSA-65 signature, got: {ok_ev:?}"
    );
    assert!(hmr.verify_ledger().is_ok());
    let status = hmr.status();
    assert_eq!(status.ledger_len, 1);
    assert_ne!(status.ledger_head, Blake3Hash::ZERO);
    assert_eq!(hmr.ledger_snapshot().entries()[0].kind, "hmr.reload");

    let now_v2: PluginVersion = hmr
        .latest_observer(&canonical)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(now_v2.version, "v2-signed");

    hmr.dispose();
    fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manifest_enforcement_preserves_allowed_events_limits_and_sha256_pins_across_reload() {
    let temp = TempDir::new("manifest-enforce");
    let plugin_path = temp.path().join("sandboxed.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-pinned".to_owned(),
        build: 1,
    })
    .unwrap();
    let v1_bytes = build_static_plugin_wasm(&v1_payload, &v1_payload);
    std::fs::write(&plugin_path, &v1_bytes).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // Reject invalid manifest (empty name / escaping fs_root) on register.
    let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
    let dummy_comp = cordis_core::Component::with_config::<(), _>(|_ctx, _cfg| {
        Ok(cordis_core::EffectOutput::None)
    });
    let mut bad_manifest = WasmPluginManifest::new("bad");
    bad_manifest.fs_root = Some("../../etc".to_owned());
    assert!(matches!(
        hmr.register(&plugin_path, dummy_comp, bad_manifest, None),
        Err(HmrError::WasmHost(_))
    ));

    // Build a manifest with deny-by-default allowed_events (only "allowed_ev"), custom limits, and SHA-256 pin.
    let mut manifest = WasmPluginManifest::new("sandboxed");
    manifest.allowed_events.insert("allowed_ev".to_owned());
    manifest.limits = Some(WasmManifestLimits {
        max_memory_bytes: Some(8 * 1024 * 1024),
        max_payload_bytes: Some(1024 * 1024),
        ..WasmManifestLimits::default()
    });
    manifest.expected_sha256 = Some(sha256_hex(&v1_bytes));

    let v1_obs = WasmPluginObserver::new();
    let v1_compiled = loader
        .compile_file_with_manifest_async(&plugin_path, &manifest)
        .await
        .unwrap();
    let v1_comp = loader
        .into_component_with_manifest(v1_compiled, &manifest, Some(v1_obs.clone()))
        .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(
            v1_comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let canonical = hmr
        .register(&plugin_path, v1_comp, manifest.clone(), Some(v1_obs))
        .unwrap();
    assert_eq!(hmr.watched_plugin_count(), 1);
    assert_eq!(
        hmr.get_manifest(&canonical).unwrap().expected_sha256,
        Some(sha256_hex(&v1_bytes))
    );

    // Write v2 without updating SHA-256 pin -> reload MUST fail and keep v1 active.
    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-pinned".to_owned(),
        build: 2,
    })
    .unwrap();
    let v2_bytes = build_static_plugin_wasm(&v2_payload, &v2_payload);
    std::fs::write(&plugin_path, &v2_bytes).unwrap();

    let tamper_ev = hmr.reload_path(&canonical).await;
    assert!(
        matches!(
            &tamper_ev,
            ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
        ),
        "expected SHA-256 mismatch Compile failure, got: {tamper_ev:?}"
    );
    assert_eq!(hmr.reloaded_count(), 0);

    // Atomically rotate SHA-256 pin via update_manifest -> reload succeeds and preserves allowed_events.
    let mut updated_manifest = manifest;
    updated_manifest.expected_sha256 = Some(sha256_hex(&v2_bytes));
    hmr.update_manifest(&canonical, updated_manifest).unwrap();

    let ok_ev = hmr.reload_path(&canonical).await;
    assert!(
        matches!(
            ok_ev,
            ReloadEvent::Reloaded {
                replaced_fibers: 1,
                ..
            }
        ),
        "expected Reloaded after rotating SHA-256 pin, got: {ok_ev:?}"
    );
    assert_eq!(hmr.reloaded_count(), 1);

    let v2_handle = hmr
        .latest_observer(&canonical)
        .unwrap()
        .latest_handle()
        .unwrap();
    let allowed: PluginVersion = v2_handle
        .call_event_typed("allowed_ev", &())
        .await
        .expect("allowed_ev must remain callable after reload");
    assert_eq!(allowed.version, "v2-pinned");

    let stored_manifest = hmr.get_manifest(&canonical).expect("manifest preserved");
    assert!(stored_manifest.allowed_events.contains("allowed_ev"));
    assert!(!stored_manifest.allowed_events.contains("forbidden_ev"));
    assert_eq!(
        stored_manifest
            .limits
            .as_ref()
            .and_then(|l| l.max_payload_bytes),
        Some(1024 * 1024)
    );

    fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn atomic_batch_reload_coalesces_duplicate_paths_and_reloads_atomically() {
    let temp = TempDir::new("batch-dedup");
    let path_a = temp.path().join("batch_a.wasm");
    let path_b = temp.path().join("batch_b.wasm");

    let payload_a = encode_postcard(&PluginVersion {
        version: "a-v1".to_owned(),
        build: 1,
    })
    .unwrap();
    let payload_b = encode_postcard(&PluginVersion {
        version: "b-v1".to_owned(),
        build: 1,
    })
    .unwrap();
    std::fs::write(&path_a, build_static_plugin_wasm(&payload_a, &payload_a)).unwrap();
    std::fs::write(&path_b, build_static_plugin_wasm(&payload_b, &payload_b)).unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let obs_a = WasmPluginObserver::new();
    let comp_a = loader
        .into_component_with_manifest(
            loader.compile_file(&path_a).unwrap(),
            &WasmPluginManifest::new("batch_a"),
            Some(obs_a.clone()),
        )
        .unwrap();
    let obs_b = WasmPluginObserver::new();
    let comp_b = loader
        .into_component_with_manifest(
            loader.compile_file(&path_b).unwrap(),
            &WasmPluginManifest::new("batch_b"),
            Some(obs_b.clone()),
        )
        .unwrap();

    let fiber_a = ctx
        .components()
        .use_component_with(
            comp_a.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    let fiber_b = ctx
        .components()
        .use_component_with(
            comp_b.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
    assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
    let canon_a = hmr
        .register(
            &path_a,
            comp_a.clone(),
            WasmPluginManifest::new("batch_a"),
            Some(obs_a.clone()),
        )
        .unwrap();
    let canon_b = hmr
        .register(
            &path_b,
            comp_b.clone(),
            WasmPluginManifest::new("batch_b"),
            Some(obs_b.clone()),
        )
        .unwrap();

    let dup_results = hmr
        .reload_paths(&[
            canon_a.to_string_lossy().into_owned(),
            canon_a.to_string_lossy().into_owned(),
            canon_b.to_string_lossy().into_owned(),
        ])
        .await;
    assert_eq!(dup_results.len(), 3);
    assert!(matches!(dup_results[0], ReloadEvent::Skipped { .. }));
    assert!(matches!(dup_results[1], ReloadEvent::Reloaded { .. }));
    assert!(matches!(dup_results[2], ReloadEvent::Reloaded { .. }));
    assert_eq!(hmr.reloaded_count(), 2);

    fiber_a.dispose().await.unwrap();
    fiber_b.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_file_detects_atomic_rename_on_local_file() {
    let temp = TempDir::new("atomic-rename");
    let plugin_path = temp.path().join("renamed.wasm");
    let staging_path = temp.path().join("renamed.wasm.tmp");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    std::fs::write(
        &plugin_path,
        build_static_plugin_wasm(&v1_payload, &v1_payload),
    )
    .unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let obs = WasmPluginObserver::new();
    let comp = loader
        .into_component_with_manifest(
            loader.compile_file(&plugin_path).unwrap(),
            &WasmPluginManifest::new("renamed"),
            Some(obs.clone()),
        )
        .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(
            comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::new(
        ctx.clone(),
        loader,
        HmrConfig {
            debounce: Duration::from_millis(50),
            ..HmrConfig::default()
        },
    );
    let mut events = hmr.subscribe();
    let canonical = hmr
        .register(
            &plugin_path,
            comp,
            WasmPluginManifest::new("renamed"),
            Some(obs),
        )
        .unwrap();

    let fs = setup_local_fs();
    let _watcher = hmr
        .watch_file(
            &fs,
            PathInput::from(Url::from_file_path(&canonical).unwrap()),
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let v2_payload = encode_postcard(&PluginVersion {
        version: "v2-atomic".to_owned(),
        build: 2,
    })
    .unwrap();
    std::fs::write(
        &staging_path,
        build_static_plugin_wasm(&v2_payload, &v2_payload),
    )
    .unwrap();
    std::fs::rename(&staging_path, &plugin_path).unwrap();

    let ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for atomic rename reload")
        .expect("channel closed")
        .event;
    assert!(matches!(
        ev,
        ReloadEvent::Reloaded {
            replaced_fibers: 1,
            ..
        }
    ));

    let v2_meta: PluginVersion = hmr
        .latest_observer(&canonical)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(v2_meta.version, "v2-atomic");

    hmr.dispose();
    fiber.dispose().await.unwrap();
}

#[cfg(feature = "ntex")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hmr_events_endpoint_streams_sse_postcard_replay_and_full_reload_on_eviction() {
    use cordis_hmr::{HMR_EVENTS_ROUTE, HmrHttpControl};
    use ntex::http::body::{Body, MessageBody, ResponseBody};
    use ntex::util::Bytes;
    use ntex::web::test::TestRequest;

    async fn next_stream_chunk(body: &mut ResponseBody<Body>) -> Bytes {
        tokio::time::timeout(
            Duration::from_secs(2),
            futures_util::future::poll_fn(|cx| body.poll_next_chunk(cx)),
        )
        .await
        .expect("timed out waiting for stream chunk")
        .expect("stream ended unexpectedly")
        .expect("stream chunk error")
    }

    let temp = TempDir::new("hmr-events");
    let plugin_path = temp.path().join("streamed.wasm");
    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1".to_owned(),
        build: 1,
    })
    .unwrap();
    std::fs::write(
        &plugin_path,
        build_static_plugin_wasm(&v1_payload, &v1_payload),
    )
    .unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let obs = WasmPluginObserver::new();
    let comp = loader
        .into_component_with_manifest(
            loader.compile_file(&plugin_path).unwrap(),
            &WasmPluginManifest::new("streamed"),
            Some(obs.clone()),
        )
        .unwrap();
    let fiber = ctx
        .components()
        .use_component_with(
            comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    // Use tiny replay buffer (capacity = 2) to test both in-window replay and eviction FullReload.
    let hmr = WasmHmr::new(
        ctx.clone(),
        loader,
        HmrConfig {
            replay_buffer_capacity: 2,
            event_channel_capacity: 4,
            ..HmrConfig::default()
        },
    );
    let canonical = hmr
        .register(
            &plugin_path,
            comp,
            WasmPluginManifest::new("streamed"),
            Some(obs),
        )
        .unwrap();
    let control = HmrHttpControl::new(hmr.clone());
    let auth_header = format!("Bearer {}", control.auth_token());

    // 1. SSE stream with Accept: text/event-stream
    let sse_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .header("accept", SSE_CONTENT_TYPE)
        .to_http_request();
    let mut sse_resp = control.handle_ntex_request(&sse_req, Bytes::new()).await;
    assert_eq!(sse_resp.status(), ntex::http::StatusCode::OK);
    assert_eq!(
        sse_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(SSE_CONTENT_TYPE)
    );
    let mut sse_body = sse_resp.take_body();
    let first_sse = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(first_sse.contains("event: connected\n"), "got: {first_sse}");
    assert!(first_sse.contains("data: {"), "got: {first_sse}");

    // 2. Binary postcard stream (default when no Accept header)
    let bin_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .to_http_request();
    let mut bin_resp = control.handle_ntex_request(&bin_req, Bytes::new()).await;
    assert_eq!(bin_resp.status(), ntex::http::StatusCode::OK);
    assert_eq!(
        bin_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(POSTCARD_CONTENT_TYPE)
    );
    let mut bin_body = bin_resp.take_body();
    let first_bin = next_stream_chunk(&mut bin_body).await;
    let (conn_env, consumed): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&first_bin).unwrap();
    assert_eq!(consumed, first_bin.len());
    assert!(matches!(
        conn_env.event,
        ReloadEvent::Connected { latest_seq: 0 }
    ));

    // Trigger 1 live reload and verify both SSE and postcard streams receive it.
    let _ = hmr.reload_path(&canonical).await;
    let sse_reload = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(sse_reload.contains("id: 1\n"), "got: {sse_reload}");
    assert!(
        sse_reload.contains("event: reloaded\n"),
        "got: {sse_reload}"
    );
    assert!(
        sse_reload.contains("\"plugin_name\":\"streamed\""),
        "got: {sse_reload}"
    );

    let bin_reload = next_stream_chunk(&mut bin_body).await;
    let (reload_env, _): (HmrEventEnvelope, usize) = decode_postcard_frame(&bin_reload).unwrap();
    assert_eq!(reload_env.seq, 1);
    assert!(matches!(
        reload_env.event,
        ReloadEvent::Reloaded {
            replaced_fibers: 1,
            ..
        }
    ));

    // Trigger a 2nd event (corrupted compile failure) -> seq 2.
    std::fs::write(&plugin_path, b"BAD_WASM").unwrap();
    let _ = hmr.reload_path(&canonical).await;
    let sse_fail = String::from_utf8(next_stream_chunk(&mut sse_body).await.to_vec()).unwrap();
    assert!(sse_fail.contains("id: 2\n"), "got: {sse_fail}");
    assert!(sse_fail.contains("event: failed\n"), "got: {sse_fail}");
    assert!(
        sse_fail.contains("\"phase\":\"compile\""),
        "got: {sse_fail}"
    );

    // 3. Reconnect with Last-Event-ID: 1 (within replay capacity=2) -> replays seq 2 in order.
    let replay_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .header("accept", POSTCARD_CONTENT_TYPE)
        .header("last-event-id", "1")
        .to_http_request();
    let mut replay_body = control
        .handle_ntex_request(&replay_req, Bytes::new())
        .await
        .take_body();
    let (c_env, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut replay_body).await).unwrap();
    assert!(matches!(
        c_env.event,
        ReloadEvent::Connected { latest_seq: 2 }
    ));
    let (r_env, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut replay_body).await).unwrap();
    assert_eq!(r_env.seq, 2);
    assert!(matches!(r_env.event, ReloadEvent::Failed { .. }));

    // Produce 2 more events (seq 3, 4) so seq 1 & 2 are evicted from the capacity-2 ring buffer.
    let _ = hmr.reload_path(&canonical).await;
    let _ = hmr.reload_path(&canonical).await;
    assert_eq!(hmr.status().latest_seq, 4);

    // 4. Reconnect with evicted Last-Event-ID: 1 -> emits FullReload.
    let evicted_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", auth_header.as_str())
        .header("accept", POSTCARD_CONTENT_TYPE)
        .header("last-event-id", "1")
        .to_http_request();
    let mut evicted_body = control
        .handle_ntex_request(&evicted_req, Bytes::new())
        .await
        .take_body();
    let (ec_env, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut evicted_body).await).unwrap();
    assert!(matches!(
        ec_env.event,
        ReloadEvent::Connected { latest_seq: 4 }
    ));
    let (fr_env, _): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&next_stream_chunk(&mut evicted_body).await).unwrap();
    assert!(matches!(fr_env.event, ReloadEvent::FullReload { .. }));

    fiber.dispose().await.unwrap();
}

#[cfg(feature = "ntex")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ntex_http_control_enforces_bearer_auth_loopback_headers_and_mandatory_content_type() {
    use cordis_hmr::{
        HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_STATUS_ROUTE, HmrErrorEnvelope, HmrHttpControl,
    };
    use ntex::http::StatusCode;
    use ntex::util::Bytes;
    use ntex::web::test::TestRequest;

    let temp = TempDir::new("http-security-guards");
    let plugin_path = temp.path().join("guarded.wasm");

    let v1_payload = encode_postcard(&PluginVersion {
        version: "v1-guarded".to_owned(),
        build: 1,
    })
    .unwrap();
    std::fs::write(
        &plugin_path,
        build_static_plugin_wasm(&v1_payload, &v1_payload),
    )
    .unwrap();

    let ctx = Context::new();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let obs = WasmPluginObserver::new();
    let comp = loader.into_component_with_observer(
        loader.compile_file(&plugin_path).unwrap(),
        Inject::empty(),
        Some(obs.clone()),
    );
    let fiber = ctx
        .components()
        .use_component_with(
            comp.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let hmr = WasmHmr::with_defaults(ctx, loader);
    hmr.register(
        &plugin_path,
        comp,
        WasmPluginManifest::new("guarded"),
        Some(obs),
    )
    .unwrap();

    // Ephemeral tokens generated by `new` are 64-char lowercase hex and distinct per instance.
    let eph_a = HmrHttpControl::new(hmr.clone());
    let eph_b = HmrHttpControl::new(hmr.clone());
    assert_eq!(eph_a.auth_token().len(), 64);
    assert_eq!(eph_b.auth_token().len(), 64);
    assert_ne!(eph_a.auth_token(), eph_b.auth_token());

    // Deterministic credentials via `with_token`.
    let token = "deterministic-hmr-control-token-2026";
    let control = HmrHttpControl::with_token(hmr.clone(), token);
    assert_eq!(control.auth_token(), token);
    let valid_auth = format!("Bearer {token}");

    let assert_postcard_error =
        |resp: ntex::web::HttpResponse, expected_status: StatusCode, expected_code: &str| {
            assert_eq!(resp.status(), expected_status);
            assert_eq!(
                resp.headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok()),
                Some(POSTCARD_CONTENT_TYPE)
            );
            let env: HmrErrorEnvelope = decode_postcard(&extract_body_bytes(resp)).unwrap();
            assert_eq!(env.code, expected_code);
        };

    // 1. Missing or wrong Authorization header on all 3 routes -> 401 Unauthorized.
    for (method_is_post, route) in [
        (true, HMR_RELOAD_ROUTE),
        (false, HMR_STATUS_ROUTE),
        (false, HMR_EVENTS_ROUTE),
    ] {
        let missing_req = if method_is_post {
            TestRequest::post()
                .uri(route)
                .header("host", "127.0.0.1:8080")
                .header("content-type", POSTCARD_CONTENT_TYPE)
                .to_http_request()
        } else {
            TestRequest::get()
                .uri(route)
                .header("host", "127.0.0.1:8080")
                .to_http_request()
        };
        assert_postcard_error(
            control
                .handle_ntex_request(&missing_req, Bytes::new())
                .await,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        );

        let wrong_req = if method_is_post {
            TestRequest::post()
                .uri(route)
                .header("host", "127.0.0.1:8080")
                .header("authorization", "Bearer wrong-token")
                .header("content-type", POSTCARD_CONTENT_TYPE)
                .to_http_request()
        } else {
            TestRequest::get()
                .uri(route)
                .header("host", "127.0.0.1:8080")
                .header("authorization", "Bearer wrong-token")
                .to_http_request()
        };
        assert_postcard_error(
            control.handle_ntex_request(&wrong_req, Bytes::new()).await,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        );
    }

    // 2. Non-loopback Host (both with and without valid token) and missing Host -> 403 forbidden_host.
    let evil_host_no_auth = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "evil.example:8080")
        .to_http_request();
    assert_postcard_error(
        control
            .handle_ntex_request(&evil_host_no_auth, Bytes::new())
            .await,
        StatusCode::FORBIDDEN,
        "forbidden_host",
    );

    let evil_host_with_auth = TestRequest::get()
        .uri(HMR_STATUS_ROUTE)
        .header("host", "evil.example:8080")
        .header("authorization", valid_auth.as_str())
        .to_http_request();
    assert_postcard_error(
        control
            .handle_ntex_request(&evil_host_with_auth, Bytes::new())
            .await,
        StatusCode::FORBIDDEN,
        "forbidden_host",
    );

    let missing_host = TestRequest::get()
        .uri(HMR_STATUS_ROUTE)
        .header("authorization", valid_auth.as_str())
        .to_http_request();
    assert_postcard_error(
        control
            .handle_ntex_request(&missing_host, Bytes::new())
            .await,
        StatusCode::FORBIDDEN,
        "forbidden_host",
    );

    // 3. Cross-site Sec-Fetch-Site and non-loopback Origin -> 403 forbidden_origin.
    for (header_name, header_val) in [
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-site", "same-site"),
        ("origin", "https://evil.example"),
        ("origin", "null"),
    ] {
        let req_no_auth = TestRequest::post()
            .uri(HMR_RELOAD_ROUTE)
            .header("host", "127.0.0.1:8080")
            .header(header_name, header_val)
            .to_http_request();
        assert_postcard_error(
            control
                .handle_ntex_request(&req_no_auth, Bytes::new())
                .await,
            StatusCode::FORBIDDEN,
            "forbidden_origin",
        );

        let req_with_auth = TestRequest::get()
            .uri(HMR_EVENTS_ROUTE)
            .header("host", "127.0.0.1:8080")
            .header(header_name, header_val)
            .header("authorization", valid_auth.as_str())
            .to_http_request();
        assert_postcard_error(
            control
                .handle_ntex_request(&req_with_auth, Bytes::new())
                .await,
            StatusCode::FORBIDDEN,
            "forbidden_origin",
        );
    }

    // 4. POST /hmr/reload without Content-Type (valid auth & loopback headers) -> 415 unsupported_media_type
    //    and reloaded_count remains 0.
    let missing_ct_req = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", valid_auth.as_str())
        .to_http_request();
    assert_postcard_error(
        control
            .handle_ntex_request(&missing_ct_req, Bytes::new())
            .await,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "unsupported_media_type",
    );
    assert_eq!(hmr.status().reloaded_count, 0);

    // 5. Empty configured token fails closed with 401 Unauthorized.
    let empty_token_ctrl = HmrHttpControl::with_token(hmr.clone(), "");
    let empty_bearer_req = TestRequest::get()
        .uri(HMR_STATUS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", "Bearer ")
        .to_http_request();
    assert_postcard_error(
        empty_token_ctrl
            .handle_ntex_request(&empty_bearer_req, Bytes::new())
            .await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );

    // 6. Valid loopback Host variants (127.0.0.1, localhost, [::1] with and without port) +
    //    valid loopback Origin + Sec-Fetch-Site same-origin/none succeed for status, reload, SSE, and postcard events.
    for (host, origin, fetch_site) in [
        ("127.0.0.1", "http://127.0.0.1", "same-origin"),
        ("127.0.0.1:8080", "http://127.0.0.1:8080", "none"),
        ("localhost", "https://localhost", "same-origin"),
        ("localhost:3000", "http://localhost:3000", "none"),
        ("[::1]", "http://[::1]", "same-origin"),
        ("[::1]:8080", "https://[::1]:8080", "none"),
    ] {
        let status_req = TestRequest::get()
            .uri(HMR_STATUS_ROUTE)
            .header("host", host)
            .header("origin", origin)
            .header("sec-fetch-site", fetch_site)
            .header("authorization", valid_auth.as_str())
            .to_http_request();
        let status_resp = control.handle_ntex_request(&status_req, Bytes::new()).await;
        assert_eq!(
            status_resp.status(),
            StatusCode::OK,
            "expected 200 OK for host={host}, origin={origin}, sec-fetch-site={fetch_site}"
        );
    }

    // Authenticated POST /hmr/reload with Content-Type parameter succeeds and increments reloaded_count.
    let reload_req = TestRequest::post()
        .uri(HMR_RELOAD_ROUTE)
        .header("host", "localhost:8080")
        .header("origin", "http://localhost:8080")
        .header("sec-fetch-site", "same-origin")
        .header("authorization", valid_auth.as_str())
        .header("content-type", "application/x-postcard; charset=utf-8")
        .to_http_request();
    let reload_resp = control.handle_ntex_request(&reload_req, Bytes::new()).await;
    assert_eq!(reload_resp.status(), StatusCode::OK);
    let reload_decoded: HmrReloadResponse =
        decode_postcard(&extract_body_bytes(reload_resp)).unwrap();
    assert_eq!(reload_decoded.results.len(), 1);
    assert_eq!(hmr.status().reloaded_count, 1);

    // Authenticated SSE and binary postcard event streams succeed.
    let sse_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "[::1]:8080")
        .header("origin", "http://[::1]:8080")
        .header("sec-fetch-site", "same-origin")
        .header("authorization", valid_auth.as_str())
        .header("accept", SSE_CONTENT_TYPE)
        .to_http_request();
    let sse_resp = control.handle_ntex_request(&sse_req, Bytes::new()).await;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(
        sse_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(SSE_CONTENT_TYPE)
    );

    let bin_req = TestRequest::get()
        .uri(HMR_EVENTS_ROUTE)
        .header("host", "127.0.0.1:8080")
        .header("authorization", valid_auth.as_str())
        .to_http_request();
    let bin_resp = control.handle_ntex_request(&bin_req, Bytes::new()).await;
    assert_eq!(bin_resp.status(), StatusCode::OK);
    assert_eq!(
        bin_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(POSTCARD_CONTENT_TYPE)
    );

    fiber.dispose().await.unwrap();
}
