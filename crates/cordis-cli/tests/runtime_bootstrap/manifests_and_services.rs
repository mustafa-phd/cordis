use cordis_cli::{NativeRuntime, WorkerConfig};
use cordis_logger::LoggerService;
use cordis_package_wasm::encode_postcard;

use crate::harness::{BuildMeta, TempWorkspace, build_static_wasm};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_loads_postcard_sidecar_and_json_manifests_and_preserves_manifest_across_watch_reload()
{
    let ws = TempWorkspace::new("manifest-sidecar-json");
    std::fs::create_dir_all(ws.path().join("sub-sidecar")).unwrap();
    std::fs::create_dir_all(ws.path().join("sub-json")).unwrap();
    std::fs::write(ws.path().join("cordis.yml"), "[]\n").unwrap();

    let v1_bytes = build_static_wasm(
        &encode_postcard(&BuildMeta {
            tag: "sidecar".to_owned(),
            rev: 1,
        })
        .unwrap(),
    );
    let v2_bytes = build_static_wasm(
        &encode_postcard(&BuildMeta {
            tag: "sidecar".to_owned(),
            rev: 2,
        })
        .unwrap(),
    );
    let json_wasm_bytes = build_static_wasm(
        &encode_postcard(&BuildMeta {
            tag: "explicit-json".to_owned(),
            rev: 1,
        })
        .unwrap(),
    );

    let sidecar_wasm_path = ws.path().join("sidecar.wasm");
    let sidecar_manifest_path = ws.path().join("sidecar.wasm.postcard");
    let json_wasm_path = ws.path().join("explicit.wasm");
    let json_manifest_path = ws.path().join("explicit.manifest.json");

    std::fs::write(&sidecar_wasm_path, &v1_bytes).unwrap();
    std::fs::write(&json_wasm_path, &json_wasm_bytes).unwrap();

    // 1. Binary postcard sidecar manifest (auto-discovered as `<plugin>.wasm.postcard`).
    let sidecar_manifest = cordis_package_wasm::WasmPluginManifest::new("sidecar")
        .with_inject(["logger"])
        .with_allowed_events(["sidecar:tick"])
        .with_fs_root("sub-sidecar")
        .with_limits(cordis_package_wasm::WasmManifestLimits {
            max_payload_bytes: Some(512),
            ..cordis_package_wasm::WasmManifestLimits::default()
        });
    std::fs::write(
        &sidecar_manifest_path,
        encode_postcard(&sidecar_manifest).unwrap(),
    )
    .unwrap();

    // 2. Explicit JSON manifest (parsed with sonic-rs) with SHA-256 pin.
    let json_hash = cordis_package_wasm::sha256_hex(&json_wasm_bytes);
    let json_manifest = format!(
        r#"{{
  "name": "explicit-json",
  "inject": ["logger"],
  "allowed_events": ["json:event"],
  "fs_root": "sub-json",
  "expected_sha256": "{json_hash}",
  "limits": {{ "max_subscriptions": 3 }}
}}"#
    );
    std::fs::write(&json_manifest_path, json_manifest).unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test-manifest");

    // Note: wasm_manifests[0] is empty so plugin 0 auto-discovers sidecar.wasm.postcard,
    // while wasm_manifests[1] points to explicit.manifest.json.
    // Even simpler: test sidecar auto-discovery in one boot and explicit JSON in the second.
    let config_sidecar = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        wasm_plugins: vec!["./sidecar.wasm".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut rt_sidecar = NativeRuntime::boot(&config_sidecar, &logger)
        .await
        .expect("boot with binary postcard sidecar manifest");
    let stored = rt_sidecar
        .watched_wasm_manifest(&sidecar_wasm_path)
        .expect("watched manifest recorded");
    assert!(stored.allowed_events.contains("sidecar:tick"));
    assert_eq!(stored.fs_root.as_deref(), Some("sub-sidecar"));
    assert_eq!(
        stored.limits.as_ref().and_then(|l| l.max_payload_bytes),
        Some(512)
    );

    // Hot-reload sidecar.wasm to v2 and verify manifest is preserved identically.
    std::fs::write(&sidecar_wasm_path, &v2_bytes).unwrap();
    assert!(
        rt_sidecar
            .reload_wasm_path(&sidecar_wasm_path, &logger)
            .await,
        "reload_wasm_path should succeed for unpinned v2"
    );
    assert_eq!(rt_sidecar.wasm_reload_count(), 1);
    let after_reload: BuildMeta = rt_sidecar
        .latest_wasm_observer(&sidecar_wasm_path)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(after_reload.rev, 2);
    let stored_after = rt_sidecar
        .watched_wasm_manifest(&sidecar_wasm_path)
        .expect("manifest preserved after reload");
    assert_eq!(*stored_after, *stored);
    rt_sidecar.shutdown(None).await;

    // Now boot with explicit --wasm-manifest JSON file (with sha256 pin).
    let config_json = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        watch: true,
        wasm_plugins: vec!["./explicit.wasm".to_owned()],
        wasm_manifests: vec!["./explicit.manifest.json".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let mut rt_json = NativeRuntime::boot(&config_json, &logger)
        .await
        .expect("boot with explicit JSON manifest");
    let stored_json = rt_json
        .watched_wasm_manifest(&json_wasm_path)
        .expect("json manifest recorded");
    assert!(stored_json.allowed_events.contains("json:event"));
    assert_eq!(stored_json.fs_root.as_deref(), Some("sub-json"));
    assert_eq!(
        stored_json
            .limits
            .as_ref()
            .and_then(|l| l.max_subscriptions),
        Some(3)
    );
    assert_eq!(
        stored_json.expected_sha256.as_deref(),
        Some(json_hash.as_str())
    );

    // Tamper explicit.wasm with different bytes -> SHA-256 mismatch rejects hot reload
    // and keeps the previous live v1 component running!
    std::fs::write(&json_wasm_path, &v2_bytes).unwrap();
    assert!(
        !rt_json.reload_wasm_path(&json_wasm_path, &logger).await,
        "hot reload with SHA-256 mismatch must be rejected"
    );
    assert_eq!(rt_json.wasm_reload_count(), 0);
    let still_v1: BuildMeta = rt_json
        .latest_wasm_observer(&json_wasm_path)
        .unwrap()
        .latest_handle()
        .unwrap()
        .decode_init_output()
        .unwrap();
    assert_eq!(still_v1.tag, "explicit-json");
    assert_eq!(still_v1.rev, 1);

    rt_json.shutdown(None).await;
}

#[cfg(feature = "template")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builtin_template_service_mounts_std_template_and_renders() {
    let ws = TempWorkspace::new("builtin-template-enabled");
    let config_path = ws.path().join("cordis.yml");
    std::fs::write(&config_path, "- id: tpl\n  name: '@cordisjs/template'\n").unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("builtin-template");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot(&cfg, &logger)
        .await
        .expect("@cordisjs/template should boot cleanly when template feature is enabled");

    let by_type = runtime
        .ctx()
        .get_service::<cordis_template::TemplateService>()
        .expect("@cordisjs/template should provide TemplateService");
    let by_name = runtime
        .ctx()
        .get_named::<cordis_template::TemplateService>(cordis_template::TEMPLATE_SERVICE_NAME)
        .expect("@cordisjs/template should provide std:template");
    assert!(std::ptr::eq(&*by_type, &*by_name));

    by_type
        .register_template("pages/hello.cordis", "<p>Hello {props.name}</p>")
        .expect("register template");
    let mut props = std::collections::HashMap::new();
    props.insert(
        "name".to_owned(),
        cordis_template::TemplateValue::from("Cordis"),
    );
    let rendered = by_type
        .render("pages/hello.cordis", &props)
        .expect("render template");
    assert_eq!(rendered.html, "<p>Hello Cordis</p>");

    runtime.shutdown(None).await;
}

#[cfg(not(feature = "template"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builtin_template_service_reports_feature_disabled_when_template_feature_is_off() {
    let ws = TempWorkspace::new("builtin-template-disabled");
    let config_path = ws.path().join("cordis.yml");
    std::fs::write(&config_path, "- id: tpl\n  name: '@cordisjs/template'\n").unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("builtin-template-disabled");
    let cfg = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        ..WorkerConfig::default()
    };

    let err = NativeRuntime::boot(&cfg, &logger)
        .await
        .err()
        .expect("@cordisjs/template should fail when template feature is disabled");
    let msg = err.to_string();
    assert!(
        msg.contains("FEATURE_DISABLED") && msg.contains("@cordisjs/template"),
        "expected FEATURE_DISABLED diagnostic for @cordisjs/template, got: {msg}"
    );
}
