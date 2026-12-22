#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

#[allow(dead_code)]
#[path = "hmr_integration/common.rs"]
mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use cordis_cli::builder::run_dev_with_shutdown;
use cordis_cli::cli::DevOptions;
use cordis_cli::config::{BuildRunOptions, EnvLoadOptions, WorkerConfig};
use cordis_cli::hmr::{HMR_CLIENT_ROUTE, WasmHmr};
use cordis_cli::worker::{NativeRuntime, build_logger};
use cordis_core::integrity::MlDsa65Keypair;
use cordis_logger::{LogValue, OutputFormat};
use cordis_package_wasm::{WasmPluginManifest, WasmSignatureEnvelope, WasmTrustPolicy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use common::{TempDir, build_static_plugin_wasm};

fn base_worker_config(cfg_path: PathBuf) -> WorkerConfig {
    WorkerConfig {
        path: cfg_path.to_string_lossy().into_owned(),
        ..WorkerConfig::default()
    }
}

#[test]
fn build_logger_applies_format_file_rotation_and_surfaces_errors() {
    let dir = TempDir::new("logger");
    let log_path = dir.path().join("cordis.log");

    let mut cfg = base_worker_config(dir.path().join("cordis.yml"));
    cfg.log_level = Some("debug".into());
    cfg.log_format = Some(OutputFormat::Json);
    cfg.log_file = Some(log_path.to_string_lossy().into_owned());
    cfg.log_rotate = Some("size:1kb".into());
    cfg.log_max_files = Some(3);

    let svc = build_logger(&cfg).expect("build_logger should succeed");
    let logger = svc.logger("test");
    logger.info(vec![LogValue::from("hello json file logger")]);
    svc.flush();

    let content = std::fs::read_to_string(&log_path).expect("log file written");
    assert!(
        content.contains("hello json file logger"),
        "expected log message in file, got: {content}"
    );
    assert!(
        content.trim_start().starts_with('{'),
        "expected JSON log format, got: {content}"
    );

    // Invalid rotation policy returns StartupError.
    let mut bad_rot = cfg.clone();
    bad_rot.log_rotate = Some("not-a-valid-policy".into());
    assert!(
        build_logger(&bad_rot).is_err(),
        "invalid log_rotate must return StartupError"
    );

    // Unwritable log file path (directory path) returns StartupError.
    let mut bad_file = base_worker_config(dir.path().join("cordis.yml"));
    bad_file.log_file = Some(dir.path().to_string_lossy().into_owned());
    assert!(
        build_logger(&bad_file).is_err(),
        "unwritable log_file must return StartupError"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_wires_trust_keys_unsigned_policy_and_hmr_policy() {
    let dir = TempDir::new("trust-policy");
    let cfg_path = dir.path().join("cordis.yml");
    let wasm_path = dir.path().join("hello.wasm");
    let wasm_bytes = build_static_plugin_wasm(b"v1", b"ev");
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    // Minimal config registering @cordisjs/hmr so we can verify it inherits the runtime loader policy.
    std::fs::write(&cfg_path, "- id: hmr\n  name: \"@cordisjs/hmr\"\n").unwrap();

    let kp = MlDsa65Keypair::generate().expect("generate ML-DSA-65 keypair");
    let pk_path = dir.path().join("trusted.pk");
    std::fs::write(&pk_path, kp.public_key().to_bytes()).unwrap();

    // 1. Strict mode (allow_unsigned_wasm = false) with --trust-key loads key into runtime loader
    //    and propagates strict policy to @cordisjs/hmr.
    let mut strict_cfg = base_worker_config(cfg_path.clone());
    strict_cfg.allow_unsigned_wasm = false;
    strict_cfg.trust_keys = vec![pk_path.to_string_lossy().into_owned()];
    let svc = build_logger(&strict_cfg).unwrap();
    let penv = BTreeMap::new();
    let rt = NativeRuntime::boot_with_env(&strict_cfg, &svc.logger("cordis"), Some(&penv))
        .await
        .expect("boot strict runtime");

    assert_eq!(rt.wasm_loader().trust_policy(), WasmTrustPolicy::Strict);
    // Unsigned .wasm must be rejected by the runtime loader.
    assert!(
        rt.wasm_loader().compile_file(&wasm_path).is_err(),
        "strict loader must reject unsigned .wasm"
    );

    // @cordisjs/hmr service registered in Context must enforce the same strict policy.
    let hmr = rt
        .ctx()
        .get_named::<WasmHmr>("std:hmr")
        .or_else(|| {
            rt.include()
                .children()
                .into_iter()
                .find_map(|(_, f)| f.ctx().get_named::<WasmHmr>("std:hmr"))
        })
        .expect("@cordisjs/hmr should register std:hmr");
    // Sign the artifact with the trusted key -> strict compile_file succeeds!
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);
    let env = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("hello".into()))
        .expect("sign wasm");
    std::fs::write(&sig_path, env.to_postcard().unwrap()).unwrap();

    let compiled = rt
        .wasm_loader()
        .compile_file(&wasm_path)
        .expect("strict loader should accept signed .wasm");
    let man = WasmPluginManifest::new("hello");
    let comp = rt
        .wasm_loader()
        .into_component_with_manifest(compiled, &man, None)
        .unwrap();
    hmr.register(&wasm_path, comp, man, None).unwrap();

    // Remove the signature -> @cordisjs/hmr reload_path must reject unsigned reload under strict policy!
    std::fs::remove_file(&sig_path).unwrap();
    let ev = hmr.reload_path(&wasm_path).await;
    assert!(
        matches!(ev, cordis_cli::hmr::ReloadEvent::Failed { .. }),
        "@cordisjs/hmr must reject unsigned reload under strict policy, got: {ev:?}"
    );
    rt.shutdown(None).await;

    // 2. --allow-unsigned-wasm permits unsigned .wasm via runtime loader.
    let mut unsigned_cfg = base_worker_config(cfg_path);
    unsigned_cfg.allow_unsigned_wasm = true;
    let svc2 = build_logger(&unsigned_cfg).unwrap();
    let rt2 = NativeRuntime::boot_with_env(&unsigned_cfg, &svc2.logger("cordis"), Some(&penv))
        .await
        .expect("boot unsigned runtime");
    assert_eq!(
        rt2.wasm_loader().trust_policy(),
        WasmTrustPolicy::AllowUnsigned
    );
    assert!(rt2.wasm_loader().compile_file(&wasm_path).is_ok());
    rt2.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_wires_cli_wasm_plugins_manifests_and_inject() {
    let dir = TempDir::new("cli-wasm");
    let cfg_path = dir.path().join("cordis.yml");
    let wasm_path = dir.path().join("cli_plug.wasm");
    let manifest_path = dir.path().join("cli_plug.manifest.json");

    std::fs::write(&cfg_path, "[]\n").unwrap();
    std::fs::write(&wasm_path, build_static_plugin_wasm(b"ok", b"ev")).unwrap();
    std::fs::write(
        &manifest_path,
        r#"{"name":"cli-plug-from-manifest","allowed_events":["demo:ping"]}"#,
    )
    .unwrap();

    let mut cfg = base_worker_config(cfg_path.clone());
    cfg.allow_unsigned_wasm = true;
    cfg.wasm_plugins = vec![wasm_path.to_string_lossy().into_owned()];
    cfg.wasm_manifests = vec![manifest_path.to_string_lossy().into_owned()];
    cfg.wasm_inject = vec!["std:logger".into()];

    let svc = build_logger(&cfg).unwrap();
    let penv = BTreeMap::new();
    let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv))
        .await
        .expect("boot with CLI --wasm, --wasm-manifest, --wasm-inject");

    let loaded = rt.include().wasm_plugins().all();
    assert_eq!(loaded.len(), 1, "expected 1 CLI WASM plugin loaded");
    assert_eq!(loaded[0].manifest.name, "cli-plug-from-manifest");
    assert!(
        loaded[0].manifest.inject.contains("std:logger"),
        "expected std:logger in manifest.inject: {:?}",
        loaded[0].manifest.inject
    );
    assert!(
        loaded[0].manifest.allowed_events.contains("demo:ping"),
        "expected demo:ping from explicit manifest: {:?}",
        loaded[0].manifest.allowed_events
    );
    rt.shutdown(None).await;

    // Forbidden native extension in --wasm is rejected cleanly at boot.
    let mut bad = base_worker_config(cfg_path);
    bad.allow_unsigned_wasm = true;
    bad.wasm_plugins = vec![dir.path().join("bad.so").to_string_lossy().into_owned()];
    assert!(
        NativeRuntime::boot_with_env(&bad, &svc.logger("cordis"), Some(&penv))
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_watch_reloads_config_and_env_files() {
    let dir = TempDir::new("watch-env");
    let cfg_path = dir.path().join("cordis.yml");
    let env_path = dir.path().join(".env");

    std::fs::write(&env_path, "APP_MODE=initial-mode\n").unwrap();
    std::fs::write(
        &cfg_path,
        "- id: env-check\n  name: \"@cordisjs/env\"\n  config:\n    mode: ${APP_MODE}\n",
    )
    .unwrap();

    let mut cfg = base_worker_config(cfg_path.clone());
    cfg.watch = true;
    let svc = build_logger(&cfg).unwrap();
    let penv = BTreeMap::new();
    let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv))
        .await
        .expect("boot watch runtime");

    let tree_json = |r: &NativeRuntime| {
        r.include()
            .effective_tree()
            .iter()
            .map(cordis_spec::dump_json)
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert!(
        tree_json(&rt).contains("initial-mode"),
        "expected initial env value in effective tree: {}",
        tree_json(&rt)
    );

    // Give watcher a brief moment to register OS watches, then update .env.
    tokio::time::sleep(Duration::from_millis(150)).await;
    std::fs::write(&env_path, "APP_MODE=reloaded-mode\n").unwrap();

    let reloaded = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if tree_json(&rt).contains("reloaded-mode") {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        reloaded,
        "expected .env change to reload interpolated config"
    );

    // Also update cordis.yml directly.
    std::fs::write(
        &cfg_path,
        "- id: env-check\n  name: \"@cordisjs/env\"\n  config:\n    mode: yml-updated-mode\n",
    )
    .unwrap();
    let yml_reloaded = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if tree_json(&rt).contains("yml-updated-mode") {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or(false);
    assert!(yml_reloaded, "expected cordis.yml change to reload config");

    rt.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_dev_reports_initial_build_failures_and_manages_hmr_server_lifecycle() {
    let dir = TempDir::new("run-dev");
    let cfg_path = dir.path().join("cordis.yml");
    let penv = BTreeMap::new();

    // 1. Failing initial plugin build returns exit code 1.
    let src_dir = dir.path().join("bad-plugin");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(
        &cfg_path,
        format!(
            "plugins: []\nbuilds:\n  - id: bad-plug\n    source: \"{}\"\n    output: \"{}\"\n    build:\n      - \"false\"\n",
            src_dir.display(),
            dir.path().join("bad.wasm").display(),
        ),
    )
    .unwrap();
    let fail_opts = DevOptions {
        config: base_worker_config(cfg_path.clone()),
        build: BuildRunOptions::default(),
        env: EnvLoadOptions::default(),
        debounce_ms: 50,
        hmr_port: 0,
        no_hmr: true,
    };
    let code = run_dev_with_shutdown(fail_opts, &penv, std::future::pending::<()>())
        .await
        .expect("run_dev should return Ok(1) on build failure");
    assert_eq!(code, 1);

    // 2. Valid config with HMR enabled binds loopback server on requested port and serves /hmr/client.js.
    std::fs::write(&cfg_path, "[]\n").unwrap();
    // Pick a free ephemeral loopback port.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let dev_opts = DevOptions {
        config: base_worker_config(cfg_path.clone()),
        build: BuildRunOptions::default(),
        env: EnvLoadOptions::default(),
        debounce_ms: 50,
        hmr_port: port,
        no_hmr: false,
    };
    let penv_clone = penv.clone();
    let handle = tokio::spawn(async move {
        run_dev_with_shutdown(dev_opts, &penv_clone, async {
            let _ = rx.await;
        })
        .await
    });

    // Wait for the loopback HMR server to accept connections and serve /hmr/client.js.
    let resp = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(mut stream) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                let req = format!(
                    "GET {HMR_CLIENT_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(req.as_bytes()).await.unwrap();
                let mut buf = String::new();
                stream.read_to_string(&mut buf).await.unwrap();
                return buf;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("HMR server should respond on requested port");
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "expected HTTP 200 from HMR client route, got: {resp}"
    );
    assert!(resp.contains("EventSource"));

    let _ = tx.send(());
    let exit_code = handle.await.unwrap().expect("clean dev shutdown");
    assert_eq!(exit_code, 0);

    // 3. --no-hmr does NOT bind the HMR port and shuts down cleanly.
    let (tx2, rx2) = tokio::sync::oneshot::channel::<()>();
    let no_hmr_opts = DevOptions {
        config: base_worker_config(cfg_path),
        build: BuildRunOptions::default(),
        env: EnvLoadOptions::default(),
        debounce_ms: 50,
        hmr_port: port,
        no_hmr: true,
    };
    let penv_clone2 = penv.clone();
    let handle2 = tokio::spawn(async move {
        run_dev_with_shutdown(no_hmr_opts, &penv_clone2, async {
            let _ = rx2.await;
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err(),
        "port must not be bound when --no-hmr is set"
    );
    let _ = tx2.send(());
    assert_eq!(handle2.await.unwrap().expect("clean no-hmr shutdown"), 0);
}
