#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

#[allow(dead_code)]
#[path = "hmr_integration/common.rs"]
mod common;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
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
use tokio::sync::Notify;

use common::{TempDir, build_static_plugin_wasm};

fn base_worker_config(cfg_path: PathBuf) -> WorkerConfig {
    WorkerConfig {
        path: cfg_path.to_string_lossy().into_owned(),
        ..WorkerConfig::default()
    }
}

/// Wait until `pred()` becomes true, waking on `notify` without lost-wakeup races.
async fn wait_notified(notify: &Notify, timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    tokio::time::timeout(timeout, async {
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if pred() {
                return true;
            }
            notified.await;
        }
    })
    .await
    .unwrap_or(false)
}

/// Subscribe to global service changes on `rt` and return a `(Notify, Disposable)` pair.
fn subscribe_service_notify(rt: &NativeRuntime) -> (Arc<Notify>, cordis_core::Disposable) {
    let notify = Arc::new(Notify::new());
    let notify_c = Arc::clone(&notify);
    let sub = rt
        .ctx()
        .events()
        .on::<cordis_core::ServiceEvent, _>(
            move |_| {
                notify_c.notify_one();
                Ok(())
            },
            cordis_core::EventOptions::global(),
        )
        .expect("subscribe to service events");
    (notify, sub)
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

    // OS watches are registered synchronously before boot_with_env returns;
    // subscribe to service events and update .env.
    let (svc_notify, _svc_sub) = subscribe_service_notify(&rt);
    std::fs::write(&env_path, "APP_MODE=reloaded-mode\n").unwrap();

    let reloaded = wait_notified(&svc_notify, Duration::from_secs(5), || {
        tree_json(&rt).contains("reloaded-mode")
    })
    .await;
    assert!(
        reloaded,
        "expected .env change to reload interpolated config"
    );

    // Also update cordis.yml directly. Watch cordis.yml with a debounce slightly longer than
    // Include's default 50ms so Include's watcher marks dirty_read first, then synchronize via
    // Include::flush() (which only reconciles if Include's watcher marked dirty_read).
    let yml_fs = cordis_fs::Fs::new();
    let _yml_mount = yml_fs
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
    let yml_notify = Arc::new(Notify::new());
    let yml_notify_c = Arc::clone(&yml_notify);
    let yml_watcher = yml_fs
        .watch(
            dir_url,
            cordis_fs::WatchOptions {
                debounce_ms: Some(100),
                filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(
                    |rel: &str, _| rel.replace('\\', "/").ends_with("cordis.yml"),
                ))),
            },
        )
        .unwrap();
    let yml_unsub = yml_watcher.on_change(move |_| {
        yml_notify_c.notify_one();
    });

    std::fs::write(
        &cfg_path,
        "- id: env-check\n  name: \"@cordisjs/env\"\n  config:\n    mode: yml-updated-mode\n",
    )
    .unwrap();
    let yml_reloaded = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let notified = yml_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let _ = rt.include().flush().await;
            if tree_json(&rt).contains("yml-updated-mode") {
                return true;
            }
            notified.await;
        }
    })
    .await
    .unwrap_or(false);
    yml_unsub();
    yml_watcher.dispose();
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

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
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
        run_dev_with_shutdown(dev_opts, &penv_clone, async move {
            // Polled only after runtime boot, HMR server bind, and fs watches are ready.
            let _ = ready_tx.send(());
            let _ = rx.await;
        })
        .await
    });

    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("dev server startup timed out")
        .expect("dev server exited before becoming ready");

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("HMR server should accept connections immediately once ready");
    let req = format!(
        "GET {HMR_CLIENT_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "expected HTTP 200 from HMR client route, got: {resp}"
    );
    assert!(resp.contains("EventSource"));

    let _ = tx.send(());
    let exit_code = handle.await.unwrap().expect("clean dev shutdown");
    assert_eq!(exit_code, 0);

    // 3. --no-hmr does NOT bind the HMR port and shuts down cleanly.
    let (ready_tx2, ready_rx2) = tokio::sync::oneshot::channel::<()>();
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
        run_dev_with_shutdown(no_hmr_opts, &penv_clone2, async move {
            let _ = ready_tx2.send(());
            let _ = rx2.await;
        })
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), ready_rx2)
        .await
        .expect("no-hmr dev server startup timed out")
        .expect("no-hmr dev server exited before becoming ready");
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err(),
        "port must not be bound when --no-hmr is set"
    );
    let _ = tx2.send(());
    assert_eq!(handle2.await.unwrap().expect("clean no-hmr shutdown"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_watch_reloads_std_env_with_update_removal_and_rollback() {
    let dir = TempDir::new("watch-std-env");
    let cfg_path = dir.path().join("cordis.yml");
    let env_path = dir.path().join(".env");

    std::fs::write(
        &env_path,
        "APP_SECRET=initial-secret\nPROC_OVERRIDE=from-file\n",
    )
    .unwrap();
    // Note: no `${VAR}` interpolation in cordis.yml so Include does not recreate the
    // `@cordisjs/env` fiber; `std:env` must refresh via `EnvReloadRegistry`.
    std::fs::write(&cfg_path, "- id: env-svc\n  name: \"@cordisjs/env\"\n").unwrap();

    let mut cfg = base_worker_config(cfg_path.clone());
    cfg.watch = true;
    let svc = build_logger(&cfg).unwrap();
    let mut penv = BTreeMap::new();
    penv.insert("PROC_OVERRIDE".into(), "from-process".into());

    let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv))
        .await
        .expect("boot watch runtime");

    let try_get_std_env = |r: &NativeRuntime| {
        r.ctx()
            .get_named::<cordis_cli::env::LoadedEnv>("std:env")
            .or_else(|| {
                r.include()
                    .children()
                    .into_iter()
                    .find_map(|(_, f)| f.ctx().get_named::<cordis_cli::env::LoadedEnv>("std:env"))
            })
    };
    let get_std_env =
        |r: &NativeRuntime| try_get_std_env(r).expect("@cordisjs/env should provide std:env");

    let initial = get_std_env(&rt);
    assert_eq!(initial.env.get("APP_SECRET"), Some("initial-secret"));
    assert_eq!(
        initial.env.get("PROC_OVERRIDE"),
        Some("from-process"),
        "process env must take precedence over .env"
    );

    // 1. Update key in .env -> std:env reflects new value while process env still wins.
    let (svc_notify, _svc_sub) = subscribe_service_notify(&rt);
    std::fs::write(
        &env_path,
        "APP_SECRET=updated-secret\nPROC_OVERRIDE=from-file-v2\n",
    )
    .unwrap();

    let updated = wait_notified(&svc_notify, Duration::from_secs(5), || {
        try_get_std_env(&rt).is_some_and(|cur| cur.env.get("APP_SECRET") == Some("updated-secret"))
    })
    .await;
    assert!(updated, "expected std:env to reflect updated .env key");
    assert_eq!(
        get_std_env(&rt).env.get("PROC_OVERRIDE"),
        Some("from-process")
    );

    // 2. Remove APP_SECRET from .env and add ADDED_KEY -> std:env clears removed key.
    std::fs::write(&env_path, "ADDED_KEY=fresh-val\n").unwrap();
    let removed = wait_notified(&svc_notify, Duration::from_secs(5), || {
        try_get_std_env(&rt).is_some_and(|cur| {
            cur.env.get("ADDED_KEY") == Some("fresh-val") && cur.env.get("APP_SECRET").is_none()
        })
    })
    .await;
    assert!(
        removed,
        "expected std:env to clear removed .env key and expose added key"
    );

    // 3. Rollback on unreadable/invalid UTF-8 .env -> std:env preserves prior valid LoadedEnv.
    std::fs::write(&env_path, [0xff_u8, 0xfe_u8, 0x00_u8]).unwrap();
    rt.env_reload().reload_all().await;
    let after_bad_env = get_std_env(&rt);
    assert_eq!(
        after_bad_env.env.get("ADDED_KEY"),
        Some("fresh-val"),
        "invalid .env bytes must preserve prior std:env"
    );

    // 4. Rollback when include.refresh_with_env fails (malformed YAML) -> std:env skipped.
    std::fs::write(&cfg_path, ":::malformed: [yaml\n").unwrap();
    std::fs::write(&env_path, "ADDED_KEY=after-bad-yaml\n").unwrap();
    let mut bad_yaml_env = HashMap::new();
    bad_yaml_env.insert("ADDED_KEY".into(), "after-bad-yaml".into());
    assert!(
        rt.include()
            .refresh_with_env(Arc::new(bad_yaml_env))
            .await
            .is_err(),
        "malformed YAML must fail include.refresh_with_env"
    );
    let after_bad_yaml = get_std_env(&rt);
    assert_eq!(
        after_bad_yaml.env.get("ADDED_KEY"),
        Some("fresh-val"),
        "failed include.refresh_with_env must preserve prior std:env"
    );

    // 5. Recovery: restoring valid cordis.yml and .env resumes normal watch hot-reload.
    std::fs::write(&cfg_path, "- id: env-svc\n  name: \"@cordisjs/env\"\n").unwrap();
    std::fs::write(&env_path, "ADDED_KEY=recovered-val\n").unwrap();
    let recovered = wait_notified(&svc_notify, Duration::from_secs(5), || {
        try_get_std_env(&rt).is_some_and(|cur| cur.env.get("ADDED_KEY") == Some("recovered-val"))
    })
    .await;
    assert!(
        recovered,
        "expected watcher to recover and reload valid .env after rollback"
    );

    rt.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_watch_confines_env_watchers_to_config_dir() {
    let parent = TempDir::new("watch-confine");
    let config_dir = parent.path().join("app");
    let outside_dir = parent.path().join("outside");
    let nested_dir = config_dir.join("secrets");
    std::fs::create_dir_all(&nested_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let cfg_path = config_dir.join("cordis.yml");
    std::fs::write(&cfg_path, "[]\n").unwrap();

    let abs_outside = outside_dir.join("abs.env");
    let parent_outside = outside_dir.join("parent.env");
    let sym_outside = outside_dir.join("sym.env");
    let valid_nested = nested_dir.join("custom.env");
    std::fs::write(&abs_outside, "ABS=1\n").unwrap();
    std::fs::write(&parent_outside, "PARENT=1\n").unwrap();
    std::fs::write(&sym_outside, "SYM=1\n").unwrap();
    std::fs::write(&valid_nested, "NESTED=1\n").unwrap();

    let mut env_files = vec![
        abs_outside.to_string_lossy().into_owned(),
        "../outside/parent.env".to_string(),
        "bad\0.env".to_string(),
        "secrets/custom.env".to_string(),
    ];

    #[cfg(unix)]
    {
        let link_dir = config_dir.join("escape_link");
        std::os::unix::fs::symlink(&outside_dir, &link_dir).unwrap();
        env_files.push("escape_link/sym.env".to_string());
    }

    let log_path = parent.path().join("confinement.log");
    let mut cfg = base_worker_config(cfg_path);
    cfg.watch = true;
    cfg.log_file = Some(log_path.to_string_lossy().into_owned());
    cfg.env = EnvLoadOptions {
        mode: None,
        env_files,
        no_env: false,
        ..EnvLoadOptions::default()
    };

    let svc = build_logger(&cfg).unwrap();
    let penv = BTreeMap::new();
    let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv))
        .await
        .expect("boot watch runtime with mixed env candidates");

    let expected_nested = std::fs::canonicalize(&nested_dir)
        .unwrap()
        .join("custom.env");
    assert_eq!(
        rt.watched_env_paths(),
        std::slice::from_ref(&expected_nested),
        "only confined relative .env paths inside config_dir may be watched"
    );
    assert_eq!(
        rt.env_watch_count(),
        1,
        "only one OS watcher (for config_dir/secrets) should be registered"
    );

    svc.flush();
    let log_content = std::fs::read_to_string(&log_path).expect("log file written");
    assert!(
        log_content.contains("skipping .env watcher candidate"),
        "expected logger.warn for skipped escaping candidates, got:\n{log_content}"
    );

    rt.shutdown(None).await;
}

#[test]
fn watch_debouncer_enforces_max_wait_and_max_pending_overflow() {
    use std::time::Instant;

    use cordis_cli::worker::WatchDebouncer;

    let t0 = Instant::now();
    let mut deb =
        WatchDebouncer::with_limits(Duration::from_millis(50), Duration::from_millis(150), 2);

    // Continuous pushes every 30ms must cap deadline at t0 + 150ms.
    deb.push("a", t0);
    assert_eq!(deb.deadline(), Some(t0 + Duration::from_millis(50)));
    deb.push("a", t0 + Duration::from_millis(30));
    assert_eq!(deb.deadline(), Some(t0 + Duration::from_millis(80)));
    deb.push("a", t0 + Duration::from_millis(120));
    assert_eq!(deb.deadline(), Some(t0 + Duration::from_millis(150)));
    assert!(deb.drain_ready(t0 + Duration::from_millis(149)).is_none());

    let batch = deb
        .drain_ready(t0 + Duration::from_millis(150))
        .expect("batch ready at max_wait");
    assert_eq!(batch.items, vec!["a"]);
    assert!(!batch.overflowed);
    assert_eq!(deb.deadline(), None);

    // After draining, first_event_at resets so a new cycle gets a fresh max_wait window.
    let t1 = t0 + Duration::from_millis(200);
    deb.push("x", t1);
    deb.push("y", t1 + Duration::from_millis(10));
    // Re-pushing an existing key at capacity must NOT overflow.
    deb.push("x", t1 + Duration::from_millis(15));
    assert!(!deb.is_overflowed());
    assert_eq!(deb.pending_len(), 2);

    // Pushing a distinct key past max_pending rejects insertion and sets overflowed.
    deb.push("z", t1 + Duration::from_millis(20));
    assert!(deb.is_overflowed());
    assert_eq!(deb.pending_len(), 2);

    let batch2 = deb
        .drain_ready(t1 + Duration::from_millis(70))
        .expect("overflowed batch ready");
    assert!(batch2.overflowed);
    assert_eq!(batch2.items.len(), 2);
    assert!(!deb.is_overflowed());
    assert_eq!(deb.pending_len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_env_watcher_reloads_under_continuous_writes() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = TempDir::new("watch-env-starve");
    let cfg_path = dir.path().join("cordis.yml");
    let env_path = dir.path().join(".env");

    std::fs::write(&env_path, "APP_MODE=v0\n").unwrap();
    std::fs::write(
        &cfg_path,
        "- id: env-check\n  name: \"@cordisjs/env\"\n  config:\n    mode: ${APP_MODE}\n",
    )
    .unwrap();

    let mut cfg = base_worker_config(cfg_path);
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
    assert!(tree_json(&rt).contains("v0"));

    let (svc_notify, _svc_sub) = subscribe_service_notify(&rt);

    let stop_writing = Arc::new(AtomicBool::new(false));
    let stop_writing_c = Arc::clone(&stop_writing);
    let writer_done = Arc::new(AtomicBool::new(false));
    let writer_done_c = Arc::clone(&writer_done);
    let env_path_c = env_path.clone();
    let writer = tokio::spawn(async move {
        // Fault-injection pacing: write every 30ms (< 50ms debounce) until the test observes a
        // max_wait (250ms) reload, with a generous cap so this never flakes under load.
        for i in 1..=150u32 {
            if stop_writing_c.load(Ordering::Acquire) {
                break;
            }
            std::fs::write(&env_path_c, format!("APP_MODE=v{i}\n")).unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        writer_done_c.store(true, Ordering::Release);
    });

    // Writes arrive every 30ms (< 50ms debounce window); max_wait (250ms) must trigger a reload
    // while writes are still ongoing.
    let reloaded = wait_notified(&svc_notify, Duration::from_secs(5), || {
        !tree_json(&rt).contains("\"v0\"")
    })
    .await;
    assert!(
        reloaded,
        "env watcher should reload under continuous writes"
    );
    assert!(
        !writer_done.load(Ordering::Acquire),
        "expected .env reload to fire within max_wait while writes were still active"
    );

    stop_writing.store(true, Ordering::Release);
    writer.await.unwrap();
    std::fs::write(&env_path, "APP_MODE=v_final\n").unwrap();
    let converged = wait_notified(&svc_notify, Duration::from_secs(5), || {
        tree_json(&rt).contains("\"v_final\"")
    })
    .await;
    assert!(
        converged,
        "expected final .env value v_final after writes stop"
    );

    rt.shutdown(None).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_dev_rebuilds_under_continuous_source_writes() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = TempDir::new("run-dev-starve");
    let cfg_path = dir.path().join("cordis.yml");
    let src_dir = dir.path().join("plug-src");
    let src_file = src_dir.join("main.rs");
    let stub_wasm = dir.path().join("stub.wasm");
    let out_wasm = dir.path().join("plug.wasm");
    let build_log = dir.path().join("builds.log");

    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(&src_file, "// v0\n").unwrap();
    std::fs::write(&stub_wasm, build_static_plugin_wasm(b"v1", b"ev")).unwrap();

    let build_script = format!(
        "cp '{}' '{}' && echo built >> '{}'",
        stub_wasm.display(),
        out_wasm.display(),
        build_log.display()
    );
    std::fs::write(
        &cfg_path,
        format!(
            "- id: fast-plug\n  name: \"./plug.wasm\"\n  source: \"{}\"\n  build:\n    - \"sh\"\n    - \"-c\"\n    - \"{}\"\n",
            src_dir.display(),
            build_script,
        ),
    )
    .unwrap();

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let hmr_port = probe.local_addr().unwrap().port();
    drop(probe);

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let mut cfg = base_worker_config(cfg_path);
    cfg.allow_unsigned_wasm = true;
    let dev_opts = DevOptions {
        config: cfg,
        build: BuildRunOptions::default(),
        env: EnvLoadOptions::default(),
        debounce_ms: 160,
        hmr_port,
        no_hmr: false,
    };
    let penv = BTreeMap::new();
    let dev_handle = tokio::spawn(async move {
        run_dev_with_shutdown(dev_opts, &penv, async move {
            // Polled only after initial build, runtime boot, HMR server bind, and fs.watch setup.
            let _ = ready_tx.send(());
            let _ = shutdown_rx.await;
        })
        .await
    });

    let count_builds = || {
        std::fs::read_to_string(&build_log)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    };

    // Wait deterministically for initial build, runtime boot, HMR server, and source watchers.
    match tokio::time::timeout(Duration::from_secs(5), ready_rx).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => panic!("run_dev exited early: {:?}", dev_handle.await),
        Err(_) => panic!("expected initial dev build and HMR startup to complete"),
    }
    assert!(
        count_builds() >= 1,
        "initial build must have completed before dev server reached steady state"
    );

    // Watch builds.log via cordis_fs so rebuild detection is event-driven without polling sleeps.
    let log_fs = cordis_fs::Fs::new();
    let _log_mount = log_fs
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    let dir_url = url::Url::from_directory_path(dir.path()).unwrap();
    let build_notify = Arc::new(Notify::new());
    let build_notify_c = Arc::clone(&build_notify);
    let log_watcher = log_fs
        .watch(
            dir_url,
            cordis_fs::WatchOptions {
                debounce_ms: Some(10),
                filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(
                    |rel: &str, _| rel.replace('\\', "/").ends_with("builds.log"),
                ))),
            },
        )
        .unwrap();
    let log_unsub = log_watcher.on_change(move |_| {
        build_notify_c.notify_one();
    });

    // Fault-injection pacing: continuously write source file faster than debounce_ms (160ms)
    // until rebuild #2 fires via max_wait, with a generous cap so this never flakes under load.
    let stop_writing = Arc::new(AtomicBool::new(false));
    let stop_writing_c = Arc::clone(&stop_writing);
    let writer_done = Arc::new(AtomicBool::new(false));
    let writer_done_c = Arc::clone(&writer_done);
    let src_file_c = src_file.clone();
    let writer = tokio::spawn(async move {
        for i in 1..=100u32 {
            if stop_writing_c.load(Ordering::Acquire) {
                break;
            }
            std::fs::write(&src_file_c, format!("// v{i}\n")).unwrap();
            tokio::time::sleep(Duration::from_millis(70)).await;
        }
        writer_done_c.store(true, Ordering::Release);
    });

    let rebuilt = wait_notified(&build_notify, Duration::from_secs(5), || {
        count_builds() >= 2
    })
    .await;
    assert!(
        rebuilt,
        "dev rebuild loop should fire within max_wait under continuous writes"
    );
    assert!(
        !writer_done.load(Ordering::Acquire),
        "expected dev rebuild to fire within max_wait while source writes were still active"
    );

    stop_writing.store(true, Ordering::Release);
    writer.await.unwrap();
    log_unsub();
    log_watcher.dispose();
    let _ = shutdown_tx.send(());
    let exit_code = dev_handle.await.unwrap().expect("clean dev shutdown");
    assert_eq!(exit_code, 0);
}
