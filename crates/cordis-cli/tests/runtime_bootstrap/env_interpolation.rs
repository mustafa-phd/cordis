use std::collections::BTreeMap;
use std::time::Duration;

use cordis_cli::{
    DaemonConfig, EnvLoadOptions, IpcError, NativeRuntime, SignalKind, StartupError,
    StartupErrorKind, Supervisor, WorkerConfig, WorkerLaunchSpec, format_startup_error,
    load_cli_env_for_config, run_check_file_with_mode,
};
use cordis_logger::LoggerService;
use cordis_package_wasm::{
    EnvGetRequest, EnvGetResponse, SERVICE_ENV, SERVICE_VARIABLES, VariableGetRequest,
    VariableGetResponse, WasmRpcCallerContext, WasmRpcService, decode_postcard, encode_postcard,
};
use cordis_spec::ConfigValue;
use tokio::sync::mpsc;

use crate::harness::{TempWorkspace, build_config_echo_wasm};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_forwards_dotenv_cascade_into_include_matching_cordis_check() {
    let ws = TempWorkspace::new("runtime-env-interp");
    let config_path = ws.path().join("cordis.yml");
    let echo_wasm = ws.path().join("echo.wasm");
    std::fs::write(&echo_wasm, build_config_echo_wasm()).unwrap();

    std::fs::write(
        ws.path().join(".env"),
        "API_TOKEN=base-secret-value\nPLUGIN_PATH=./echo.wasm\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join(".env.staging"),
        "API_TOKEN=staging-secret-value\n",
    )
    .unwrap();
    std::fs::write(
        &config_path,
        "- id: echo\n  name: \"${PLUGIN_PATH}\"\n  config:\n    token: \"${API_TOKEN}\"\n    port: \"${PORT:-3000}\"\n    literal: \"$${API_TOKEN}\"\n",
    )
    .unwrap();

    let env_res = load_cli_env_for_config(
        config_path.to_str().unwrap(),
        &EnvLoadOptions {
            mode: Some("staging".to_owned()),
            env_files: Vec::new(),
            no_env: false,
        },
    )
    .expect("load .env cascade");

    // Verify `cordis check` passes with the exact same env snapshot and mode.
    let env_map = env_res.loaded.env.as_map();
    let check_report = run_check_file_with_mode(&config_path, Some("staging"), env_map, &[]);
    assert!(
        check_report.diagnostics.is_empty(),
        "expected cordis check to pass, diagnostics: {:?}",
        check_report.diagnostics
    );

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");
    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        mode: Some("staging".to_owned()),
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot_with_options(&config, &logger, Some(env_map), &[])
        .await
        .expect("NativeRuntime::boot_with_options should interpolate .env cascade");

    let eff = runtime.include().effective_tree();
    assert_eq!(eff.len(), 1);
    assert_eq!(
        eff[0].get("name"),
        Some(&ConfigValue::String("./echo.wasm".into()))
    );
    let cfg = eff[0].get("config").unwrap();
    assert_eq!(
        cfg.get("token"),
        Some(&ConfigValue::String("staging-secret-value".into()))
    );
    assert_eq!(cfg.get("port"), Some(&ConfigValue::String("3000".into())));
    assert_eq!(
        cfg.get("literal"),
        Some(&ConfigValue::String("${API_TOKEN}".into()))
    );

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_classifies_missing_env_var_as_env_interpolation_startup_error() {
    let ws = TempWorkspace::new("runtime-env-missing");
    let config_path = ws.path().join("cordis.yml");
    let echo_wasm = ws.path().join("echo.wasm");
    std::fs::write(&echo_wasm, build_config_echo_wasm()).unwrap();

    std::fs::write(
        &config_path,
        "- id: echo\n  name: ./echo.wasm\n  config:\n    present: \"${PRESENT_SECRET}\"\n    db: \"${DB_URL:?database url is required}\"\n",
    )
    .unwrap();

    let env_map = BTreeMap::from([(
        "PRESENT_SECRET".to_owned(),
        "never-leak-this-secret".to_owned(),
    )]);

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("test");
    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let err = match NativeRuntime::boot_with_options(&config, &logger, Some(&env_map), &[]).await {
        Ok(_) => panic!("missing required DB_URL must fail startup"),
        Err(err) => err,
    };

    match &err {
        IpcError::Io(io) => {
            let startup = io
                .get_ref()
                .and_then(|e| e.downcast_ref::<StartupError>())
                .expect("expected structured StartupError");
            assert_eq!(
                startup.kind,
                StartupErrorKind::EnvInterpolation {
                    path: "./cordis.yml".to_owned(),
                    keys: vec!["DB_URL".to_owned()],
                }
            );
        }
        other => panic!("expected IpcError::Io(StartupError), got {other:?}"),
    }

    let formatted = format_startup_error("cordis run", &err, Some("./cordis.yml"));
    assert!(formatted.contains("DB_URL"), "formatted: {formatted}");
    assert!(
        formatted.contains("database url is required"),
        "formatted: {formatted}"
    );
    assert!(
        formatted.contains("cordis check ./cordis.yml"),
        "formatted: {formatted}"
    );
    assert!(
        !formatted.contains("never-leak-this-secret"),
        "formatted startup error must never leak secret values: {formatted}"
    );

    // Also verify string-only IPC fallback emits actionable env interpolation hints.
    let ipc_err = IpcError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "failed to load config \"cordis.yml\": config load/reconcile error: environment variable interpolation error at $[0].config.db: missing environment variable DB_URL",
    ));
    let fallback_formatted = format_startup_error("cordis run", &ipc_err, Some("cordis.yml"));
    assert!(
        fallback_formatted.contains("environment variable interpolation failed"),
        "fallback: {fallback_formatted}"
    );
    assert!(
        fallback_formatted.contains("cordis check cordis.yml"),
        "fallback: {fallback_formatted}"
    );
}

async fn query_env_rpc(runtime: &NativeRuntime, key: &str) -> Option<String> {
    let svc = runtime
        .ctx()
        .get_named::<WasmRpcService>(SERVICE_ENV)
        .expect("SERVICE_ENV must be registered");
    let raw = svc
        .call_with_context(
            &WasmRpcCallerContext::host(),
            "get",
            encode_postcard(&EnvGetRequest {
                key: key.to_owned(),
            })
            .unwrap(),
        )
        .await
        .expect("env#get RPC should succeed");
    let resp: EnvGetResponse = decode_postcard(&raw).unwrap();
    resp.value
}

async fn query_var_rpc(runtime: &NativeRuntime, key: &str) -> Option<String> {
    let svc = runtime
        .ctx()
        .get_named::<WasmRpcService>(SERVICE_VARIABLES)
        .expect("SERVICE_VARIABLES must be registered");
    let raw = svc
        .call_with_context(
            &WasmRpcCallerContext::host(),
            "get",
            encode_postcard(&VariableGetRequest {
                key: key.to_owned(),
            })
            .unwrap(),
        )
        .await
        .expect("variables#get RPC should succeed");
    let resp: VariableGetResponse = decode_postcard(&raw).unwrap();
    resp.value
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_watches_dotenv_cascade_hot_reloads_and_falls_back_on_key_removal() {
    let ws = TempWorkspace::new("dotenv-live-reload");
    let config_path = ws.path().join("cordis.yml");
    let echo_wasm = ws.path().join("echo.wasm");
    std::fs::write(&echo_wasm, build_config_echo_wasm()).unwrap();

    std::fs::write(
        ws.path().join(".env"),
        "API_TOKEN=from-base\nEXTRA_FLAG=base-flag\n",
    )
    .unwrap();
    std::fs::write(ws.path().join(".env.local"), "API_TOKEN=from-local\n").unwrap();
    std::fs::write(ws.path().join(".env.staging"), "API_TOKEN=from-staging\n").unwrap();
    std::fs::write(
        ws.path().join(".env.staging.local"),
        "API_TOKEN=from-staging-local\n",
    )
    .unwrap();
    std::fs::write(
        &config_path,
        "- id: echo\n  name: ./echo.wasm\n  config:\n    token: \"${API_TOKEN}\"\n    flag: \"${EXTRA_FLAG:-default-flag}\"\n",
    )
    .unwrap();

    let env_opts = EnvLoadOptions {
        mode: Some("staging".to_owned()),
        env_files: Vec::new(),
        no_env: false,
    };
    let env_res = load_cli_env_for_config(config_path.to_str().unwrap(), &env_opts).unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("dotenv-watch");
    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        mode: Some("staging".to_owned()),
        env: env_opts,
        watch: true,
        env_allow: vec!["API_TOKEN".to_owned(), "EXTRA_FLAG".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime =
        NativeRuntime::boot_with_options(&config, &logger, Some(env_res.loaded.env.as_map()), &[])
            .await
            .expect("boot with .env watch should succeed");

    // Verify O(1) watched .env filename set tracks all 4 active mode candidates.
    for expected in [".env", ".env.local", ".env.staging", ".env.staging.local"] {
        assert!(
            runtime.watched_env_names().contains(expected),
            "expected {expected} in watched_env_names: {:?}",
            runtime.watched_env_names()
        );
    }

    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .unwrap()
            .get("token"),
        Some(&ConfigValue::String("from-staging-local".into()))
    );
    assert_eq!(
        query_env_rpc(&runtime, "API_TOKEN").await.as_deref(),
        Some("from-staging-local")
    );
    assert_eq!(
        query_var_rpc(&runtime, "API_TOKEN").await.as_deref(),
        Some("from-staging-local")
    );

    // 1. Edit `.env.staging.local` on disk -> live reload without modifying `cordis.yml`.
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::write(
        ws.path().join(".env.staging.local"),
        "API_TOKEN=updated-staging-local\n",
    )
    .unwrap();

    tokio::time::timeout(Duration::from_secs(5), runtime.next_watch_event(&logger))
        .await
        .expect("editing .env.staging.local should trigger watch reload");

    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .unwrap()
            .get("token"),
        Some(&ConfigValue::String("updated-staging-local".into()))
    );
    assert_eq!(
        query_env_rpc(&runtime, "API_TOKEN").await.as_deref(),
        Some("updated-staging-local")
    );
    assert_eq!(
        query_var_rpc(&runtime, "API_TOKEN").await.as_deref(),
        Some("updated-staging-local")
    );

    // 2. Remove `API_TOKEN` from `.env.staging.local` -> falls back to `.env.staging`.
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::write(ws.path().join(".env.staging.local"), "").unwrap();

    tokio::time::timeout(Duration::from_secs(5), runtime.next_watch_event(&logger))
        .await
        .expect("clearing .env.staging.local should trigger watch reload");

    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .unwrap()
            .get("token"),
        Some(&ConfigValue::String("from-staging".into()))
    );
    assert_eq!(
        query_env_rpc(&runtime, "API_TOKEN").await.as_deref(),
        Some("from-staging")
    );
    assert_eq!(
        query_var_rpc(&runtime, "API_TOKEN").await.as_deref(),
        Some("from-staging")
    );

    // 3. Remove `EXTRA_FLAG` from `.env` -> disappears from bridges and uses YAML default.
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::write(ws.path().join(".env"), "API_TOKEN=from-base\n").unwrap();

    tokio::time::timeout(Duration::from_secs(5), runtime.next_watch_event(&logger))
        .await
        .expect("removing EXTRA_FLAG from .env should trigger watch reload");

    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .unwrap()
            .get("flag"),
        Some(&ConfigValue::String("default-flag".into()))
    );
    assert_eq!(query_env_rpc(&runtime, "EXTRA_FLAG").await, None);
    assert_eq!(query_var_rpc(&runtime, "EXTRA_FLAG").await, None);

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_dotenv_reload_rolls_back_on_missing_var_and_emits_secret_safe_warnings() {
    let ws = TempWorkspace::new("dotenv-rollback");
    let config_path = ws.path().join("cordis.yml");
    let echo_wasm = ws.path().join("echo.wasm");
    std::fs::write(&echo_wasm, build_config_echo_wasm()).unwrap();

    std::fs::write(
        ws.path().join(".env"),
        "API_TOKEN=initial-secret-999\nREQUIRED_URL=https://v1.example\n",
    )
    .unwrap();
    std::fs::write(
        &config_path,
        "- id: echo\n  name: ./echo.wasm\n  config:\n    token: \"${API_TOKEN}\"\n    url: \"${REQUIRED_URL:?url is required}\"\n",
    )
    .unwrap();

    let env_opts = EnvLoadOptions::default();
    let env_res = load_cli_env_for_config(config_path.to_str().unwrap(), &env_opts).unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("dotenv-rollback");

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        env: env_opts,
        watch: true,
        env_allow: vec!["API_TOKEN".to_owned(), "REQUIRED_URL".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime =
        NativeRuntime::boot_with_options(&config, &logger, Some(env_res.loaded.env.as_map()), &[])
            .await
            .expect("initial boot should succeed");

    // Save a `.env` with a parse issue AND missing REQUIRED_URL + new secret value.
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::write(
        ws.path().join(".env"),
        "MALFORMED_LINE_WITHOUT_EQUALS\nAPI_TOKEN=never-leak-v2-secret\n",
    )
    .unwrap();

    tokio::time::timeout(Duration::from_secs(5), runtime.next_watch_event(&logger))
        .await
        .expect("broken .env save should trigger reload attempt");

    // Previous active config tree and WASM bridges MUST remain intact!
    let cfg = runtime.include().effective_tree()[0]
        .get("config")
        .unwrap()
        .clone();
    assert_eq!(
        cfg.get("url"),
        Some(&ConfigValue::String("https://v1.example".into()))
    );
    assert_eq!(
        cfg.get("token"),
        Some(&ConfigValue::String("initial-secret-999".into()))
    );
    assert_eq!(
        query_env_rpc(&runtime, "API_TOKEN").await.as_deref(),
        Some("initial-secret-999")
    );
    assert_eq!(
        query_var_rpc(&runtime, "API_TOKEN").await.as_deref(),
        Some("initial-secret-999")
    );

    let warnings = logger_service
        .buffer_snapshot()
        .into_iter()
        .map(|msg| format!("{:?}", msg.args))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        warnings.contains("cordis warning: .env parse issue"),
        "expected secret-safe parse warning via format_env_parse_warning, got: {warnings}"
    );
    assert!(
        warnings.contains("REQUIRED_URL"),
        "expected missing REQUIRED_URL warning, got: {warnings}"
    );
    assert!(
        !warnings.contains("initial-secret-999") && !warnings.contains("never-leak-v2-secret"),
        "reload warnings must never leak raw .env secret values: {warnings}"
    );

    // Saving a valid `.env` recovers automatically.
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::write(
        ws.path().join(".env"),
        "API_TOKEN=recovered-secret-v3\nREQUIRED_URL=https://v2.example\n",
    )
    .unwrap();

    tokio::time::timeout(Duration::from_secs(5), runtime.next_watch_event(&logger))
        .await
        .expect("valid .env save should recover");

    let cfg_v2 = runtime.include().effective_tree()[0]
        .get("config")
        .unwrap()
        .clone();
    assert_eq!(
        cfg_v2.get("url"),
        Some(&ConfigValue::String("https://v2.example".into()))
    );
    assert_eq!(
        query_env_rpc(&runtime, "API_TOKEN").await.as_deref(),
        Some("recovered-secret-v3")
    );
    assert_eq!(
        query_var_rpc(&runtime, "API_TOKEN").await.as_deref(),
        Some("recovered-secret-v3")
    );

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_no_env_watches_zero_dotenv_files_and_ignores_edits() {
    let ws = TempWorkspace::new("dotenv-no-env");
    let config_path = ws.path().join("cordis.yml");
    let echo_wasm = ws.path().join("echo.wasm");
    std::fs::write(&echo_wasm, build_config_echo_wasm()).unwrap();

    std::fs::write(ws.path().join(".env"), "NO_ENV_TEST_KEY=from-dotenv\n").unwrap();
    std::fs::write(
        &config_path,
        "- id: echo\n  name: ./echo.wasm\n  config:\n    val: \"${NO_ENV_TEST_KEY:-fallback}\"\n",
    )
    .unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("no-env");
    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        env: EnvLoadOptions {
            mode: None,
            env_files: Vec::new(),
            no_env: true,
        },
        watch: true,
        env_allow: vec!["NO_ENV_TEST_KEY".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime = NativeRuntime::boot_with_options(&config, &logger, None, &[])
        .await
        .expect("boot with --no-env should succeed");

    assert!(
        runtime.watched_env_names().is_empty(),
        "--no-env must watch zero .env files, got: {:?}",
        runtime.watched_env_names()
    );
    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .unwrap()
            .get("val"),
        Some(&ConfigValue::String("fallback".into()))
    );

    // Edit `.env` on disk -> watcher MUST ignore it.
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::write(ws.path().join(".env"), "NO_ENV_TEST_KEY=edited-dotenv\n").unwrap();

    let watch_res = tokio::time::timeout(
        Duration::from_millis(250),
        runtime.next_watch_event(&logger),
    )
    .await;
    assert!(
        watch_res.is_err(),
        "--no-env must ignore .env edits on disk"
    );

    // Manual `reload_config` (`r` shortcut) MUST also respect `--no-env`.
    assert!(runtime.reload_config(&logger).await);
    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .unwrap()
            .get("val"),
        Some(&ConfigValue::String("fallback".into()))
    );
    assert_eq!(query_env_rpc(&runtime, "NO_ENV_TEST_KEY").await, None);

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_runtime_manual_reload_config_and_explicit_env_file_watch() {
    let ws = TempWorkspace::new("dotenv-explicit-and-manual");
    let secrets_dir = ws.path().join("secrets");
    std::fs::create_dir_all(&secrets_dir).unwrap();
    let custom_env_path = secrets_dir.join("custom.env");
    let config_path = ws.path().join("cordis.yml");
    let echo_wasm = ws.path().join("echo.wasm");
    std::fs::write(&echo_wasm, build_config_echo_wasm()).unwrap();

    std::fs::write(&custom_env_path, "CUSTOM_ENDPOINT=https://initial.local\n").unwrap();
    std::fs::write(
        &config_path,
        "- id: echo\n  name: ./echo.wasm\n  config:\n    endpoint: \"${CUSTOM_ENDPOINT}\"\n",
    )
    .unwrap();

    let env_opts = EnvLoadOptions {
        mode: None,
        env_files: vec!["secrets/custom.env".to_owned()],
        no_env: false,
    };
    let env_res = load_cli_env_for_config(config_path.to_str().unwrap(), &env_opts).unwrap();

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("explicit-env");
    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        env: env_opts.clone(),
        watch: true,
        env_allow: vec!["CUSTOM_ENDPOINT".to_owned()],
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };

    let mut runtime =
        NativeRuntime::boot_with_options(&config, &logger, Some(env_res.loaded.env.as_map()), &[])
            .await
            .expect("boot with explicit --env-file should succeed");

    assert!(
        runtime.watched_env_names().contains("secrets/custom.env"),
        "expected explicit --env-file in watched_env_names: {:?}",
        runtime.watched_env_names()
    );

    // 1. Out-of-directory explicit `--env-file` edit triggers watch reload.
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::write(&custom_env_path, "CUSTOM_ENDPOINT=https://watched.local\n").unwrap();

    tokio::time::timeout(Duration::from_secs(5), runtime.next_watch_event(&logger))
        .await
        .expect("editing out-of-dir --env-file should trigger reload");

    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .unwrap()
            .get("endpoint"),
        Some(&ConfigValue::String("https://watched.local".into()))
    );
    assert_eq!(
        query_env_rpc(&runtime, "CUSTOM_ENDPOINT").await.as_deref(),
        Some("https://watched.local")
    );

    // 2. Manual `reload_config` (`r` shortcut in `cordis dev` / in-process watch) re-evaluates `.env`.
    std::fs::write(&custom_env_path, "CUSTOM_ENDPOINT=https://manual-r.local\n").unwrap();
    assert!(runtime.reload_config(&logger).await);
    assert_eq!(
        runtime.include().effective_tree()[0]
            .get("config")
            .unwrap()
            .get("endpoint"),
        Some(&ConfigValue::String("https://manual-r.local".into()))
    );
    assert_eq!(
        query_var_rpc(&runtime, "CUSTOM_ENDPOINT").await.as_deref(),
        Some("https://manual-r.local")
    );

    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervised_worker_carries_env_load_options_and_reloads_dotenv_in_watch_mode() {
    let ws = TempWorkspace::new("supervised-dotenv-watch");
    let config_path = ws.path().join("cordis.yml");
    let echo_wasm = ws.path().join("echo.wasm");
    std::fs::write(&echo_wasm, build_config_echo_wasm()).unwrap();

    std::fs::write(
        ws.path().join(".env"),
        "CORDIS_SUPERVISED_WATCH_VAR=from-base\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join(".env.staging"),
        "CORDIS_SUPERVISED_WATCH_VAR=from-staging\n",
    )
    .unwrap();
    std::fs::write(
        &config_path,
        "- id: echo\n  name: ./echo.wasm\n  config:\n    val: \"${CORDIS_SUPERVISED_WATCH_VAR}\"\n",
    )
    .unwrap();

    let (tx, rx) = mpsc::unbounded_channel();
    let staging_local_path = ws.path().join(".env.staging.local");
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = std::fs::write(
            &staging_local_path,
            "CORDIS_SUPERVISED_WATCH_VAR=from-staging-local-hot\n",
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = tx.send(SignalKind::SigTerm);
    });

    let config = WorkerConfig {
        base_url: Some(ws.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_owned(),
        mode: Some("staging".to_owned()),
        env: EnvLoadOptions {
            mode: Some("staging".to_owned()),
            env_files: Vec::new(),
            no_env: false,
        },
        watch: true,
        allow_unsigned_wasm: true,
        daemon: DaemonConfig {
            enabled: true,
            auto_restart: false,
            heartbeat_interval_ms: Some(50),
            heartbeat_timeout_ms: Some(1_000),
            ..DaemonConfig::default()
        },
        ..WorkerConfig::default()
    };

    let bin = env!("CARGO_BIN_EXE_cordis");
    let spec = WorkerLaunchSpec::new(bin);

    let outcome = Supervisor::new(config, spec)
        .with_signal_receiver(rx)
        .run()
        .await
        .expect("supervised worker with EnvLoadOptions and watch mode should run cleanly");
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.spawns, 1);
    assert_eq!(outcome.heartbeat_timeouts, 0);
}
