use std::collections::BTreeMap;

use cordis_cli::{
    EnvLoadOptions, IpcError, NativeRuntime, StartupError, StartupErrorKind, WorkerConfig,
    format_startup_error, load_cli_env_for_config, run_check_file_with_mode,
};
use cordis_logger::LoggerService;
use cordis_spec::ConfigValue;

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
