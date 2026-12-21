use std::collections::BTreeMap;

use cordis_cli::CliError;
use cordis_cli::{
    CORDIS_VERSION, CliAction, ConfigBootstrap, DEFAULT_MAX_FRAME_SIZE, DaemonConfig,
    EXIT_CODE_FATAL, EXIT_CODE_RELOAD, EnvLoadOptions, ExitDecision, ExitPayload, FRAME_HEADER_LEN,
    HeartbeatPayload, IpcError, IpcMessage, SharedState, SignalKind, StartPayload,
    SupervisorPolicy, WorkerConfig, WorkerExitStatus, decode_frame, encode_frame, extra_env_pairs,
    load_cli_env_with_reader, parse_args, validate_wasm_plugin_path,
};

fn args(slice: &[&str]) -> Vec<String> {
    slice.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn cli_parses_version_and_help() {
    let v_long = parse_args(&args(&["--version"]), WorkerConfig::default(), false).unwrap();
    assert_eq!(
        v_long,
        CliAction::Output(format!("cordis {CORDIS_VERSION}"))
    );

    let v_short = parse_args(&args(&["-v"]), WorkerConfig::default(), false).unwrap();
    assert_eq!(
        v_short,
        CliAction::Output(format!("cordis {CORDIS_VERSION}"))
    );

    let help = parse_args(&args(&["help"]), WorkerConfig::default(), false).unwrap();
    match help {
        CliAction::Output(text) => {
            assert!(text.contains("run"));
            assert!(text.contains("help"));
        }
        other => panic!("expected help output, got {other:?}"),
    }

    let root_help = parse_args(&args(&["--help"]), WorkerConfig::default(), false).unwrap();
    match root_help {
        CliAction::Output(text) => {
            assert!(text.contains("--version"));
            assert!(text.contains("run"));
        }
        other => panic!("expected --help output, got {other:?}"),
    }
}

#[test]
fn cli_parses_run_flags_and_rejects_node_specific_flags() {
    // Default `run`
    let default_run = parse_args(&args(&["run"]), WorkerConfig::default(), false).unwrap();
    match default_run {
        CliAction::Run(run) => {
            assert_eq!(run.config.path, "./cordis.yml");
            assert!(!run.config.daemon.enabled);
            assert!(!run.config.watch);
            assert!(!run.in_process);
        }
        other => panic!("expected Run, got {other:?}"),
    }

    // `run app.yml -d -w --log-level debug`
    let full_run = parse_args(
        &args(&["run", "app.yml", "-d", "-w", "--log-level", "debug"]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match full_run {
        CliAction::Run(run) => {
            assert_eq!(run.config.path, "app.yml");
            assert!(run.config.daemon.enabled);
            assert!(run.config.watch);
            assert!(!run.in_process);
            assert_eq!(run.config.log_level.as_deref(), Some("debug"));
        }
        other => panic!("expected Run, got {other:?}"),
    }

    // `--in-process` disables daemon supervision even when `-d` is passed
    let in_proc = parse_args(
        &args(&["run", "--daemon", "--in-process", "--log-level", "warn"]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match in_proc {
        CliAction::Run(run) => {
            assert!(run.in_process);
            assert!(!run.config.daemon.enabled);
            assert_eq!(run.config.log_level.as_deref(), Some("warn"));
        }
        other => panic!("expected Run, got {other:?}"),
    }

    // Invalid log level is rejected
    let invalid_level = parse_args(
        &args(&["run", "--log-level", "verbose"]),
        WorkerConfig::default(),
        false,
    );
    assert!(matches!(invalid_level, Err(CliError::Syntax(_))));

    // Node.js flags `--inspect` and `--expose-internals` must NOT be accepted
    assert!(matches!(
        parse_args(&args(&["run", "--inspect"]), WorkerConfig::default(), false),
        Err(CliError::Syntax(_))
    ));
    assert!(matches!(
        parse_args(
            &args(&["run", "--expose-internals"]),
            WorkerConfig::default(),
            false
        ),
        Err(CliError::Syntax(_))
    ));
}

#[test]
fn wasm_only_plugin_policy_rejects_native_addons() {
    assert!(validate_wasm_plugin_path("./plugins/echo.wasm").is_ok());
    assert!(validate_wasm_plugin_path("/opt/cordis/mod.WASM").is_ok());

    for forbidden in [
        "addon.node",
        "libplugin.so",
        "libplugin.dylib",
        "plugin.dll",
        "script.js",
        "",
    ] {
        assert!(
            validate_wasm_plugin_path(forbidden).is_err(),
            "expected {forbidden:?} to be rejected"
        );
    }

    let mut cfg = WorkerConfig::default();
    cfg.wasm_plugins.push("native.so".to_string());
    let res = parse_args(&args(&["run"]), cfg, false);
    assert!(matches!(res, Err(CliError::Runtime(_))));

    // Repeatable `--wasm <path>` populates `WorkerConfig.wasm_plugins`.
    let with_wasm = parse_args(
        &args(&[
            "run",
            "./app.yml",
            "--wasm",
            "./plugins/a.wasm",
            "--wasm",
            "./plugins/b.wasm",
        ]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match with_wasm {
        CliAction::Run(run) => {
            assert_eq!(run.config.path, "./app.yml");
            assert_eq!(
                run.config.wasm_plugins,
                vec![
                    "./plugins/a.wasm".to_string(),
                    "./plugins/b.wasm".to_string()
                ]
            );
        }
        other => panic!("expected Run, got {other:?}"),
    }

    // `--wasm` rejects forbidden native addons immediately at CLI parse time.
    for forbidden in [
        "addon.node",
        "lib.so",
        "lib.dylib",
        "mod.dll",
        "ext.pyd",
        "mod.sl",
    ] {
        let res = parse_args(
            &args(&["run", "--wasm", forbidden]),
            WorkerConfig::default(),
            false,
        );
        assert!(
            matches!(res, Err(CliError::Runtime(_))),
            "expected --wasm {forbidden} to fail validation"
        );
    }

    // Bare `--wasm` without a path value is rejected.
    let missing_wasm = parse_args(
        &args(&["run", "--wasm", "--watch"]),
        WorkerConfig::default(),
        false,
    );
    assert!(matches!(missing_wasm, Err(CliError::Runtime(_))));

    // `--wasm-inject` and `--env-allow` parse comma-separated and repeated values.
    let cap_action = parse_args(
        &args(&[
            "run",
            "--wasm",
            "./demo.wasm",
            "--wasm-inject",
            "logger,env",
            "--wasm-inject=timer",
            "--env-allow",
            "PUBLIC_A,PUBLIC_B",
            "--env-allow=PUBLIC_C",
        ]),
        WorkerConfig::default(),
        false,
    )
    .expect("parse --wasm-inject and --env-allow");
    match cap_action {
        CliAction::Run(opts) => {
            assert_eq!(opts.config.wasm_plugins, vec!["./demo.wasm".to_string()]);
            assert_eq!(
                opts.config.wasm_inject,
                vec!["logger".to_string(), "env".to_string(), "timer".to_string()]
            );
            assert_eq!(
                opts.config.env_allow,
                vec![
                    "PUBLIC_A".to_string(),
                    "PUBLIC_B".to_string(),
                    "PUBLIC_C".to_string()
                ]
            );
        }
        other => panic!("expected Run action, got {other:?}"),
    }
}

#[test]
fn postcard_ipc_roundtrips_all_message_types_and_enforces_frame_limits() {
    let mut entries = BTreeMap::new();
    entries.insert("counter".to_string(), vec![1, 2, 3, 4]);
    let shared = SharedState {
        start_time_ms: 1_700_000_000_000,
        entries,
    };

    let messages = vec![
        IpcMessage::ConfigBootstrap(ConfigBootstrap {
            config: WorkerConfig {
                base_url: Some("file:///srv/cordis/".to_string()),
                path: "./custom.yml".to_string(),
                mode: Some("production".to_string()),
                daemon: DaemonConfig {
                    enabled: true,
                    heartbeat_interval_ms: Some(250),
                    heartbeat_timeout_ms: Some(1_000),
                    ..DaemonConfig::default()
                },
                watch: true,
                log_level: Some("info,http=debug,http:client=warn".to_string()),
                wasm_plugins: vec!["plugin.wasm".to_string()],
                wasm_manifests: Vec::new(),
                wasm_inject: vec!["logger".to_string(), "env".to_string()],
                allow_unsigned_wasm: false,
                allow_loopback_http: false,
                trust_keys: Vec::new(),
                log_format: Some(cordis_logger::OutputFormat::Json),
                log_file: Some("/var/log/cordis/app.ndjson".to_string()),
                log_rotate: Some("size:10mb".to_string()),
                log_max_files: Some(5),
                env_allow: vec!["PUBLIC_API".to_string()],
                plugin_builds: vec![cordis_cli::PluginBuildConfig {
                    id: Some("demo".to_string()),
                    source: "./plugins/demo".to_string(),
                    watch: vec!["src".to_string()],
                    watch_ignore: Vec::new(),
                    watch_extensions: Vec::new(),
                    build: vec![
                        "cargo".to_string(),
                        "build".to_string(),
                        "--target".to_string(),
                        "wasm32-wasip2".to_string(),
                    ],
                    output: "./plugins/demo.wasm".to_string(),
                    artifact: None,
                }],
            },
            shared: shared.clone(),
        }),
        IpcMessage::Start(StartPayload {
            daemon: DaemonConfig {
                enabled: true,
                ..DaemonConfig::default()
            },
        }),
        IpcMessage::Shared(shared),
        IpcMessage::Heartbeat(HeartbeatPayload {
            timestamp_ms: 1_700_000_000_500,
        }),
        IpcMessage::Exit(ExitPayload {
            signal: Some(SignalKind::SigTerm),
            reason: Some("graceful shutdown".to_string()),
        }),
    ];

    for msg in &messages {
        let frame = encode_frame(msg, DEFAULT_MAX_FRAME_SIZE).unwrap();
        let (decoded, consumed) = decode_frame(&frame, DEFAULT_MAX_FRAME_SIZE).unwrap();
        assert_eq!(consumed, frame.len());
        assert_eq!(&decoded, msg);
    }

    // Zero-length frame is rejected.
    let zero_header = 0u32.to_be_bytes();
    assert!(matches!(
        decode_frame(&zero_header, DEFAULT_MAX_FRAME_SIZE),
        Err(IpcError::EmptyFrame)
    ));

    // Malformed giant length prefix is rejected BEFORE any payload allocation.
    let huge_header = u32::MAX.to_be_bytes();
    assert!(matches!(
        decode_frame(&huge_header, 1024),
        Err(IpcError::FrameTooLarge { max: 1024, .. })
    ));

    // Encode rejects payload exceeding max_frame_size.
    let big_msg = IpcMessage::Exit(ExitPayload {
        signal: None,
        reason: Some("x".repeat(512)),
    });
    assert!(matches!(
        encode_frame(&big_msg, 64),
        Err(IpcError::FrameTooLarge { max: 64, .. })
    ));

    // Truncated header & truncated payload.
    assert!(matches!(
        decode_frame(&[0, 1], DEFAULT_MAX_FRAME_SIZE),
        Err(IpcError::TruncatedFrame {
            expected: FRAME_HEADER_LEN,
            actual: 2
        })
    ));
    let mut partial = encode_frame(&messages[3], DEFAULT_MAX_FRAME_SIZE).unwrap();
    partial.pop();
    assert!(matches!(
        decode_frame(&partial, DEFAULT_MAX_FRAME_SIZE),
        Err(IpcError::TruncatedFrame { .. })
    ));
}

#[test]
fn supervisor_policy_enforces_exit_codes_stability_and_exponential_backoff() {
    let daemon = DaemonConfig {
        enabled: true,
        auto_restart: true,
        restart_delay_ms: 100,
        max_restart_delay_ms: 350,
        backoff_multiplier: 2.0,
        max_restarts: 3,
        crash_window_ms: 10_000,
        stability_threshold_ms: 5_000,
        ..DaemonConfig::default()
    };
    let mut policy = SupervisorPolicy::new(daemon);

    // Worker exiting before Start never restarts.
    let pre_start = policy.evaluate_exit(
        WorkerExitStatus {
            code: Some(1),
            signal: None,
            started: false,
            uptime_ms: None,
            exiting: false,
            heartbeat_timed_out: false,
        },
        1_000,
    );
    assert!(matches!(pre_start, ExitDecision::Stop { exit_code: 1, .. }));

    // Exit code 51 reloads immediately without incrementing crash count.
    let reload = policy.evaluate_exit(
        WorkerExitStatus {
            code: Some(EXIT_CODE_RELOAD),
            signal: None,
            started: true,
            uptime_ms: Some(200),
            exiting: false,
            heartbeat_timed_out: false,
        },
        2_000,
    );
    assert_eq!(reload, ExitDecision::RestartImmediate);
    assert_eq!(policy.crash_count(), 0);

    // Exit code 52 stops cleanly with exit code 52.
    let fatal = policy.evaluate_exit(
        WorkerExitStatus {
            code: Some(EXIT_CODE_FATAL),
            signal: None,
            started: true,
            uptime_ms: Some(200),
            exiting: false,
            heartbeat_timed_out: false,
        },
        3_000,
    );
    assert!(matches!(
        fatal,
        ExitDecision::Stop {
            exit_code: EXIT_CODE_FATAL,
            ..
        }
    ));

    // Exponential backoff: 100ms -> 200ms -> 350ms (capped) -> Stop on 4th crash (> max_restarts=3).
    let crash = WorkerExitStatus {
        code: Some(1),
        signal: None,
        started: true,
        uptime_ms: Some(100),
        exiting: false,
        heartbeat_timed_out: false,
    };
    assert_eq!(
        policy.evaluate_exit(crash, 4_000),
        ExitDecision::RestartAfter { delay_ms: 100 }
    );
    assert_eq!(
        policy.evaluate_exit(crash, 4_500),
        ExitDecision::RestartAfter { delay_ms: 200 }
    );
    assert_eq!(
        policy.evaluate_exit(crash, 5_000),
        ExitDecision::RestartAfter { delay_ms: 350 }
    );
    assert!(matches!(
        policy.evaluate_exit(crash, 5_500),
        ExitDecision::Stop { exit_code: 1, .. }
    ));

    // Stability threshold resets crash count when uptime >= stability_threshold_ms.
    let stable_crash = WorkerExitStatus {
        code: Some(1),
        signal: None,
        started: true,
        uptime_ms: Some(5_000),
        exiting: false,
        heartbeat_timed_out: false,
    };
    assert_eq!(
        policy.evaluate_exit(stable_crash, 12_000),
        ExitDecision::RestartAfter { delay_ms: 100 }
    );
    assert_eq!(policy.crash_count(), 1);

    // Heartbeat timeout SIGKILL restarts when auto_restart is enabled.
    let hb_kill = WorkerExitStatus {
        code: None,
        signal: Some(SignalKind::SigKill),
        started: true,
        uptime_ms: Some(5_000),
        exiting: false,
        heartbeat_timed_out: true,
    };
    assert_eq!(
        policy.evaluate_exit(hb_kill, 18_000),
        ExitDecision::RestartAfter { delay_ms: 100 }
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn async_ipc_stream_reads_and_rejects_oversized_frames() {
    use cordis_cli::ipc::async_io::{into_message_stream, write_frame};
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;

    let (mut client, server) = tokio::io::duplex(4096);
    let m1 = IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: 111 });
    let m2 = IpcMessage::Exit(ExitPayload {
        signal: Some(SignalKind::SigInt),
        reason: None,
    });

    write_frame(&mut client, &m1, 1024).await.unwrap();
    write_frame(&mut client, &m2, 1024).await.unwrap();
    // Write an oversized 2048-byte length prefix without payload.
    client.write_all(&2048u32.to_be_bytes()).await.unwrap();
    drop(client);

    let mut stream = Box::pin(into_message_stream(server, 1024));
    assert_eq!(stream.next().await.unwrap().unwrap(), m1);
    assert_eq!(stream.next().await.unwrap().unwrap(), m2);
    let err = stream.next().await.unwrap().unwrap_err();
    assert!(matches!(
        err,
        IpcError::FrameTooLarge {
            len: 2048,
            max: 1024
        }
    ));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn async_ipc_read_frame_rejects_zero_length_frame() {
    use cordis_cli::ipc::async_io::read_frame;
    use tokio::io::AsyncWriteExt;

    let (mut client, mut server) = tokio::io::duplex(64);
    client.write_all(&0u32.to_be_bytes()).await.unwrap();
    drop(client);

    let err = read_frame(&mut server, DEFAULT_MAX_FRAME_SIZE)
        .await
        .unwrap_err();
    assert!(matches!(err, IpcError::EmptyFrame));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn startup_error_formatting_includes_actionable_recovery_hints() {
    use cordis_cli::format_startup_error;

    // 1. Missing config file (ErrorKind::NotFound)
    let missing_err = IpcError::Io(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "failed to load config \"./cordis.yml\": file not found",
    ));
    let missing_msg = format_startup_error("cordis error", &missing_err, Some("./cordis.yml"));
    assert!(missing_msg.contains("cordis error:"));
    assert!(missing_msg.contains("create-cordis"));
    assert!(missing_msg.contains("cordis run <path/to/cordis.yml>"));
    assert!(missing_msg.contains("cordis doctor"));

    // 2. Port bind / AddrInUse error
    let bind_err = IpcError::Io(std::io::Error::new(
        std::io::ErrorKind::AddrInUse,
        "failed to bind 127.0.0.1:5140: Address already in use",
    ));
    let bind_msg = format_startup_error("cordis error", &bind_err, Some("./cordis.yml"));
    assert!(bind_msg.contains("already in use"));
    assert!(bind_msg.contains("max_port"));
    assert!(bind_msg.contains("cordis doctor"));

    // 3. Invalid YAML / config load failure
    let yaml_err = IpcError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "failed to load config \"./broken.yml\": invalid YAML syntax",
    ));
    let yaml_msg = format_startup_error("cordis error", &yaml_err, Some("./broken.yml"));
    assert!(yaml_msg.contains("cordis check ./broken.yml"));
    assert!(yaml_msg.contains("cordis doctor"));

    // 4. Permission denied
    let perm_err = IpcError::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "permission denied opening socket",
    ));
    let perm_msg = format_startup_error("cordis supervisor error", &perm_err, None);
    assert!(perm_msg.contains("permissions"));
    assert!(perm_msg.contains("cordis doctor"));

    // 5. Typed MissingWasmPlugin never blames cordis.yml and suggests wasm32-wasip2
    let missing_wasm = cordis_cli::StartupError {
        kind: cordis_cli::StartupErrorKind::MissingWasmPlugin {
            path: "./plugins/auth.wasm".to_string(),
        },
        message: "failed to compile --wasm plugin \"./plugins/auth.wasm\": No such file"
            .to_string(),
    }
    .into_ipc_error(std::io::ErrorKind::NotFound);
    let wasm_msg = format_startup_error("cordis error", &missing_wasm, Some("./cordis.yml"));
    assert!(wasm_msg.contains("./plugins/auth.wasm"));
    assert!(wasm_msg.contains("wasm32-wasip2"));
    assert!(!wasm_msg.contains("configuration file \"./cordis.yml\" was not found"));
    assert!(!wasm_msg.contains("wasm32-unknown-unknown"));

    // 6. Typed MissingManifest and IpcSocket
    let missing_manifest = cordis_cli::StartupError {
        kind: cordis_cli::StartupErrorKind::MissingManifest {
            path: "./plugins/auth.manifest.postcard".to_string(),
        },
        message: "manifest not found".to_string(),
    }
    .into_ipc_error(std::io::ErrorKind::NotFound);
    let manifest_msg =
        format_startup_error("cordis error", &missing_manifest, Some("./cordis.yml"));
    assert!(manifest_msg.contains("--wasm-manifest"));
    assert!(!manifest_msg.contains("configuration file \"./cordis.yml\" was not found"));

    let ipc_err = cordis_cli::StartupError {
        kind: cordis_cli::StartupErrorKind::IpcSocket {
            detail: "connect failed".to_string(),
        },
        message: "failed to connect to supervisor IPC socket".to_string(),
    }
    .into_ipc_error(std::io::ErrorKind::NotFound);
    let ipc_msg = format_startup_error("cordis worker error", &ipc_err, Some("./cordis.yml"));
    assert!(ipc_msg.contains("IPC socket"));
    assert!(!ipc_msg.contains("configuration file \"./cordis.yml\" was not found"));
}

#[test]
fn cli_parses_per_namespace_log_level_directives_and_rejects_invalid() {
    // Multi-target directive: info,http=debug
    let parsed = parse_args(
        &args(&["run", "--log-level", "info,http=debug"]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match parsed {
        CliAction::Run(run) => {
            assert_eq!(run.config.log_level.as_deref(), Some("info,http=debug"));
        }
        other => panic!("expected Run, got {other:?}"),
    }

    // Hierarchical directive: info,http=debug,http:client=warn
    let hierarchical = parse_args(
        &args(&["run", "--log-level", "info,http=debug,http:client=warn"]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match hierarchical {
        CliAction::Run(run) => {
            assert_eq!(
                run.config.log_level.as_deref(),
                Some("info,http=debug,http:client=warn")
            );
        }
        other => panic!("expected Run, got {other:?}"),
    }

    // Scalar numeric level `3`
    let numeric = parse_args(
        &args(&["run", "--log-level", "3"]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match numeric {
        CliAction::Run(run) => {
            assert_eq!(run.config.log_level.as_deref(), Some("3"));
        }
        other => panic!("expected Run, got {other:?}"),
    }

    // Invalid directive `info,http=bogus` returns CliSyntaxError with clear guidance
    let invalid = parse_args(
        &args(&["run", "--log-level", "info,http=bogus"]),
        WorkerConfig::default(),
        false,
    )
    .unwrap_err();
    match invalid {
        CliError::Syntax(err) => {
            assert!(
                err.message.contains("target=level"),
                "expected guidance about target=level, got: {}",
                err.message
            );
        }
        other => panic!("expected CliError::Syntax, got {other:?}"),
    }

    // Empty target `=debug` is rejected
    let empty_target = parse_args(
        &args(&["run", "--log-level", "=debug"]),
        WorkerConfig::default(),
        false,
    );
    assert!(matches!(empty_target, Err(CliError::Syntax(_))));
}

#[test]
fn cli_parses_env_flags_on_run_check_and_doctor() {
    // `run --mode staging --env-file .env.a --env-file .env.b`
    let run_res = parse_args(
        &args(&[
            "run",
            "./app.yml",
            "--mode",
            "staging",
            "--env-file",
            ".env.a",
            "--env-file",
            ".env.b",
        ]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match run_res {
        CliAction::Run(run) => {
            assert_eq!(run.env.mode.as_deref(), Some("staging"));
            assert_eq!(run.env.env_files, vec![".env.a", ".env.b"]);
            assert!(!run.env.no_env);
        }
        other => panic!("expected Run, got {other:?}"),
    }

    // `run --no-env`
    let run_no_env =
        parse_args(&args(&["run", "--no-env"]), WorkerConfig::default(), false).unwrap();
    match run_no_env {
        CliAction::Run(run) => {
            assert!(run.env.no_env);
        }
        other => panic!("expected Run, got {other:?}"),
    }

    // `check --mode staging --env-file .env.custom --no-env`
    let check_res = parse_args(
        &args(&[
            "check",
            "./app.yml",
            "--mode",
            "staging",
            "--env-file",
            ".env.custom",
            "--no-env",
        ]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match check_res {
        CliAction::Check(opts) => {
            assert_eq!(opts.path, "./app.yml");
            assert_eq!(
                opts.env,
                EnvLoadOptions {
                    mode: Some("staging".to_string()),
                    env_files: vec![".env.custom".to_string()],
                    no_env: true,
                }
            );
        }
        other => panic!("expected Check, got {other:?}"),
    }

    // `doctor --mode production --env-file .env.1 --env-file .env.2`
    let doctor_res = parse_args(
        &args(&[
            "doctor",
            "./app.yml",
            "--mode",
            "production",
            "--env-file",
            ".env.1",
            "--env-file",
            ".env.2",
        ]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match doctor_res {
        CliAction::Doctor(opts) => {
            assert_eq!(opts.path, "./app.yml");
            assert_eq!(opts.env.mode.as_deref(), Some("production"));
            assert_eq!(opts.env.env_files, vec![".env.1", ".env.2"]);
            assert!(!opts.env.no_env);
        }
        other => panic!("expected Doctor, got {other:?}"),
    }
}

#[test]
fn env_loader_cascade_precedence_and_extra_env_pairs() {
    let mut reader = cordis_env::MemoryFileReader::new();
    reader
        .insert(".env", "A=base\nB=base\nC=base\nD=base\nE=base\n")
        .insert(".env.local", "B=local\nC=local\nD=local\nE=local\n")
        .insert(".env.staging", "C=staging\nD=staging\nE=staging\n")
        .insert(".env.staging.local", "D=staging_local\nE=staging_local\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("E".to_string(), "shell".to_string());

    let opts = EnvLoadOptions {
        mode: Some("staging".to_string()),
        env_files: Vec::new(),
        no_env: false,
    };
    let res = load_cli_env_with_reader(&reader, &process_env, &opts).unwrap();
    assert!(!res.disabled);
    assert_eq!(res.mode, "staging");
    assert_eq!(res.loaded_files.len(), 4);
    assert_eq!(res.loaded.env.get("A"), Some("base"));
    assert_eq!(res.loaded.env.get("B"), Some("local"));
    assert_eq!(res.loaded.env.get("C"), Some("staging"));
    assert_eq!(res.loaded.env.get("D"), Some("staging_local"));
    assert_eq!(res.loaded.env.get("E"), Some("shell"));

    let pairs: BTreeMap<String, String> = extra_env_pairs(&res.loaded).into_iter().collect();
    assert_eq!(pairs.get("A").map(String::as_str), Some("base"));
    assert_eq!(pairs.get("D").map(String::as_str), Some("staging_local"));
    // Shell env wins over .env files in extra_env_pairs too.
    assert_eq!(pairs.get("E").map(String::as_str), Some("shell"));

    // `--no-env` skips all .env files and preserves only process_env.
    let disabled_res = load_cli_env_with_reader(
        &reader,
        &process_env,
        &EnvLoadOptions {
            no_env: true,
            ..EnvLoadOptions::default()
        },
    )
    .unwrap();
    assert!(disabled_res.disabled);
    assert!(disabled_res.loaded_files.is_empty());
    assert_eq!(disabled_res.loaded.env.get("A"), None);
    assert_eq!(disabled_res.loaded.env.get("E"), Some("shell"));
}

#[test]
fn cli_parses_wasm_manifest_flag_on_run_and_dev() {
    let run_parsed = parse_args(
        &args(&[
            "run",
            "--wasm",
            "./a.wasm",
            "--wasm-manifest",
            "./a.manifest.postcard",
        ]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match run_parsed {
        CliAction::Run(run) => {
            assert_eq!(run.config.wasm_plugins, vec!["./a.wasm".to_owned()]);
            assert_eq!(
                run.config.wasm_manifests,
                vec!["./a.manifest.postcard".to_owned()]
            );
        }
        other => panic!("expected Run, got {other:?}"),
    }

    let dev_parsed = parse_args(
        &args(&[
            "dev",
            "--wasm",
            "./b.wasm",
            "--wasm-manifest",
            "./b.manifest.json",
        ]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match dev_parsed {
        CliAction::Dev(dev) => {
            assert_eq!(dev.config.wasm_plugins, vec!["./b.wasm".to_owned()]);
            assert_eq!(
                dev.config.wasm_manifests,
                vec!["./b.manifest.json".to_owned()]
            );
        }
        other => panic!("expected Dev, got {other:?}"),
    }
}

#[test]
fn cli_parses_log_format_file_rotate_and_max_files_on_run_and_dev() {
    use cordis_logger::OutputFormat;

    // `run` with all logging flags
    let run_parsed = parse_args(
        &args(&[
            "run",
            "--log-format",
            "json",
            "--log-file",
            "/tmp/cordis-app.log",
            "--log-rotate",
            "size:10mb",
            "--log-max-files",
            "5",
        ]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match run_parsed {
        CliAction::Run(run) => {
            assert_eq!(run.config.log_format, Some(OutputFormat::Json));
            assert_eq!(run.config.log_file.as_deref(), Some("/tmp/cordis-app.log"));
            assert_eq!(run.config.log_rotate.as_deref(), Some("size:10mb"));
            assert_eq!(run.config.log_max_files, Some(5));
        }
        other => panic!("expected Run, got {other:?}"),
    }

    // `dev` with postcard + daily-or-size rotation
    let dev_parsed = parse_args(
        &args(&[
            "dev",
            "--log-format",
            "postcard",
            "--log-file",
            "/tmp/cordis-dev.bin",
            "--log-rotate",
            "daily-or-size:512kb",
            "--log-max-files",
            "3",
        ]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match dev_parsed {
        CliAction::Dev(dev) => {
            assert_eq!(dev.config.log_format, Some(OutputFormat::Postcard));
            assert_eq!(dev.config.log_file.as_deref(), Some("/tmp/cordis-dev.bin"));
            assert_eq!(
                dev.config.log_rotate.as_deref(),
                Some("daily-or-size:512kb")
            );
            assert_eq!(dev.config.log_max_files, Some(3));
        }
        other => panic!("expected Dev, got {other:?}"),
    }

    // `none` and `daily` rotation policies are accepted
    for policy in [
        "none",
        "daily",
        "size:1gb",
        "size:64kb",
        "daily-or-size:2mb",
    ] {
        let parsed = parse_args(
            &args(&["run", "--log-rotate", policy]),
            WorkerConfig::default(),
            false,
        )
        .unwrap_or_else(|err| panic!("expected policy {policy:?} to parse, got {err}"));
        match parsed {
            CliAction::Run(run) => assert_eq!(run.config.log_rotate.as_deref(), Some(policy)),
            other => panic!("expected Run, got {other:?}"),
        }
    }

    // Invalid `--log-format` fails fast with actionable error
    let bad_format = parse_args(
        &args(&["run", "--log-format", "xml"]),
        WorkerConfig::default(),
        false,
    )
    .unwrap_err();
    assert!(
        bad_format.to_string().contains("pretty, json, postcard"),
        "expected actionable format error, got: {bad_format}"
    );

    // Invalid `--log-rotate` fails fast with actionable error
    for bad_policy in ["weekly", "size:0mb", "size:10tb", "daily-or-size:0"] {
        let err = parse_args(
            &args(&["run", "--log-rotate", bad_policy]),
            WorkerConfig::default(),
            false,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("invalid log rotation policy"),
            "expected actionable rotate error for {bad_policy:?}, got: {err}"
        );
    }

    // Invalid `--log-max-files` fails fast
    assert!(
        parse_args(
            &args(&["run", "--log-max-files", "0"]),
            WorkerConfig::default(),
            false,
        )
        .is_err()
    );
    assert!(
        parse_args(
            &args(&["run", "--log-max-files", "abc"]),
            WorkerConfig::default(),
            false,
        )
        .is_err()
    );
}
