use cordis_cli::{CORDIS_VERSION, CliAction, CliError, EnvLoadOptions, WorkerConfig, parse_args};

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
