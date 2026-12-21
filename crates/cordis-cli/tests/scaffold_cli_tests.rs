use cordis_cli::{
    CliAction, CliError, ScaffoldActionOptions, Shell, WorkerConfig, parse_args, render_completions,
};

fn s(args: &[&str]) -> Vec<String> {
    args.iter().map(|v| (*v).to_string()).collect()
}

#[test]
fn parse_init_defaults_to_current_directory_and_supports_all_flags() {
    let action = parse_args(&s(&["init"]), WorkerConfig::default(), false).unwrap();
    assert_eq!(
        action,
        CliAction::Init(ScaffoldActionOptions {
            target: Some(".".to_string()),
            template: None,
            yes: false,
            forced: false,
            git: false,
            dry_run: false,
        })
    );

    let action = parse_args(
        &s(&[
            "init",
            "my-service",
            "-t",
            "wasm-plugin",
            "-y",
            "-f",
            "-g",
            "-d",
        ]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    assert_eq!(
        action,
        CliAction::Init(ScaffoldActionOptions {
            target: Some("my-service".to_string()),
            template: Some("wasm-plugin".to_string()),
            yes: true,
            forced: true,
            git: true,
            dry_run: true,
        })
    );

    for alias in ["-f", "--force", "--forced", "--overwrite"] {
        let parsed = parse_args(&s(&["init", alias]), WorkerConfig::default(), false).unwrap();
        match parsed {
            CliAction::Init(opts) => assert!(opts.forced, "expected forced=true for {alias}"),
            other => panic!("expected CliAction::Init for {alias}, got {other:?}"),
        }
    }
}

#[test]
fn parse_new_defaults_target_to_none_and_converts_to_create_args() {
    let action = parse_args(&s(&["new"]), WorkerConfig::default(), false).unwrap();
    assert_eq!(
        action,
        CliAction::New(ScaffoldActionOptions {
            target: None,
            template: None,
            yes: false,
            forced: false,
            git: false,
            dry_run: false,
        })
    );

    let action = parse_args(
        &s(&[
            "new",
            "my-app",
            "--template",
            "rust-app",
            "--yes",
            "--overwrite",
            "--git",
            "--dry-run",
        ]),
        WorkerConfig::default(),
        false,
    )
    .unwrap();
    match action {
        CliAction::New(opts) => {
            assert_eq!(opts.target.as_deref(), Some("my-app"));
            assert_eq!(opts.template.as_deref(), Some("rust-app"));
            assert!(opts.yes);
            assert!(opts.forced);
            assert!(opts.git);
            assert!(opts.dry_run);
            let create_args = opts.to_create_args();
            assert_eq!(create_args.project.as_deref(), Some("my-app"));
            assert_eq!(create_args.template.as_deref(), Some("rust-app"));
            assert!(create_args.yes);
            assert!(create_args.forced);
            assert!(create_args.git);
            assert!(create_args.dry_run);
            assert!(!create_args.help);
            assert!(!create_args.version);
        }
        other => panic!("expected CliAction::New, got {other:?}"),
    }
}

#[test]
fn invalid_template_fails_at_parse_time_with_typo_suggestion() {
    for subcmd in ["init", "new"] {
        let err = parse_args(
            &s(&[subcmd, "--template", "rustapp"]),
            WorkerConfig::default(),
            false,
        )
        .unwrap_err();
        match err {
            CliError::Syntax(syntax) => {
                assert!(
                    syntax.message.contains("Did you mean \"rust-app\"?"),
                    "expected rust-app typo suggestion for `{subcmd}`, got: {}",
                    syntax.message
                );
                assert!(
                    syntax.message.contains("rust-app, wasm-plugin"),
                    "expected supported templates list, got: {}",
                    syntax.message
                );
            }
            other => panic!("expected CliError::Syntax, got {other:?}"),
        }

        let err = parse_args(
            &s(&[subcmd, "-t", "wasm-plguin"]),
            WorkerConfig::default(),
            false,
        )
        .unwrap_err();
        match err {
            CliError::Syntax(syntax) => {
                assert!(
                    syntax.message.contains("Did you mean \"wasm-plugin\"?"),
                    "expected wasm-plugin typo suggestion for `{subcmd}`, got: {}",
                    syntax.message
                );
            }
            other => panic!("expected CliError::Syntax, got {other:?}"),
        }

        let err = parse_args(
            &s(&[subcmd, "--template", "completely-unknown"]),
            WorkerConfig::default(),
            false,
        )
        .unwrap_err();
        match err {
            CliError::Syntax(syntax) => {
                assert!(syntax.message.contains("unknown template"));
                assert!(!syntax.message.contains("Did you mean"));
            }
            other => panic!("expected CliError::Syntax, got {other:?}"),
        }

        let err =
            parse_args(&s(&[subcmd, "--template"]), WorkerConfig::default(), false).unwrap_err();
        assert!(
            err.to_string().contains("--template requires"),
            "expected missing template value error, got: {err}"
        );
    }
}

#[test]
fn help_and_completions_include_init_and_new_with_all_flags() {
    let root_help = match parse_args(&s(&["--help"]), WorkerConfig::default(), false).unwrap() {
        CliAction::Output(text) => text,
        other => panic!("expected help output, got {other:?}"),
    };
    assert!(root_help.contains("init"), "root help:\n{root_help}");
    assert!(root_help.contains("new"), "root help:\n{root_help}");

    for subcmd in ["init", "new"] {
        let sub_help =
            match parse_args(&s(&[subcmd, "--help"]), WorkerConfig::default(), false).unwrap() {
                CliAction::Output(text) => text,
                other => panic!("expected help output for {subcmd}, got {other:?}"),
            };
        for expected in [
            "-t, --template",
            "-y, --yes",
            "-f, --force, --forced, --overwrite",
            "-g, --git",
            "-d, --dry-run",
        ] {
            assert!(
                sub_help.contains(expected),
                "expected `{expected}` in `cordis {subcmd} --help`:\n{sub_help}"
            );
        }
    }

    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
        let script = render_completions(shell);
        assert!(
            script.contains("init"),
            "expected `init` in {shell} completions:\n{script}"
        );
        assert!(
            script.contains("new"),
            "expected `new` in {shell} completions:\n{script}"
        );
        for flag in [
            "template",
            "yes",
            "force",
            "forced",
            "overwrite",
            "git",
            "dry-run",
        ] {
            let needle = match shell {
                Shell::Fish => format!("-l '{flag}'"),
                Shell::Bash | Shell::Zsh | Shell::PowerShell => format!("--{flag}"),
            };
            assert!(
                script.contains(&needle),
                "expected `{needle}` in {shell} completions:\n{script}"
            );
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_e2e {
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use cordis_cli::{IpcError, format_startup_error};

    fn cordis_bin() -> &'static str {
        env!("CARGO_BIN_EXE_cordis")
    }

    fn make_temp_dir(prefix: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "cordis-cli-scaffold-test-{prefix}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn run_cordis(
        cwd: &std::path::Path,
        args: &[&str],
        stdin_data: Option<&str>,
    ) -> (i32, String, String) {
        let mut cmd = Command::new(cordis_bin());
        cmd.current_dir(cwd)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        if let Some(mut stdin) = child.stdin.take()
            && let Some(data) = stdin_data
        {
            let _ = stdin.write_all(data.as_bytes());
        }
        let out = child.wait_with_output().unwrap();
        (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    #[test]
    fn cordis_new_scaffolds_rust_app_and_wasm_plugin_offline() {
        let cwd = make_temp_dir("new");

        let (code, stdout, stderr) = run_cordis(
            &cwd,
            &["new", "my-app", "--template", "rust-app", "--yes"],
            None,
        );
        assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(cwd.join("my-app/Cargo.toml").is_file());
        assert!(cwd.join("my-app/cordis.yml").is_file());
        assert!(cwd.join("my-app/src/main.rs").is_file());

        let (code, stdout, stderr) = run_cordis(
            &cwd,
            &["new", "my-plugin", "--template", "wasm-plugin", "--yes"],
            None,
        );
        assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(cwd.join("my-plugin/Cargo.toml").is_file());
        assert!(cwd.join("my-plugin/wit/cordis-plugin.wit").is_file());
        assert!(cwd.join("my-plugin/src/lib.rs").is_file());

        let (code, stdout, stderr) = run_cordis(&cwd, &["new", "--yes"], None);
        assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(cwd.join("cordis-app/Cargo.toml").is_file());

        let _ = std::fs::remove_dir_all(&cwd);
    }

    #[test]
    fn cordis_init_scaffolds_in_place_and_supports_dry_run() {
        let cwd = make_temp_dir("init-inplace");
        std::fs::create_dir_all(cwd.join(".git")).unwrap();
        std::fs::write(cwd.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        let (code, stdout, stderr) = run_cordis(&cwd, &["init", "--yes"], None);
        assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(cwd.join("Cargo.toml").is_file());
        assert!(cwd.join("cordis.yml").is_file());
        assert!(cwd.join(".git/HEAD").is_file());

        let dry_cwd = make_temp_dir("init-dry-run");
        let (code, stdout, stderr) =
            run_cordis(&dry_cwd, &["init", "target-dir", "--dry-run"], Some("\n"));
        assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(stdout.contains("Dry run (no files will be modified)"));
        assert!(stdout.contains("target-dir/Cargo.toml"));
        assert!(
            !dry_cwd.join("target-dir").exists(),
            "dry-run must not create target-dir on disk"
        );

        let _ = std::fs::remove_dir_all(&cwd);
        let _ = std::fs::remove_dir_all(&dry_cwd);
    }

    #[test]
    fn cordis_binary_rejects_invalid_template_with_suggestion_and_emits_help_and_completions() {
        let cwd = make_temp_dir("cli-checks");

        let (code, _stdout, stderr) =
            run_cordis(&cwd, &["new", "demo", "--template", "rustapp"], None);
        assert_ne!(code, 0);
        assert!(
            stderr.contains("Did you mean \"rust-app\"?"),
            "expected typo suggestion on stderr, got:\n{stderr}"
        );

        let (code, stdout, stderr) = run_cordis(&cwd, &["--help"], None);
        assert_eq!(code, 0, "stderr:\n{stderr}");
        assert!(stdout.contains("init"));
        assert!(stdout.contains("new"));

        for shell in ["bash", "zsh", "fish"] {
            let (code, stdout, stderr) = run_cordis(&cwd, &["completions", shell], None);
            assert_eq!(code, 0, "stderr:\n{stderr}");
            assert!(stdout.contains("init"));
            assert!(stdout.contains("new"));
            if shell == "fish" {
                assert!(stdout.contains("-l 'template'"));
                assert!(stdout.contains("-l 'dry-run'"));
            } else {
                assert!(stdout.contains("--template"));
                assert!(stdout.contains("--dry-run"));
            }
        }

        let _ = std::fs::remove_dir_all(&cwd);
    }

    #[test]
    fn missing_config_startup_hint_recommends_cordis_init_and_new() {
        let missing_err = IpcError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "failed to load config \"./cordis.yml\": file not found",
        ));
        let msg = format_startup_error("cordis error", &missing_err, Some("./cordis.yml"));
        assert!(msg.contains("cordis init"), "msg:\n{msg}");
        assert!(msg.contains("cordis new <name>"), "msg:\n{msg}");
        assert!(msg.contains("create-cordis"), "msg:\n{msg}");
    }
}
