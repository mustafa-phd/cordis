use crate::harness::{CliRunOptions, make_temp_dir, run_cli, run_cli_with};

#[test]
fn help_and_version_flags_document_offline_rust_and_wasm_cli() {
    for flag in ["--help", "-h"] {
        let r = run_cli(&[flag], None);
        assert_eq!(r.code, 0, "output: {}", r.output);
        assert!(
            r.stdout
                .contains("Usage: create-cordis [options] [project-name]")
        );
        for opt in [
            "--dry-run",
            "--forced",
            "--git",
            "--help",
            "--template",
            "--version",
            "--yes",
            "rust-app",
            "wasm-plugin",
            "wasm-plugin-c",
            "wasm-plugin-cpp",
            "wasm-plugin-go",
            "wasm-plugin-python",
            "wasm-plugin-js",
            "wasm-plugin-ts",
            "cargo check",
            "cargo test",
            "cargo run",
            "cordis dev",
            "cordis keygen",
            "cordis build --release --sign-key ./cordis.ml-dsa-65.sk",
            "cordis run --trust-key ./cordis.ml-dsa-65.pk",
            "cordis check",
            "cordis doctor",
            "cordis run",
        ] {
            assert!(
                r.stdout.contains(opt),
                "expected {opt:?} in help output:\n{}",
                r.stdout
            );
        }
        assert!(!r.stdout.contains("./cordis.key"));
        assert!(!r.stdout.contains("./cordis.pub"));
        assert!(!r.stdout.contains("--mirror"));
        assert!(!r.stdout.contains("package.json"));
    }

    for flag in ["--version", "-v"] {
        let r = run_cli(&[flag], None);
        assert_eq!(r.code, 0);
        assert_eq!(r.stdout.trim(), env!("CARGO_PKG_VERSION"));
    }
}

#[test]
fn rejects_missing_flag_values_and_unknown_templates_with_nonzero_exit() {
    for bad_args in [
        &["--template"][..],
        &["--template", "--yes"][..],
        &["--template", "-y"][..],
        &["-t", "--yes"][..],
        &["--template="][..],
        &["--template", "@cordisjs/boilerplate"][..],
        &["--unknown-flag"][..],
    ] {
        let r = run_cli(bad_args, None);
        assert_eq!(
            r.code, 1,
            "expected exit code 1 for {bad_args:?}, output: {}",
            r.output
        );
        assert!(
            r.stderr.contains("error "),
            "expected stderr error for {bad_args:?}, got: {}",
            r.stderr
        );
        assert!(
            std::fs::read_dir(&r.cwd).unwrap().next().is_none(),
            "no files should be created on CLI parse error for {bad_args:?}"
        );
        assert!(
            r.stderr.contains("For more information, try '--help'."),
            "expected --help pointer for {bad_args:?}, got: {}",
            r.stderr
        );
    }
}

#[test]
fn cli_reports_typo_hints_for_flags_and_templates_and_preserves_bundled_shorts() {
    // 1. Misspelled double-dash and single-dash long flags suggest closest match + --help pointer
    for (bad_flag, expected_suggestion) in [
        ("--templat", "--template"),
        ("--forc", "--force"),
        ("--dryrun", "--dry-run"),
        ("-template", "--template"),
        ("-force", "--force"),
    ] {
        let r = run_cli(&[bad_flag], None);
        assert_eq!(
            r.code, 1,
            "expected exit 1 for {bad_flag}, output: {}",
            r.output
        );
        assert!(
            r.stderr
                .contains(&format!("Did you mean \"{expected_suggestion}\"?")),
            "expected suggestion {expected_suggestion} for {bad_flag}, stderr: {}",
            r.stderr
        );
        assert!(
            r.stderr.contains("For more information, try '--help'."),
            "expected --help pointer for {bad_flag}, stderr: {}",
            r.stderr
        );
    }

    // 2. Unrelated unknown flags omit noisy guesses while keeping the --help pointer
    let r_unrelated = run_cli(&["--unknown-flag"], None);
    assert_eq!(r_unrelated.code, 1);
    assert!(!r_unrelated.stderr.contains("Did you mean"));
    assert!(
        r_unrelated
            .stderr
            .contains("For more information, try '--help'.")
    );

    // 3. Unknown template with close typo suggests closest template alongside supported list
    let r_tpl_typo = run_cli(&["demo", "--template", "wasm-plguin", "--yes"], None);
    assert_eq!(r_tpl_typo.code, 1);
    assert!(
        r_tpl_typo.stderr.contains("Did you mean \"wasm-plugin\"?"),
        "stderr: {}",
        r_tpl_typo.stderr
    );
    assert!(r_tpl_typo.stderr.contains("rust-app, wasm-plugin"));
    assert!(
        r_tpl_typo
            .stderr
            .contains("For more information, try '--help'.")
    );

    // 4. Unrelated unknown template omits noisy guesses
    let r_tpl_unrelated = run_cli(&["demo", "--template", "python-cli", "--yes"], None);
    assert_eq!(r_tpl_unrelated.code, 1);
    assert!(!r_tpl_unrelated.stderr.contains("Did you mean"));
    assert!(r_tpl_unrelated.stderr.contains("rust-app, wasm-plugin"));

    // 5. Valid bundled short flags (-dfy) work without triggering typo hints
    let r_bundled = run_cli(&["demo", "-dfy"], None);
    assert_eq!(r_bundled.code, 0, "output: {}", r_bundled.output);
    assert!(
        r_bundled
            .stdout
            .contains("Dry run (no files will be modified)")
    );
    assert!(!r_bundled.cwd.join("demo").exists());
}

#[test]
fn stdin_eof_exits_nonzero_with_guidance_and_leaves_no_partial_files() {
    // 1. EOF on project name prompt
    let r1 = run_cli(&[], Some(""));
    assert_eq!(r1.code, 1, "output: {}", r1.output);
    assert!(r1.stderr.contains("--yes"), "stderr: {}", r1.stderr);
    assert!(std::fs::read_dir(&r1.cwd).unwrap().next().is_none());

    // 2. EOF on template picker prompt
    let r2 = run_cli(&["cancelled"], Some(""));
    assert_eq!(r2.code, 1, "output: {}", r2.output);
    assert!(r2.stderr.contains("--template"), "stderr: {}", r2.stderr);
    assert!(r2.stderr.contains("--yes"), "stderr: {}", r2.stderr);
    assert!(!r2.cwd.join("cancelled").exists());

    // 3. EOF on overwrite confirmation leaves existing directory untouched
    let cwd3 = make_temp_dir("eof-overwrite");
    std::fs::create_dir_all(cwd3.join("existing")).unwrap();
    std::fs::write(cwd3.join("existing/keep.txt"), "important").unwrap();
    let r3 = run_cli_with(CliRunOptions {
        cwd: cwd3,
        cleanup: true,
        args: &["existing", "--template", "rust-app"],
        stdin_data: Some(""),
        extra_env: &[],
    });
    assert_eq!(r3.code, 1, "output: {}", r3.output);
    assert!(r3.stderr.contains("--forced"), "stderr: {}", r3.stderr);
    assert!(
        !r3.stderr.contains("--yes"),
        "overwrite EOF stderr must not recommend --yes: {}",
        r3.stderr
    );
    assert_eq!(
        std::fs::read_to_string(r3.cwd.join("existing/keep.txt")).unwrap(),
        "important"
    );
    assert!(!r3.cwd.join("existing/Cargo.toml").exists());

    // 4. EOF on overwrite confirmation for an existing file leaves the file untouched
    let cwd4 = make_temp_dir("eof-overwrite-file");
    std::fs::write(cwd4.join("existing-file"), "keep me").unwrap();
    let r4 = run_cli_with(CliRunOptions {
        cwd: cwd4,
        cleanup: true,
        args: &["existing-file", "--template", "rust-app"],
        stdin_data: Some(""),
        extra_env: &[],
    });
    assert_eq!(r4.code, 1, "output: {}", r4.output);
    assert!(r4.stderr.contains("--forced"), "stderr: {}", r4.stderr);
    assert!(
        !r4.stderr.contains("--yes"),
        "overwrite EOF stderr must not recommend --yes: {}",
        r4.stderr
    );
    assert!(r4.cwd.join("existing-file").is_file());
    assert_eq!(
        std::fs::read_to_string(r4.cwd.join("existing-file")).unwrap(),
        "keep me"
    );
}

#[test]
fn interactive_template_picker_selects_templates_and_handles_retry() {
    // 1. Numeric selection (2 -> wasm-plugin)
    let r1 = run_cli(&["demo"], Some("2\n"));
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    assert!(r1.stdout.contains("Select a template:"));
    assert!(r1.stdout.contains("rust-app"));
    assert!(r1.stdout.contains("wasm-plugin"));
    assert!(r1.cwd.join("demo/src/lib.rs").exists());
    assert!(r1.cwd.join("demo/cordis.yml").exists());
    assert!(r1.stdout.contains("  cordis dev"));
    assert!(r1.stdout.contains("  cordis build"));
    assert!(r1.stdout.contains("  cordis run"));

    // 2. Invalid input followed by valid template name (rust-app)
    let r2 = run_cli(&["my-app"], Some("unknown\nrust-app\n"));
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    assert!(r2.stderr.contains("Invalid template selection"));
    assert!(r2.cwd.join("my-app/src/main.rs").exists());
    assert!(r2.stdout.contains("  cargo run"));

    // 3. Empty Enter defaults to rust-app
    let r3 = run_cli(&["srv"], Some("\n"));
    assert_eq!(r3.code, 0, "output: {}", r3.output);
    assert!(r3.cwd.join("srv/src/main.rs").exists());
    assert!(r3.stdout.contains("  cargo run"));
}

#[test]
fn interactive_template_picker_lists_and_selects_all_eight_templates() {
    // Numeric selection 3 -> wasm-plugin-c
    let r_c = run_cli(&["c-demo"], Some("3\n"));
    assert_eq!(r_c.code, 0, "output: {}", r_c.output);
    for expected in [
        "rust-app",
        "wasm-plugin",
        "wasm-plugin-c",
        "wasm-plugin-cpp",
        "wasm-plugin-go",
        "wasm-plugin-python",
        "wasm-plugin-js",
        "wasm-plugin-ts",
    ] {
        assert!(
            r_c.stdout.contains(expected),
            "interactive picker must list {expected}:\n{}",
            r_c.stdout
        );
    }
    assert!(r_c.cwd.join("c-demo/src/plugin.c").exists());
    assert!(r_c.cwd.join("c-demo/wit/cordis-plugin.wit").exists());

    // Numeric selection 4 -> wasm-plugin-cpp
    let r_cpp = run_cli(&["cpp-demo"], Some("4\n"));
    assert_eq!(r_cpp.code, 0, "output: {}", r_cpp.output);
    assert!(r_cpp.cwd.join("cpp-demo/src/plugin.cpp").exists());

    // Numeric selection 5 -> wasm-plugin-go
    let r_go = run_cli(&["go-demo"], Some("5\n"));
    assert_eq!(r_go.code, 0, "output: {}", r_go.output);
    assert!(r_go.cwd.join("go-demo/main.go").exists());

    // Numeric selection 6 -> wasm-plugin-python
    let r_py = run_cli(&["py-demo"], Some("6\n"));
    assert_eq!(r_py.code, 0, "output: {}", r_py.output);
    assert!(r_py.cwd.join("py-demo/app.py").exists());

    // Numeric selection 7 -> wasm-plugin-js
    let r_js = run_cli(&["js-demo"], Some("7\n"));
    assert_eq!(r_js.code, 0, "output: {}", r_js.output);
    assert!(r_js.cwd.join("js-demo/src/plugin.js").exists());

    // Numeric selection 8 -> wasm-plugin-ts
    let r_ts = run_cli(&["ts-demo"], Some("8\n"));
    assert_eq!(r_ts.code, 0, "output: {}", r_ts.output);
    assert!(r_ts.cwd.join("ts-demo/src/plugin.ts").exists());
    assert!(r_ts.cwd.join("ts-demo/tsconfig.json").exists());
}
