use crate::harness::{CliRunOptions, TempDir, run_cli, run_cli_with};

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
    let cwd3 = TempDir::new("eof-overwrite");
    std::fs::create_dir_all(cwd3.join("existing")).unwrap();
    std::fs::write(cwd3.join("existing/keep.txt"), "important").unwrap();
    let r3 = run_cli_with(CliRunOptions {
        cwd: &cwd3,
        args: &["existing", "--template", "rust-app"],
        stdin_data: Some(""),
        extra_env: &[],
    });
    assert_eq!(r3.code, 1, "output: {}", r3.output);
    assert!(r3.stderr.contains("--force"), "stderr: {}", r3.stderr);
    assert!(!r3.stderr.contains("--forced"), "stderr: {}", r3.stderr);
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
    let cwd4 = TempDir::new("eof-overwrite-file");
    std::fs::write(cwd4.join("existing-file"), "keep me").unwrap();
    let r4 = run_cli_with(CliRunOptions {
        cwd: &cwd4,
        args: &["existing-file", "--template", "rust-app"],
        stdin_data: Some(""),
        extra_env: &[],
    });
    assert_eq!(r4.code, 1, "output: {}", r4.output);
    assert!(r4.stderr.contains("--force"), "stderr: {}", r4.stderr);
    assert!(!r4.stderr.contains("--forced"), "stderr: {}", r4.stderr);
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
fn interactive_template_picker_lists_and_selects_all_six_templates() {
    // Numeric selection 3 -> wasm-plugin-c
    let r_c = run_cli(&["c-demo"], Some("3\n"));
    assert_eq!(r_c.code, 0, "output: {}", r_c.output);
    assert!(
        r_c.stdout.contains("[1-6 or name]"),
        "interactive picker prompt must show [1-6 or name]:\n{}",
        r_c.stdout
    );
    for expected in [
        "rust-app",
        "wasm-plugin",
        "wasm-plugin-c",
        "wasm-plugin-cpp",
        "wasm-plugin-go",
        "wasm-plugin-python",
    ] {
        assert!(
            r_c.stdout.contains(expected),
            "interactive picker must list {expected}:\n{}",
            r_c.stdout
        );
    }
    for removed in ["wasm-plugin-js", "wasm-plugin-ts"] {
        assert!(
            !r_c.stdout.contains(removed),
            "interactive picker must not list removed template {removed}:\n{}",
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
}

#[test]
fn interactive_non_empty_dot_refuses_remove_with_ancestor_error_and_allows_ignore() {
    let cwd_remove = TempDir::new("interactive-dot-remove-cli");
    std::fs::write(cwd_remove.join("keep.txt"), "safe").unwrap();
    let r_remove = run_cli_with(CliRunOptions {
        cwd: &cwd_remove,
        args: &[".", "--template", "rust-app"],
        stdin_data: Some("2\n"),
        extra_env: &[],
    });
    assert_eq!(r_remove.code, 1, "output: {}", r_remove.output);
    assert!(
        r_remove.stderr.contains("refusing ancestor directory"),
        "expected ancestor error, got stderr: {}",
        r_remove.stderr
    );
    assert_eq!(
        std::fs::read_to_string(cwd_remove.join("keep.txt")).unwrap(),
        "safe"
    );
    assert!(!cwd_remove.join("Cargo.toml").exists());

    let cwd_ignore = TempDir::new("interactive-dot-ignore-cli");
    std::fs::write(cwd_ignore.join("keep.txt"), "safe").unwrap();
    let r_ignore = run_cli_with(CliRunOptions {
        cwd: &cwd_ignore,
        args: &[".", "--template", "rust-app"],
        stdin_data: Some("3\n"),
        extra_env: &[],
    });
    assert_eq!(r_ignore.code, 0, "output: {}", r_ignore.output);
    assert_eq!(
        std::fs::read_to_string(cwd_ignore.join("keep.txt")).unwrap(),
        "safe"
    );
    assert!(cwd_ignore.join("Cargo.toml").is_file());
}
