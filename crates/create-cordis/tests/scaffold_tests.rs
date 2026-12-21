#![cfg(not(target_arch = "wasm32"))]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use create_cordis::{
    ScaffoldOptions, is_valid_cargo_name, parse_args, to_valid_cargo_name, try_parse_args,
    validate_template_rel_path,
};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_create-cordis")
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "cordis-create-test-{prefix}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct CliRunResult {
    code: i32,
    stdout: String,
    stderr: String,
    output: String,
    cwd: PathBuf,
    cleanup: bool,
}

impl Drop for CliRunResult {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = std::fs::remove_dir_all(&self.cwd);
        }
    }
}

struct CliRunOptions<'a> {
    cwd: PathBuf,
    cleanup: bool,
    args: &'a [&'a str],
    stdin_data: Option<&'a str>,
    extra_env: &'a [(&'a str, &'a str)],
}

fn run_cli_with(opts: CliRunOptions<'_>) -> CliRunResult {
    let mut cmd = Command::new(bin_path());
    cmd.current_dir(&opts.cwd)
        .args(opts.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for (k, v) in opts.extra_env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().unwrap();
    if let Some(mut stdin) = child.stdin.take()
        && let Some(data) = opts.stdin_data
    {
        let _ = stdin.write_all(data.as_bytes());
    }
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let output = format!("{stdout}{stderr}");
    CliRunResult {
        code,
        stdout,
        stderr,
        output,
        cwd: opts.cwd,
        cleanup: opts.cleanup,
    }
}

fn run_cli(args: &[&str], stdin_data: Option<&str>) -> CliRunResult {
    let cwd = make_temp_dir("run");
    run_cli_with(CliRunOptions {
        cwd,
        cleanup: true,
        args,
        stdin_data,
        extra_env: &[],
    })
}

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
            "cargo check",
            "cargo test",
            "cargo run",
            "cordis dev",
            "cordis keygen",
            "cordis build --release --sign-key",
            "cordis run --trust-key",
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
fn scaffolds_rust_app_default_and_wasm_plugin_offline() {
    // 1. Default template with --yes creates rust-app offline with runnable cordis.yml
    let r1 = run_cli(&["demo", "--yes"], None);
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    let cargo1 = std::fs::read_to_string(r1.cwd.join("demo/Cargo.toml")).unwrap();
    let main1 = std::fs::read_to_string(r1.cwd.join("demo/src/main.rs")).unwrap();
    let tc1 = std::fs::read_to_string(r1.cwd.join("demo/rust-toolchain.toml")).unwrap();
    let yml1 = std::fs::read_to_string(r1.cwd.join("demo/cordis.yml")).unwrap();
    assert!(cargo1.contains("resolver = \"3\""));
    assert!(cargo1.contains("name = \"demo\""));
    assert!(cargo1.contains("edition = \"2024\""));
    assert!(cargo1.contains("rust-version = \"1.100.1\""));
    assert!(cargo1.contains("cordis-core"));
    assert!(cargo1.contains("cordis-server"));
    assert!(cargo1.contains("ntex"));
    assert!(cargo1.contains("tokio"));
    assert!(cargo1.contains("serde"));
    assert!(cargo1.contains("futures-util"));
    assert!(cargo1.contains("postcard"));
    assert!(!cargo1.contains("regex"));
    assert!(main1.contains("#![forbid(unsafe_code)]"));
    assert!(main1.contains("cordis_core"));
    assert!(main1.contains("cordis_server"));
    assert!(main1.contains("POSTCARD_CONTENT_TYPE"));
    assert!(main1.contains("demo"));
    assert!(tc1.contains("1.100.1"));
    assert!(yml1.contains("demo"));
    assert!(yml1.contains("[]"));
    assert!(!r1.cwd.join("demo/package.json").exists());
    assert!(!r1.cwd.join("demo/.yarn").exists());
    assert!(r1.stdout.contains("  cd demo"));
    assert!(r1.stdout.contains("  cargo check"));
    assert!(r1.stdout.contains("  cargo test"));
    assert!(r1.stdout.contains("  cargo run"));
    assert!(r1.stdout.contains("  cordis check"));
    assert!(r1.stdout.contains("  cordis doctor"));
    assert!(r1.stdout.contains("  cordis run"));

    // 2. Explicit --template rust-app
    let r_explicit = run_cli(&["my-svc", "--template", "rust-app", "--yes"], None);
    assert_eq!(r_explicit.code, 0, "output: {}", r_explicit.output);
    assert!(r_explicit.cwd.join("my-svc/Cargo.toml").exists());
    assert!(r_explicit.cwd.join("my-svc/src/main.rs").exists());
    assert!(r_explicit.cwd.join("my-svc/cordis.yml").exists());

    // 3. Explicit --template wasm-plugin (Wasmtime Component Model via cordis-guest)
    let r2 = run_cli(&["my-plugin", "--template", "wasm-plugin", "--yes"], None);
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    let cargo2 = std::fs::read_to_string(r2.cwd.join("my-plugin/Cargo.toml")).unwrap();
    let lib2 = std::fs::read_to_string(r2.cwd.join("my-plugin/src/lib.rs")).unwrap();
    let tc2 = std::fs::read_to_string(r2.cwd.join("my-plugin/rust-toolchain.toml")).unwrap();
    let yml2 = std::fs::read_to_string(r2.cwd.join("my-plugin/cordis.yml")).unwrap();
    let readme2 = std::fs::read_to_string(r2.cwd.join("my-plugin/README.md")).unwrap();
    assert!(cargo2.contains("resolver = \"3\""));
    assert!(cargo2.contains("name = \"my-plugin\""));
    assert!(cargo2.contains("edition = \"2024\""));
    assert!(cargo2.contains("rust-version = \"1.100.1\""));
    assert!(cargo2.contains("cdylib"));
    assert!(cargo2.contains("cordis-guest"));
    assert!(cargo2.contains("serde"));
    assert!(cargo2.contains("postcard"));
    assert!(!cargo2.contains("regex"));
    assert!(lib2.contains("#![forbid(unsafe_code)]"));
    assert!(lib2.contains("cordis_guest::prelude::*"));
    assert!(lib2.contains("plugin!(PluginConfig, apply)"));
    assert!(lib2.contains("postcard::from_bytes"));
    assert!(lib2.contains("my-plugin"));
    assert!(tc2.contains("wasm32-wasip2"));
    assert!(yml2.contains("- id: my-plugin"));
    assert!(yml2.contains("name: ./target/wasm32-wasip2/release/my_plugin.wasm"));
    assert!(yml2.contains("source: ."));
    assert!(yml2.contains("cordis dev"));
    assert!(yml2.contains("cordis build"));
    assert!(yml2.contains("cordis keygen"));
    assert!(yml2.contains("cordis run --trust-key"));
    assert!(readme2.contains("cordis dev"));
    assert!(readme2.contains("cordis build"));
    assert!(readme2.contains("cordis keygen"));
    assert!(readme2.contains("cordis build --release --sign-key"));
    assert!(readme2.contains("cordis run --trust-key"));
    assert!(readme2.contains("cordis check"));
    assert!(readme2.contains("cordis doctor"));
    assert!(readme2.contains("cargo test"));
    for content in [&cargo2, &lib2, &tc2, &yml2, &readme2] {
        for forbidden in [
            "wasm-bindgen",
            "wasm_bindgen",
            "js-sys",
            "serde-wasm-bindgen",
        ] {
            assert!(
                !content.contains(forbidden),
                "wasm-plugin must not contain {forbidden}:\n{content}"
            );
        }
    }
    assert!(!r2.cwd.join("my-plugin/package.json").exists());
    assert!(r2.stdout.contains("  cd my-plugin"));
    assert!(r2.stdout.contains("  cargo test"));
    assert!(r2.stdout.contains("  cordis dev"));
    assert!(r2.stdout.contains("  cordis build"));
    assert!(
        !r2.stdout
            .contains("  cargo build --target wasm32-wasip2 --release")
    );
    assert!(r2.stdout.contains("  cordis check"));
    assert!(r2.stdout.contains("  cordis doctor"));
    assert!(r2.stdout.contains("  cordis run"));
    assert!(
        r2.stdout
            .contains("  cordis run --wasm ./target/wasm32-wasip2/release/my_plugin.wasm")
    );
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
    assert_eq!(
        std::fs::read_to_string(r3.cwd.join("existing/keep.txt")).unwrap(),
        "important"
    );
    assert!(!r3.cwd.join("existing/Cargo.toml").exists());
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
fn dry_run_prints_planned_actions_and_leaves_disk_untouched() {
    // 1. Built-in rust-app dry run
    let r1 = run_cli(
        &["demo", "--template", "rust-app", "--dry-run", "--git"],
        None,
    );
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    assert!(r1.stdout.contains("Dry run (no files will be modified)"));
    assert!(r1.stdout.contains("Template: rust-app (built-in offline)"));
    assert!(r1.stdout.contains("demo/Cargo.toml"));
    assert!(r1.stdout.contains("demo/src/main.rs"));
    assert!(r1.stdout.contains("demo/cordis.yml"));
    assert!(r1.stdout.contains("Planned git: git init"));
    assert!(!r1.cwd.join("demo").exists());

    // 2. Short -d flag on existing non-empty directory with --overwrite leaves files untouched
    let cwd2 = make_temp_dir("dry-run-existing");
    std::fs::create_dir_all(cwd2.join("demo/.git")).unwrap();
    std::fs::write(cwd2.join("demo/keep.txt"), "do-not-delete").unwrap();
    let r2 = run_cli_with(CliRunOptions {
        cwd: cwd2,
        cleanup: true,
        args: &["demo", "--template", "wasm-plugin", "-d", "--overwrite"],
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    assert!(r2.stdout.contains("overwrite non-empty directory \"demo\""));
    assert!(r2.stdout.contains("demo/src/lib.rs"));
    assert_eq!(
        std::fs::read_to_string(r2.cwd.join("demo/keep.txt")).unwrap(),
        "do-not-delete"
    );
    assert!(!r2.cwd.join("demo/Cargo.toml").exists());

    // 3. Dry run with --yes on non-empty dir without --forced fails validation without modifying disk
    let cwd3 = make_temp_dir("dry-run-non-empty-fail");
    std::fs::create_dir_all(cwd3.join("demo")).unwrap();
    std::fs::write(cwd3.join("demo/keep.txt"), "safe").unwrap();
    let r3 = run_cli_with(CliRunOptions {
        cwd: cwd3,
        cleanup: true,
        args: &["demo", "--template", "rust-app", "--yes", "--dry-run"],
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r3.code, 1);
    assert!(r3.stderr.contains("is not empty"));
    assert_eq!(
        std::fs::read_to_string(r3.cwd.join("demo/keep.txt")).unwrap(),
        "safe"
    );
}

#[test]
fn force_and_overwrite_aliases_clear_non_git_entries_and_preserve_git() {
    for flag in ["--force", "--overwrite", "--forced"] {
        let cwd = make_temp_dir("force-alias");
        std::fs::create_dir_all(cwd.join("demo/.git")).unwrap();
        std::fs::write(cwd.join("demo/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(cwd.join("demo/stale.txt"), "old").unwrap();

        let r = run_cli_with(CliRunOptions {
            cwd,
            cleanup: true,
            args: &["demo", "--template", "rust-app", "--yes", flag],
            stdin_data: None,
            extra_env: &[],
        });
        assert_eq!(r.code, 0, "flag {flag} failed: {}", r.output);
        assert!(!r.cwd.join("demo/stale.txt").exists());
        assert_eq!(
            std::fs::read_to_string(r.cwd.join("demo/.git/HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );
        assert!(r.cwd.join("demo/Cargo.toml").exists());
        assert!(r.cwd.join("demo/src/main.rs").exists());
    }
}

#[cfg(unix)]
#[test]
fn refuses_symlink_target_directory() {
    use std::os::unix::fs::symlink;

    let cwd = make_temp_dir("symlink-target");
    let real_dir = cwd.join("real-dir");
    std::fs::create_dir_all(&real_dir).unwrap();
    std::fs::write(real_dir.join("keep.txt"), "untouched").unwrap();
    symlink(&real_dir, cwd.join("linked-app")).unwrap();

    let r = run_cli_with(CliRunOptions {
        cwd,
        cleanup: true,
        args: &["linked-app", "--yes", "--forced"],
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r.code, 1, "output: {}", r.output);
    assert!(r.stderr.contains("symlink"), "stderr: {}", r.stderr);
    assert_eq!(
        std::fs::read_to_string(r.cwd.join("real-dir/keep.txt")).unwrap(),
        "untouched"
    );
}

#[test]
fn refuses_to_overwrite_non_empty_cwd_or_ancestors_in_all_modes() {
    let base = make_temp_dir("refuse-ancestors");
    let parent = base.join("workspace");
    let workdir = parent.join("app");
    std::fs::create_dir_all(&workdir).unwrap();
    std::fs::write(parent.join("parent-keep.txt"), "parent-safe").unwrap();
    std::fs::write(workdir.join("keep.txt"), "cwd-safe").unwrap();

    let ancestor_abs = parent.to_string_lossy().into_owned();
    let targets = [
        ".",
        "..",
        "../app",
        ancestor_abs.as_str(),
        #[cfg(unix)]
        "/",
    ];

    for target in targets {
        // 1. --forced + --yes must fail with exit code 1
        let r_forced = run_cli_with(CliRunOptions {
            cwd: workdir.clone(),
            cleanup: false,
            args: &[target, "--template", "rust-app", "--yes", "--forced"],
            stdin_data: None,
            extra_env: &[],
        });
        assert_eq!(
            r_forced.code, 1,
            "expected exit 1 for --forced target {target:?}, output: {}",
            r_forced.output
        );
        assert!(
            r_forced.stderr.contains("ancestor directory"),
            "stderr for {target:?}: {}",
            r_forced.stderr
        );

        // 2. --dry-run + --forced must also fail with exit code 1
        let r_dry = run_cli_with(CliRunOptions {
            cwd: workdir.clone(),
            cleanup: false,
            args: &[target, "--template", "rust-app", "--dry-run", "--forced"],
            stdin_data: None,
            extra_env: &[],
        });
        assert_eq!(
            r_dry.code, 1,
            "expected exit 1 for --dry-run target {target:?}, output: {}",
            r_dry.output
        );
        assert!(
            r_dry.stderr.contains("ancestor directory"),
            "stderr for --dry-run {target:?}: {}",
            r_dry.stderr
        );

        // 3. Interactive confirmation ("y\n") must fail BEFORE prompting/deleting
        let r_interactive = run_cli_with(CliRunOptions {
            cwd: workdir.clone(),
            cleanup: false,
            args: &[target, "--template", "rust-app"],
            stdin_data: Some("y\n"),
            extra_env: &[],
        });
        assert_eq!(
            r_interactive.code, 1,
            "expected exit 1 for interactive target {target:?}, output: {}",
            r_interactive.output
        );
        assert!(
            r_interactive.stderr.contains("ancestor directory"),
            "stderr for interactive {target:?}: {}",
            r_interactive.stderr
        );
        assert!(
            !r_interactive
                .stdout
                .contains("Remove existing files and continue?"),
            "must reject unsafe target before interactive prompt for {target:?}"
        );
    }

    // All existing files in cwd and parent must remain completely untouched.
    assert_eq!(
        std::fs::read_to_string(workdir.join("keep.txt")).unwrap(),
        "cwd-safe"
    );
    assert_eq!(
        std::fs::read_to_string(parent.join("parent-keep.txt")).unwrap(),
        "parent-safe"
    );
    assert!(!workdir.join("Cargo.toml").exists());
    assert!(!parent.join("Cargo.toml").exists());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn allows_scaffolding_into_empty_cwd_and_non_empty_sibling() {
    // 1. Scaffolding into an empty current directory (`.`) still succeeds.
    let empty_cwd = make_temp_dir("empty-dot");
    let r_dot = run_cli_with(CliRunOptions {
        cwd: empty_cwd,
        cleanup: true,
        args: &[".", "--template", "rust-app", "--yes"],
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r_dot.code, 0, "output: {}", r_dot.output);
    assert!(r_dot.cwd.join("Cargo.toml").exists());
    assert!(r_dot.cwd.join("cordis.yml").exists());
    assert!(r_dot.cwd.join("src/main.rs").exists());

    // 2. Overwriting a non-empty sibling directory (including shared-prefix `app` from `app2`) succeeds.
    let base = make_temp_dir("sibling-overwrite");
    let sibling = base.join("app");
    let workdir = base.join("app2");
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::create_dir_all(&workdir).unwrap();
    std::fs::write(sibling.join("old.txt"), "stale").unwrap();
    std::fs::write(workdir.join("cwd.txt"), "keep-me").unwrap();

    let r_sib = run_cli_with(CliRunOptions {
        cwd: workdir.clone(),
        cleanup: false,
        args: &["../app", "--template", "wasm-plugin", "--yes", "--forced"],
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r_sib.code, 0, "output: {}", r_sib.output);
    assert!(!sibling.join("old.txt").exists());
    assert!(sibling.join("Cargo.toml").exists());
    assert!(sibling.join("cordis.yml").exists());
    assert!(sibling.join("src/lib.rs").exists());
    assert_eq!(
        std::fs::read_to_string(workdir.join("cwd.txt")).unwrap(),
        "keep-me"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn init_git_success_and_failure_reporting() {
    use std::os::unix::fs::PermissionsExt;

    // 1. Real git init succeeds
    let r_ok = run_cli(&["git-app", "--yes", "--git"], None);
    assert_eq!(r_ok.code, 0, "output: {}", r_ok.output);
    assert!(r_ok.stdout.contains("Initializing git repository ..."));
    assert!(r_ok.cwd.join("git-app/.git").is_dir());

    // 2. Simulated git init failure exits 1 and does not print next steps
    let bin_dir = make_temp_dir("fake-git-bin");
    let fake_git = bin_dir.join("git");
    std::fs::write(
        &fake_git,
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'git version 2.0.0'; exit 0; fi\necho 'fatal: simulated git init failure' >&2\nexit 128\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake_git, std::fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{orig_path}", bin_dir.display());
    let cwd = make_temp_dir("git-fail-cwd");
    let r = run_cli_with(CliRunOptions {
        cwd,
        cleanup: true,
        args: &["my-app", "--yes", "--git"],
        stdin_data: None,
        extra_env: &[("PATH", &new_path)],
    });
    let _ = std::fs::remove_dir_all(&bin_dir);

    assert_eq!(r.code, 1);
    assert!(
        r.stderr.contains("simulated git init failure"),
        "stderr: {}",
        r.stderr
    );
    assert!(!r.stdout.contains("You can build and run it with:"));
}

#[cfg(unix)]
#[test]
fn missing_git_with_git_flag_exits_nonzero_without_partial_files() {
    let empty_path_dir = make_temp_dir("empty-path");
    let empty_path = empty_path_dir.to_string_lossy().into_owned();

    // 1. Passing --git when `git` is absent from PATH fails before writing any files
    let cwd = make_temp_dir("missing-git-cwd");
    let r = run_cli_with(CliRunOptions {
        cwd,
        cleanup: true,
        args: &["no-git-app", "--yes", "--git"],
        stdin_data: None,
        extra_env: &[("PATH", &empty_path)],
    });
    assert_eq!(r.code, 1, "output: {}", r.output);
    assert!(
        r.stderr.contains("git") && r.stderr.contains("--git"),
        "expected actionable missing git error, got stderr: {}",
        r.stderr
    );
    assert!(
        !r.cwd.join("no-git-app").exists(),
        "must not leave partial scaffolded directory when --git fails"
    );

    // 2. --dry-run --git when `git` is absent reports missing git clearly and exits non-zero
    let cwd_dry = make_temp_dir("missing-git-dry-run");
    let r_dry = run_cli_with(CliRunOptions {
        cwd: cwd_dry,
        cleanup: true,
        args: &["no-git-dry", "--yes", "--dry-run", "--git"],
        stdin_data: None,
        extra_env: &[("PATH", &empty_path)],
    });
    assert_eq!(r_dry.code, 1, "output: {}", r_dry.output);
    assert!(
        r_dry.stdout.contains("Planned git: unavailable"),
        "expected missing git in dry-run plan, got stdout: {}",
        r_dry.stdout
    );
    assert!(
        r_dry.stderr.contains("git") && r_dry.stderr.contains("--git"),
        "expected missing git error on stderr, got: {}",
        r_dry.stderr
    );
    assert!(!r_dry.cwd.join("no-git-dry").exists());

    // 3. Omitting --git when `git` is absent from PATH still succeeds cleanly
    let cwd_ok = make_temp_dir("no-git-flag-cwd");
    let r_ok = run_cli_with(CliRunOptions {
        cwd: cwd_ok,
        cleanup: true,
        args: &["plain-app", "--yes"],
        stdin_data: None,
        extra_env: &[("PATH", &empty_path)],
    });
    assert_eq!(r_ok.code, 0, "output: {}", r_ok.output);
    assert!(r_ok.cwd.join("plain-app/Cargo.toml").exists());

    let _ = std::fs::remove_dir_all(&empty_path_dir);
}

#[test]
fn public_helpers_and_postcard_round_trip() {
    let args = parse_args(["-y", "myapp", "-t", "wasm-plugin"]);
    assert!(args.yes);
    assert_eq!(args.project.as_deref(), Some("myapp"));
    assert_eq!(args.template.as_deref(), Some("wasm-plugin"));

    assert!(try_parse_args(["--template", "--yes"]).is_err());
    assert!(is_valid_cargo_name("my_app-1"));
    assert_eq!(to_valid_cargo_name("My App!"), "my-app");
    assert!(validate_template_rel_path(".GIT/config").is_err());

    let opts = ScaffoldOptions::default();
    assert_eq!(opts.template, "rust-app");
    let bytes = opts.to_postcard().unwrap();
    assert_eq!(ScaffoldOptions::from_postcard(&bytes).unwrap(), opts);
}

#[test]
fn scaffolds_all_non_rust_wasm_language_templates_with_exact_wit_parity() {
    let canonical_wit = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../cordis-wasm-host/wit/cordis-plugin.wit"),
    )
    .expect("read canonical cordis-plugin.wit");

    let cases: &[(&str, &str, &str)] = &[
        ("wasm-plugin-c", "my-c-plugin", "src/plugin.c"),
        ("wasm-plugin-go", "my-go-plugin", "main.go"),
        ("wasm-plugin-python", "my-py-plugin", "app.py"),
        ("wasm-plugin-js", "my-js-plugin", "src/plugin.js"),
    ];

    for &(template, project, guest_file) in cases {
        let crate_ident = project.replace('-', "_");

        // 1. --dry-run lists planned files without writing to disk
        let dry = run_cli(&[project, "--template", template, "--dry-run"], None);
        assert_eq!(dry.code, 0, "dry-run {template} failed: {}", dry.output);
        assert!(
            dry.stdout
                .contains(&format!("Template: {template} (built-in offline)"))
        );
        assert!(
            dry.stdout
                .contains(&format!("{project}/wit/cordis-plugin.wit"))
        );
        assert!(dry.stdout.contains(&format!("{project}/{guest_file}")));
        assert!(!dry.cwd.join(project).exists());

        // 2. Real scaffold writes files with rendered placeholders and exact WIT parity
        let res = run_cli(&[project, "--template", template, "--yes"], None);
        assert_eq!(res.code, 0, "scaffold {template} failed: {}", res.output);

        let wit = std::fs::read_to_string(res.cwd.join(project).join("wit/cordis-plugin.wit"))
            .expect("read scaffolded wit/cordis-plugin.wit");
        assert_eq!(
            wit, canonical_wit,
            "template {template} wit/cordis-plugin.wit must match canonical host WIT"
        );

        let guest_src = std::fs::read_to_string(res.cwd.join(project).join(guest_file))
            .expect("read scaffolded guest source");
        assert!(guest_src.contains(project));
        assert!(!guest_src.contains("{{project_name}}"));
        assert!(!guest_src.contains("{{crate_name}}"));

        let yml = std::fs::read_to_string(res.cwd.join(project).join("cordis.yml"))
            .expect("read scaffolded cordis.yml");
        assert!(yml.contains(&format!("- id: {project}")));
        assert!(yml.contains(&format!("./build/{crate_ident}.wasm")));

        let readme = std::fs::read_to_string(res.cwd.join(project).join("README.md"))
            .expect("read scaffolded README.md");
        assert!(readme.contains("cordis sign-wasm"));
        assert!(readme.contains("cordis verify-wasm"));
        assert!(readme.contains("postcard"));
        assert!(res.stdout.contains("cordis sign-wasm"));
    }
}

#[test]
fn interactive_template_picker_lists_and_selects_all_six_templates() {
    // Numeric selection 3 -> wasm-plugin-c
    let r_c = run_cli(&["c-demo"], Some("3\n"));
    assert_eq!(r_c.code, 0, "output: {}", r_c.output);
    for expected in [
        "rust-app",
        "wasm-plugin",
        "wasm-plugin-c",
        "wasm-plugin-go",
        "wasm-plugin-python",
        "wasm-plugin-js",
    ] {
        assert!(
            r_c.stdout.contains(expected),
            "interactive picker must list {expected}:\n{}",
            r_c.stdout
        );
    }
    assert!(r_c.cwd.join("c-demo/src/plugin.c").exists());
    assert!(r_c.cwd.join("c-demo/wit/cordis-plugin.wit").exists());

    // Numeric selection 4 -> wasm-plugin-go
    let r_go = run_cli(&["go-demo"], Some("4\n"));
    assert_eq!(r_go.code, 0, "output: {}", r_go.output);
    assert!(r_go.cwd.join("go-demo/main.go").exists());

    // Numeric selection 5 -> wasm-plugin-python
    let r_py = run_cli(&["py-demo"], Some("5\n"));
    assert_eq!(r_py.code, 0, "output: {}", r_py.output);
    assert!(r_py.cwd.join("py-demo/app.py").exists());

    // Numeric selection 6 -> wasm-plugin-js
    let r_js = run_cli(&["js-demo"], Some("6\n"));
    assert_eq!(r_js.code, 0, "output: {}", r_js.output);
    assert!(r_js.cwd.join("js-demo/src/plugin.js").exists());
}

#[test]
fn run_scaffold_with_args_executes_pre_parsed_args_directly() {
    let cwd = make_temp_dir("with-args");

    // 1. Named rust-app project
    let code = create_cordis::run_scaffold_with_args(
        ScaffoldOptions::default(),
        create_cordis::CreateArgs {
            project: Some("lib-app".to_string()),
            template: Some("rust-app".to_string()),
            yes: true,
            ..Default::default()
        },
        &cwd,
    );
    assert_eq!(code, 0);
    assert!(cwd.join("lib-app/Cargo.toml").is_file());
    assert!(cwd.join("lib-app/cordis.yml").is_file());

    // 2. Dry-run does not create directory on disk
    let code = create_cordis::run_scaffold_with_args(
        ScaffoldOptions::default(),
        create_cordis::CreateArgs {
            project: Some("dry-only".to_string()),
            template: Some("wasm-plugin".to_string()),
            dry_run: true,
            yes: true,
            ..Default::default()
        },
        &cwd,
    );
    assert_eq!(code, 0);
    assert!(!cwd.join("dry-only").exists());

    // 3. In-place `.` with only `.git` succeeds and preserves `.git`
    let inplace = make_temp_dir("with-args-inplace");
    std::fs::create_dir_all(inplace.join(".git")).unwrap();
    std::fs::write(inplace.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let code = create_cordis::run_scaffold_with_args(
        ScaffoldOptions::default(),
        create_cordis::CreateArgs {
            project: Some(".".to_string()),
            template: Some("wasm-plugin".to_string()),
            yes: true,
            ..Default::default()
        },
        &inplace,
    );
    assert_eq!(code, 0);
    assert!(inplace.join("Cargo.toml").is_file());
    assert!(inplace.join("wit/cordis-plugin.wit").is_file());
    assert!(inplace.join(".git/HEAD").is_file());

    // 4. Forced overwrite of non-empty sibling clears stale files while preserving `.git`
    let sibling = cwd.join("existing-plugin");
    std::fs::create_dir_all(sibling.join(".git")).unwrap();
    std::fs::write(sibling.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(sibling.join("old.txt"), "stale").unwrap();
    let code = create_cordis::run_scaffold_with_args(
        ScaffoldOptions::default(),
        create_cordis::CreateArgs {
            project: Some("existing-plugin".to_string()),
            template: Some("wasm-plugin".to_string()),
            forced: true,
            yes: true,
            ..Default::default()
        },
        &cwd,
    );
    assert_eq!(code, 0);
    assert!(sibling.join("Cargo.toml").is_file());
    assert!(sibling.join(".git/HEAD").is_file());
    assert!(!sibling.join("old.txt").exists());

    // 5. Invalid template returns non-zero exit code
    let code = create_cordis::run_scaffold_with_args(
        ScaffoldOptions::default(),
        create_cordis::CreateArgs {
            project: Some("bad-tpl".to_string()),
            template: Some("not-a-template".to_string()),
            yes: true,
            ..Default::default()
        },
        &cwd,
    );
    assert_eq!(code, 1);
    assert!(!cwd.join("bad-tpl").exists());

    let _ = std::fs::remove_dir_all(&cwd);
    let _ = std::fs::remove_dir_all(&inplace);
}
