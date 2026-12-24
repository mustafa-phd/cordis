//! Consolidated CLI scaffold (`cordis new`) integration tests.

mod harness {
  use std::io::Write;
  use std::path::{Path, PathBuf};
  use std::process::{Command, Stdio};

  pub(crate) use crate::common::TempDir;

  fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_cordis")
  }

  pub(crate) struct CliRunResult {
    pub(crate) code: i32,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) output: String,
    pub(crate) cwd: PathBuf,
    _owned_dir: Option<TempDir>,
  }

  pub(crate) struct CliRunOptions<'a> {
    pub(crate) cwd: &'a Path,
    pub(crate) args: &'a [&'a str],
    pub(crate) stdin_data: Option<&'a str>,
    pub(crate) extra_env: &'a [(&'a str, &'a str)],
  }

  pub(crate) fn run_cli_with(opts: CliRunOptions<'_>) -> CliRunResult {
    let mut cmd = Command::new(bin_path());
    cmd.current_dir(opts.cwd).arg("new").args(opts.args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());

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
    CliRunResult { code, stdout, stderr, output, cwd: opts.cwd.to_path_buf(), _owned_dir: None }
  }

  pub(crate) fn run_cli(args: &[&str], stdin_data: Option<&str>) -> CliRunResult {
    let dir = TempDir::new("run");
    let mut res = run_cli_with(CliRunOptions { cwd: &dir, args, stdin_data, extra_env: &[] });
    res._owned_dir = Some(dir);
    res
  }
}

mod filesystem_and_git {
  use cordis_cli::cli::scaffold::CreateArgs;
  use cordis_cli::{ScaffoldOptions, run_scaffold_with_args};

  use super::harness::{CliRunOptions, TempDir, run_cli, run_cli_with};

  #[test]
  fn dry_run_prints_planned_actions_and_leaves_disk_untouched() {
    // 1. Built-in rust-app dry run
    let r1 = run_cli(&["demo", "--template", "rust-app", "--dry-run"], None);
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    assert!(r1.stdout.contains("Dry run (no files will be modified)"));
    assert!(r1.stdout.contains("Template: rust-app (built-in offline)"));
    assert!(r1.stdout.contains("demo/Cargo.toml"));
    assert!(r1.stdout.contains("demo/src/main.rs"));
    assert!(r1.stdout.contains("demo/cordis.yml"));
    assert!(!r1.cwd.join("demo").exists());

    // 2. --dry-run on existing non-empty directory with --force leaves files untouched
    let cwd2 = TempDir::new("dry-run-existing");
    std::fs::create_dir_all(cwd2.join("demo/.git")).unwrap();
    std::fs::write(cwd2.join("demo/keep.txt"), "do-not-delete").unwrap();
    let r2 = run_cli_with(CliRunOptions { cwd: &cwd2, args: &["demo", "--template", "wasm-plugin", "--dry-run", "--force"], stdin_data: None, extra_env: &[] });
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    assert!(r2.stdout.contains("overwrite non-empty directory \"demo\""));
    assert!(r2.stdout.contains("demo/src/lib.rs"));
    assert_eq!(std::fs::read_to_string(r2.cwd.join("demo/keep.txt")).unwrap(), "do-not-delete");
    assert!(!r2.cwd.join("demo/Cargo.toml").exists());

    // 3. Dry run with --yes on non-empty dir without --force fails validation without modifying disk
    let cwd3 = TempDir::new("dry-run-non-empty-fail");
    std::fs::create_dir_all(cwd3.join("demo")).unwrap();
    std::fs::write(cwd3.join("demo/keep.txt"), "safe").unwrap();
    let r3 = run_cli_with(CliRunOptions { cwd: &cwd3, args: &["demo", "--template", "rust-app", "--yes", "--dry-run"], stdin_data: None, extra_env: &[] });
    assert_eq!(r3.code, 1);
    assert!(r3.stderr.contains("is not empty"));
    assert_eq!(std::fs::read_to_string(r3.cwd.join("demo/keep.txt")).unwrap(), "safe");
  }

  #[test]
  fn force_flag_clears_non_git_entries_and_preserves_git() {
    for flag in ["--force", "-f"] {
      let cwd = TempDir::new("force-alias");
      std::fs::create_dir_all(cwd.join("demo/.git")).unwrap();
      std::fs::write(cwd.join("demo/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
      std::fs::write(cwd.join("demo/stale.txt"), "old").unwrap();

      let r = run_cli_with(CliRunOptions { cwd: &cwd, args: &["demo", "--template", "rust-app", "--yes", flag], stdin_data: None, extra_env: &[] });
      assert_eq!(r.code, 0, "flag {flag} failed: {}", r.output);
      assert!(!r.cwd.join("demo/stale.txt").exists());
      assert_eq!(std::fs::read_to_string(r.cwd.join("demo/.git/HEAD")).unwrap(), "ref: refs/heads/main\n");
      assert!(r.cwd.join("demo/Cargo.toml").exists());
      assert!(r.cwd.join("demo/src/main.rs").exists());
    }
  }

  #[cfg(unix)]
  #[test]
  fn refuses_symlink_target_directory() {
    use std::os::unix::fs::symlink;

    let cwd = TempDir::new("symlink-target");
    let real_dir = cwd.join("real-dir");
    std::fs::create_dir_all(&real_dir).unwrap();
    std::fs::write(real_dir.join("keep.txt"), "untouched").unwrap();
    symlink(&real_dir, cwd.join("linked-app")).unwrap();

    let r = run_cli_with(CliRunOptions { cwd: &cwd, args: &["linked-app", "--yes", "--force"], stdin_data: None, extra_env: &[] });
    assert_eq!(r.code, 1, "output: {}", r.output);
    assert!(r.stderr.contains("symlink"), "stderr: {}", r.stderr);
    assert_eq!(std::fs::read_to_string(r.cwd.join("real-dir/keep.txt")).unwrap(), "untouched");
  }

  #[test]
  fn refuses_to_overwrite_non_empty_cwd_or_ancestors_in_all_modes() {
    let base = TempDir::new("refuse-ancestors");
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
      // 1. --force + --yes must fail with exit code 1
      let r_forced = run_cli_with(CliRunOptions { cwd: &workdir, args: &[target, "--template", "rust-app", "--yes", "--force"], stdin_data: None, extra_env: &[] });
      assert_eq!(r_forced.code, 1, "expected exit 1 for --force target {target:?}, output: {}", r_forced.output);
      assert!(r_forced.stderr.contains("ancestor directory"), "stderr for {target:?}: {}", r_forced.stderr);

      // 2. --dry-run + --force must also fail with exit code 1
      let r_dry = run_cli_with(CliRunOptions { cwd: &workdir, args: &[target, "--template", "rust-app", "--dry-run", "--force"], stdin_data: None, extra_env: &[] });
      assert_eq!(r_dry.code, 1, "expected exit 1 for --dry-run target {target:?}, output: {}", r_dry.output);
      assert!(r_dry.stderr.contains("ancestor directory"), "stderr for --dry-run {target:?}: {}", r_dry.stderr);

      // 3. Interactive confirmation ("y\n") must fail BEFORE deleting
      let r_interactive = run_cli_with(CliRunOptions { cwd: &workdir, args: &[target, "--template", "rust-app"], stdin_data: Some("y\n"), extra_env: &[] });
      assert_eq!(r_interactive.code, 1, "expected exit 1 for interactive target {target:?}, output: {}", r_interactive.output);
      assert!(r_interactive.stderr.contains("ancestor directory"), "stderr for interactive {target:?}: {}", r_interactive.stderr);
      assert!(r_interactive.stdout.contains("Select an action"), "interactive menu must be reachable before rejecting destructive overwrite for {target:?}, stdout: {}", r_interactive.stdout);
    }

    // All existing files in cwd and parent must remain completely untouched.
    assert_eq!(std::fs::read_to_string(workdir.join("keep.txt")).unwrap(), "cwd-safe");
    assert_eq!(std::fs::read_to_string(parent.join("parent-keep.txt")).unwrap(), "parent-safe");
    assert!(!workdir.join("Cargo.toml").exists());
    assert!(!parent.join("Cargo.toml").exists());
  }

  #[test]
  fn allows_scaffolding_into_empty_cwd_and_non_empty_sibling() {
    // 1. Scaffolding into an empty current directory (`.`) still succeeds.
    let empty_cwd = TempDir::new("empty-dot");
    let r_dot = run_cli_with(CliRunOptions { cwd: &empty_cwd, args: &[".", "--template", "rust-app", "--yes"], stdin_data: None, extra_env: &[] });
    assert_eq!(r_dot.code, 0, "output: {}", r_dot.output);
    assert!(r_dot.cwd.join("Cargo.toml").exists());
    assert!(r_dot.cwd.join("cordis.yml").exists());
    assert!(r_dot.cwd.join("src/main.rs").exists());

    // 2. Overwriting a non-empty sibling directory (including shared-prefix `app` from `app2`) succeeds.
    let base = TempDir::new("sibling-overwrite");
    let sibling = base.join("app");
    let workdir = base.join("app2");
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::create_dir_all(&workdir).unwrap();
    std::fs::write(sibling.join("old.txt"), "stale").unwrap();
    std::fs::write(workdir.join("cwd.txt"), "keep-me").unwrap();

    let r_sib = run_cli_with(CliRunOptions { cwd: &workdir, args: &["../app", "--template", "wasm-plugin", "--yes", "--force"], stdin_data: None, extra_env: &[] });
    assert_eq!(r_sib.code, 0, "output: {}", r_sib.output);
    assert!(!sibling.join("old.txt").exists());
    assert!(sibling.join("Cargo.toml").exists());
    assert!(sibling.join("cordis.yml").exists());
    assert!(sibling.join("src/lib.rs").exists());
    assert_eq!(std::fs::read_to_string(workdir.join("cwd.txt")).unwrap(), "keep-me");
  }

  #[cfg(unix)]
  #[test]
  fn init_git_succeeds_via_scaffold_api() {
    let cwd = TempDir::new("git-api");
    let code = run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some("git-app".to_string()), yes: true, git: true, ..Default::default() }, &cwd);
    assert_eq!(code, 0);
    assert!(cwd.join("git-app/.git").is_dir());
  }
}

mod interactive_prompts {
  use super::harness::{CliRunOptions, TempDir, run_cli, run_cli_with};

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
    let r3 = run_cli_with(CliRunOptions { cwd: &cwd3, args: &["existing", "--template", "rust-app"], stdin_data: Some(""), extra_env: &[] });
    assert_eq!(r3.code, 1, "output: {}", r3.output);
    assert!(r3.stderr.contains("--force"), "stderr: {}", r3.stderr);
    assert!(!r3.stderr.contains("--forced"), "stderr: {}", r3.stderr);
    assert!(!r3.stderr.contains("--yes"), "overwrite EOF stderr must not recommend --yes: {}", r3.stderr);
    assert_eq!(std::fs::read_to_string(r3.cwd.join("existing/keep.txt")).unwrap(), "important");
    assert!(!r3.cwd.join("existing/Cargo.toml").exists());

    // 4. EOF on overwrite confirmation for an existing file leaves the file untouched
    let cwd4 = TempDir::new("eof-overwrite-file");
    std::fs::write(cwd4.join("existing-file"), "keep me").unwrap();
    let r4 = run_cli_with(CliRunOptions { cwd: &cwd4, args: &["existing-file", "--template", "rust-app"], stdin_data: Some(""), extra_env: &[] });
    assert_eq!(r4.code, 1, "output: {}", r4.output);
    assert!(r4.stderr.contains("--force"), "stderr: {}", r4.stderr);
    assert!(!r4.stderr.contains("--forced"), "stderr: {}", r4.stderr);
    assert!(!r4.stderr.contains("--yes"), "overwrite EOF stderr must not recommend --yes: {}", r4.stderr);
    assert!(r4.cwd.join("existing-file").is_file());
    assert_eq!(std::fs::read_to_string(r4.cwd.join("existing-file")).unwrap(), "keep me");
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
  fn interactive_template_picker_lists_and_selects_builtin_templates() {
    let r_rust = run_cli(&["rust-demo"], Some("1\n"));
    assert_eq!(r_rust.code, 0, "output: {}", r_rust.output);
    assert!(r_rust.stdout.contains("[1-2 or name]"), "interactive picker prompt must show [1-2 or name]:\n{}", r_rust.stdout);
    for expected in ["rust-app", "wasm-plugin"] {
      assert!(r_rust.stdout.contains(expected), "interactive picker must list {expected}:\n{}", r_rust.stdout);
    }
    assert!(r_rust.cwd.join("rust-demo/src/main.rs").exists());

    let r_wasm = run_cli(&["wasm-demo"], Some("2\n"));
    assert_eq!(r_wasm.code, 0, "output: {}", r_wasm.output);
    assert!(r_wasm.cwd.join("wasm-demo/src/lib.rs").exists());
    assert!(r_wasm.cwd.join("wasm-demo/cordis.yml").exists());
  }

  #[test]
  fn interactive_non_empty_dot_refuses_remove_with_ancestor_error_and_allows_ignore() {
    let cwd_remove = TempDir::new("interactive-dot-remove-cli");
    std::fs::write(cwd_remove.join("keep.txt"), "safe").unwrap();
    let r_remove = run_cli_with(CliRunOptions { cwd: &cwd_remove, args: &[".", "--template", "rust-app"], stdin_data: Some("2\n"), extra_env: &[] });
    assert_eq!(r_remove.code, 1, "output: {}", r_remove.output);
    assert!(r_remove.stderr.contains("refusing ancestor directory"), "expected ancestor error, got stderr: {}", r_remove.stderr);
    assert_eq!(std::fs::read_to_string(cwd_remove.join("keep.txt")).unwrap(), "safe");
    assert!(!cwd_remove.join("Cargo.toml").exists());

    let cwd_ignore = TempDir::new("interactive-dot-ignore-cli");
    std::fs::write(cwd_ignore.join("keep.txt"), "safe").unwrap();
    let r_ignore = run_cli_with(CliRunOptions { cwd: &cwd_ignore, args: &[".", "--template", "rust-app"], stdin_data: Some("3\n"), extra_env: &[] });
    assert_eq!(r_ignore.code, 0, "output: {}", r_ignore.output);
    assert_eq!(std::fs::read_to_string(cwd_ignore.join("keep.txt")).unwrap(), "safe");
    assert!(cwd_ignore.join("Cargo.toml").is_file());
  }
}

mod templates_and_api {
  use cordis_cli::cli::scaffold::{CreateArgs, to_valid_cargo_name, validate_template_rel_path};
  use cordis_cli::{ScaffoldOptions, run_scaffold_with_args};

  use super::harness::{TempDir, run_cli};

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
    assert!(cargo1.contains("unsafe_code = \"forbid\""));
    assert!(cargo1.contains("overflow-checks = true"));
    assert!(cargo1.contains("panic = \"unwind\""));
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

    // 3. Explicit --template wasm-plugin (Wasmtime Component Model via cordis-package-sdk)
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
    assert!(cargo2.contains("cordis-package-sdk"));
    assert!(cargo2.contains("serde"));
    assert!(cargo2.contains("postcard"));
    assert!(cargo2.contains("unsafe_code = \"forbid\""));
    assert!(cargo2.contains("overflow-checks = true"));
    assert!(!cargo2.contains("regex"));
    assert!(lib2.contains("#![forbid(unsafe_code)]"));
    assert!(lib2.contains("CordisPlugin"));
    assert!(lib2.contains("export_plugin!"));
    assert!(lib2.contains("postcard::from_bytes"));
    assert!(lib2.contains("my-plugin"));
    assert!(r2.cwd.join("my-plugin/tests/plugin_tests.rs").is_file());
    assert!(tc2.contains("wasm32-wasip2"));
    assert!(yml2.contains("- id: my-plugin"));
    assert!(yml2.contains("name: ./target/wasm32-wasip2/release/my_plugin.wasm"));
    assert!(yml2.contains("source: ."));
    assert!(yml2.contains("toolchain: rust"));
    assert!(yml2.contains("profile: standard"));
    assert!(yml2.contains("cordis dev"));
    assert!(yml2.contains("cordis build"));
    assert!(yml2.contains("cordis keygen"));
    assert!(yml2.contains("cordis build --release --sign-key ./cordis.ml-dsa-65.sk"));
    assert!(yml2.contains("cordis run --trust-key ./cordis.ml-dsa-65.pk"));
    assert!(!yml2.contains("./cordis.key"));
    assert!(!yml2.contains("./cordis.pub"));
    assert!(readme2.contains("cordis dev"));
    assert!(readme2.contains("cordis build"));
    assert!(readme2.contains("cordis keygen"));
    assert!(readme2.contains("cordis build --release --sign-key ./cordis.ml-dsa-65.sk"));
    assert!(readme2.contains("cordis run --trust-key ./cordis.ml-dsa-65.pk"));
    assert!(!readme2.contains("./cordis.key"));
    assert!(!readme2.contains("./cordis.pub"));
    assert!(readme2.contains("cordis check"));
    assert!(readme2.contains("cordis doctor"));
    assert!(readme2.contains("cargo test"));
    for content in [&cargo2, &lib2, &tc2, &yml2, &readme2] {
      for forbidden in ["wasm-bindgen", "wasm_bindgen", "js-sys", "serde-wasm-bindgen"] {
        assert!(!content.contains(forbidden), "wasm-plugin must not contain {forbidden}:\n{content}");
      }
    }
    assert!(!r2.cwd.join("my-plugin/package.json").exists());
    assert!(r2.stdout.contains("  cd my-plugin"));
    assert!(r2.stdout.contains("  cargo test"));
    assert!(r2.stdout.contains("  cordis dev"));
    assert!(r2.stdout.contains("  cordis build --release --sign-key ./cordis.ml-dsa-65.sk"));
    assert!(!r2.stdout.contains("  cargo build --target wasm32-wasip2 --release"));
    assert!(r2.stdout.contains("  cordis check"));
    assert!(r2.stdout.contains("  cordis doctor"));
    assert!(r2.stdout.contains("  cordis run --trust-key ./cordis.ml-dsa-65.pk"));
    assert!(r2.stdout.contains("  cordis run --wasm ./target/wasm32-wasip2/release/my_plugin.wasm --trust-key ./cordis.ml-dsa-65.pk"));
    assert!(!r2.stdout.contains("./cordis.key"));
    assert!(!r2.stdout.contains("./cordis.pub"));
  }

  #[test]
  fn public_helpers_and_postcard_round_trip() {
    assert_eq!(to_valid_cargo_name("My App!"), "my-app");
    assert!(validate_template_rel_path(".GIT/config").is_err());

    let opts = ScaffoldOptions::default();
    assert_eq!(opts.template, "rust-app");
    let bytes = postcard::to_allocvec(&opts).unwrap();
    assert_eq!(postcard::from_bytes::<ScaffoldOptions>(&bytes).unwrap(), opts);

    let args = CreateArgs { dry_run: true, forced: true, template: Some("wasm-plugin".into()), yes: true, project: Some("demo".into()), ..Default::default() };
    let arg_bytes = postcard::to_allocvec(&args).unwrap();
    assert_eq!(postcard::from_bytes::<CreateArgs>(&arg_bytes).unwrap(), args);
  }

  #[test]
  fn rejects_removed_legacy_and_unknown_templates() {
    for template in ["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-python", "wasm-plugin-js", "wasm-plugin-ts", "wasm-plugin-ruby"] {
      let rejected = run_cli(&["legacy-demo", "--template", template, "--yes"], None);
      assert_eq!(rejected.code, 2, "unsupported template {template} must fail with syntax exit code 2: {}", rejected.output);
      assert!(rejected.stderr.contains("rust-app, wasm-plugin"), "expected allowed template choices for {template}, got: {}", rejected.stderr);
    }
  }

  #[test]
  fn run_scaffold_with_args_executes_pre_parsed_args_directly() {
    let cwd = TempDir::new("with-args");

    // 1. Named rust-app project
    let code = run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some("lib-app".to_string()), template: Some("rust-app".to_string()), yes: true, ..Default::default() }, &cwd);
    assert_eq!(code, 0);
    assert!(cwd.join("lib-app/Cargo.toml").is_file());
    assert!(cwd.join("lib-app/cordis.yml").is_file());

    // 2. Dry-run does not create directory on disk
    let code = run_scaffold_with_args(
      ScaffoldOptions::default(),
      CreateArgs { project: Some("dry-only".to_string()), template: Some("wasm-plugin".to_string()), dry_run: true, yes: true, ..Default::default() },
      &cwd,
    );
    assert_eq!(code, 0);
    assert!(!cwd.join("dry-only").exists());

    // 3. In-place `.` with only `.git` succeeds and preserves `.git`
    let inplace = TempDir::new("with-args-inplace");
    std::fs::create_dir_all(inplace.join(".git")).unwrap();
    std::fs::write(inplace.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let code = run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some(".".to_string()), template: Some("wasm-plugin".to_string()), yes: true, ..Default::default() }, &inplace);
    assert_eq!(code, 0);
    assert!(inplace.join("Cargo.toml").is_file());
    assert!(inplace.join("wit/cordis-plugin.wit").is_file());
    assert!(inplace.join(".git/HEAD").is_file());

    // 4. Forced overwrite of non-empty sibling clears stale files while preserving `.git`
    let sibling = cwd.join("existing-plugin");
    std::fs::create_dir_all(sibling.join(".git")).unwrap();
    std::fs::write(sibling.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(sibling.join("old.txt"), "stale").unwrap();
    let code = run_scaffold_with_args(
      ScaffoldOptions::default(),
      CreateArgs { project: Some("existing-plugin".to_string()), template: Some("wasm-plugin".to_string()), forced: true, yes: true, ..Default::default() },
      &cwd,
    );
    assert_eq!(code, 0);
    assert!(sibling.join("Cargo.toml").is_file());
    assert!(sibling.join(".git/HEAD").is_file());
    assert!(!sibling.join("old.txt").exists());

    // 5. Invalid template returns non-zero exit code
    let code =
      run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { project: Some("bad-tpl".to_string()), template: Some("not-a-template".to_string()), yes: true, ..Default::default() }, &cwd);
    assert_eq!(code, 1);
    assert!(!cwd.join("bad-tpl").exists());
  }
}
