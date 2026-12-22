#![cfg(not(target_arch = "wasm32"))]

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use create_cordis::args::ScaffoldOptions;
use create_cordis::scaffold::{
    TargetState, ensure_safe_overwrite_target, prepare_dir, run_scaffold_with_reader,
    write_template_files,
};
use create_cordis::templates::BuiltinTemplate;

fn temp_test_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "cordis-scaffold-unit-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn stdin_eof_exits_nonzero_and_leaves_no_partial_dir() {
    let cwd = temp_test_dir("eof-project-name");
    let mut empty = Cursor::new(Vec::<u8>::new());
    let code = run_scaffold_with_reader(ScaffoldOptions::default(), &[], &cwd, &mut empty);
    assert_eq!(code, 1);
    assert!(std::fs::read_dir(&cwd).unwrap().next().is_none());

    let cwd2 = temp_test_dir("eof-template-picker");
    let mut empty2 = Cursor::new(Vec::<u8>::new());
    let code2 = run_scaffold_with_reader(
        ScaffoldOptions::default(),
        &["demo".to_string()],
        &cwd2,
        &mut empty2,
    );
    assert_eq!(code2, 1);
    assert!(!cwd2.join("demo").exists());

    let _ = std::fs::remove_dir_all(&cwd);
    let _ = std::fs::remove_dir_all(&cwd2);
}

#[cfg(unix)]
#[test]
fn refuses_preexisting_symlinked_parent_directory() {
    use std::os::unix::fs::symlink;

    let base = temp_test_dir("symlink-parent");
    let outside = base.join("outside");
    let target = base.join("app");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&target).unwrap();
    symlink(&outside, target.join("src")).unwrap();

    let err = write_template_files(&target, "app", BuiltinTemplate::RustApp).unwrap_err();
    assert!(
        err.contains("symlinked directory"),
        "expected symlink rejection, got: {err}"
    );
    assert!(!outside.join("main.rs").exists());
    assert!(!target.join("Cargo.toml").exists());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn ensure_safe_overwrite_target_blocks_cwd_and_ancestors_and_allows_siblings() {
    let base = temp_test_dir("overwrite-ancestry");
    let app = base.join("app");
    let app2 = base.join("app2");
    let nested = app.join("nested");
    let child = nested.join("child");
    std::fs::create_dir_all(&child).unwrap();
    std::fs::create_dir_all(&app2).unwrap();

    // Current working directory and ancestors must be rejected.
    assert!(ensure_safe_overwrite_target(&nested, &nested, ".").is_err());
    assert!(ensure_safe_overwrite_target(&nested.join(".."), &nested, "..").is_err());
    assert!(ensure_safe_overwrite_target(&app, &nested, "app").is_err());
    assert!(ensure_safe_overwrite_target(&base, &nested, "base").is_err());

    #[cfg(unix)]
    {
        let err = ensure_safe_overwrite_target(Path::new("/"), &nested, "/").unwrap_err();
        assert!(err.contains("ancestor directory"), "got: {err}");
    }

    // Fail closed when canonicalization returns an I/O error.
    let missing = base.join("does-not-exist");
    assert!(ensure_safe_overwrite_target(&missing, &nested, "does-not-exist").is_err());
    assert!(ensure_safe_overwrite_target(&child, &missing, "child").is_err());

    // Child and sibling directories (including shared-prefix sibling `/tmp/.../app` vs `app2`) are allowed.
    assert!(ensure_safe_overwrite_target(&child, &nested, "child").is_ok());
    assert!(ensure_safe_overwrite_target(&app, &app2, "app").is_ok());
    assert!(ensure_safe_overwrite_target(&app2, &app, "app2").is_ok());

    // Defense in depth: prepare_dir refuses to wipe cwd even if called directly.
    std::fs::write(nested.join("keep.txt"), "safe").unwrap();
    let err = prepare_dir(&nested, &nested, ".", &TargetState::NonEmptyDir).unwrap_err();
    assert!(err.contains("ancestor directory"), "got: {err}");
    assert_eq!(
        std::fs::read_to_string(nested.join("keep.txt")).unwrap(),
        "safe"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn ensure_safe_overwrite_target_resolves_symlinked_cwd_and_parent() {
    use std::os::unix::fs::symlink;

    let base = temp_test_dir("overwrite-symlink-ancestry");
    let real_parent = base.join("real");
    let real_sub = real_parent.join("sub");
    let linked_parent = base.join("linked");
    std::fs::create_dir_all(&real_sub).unwrap();
    symlink(&real_parent, &linked_parent).unwrap();

    let symlinked_cwd = linked_parent.join("sub");
    assert!(ensure_safe_overwrite_target(&real_sub, &symlinked_cwd, "sub").is_err());
    assert!(ensure_safe_overwrite_target(&real_parent, &symlinked_cwd, "real").is_err());

    let _ = std::fs::remove_dir_all(&base);
}

fn run_cli_in(cwd: &Path, args: &[&str], stdin_data: Option<&str>) -> (i32, String, String) {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_create-cordis"));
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
fn ignore_existing_scaffolds_into_non_empty_cwd_preserving_existing_files() {
    let cwd = temp_test_dir("ignore-existing-dot");
    std::fs::create_dir_all(cwd.join(".git")).unwrap();
    std::fs::write(cwd.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(cwd.join("keep.txt"), "user-file").unwrap();
    std::fs::write(cwd.join("Cargo.toml"), "# custom cargo manifest\n").unwrap();

    let (code, stdout, stderr) = run_cli_in(
        &cwd,
        &[".", "--template", "rust-app", "--ignore-existing"],
        None,
    );
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(cwd.join("Cargo.toml")).unwrap(),
        "# custom cargo manifest\n"
    );
    assert_eq!(
        std::fs::read_to_string(cwd.join("keep.txt")).unwrap(),
        "user-file"
    );
    assert_eq!(
        std::fs::read_to_string(cwd.join(".git/HEAD")).unwrap(),
        "ref: refs/heads/main\n"
    );
    assert!(cwd.join("src/main.rs").is_file());
    assert!(cwd.join("cordis.yml").is_file());
    assert!(cwd.join("rust-toolchain.toml").is_file());
    assert!(cwd.join("README.md").is_file());

    let _ = std::fs::remove_dir_all(&cwd);
}

#[test]
fn interactive_non_empty_prompt_supports_ignore_retry_and_cancel() {
    // 1. Selecting option 3 ("Ignore files and continue") on non-empty `.` succeeds non-destructively.
    let cwd = temp_test_dir("interactive-ignore-dot");
    std::fs::write(cwd.join("Cargo.toml"), "# keep me\n").unwrap();
    std::fs::write(cwd.join("notes.txt"), "do not delete").unwrap();

    let (code, stdout, stderr) = run_cli_in(&cwd, &[".", "--template", "rust-app"], Some("3\n"));
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("Cancel operation"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("Remove existing files and continue"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("Ignore files and continue"),
        "stdout:\n{stdout}"
    );
    assert_eq!(
        std::fs::read_to_string(cwd.join("Cargo.toml")).unwrap(),
        "# keep me\n"
    );
    assert_eq!(
        std::fs::read_to_string(cwd.join("notes.txt")).unwrap(),
        "do not delete"
    );
    assert!(cwd.join("src/main.rs").is_file());
    assert!(cwd.join("cordis.yml").is_file());

    // 2. Invalid choice retries and keyword "ignore" succeeds.
    let cwd_retry = temp_test_dir("interactive-ignore-retry");
    std::fs::create_dir_all(cwd_retry.join("demo")).unwrap();
    std::fs::write(cwd_retry.join("demo/existing.txt"), "safe").unwrap();
    let (code_retry, stdout_retry, stderr_retry) = run_cli_in(
        &cwd_retry,
        &["demo", "--template", "rust-app"],
        Some("9\nignore\n"),
    );
    assert_eq!(
        code_retry, 0,
        "stdout:\n{stdout_retry}\nstderr:\n{stderr_retry}"
    );
    assert!(
        stderr_retry.contains("Invalid selection"),
        "stderr:\n{stderr_retry}"
    );
    assert_eq!(
        std::fs::read_to_string(cwd_retry.join("demo/existing.txt")).unwrap(),
        "safe"
    );
    assert!(cwd_retry.join("demo/Cargo.toml").is_file());

    // 3. Selecting option 1 (or empty Enter) cancels cleanly without writing files.
    let cwd_cancel = temp_test_dir("interactive-cancel");
    std::fs::write(cwd_cancel.join("keep.txt"), "still-here").unwrap();
    let (code_cancel, _, stderr_cancel) =
        run_cli_in(&cwd_cancel, &[".", "--template", "rust-app"], Some("\n"));
    assert_eq!(code_cancel, 0, "stderr:\n{stderr_cancel}");
    assert_eq!(
        std::fs::read_to_string(cwd_cancel.join("keep.txt")).unwrap(),
        "still-here"
    );
    assert!(!cwd_cancel.join("Cargo.toml").exists());

    let _ = std::fs::remove_dir_all(&cwd);
    let _ = std::fs::remove_dir_all(&cwd_retry);
    let _ = std::fs::remove_dir_all(&cwd_cancel);
}

#[test]
fn dry_run_and_yes_errors_reflect_ignore_existing_mode() {
    let cwd = temp_test_dir("dry-run-ignore-existing");
    std::fs::write(cwd.join("existing.txt"), "keep").unwrap();

    // 1. --dry-run --ignore-existing on non-empty `.` succeeds and leaves disk untouched.
    let (code, stdout, stderr) = run_cli_in(
        &cwd,
        &[
            ".",
            "--template",
            "rust-app",
            "--dry-run",
            "--ignore-existing",
        ],
        None,
    );
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains("Dry run (no files will be modified)"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("ignoring existing files"),
        "stdout:\n{stdout}"
    );
    assert!(!cwd.join("Cargo.toml").exists());
    assert_eq!(
        std::fs::read_to_string(cwd.join("existing.txt")).unwrap(),
        "keep"
    );

    // 2. --yes without --forced or --ignore-existing mentions both flags (dry-run and real run).
    for extra in [&["--yes", "--dry-run"][..], &["--yes"][..]] {
        let mut args = vec![".", "--template", "rust-app"];
        args.extend_from_slice(extra);
        let (c, _, err) = run_cli_in(&cwd, &args, None);
        assert_eq!(c, 1, "expected failure for {args:?}, stderr:\n{err}");
        assert!(
            err.contains("--forced") && err.contains("--ignore-existing"),
            "expected both flags in error for {args:?}, got:\n{err}"
        );
    }

    let _ = std::fs::remove_dir_all(&cwd);
}

#[test]
fn rejects_forced_and_ignore_existing_conflict_and_file_target_with_ignore_existing() {
    let cwd = temp_test_dir("conflict-and-file");

    // 1. --forced + --ignore-existing rejected by CLI and direct API.
    let (code, _, stderr) = run_cli_in(
        &cwd,
        &[
            "demo",
            "--template",
            "rust-app",
            "--forced",
            "--ignore-existing",
        ],
        None,
    );
    assert_eq!(code, 1);
    assert!(
        stderr.contains("--forced") && stderr.contains("--ignore-existing"),
        "stderr:\n{stderr}"
    );
    assert!(!cwd.join("demo").exists());

    let api_code = create_cordis::run_scaffold_with_args(
        ScaffoldOptions::default(),
        create_cordis::CreateArgs {
            project: Some("demo".to_string()),
            template: Some("rust-app".to_string()),
            forced: true,
            ignore_existing: true,
            ..Default::default()
        },
        &cwd,
    );
    assert_eq!(api_code, 1);
    assert!(!cwd.join("demo").exists());

    // 2. TargetState::File rejects --ignore-existing in both real and dry-run modes.
    std::fs::write(cwd.join("regular-file"), "original-bytes").unwrap();
    for args in [
        &[
            "regular-file",
            "--template",
            "rust-app",
            "--ignore-existing",
        ][..],
        &[
            "regular-file",
            "--template",
            "rust-app",
            "--ignore-existing",
            "--dry-run",
        ][..],
    ] {
        let (c, _, err) = run_cli_in(&cwd, args, None);
        assert_eq!(c, 1, "expected failure for {args:?}, stderr:\n{err}");
        assert!(
            err.contains("not a directory") && err.contains("--ignore-existing"),
            "stderr for {args:?}:\n{err}"
        );
        assert!(cwd.join("regular-file").is_file());
        assert_eq!(
            std::fs::read_to_string(cwd.join("regular-file")).unwrap(),
            "original-bytes"
        );
    }

    let _ = std::fs::remove_dir_all(&cwd);
}

#[test]
fn ignore_existing_partial_write_cleanup_preserves_preexisting_files_and_dirs() {
    let cwd = temp_test_dir("partial-cleanup-preserve");
    std::fs::create_dir_all(cwd.join("src")).unwrap();
    std::fs::write(cwd.join("Cargo.toml"), "# preexisting cargo\n").unwrap();
    std::fs::write(cwd.join("keep.txt"), "preexisting user file").unwrap();
    std::fs::write(cwd.join("src/existing.rs"), "// preexisting source\n").unwrap();
    // Pre-existing directory where template expects regular file `cordis.yml` triggers mid-write failure.
    std::fs::create_dir_all(cwd.join("cordis.yml")).unwrap();

    let mut empty = Cursor::new(Vec::<u8>::new());
    let code = run_scaffold_with_reader(
        ScaffoldOptions::default(),
        &[
            ".".to_string(),
            "--template".to_string(),
            "rust-app".to_string(),
            "--ignore-existing".to_string(),
        ],
        &cwd,
        &mut empty,
    );
    assert_eq!(code, 1);

    // Newly written files before the failure must be rolled back.
    assert!(!cwd.join("rust-toolchain.toml").exists());
    assert!(!cwd.join("src/main.rs").exists());

    // Pre-existing user files and directories must remain completely untouched.
    assert_eq!(
        std::fs::read_to_string(cwd.join("Cargo.toml")).unwrap(),
        "# preexisting cargo\n"
    );
    assert_eq!(
        std::fs::read_to_string(cwd.join("keep.txt")).unwrap(),
        "preexisting user file"
    );
    assert_eq!(
        std::fs::read_to_string(cwd.join("src/existing.rs")).unwrap(),
        "// preexisting source\n"
    );
    assert!(cwd.join("cordis.yml").is_dir());

    let _ = std::fs::remove_dir_all(&cwd);
}

#[cfg(unix)]
#[test]
fn ignore_existing_refuses_symlink_targets_and_preserves_preexisting_files() {
    use std::os::unix::fs::symlink;

    // 1. Symlinked template file target (`cordis.yml -> outside.yml`) must be refused and rolled back safely.
    let base = temp_test_dir("ignore-symlink-file");
    let outside = base.join("outside.yml");
    let cwd = base.join("workspace");
    std::fs::create_dir_all(&cwd).unwrap();
    std::fs::write(&outside, "outside-secret").unwrap();
    std::fs::write(cwd.join("Cargo.toml"), "# preexisting cargo\n").unwrap();
    symlink(&outside, cwd.join("cordis.yml")).unwrap();

    let (code, _, stderr) = run_cli_in(
        &cwd,
        &[".", "--template", "rust-app", "--ignore-existing"],
        None,
    );
    assert_eq!(code, 1);
    assert!(
        stderr.contains("symlink"),
        "expected symlink rejection, got:\n{stderr}"
    );
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside-secret");
    assert_eq!(
        std::fs::read_to_string(cwd.join("Cargo.toml")).unwrap(),
        "# preexisting cargo\n"
    );
    assert!(!cwd.join("rust-toolchain.toml").exists());
    assert!(!cwd.join("src/main.rs").exists());
    assert!(!cwd.join("src").exists());

    // 2. Symlinked parent directory (`src -> outside_dir`) must also be refused under --ignore-existing.
    let base2 = temp_test_dir("ignore-symlink-parent");
    let outside_dir = base2.join("outside_dir");
    let cwd2 = base2.join("workspace");
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::create_dir_all(&cwd2).unwrap();
    std::fs::write(cwd2.join("Cargo.toml"), "# preexisting cargo\n").unwrap();
    symlink(&outside_dir, cwd2.join("src")).unwrap();

    let (code2, _, stderr2) = run_cli_in(
        &cwd2,
        &[".", "--template", "rust-app", "--ignore-existing"],
        None,
    );
    assert_eq!(code2, 1);
    assert!(
        stderr2.contains("symlinked directory"),
        "expected symlinked directory rejection, got:\n{stderr2}"
    );
    assert!(!outside_dir.join("main.rs").exists());
    assert!(!cwd2.join("rust-toolchain.toml").exists());
    assert_eq!(
        std::fs::read_to_string(cwd2.join("Cargo.toml")).unwrap(),
        "# preexisting cargo\n"
    );

    let _ = std::fs::remove_dir_all(&base);
    let _ = std::fs::remove_dir_all(&base2);
}
