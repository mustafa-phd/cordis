#![cfg(all(feature = "runtime", not(target_arch = "wasm32")))]

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_cli::scaffold::{
    BuiltinTemplate, CreateArgs, ScaffoldOptions, TargetState, ensure_safe_overwrite_target,
    prepare_dir, run_scaffold_with_args, run_scaffold_with_args_reader, write_template_files,
};

struct TempDir(PathBuf);

impl std::ops::Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_test_dir(tag: &str) -> TempDir {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-scaffold-unit-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    TempDir(dir)
}

#[test]
fn stdin_eof_exits_nonzero_and_leaves_no_partial_dir() {
    let cwd = temp_test_dir("eof-project-name");
    let mut empty = Cursor::new(Vec::<u8>::new());
    let code = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs::default(),
        &cwd,
        &mut empty,
    );
    assert_eq!(code, 1);
    assert!(std::fs::read_dir(&cwd).unwrap().next().is_none());

    let cwd2 = temp_test_dir("eof-template-picker");
    let mut empty2 = Cursor::new(Vec::<u8>::new());
    let code2 = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some("demo".to_string()),
            ..Default::default()
        },
        &cwd2,
        &mut empty2,
    );
    assert_eq!(code2, 1);
    assert!(!cwd2.join("demo").exists());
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

    let err = write_template_files(&target, "app", BuiltinTemplate::RustApp, false).unwrap_err();
    assert!(
        err.contains("symlinked directory"),
        "expected symlink rejection, got: {err}"
    );
    assert!(!outside.join("main.rs").exists());
    assert!(!target.join("Cargo.toml").exists());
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
    let err = prepare_dir(&nested, &nested, ".", &TargetState::NonEmptyDir, false).unwrap_err();
    assert!(err.contains("ancestor directory"), "got: {err}");
    assert_eq!(
        std::fs::read_to_string(nested.join("keep.txt")).unwrap(),
        "safe"
    );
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
}

#[test]
fn ignore_existing_scaffolds_into_non_empty_cwd_preserving_existing_files() {
    let cwd = temp_test_dir("ignore-existing-dot");
    std::fs::create_dir_all(cwd.join(".git")).unwrap();
    std::fs::write(cwd.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(cwd.join("keep.txt"), "user-file").unwrap();
    std::fs::write(cwd.join("Cargo.toml"), "# custom cargo manifest\n").unwrap();

    let code = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some(".".to_string()),
            template: Some("rust-app".to_string()),
            ignore_existing: true,
            ..Default::default()
        },
        &cwd,
    );
    assert_eq!(code, 0);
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
}

#[test]
fn interactive_non_empty_prompt_supports_ignore_retry_and_cancel() {
    // 0a. Interactive Cancel (`1`) on non-empty `.` (`root == cwd`) exits cleanly without writing files.
    let dot_cancel = temp_test_dir("interactive-dot-cancel");
    std::fs::write(dot_cancel.join("Cargo.toml"), "# keep me\n").unwrap();
    let mut dot_cancel_input = Cursor::new(b"1\n".to_vec());
    let dot_cancel_code = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some(".".to_string()),
            template: Some("rust-app".to_string()),
            ..Default::default()
        },
        &dot_cancel,
        &mut dot_cancel_input,
    );
    assert_eq!(dot_cancel_code, 0);
    assert!(
        dot_cancel_input.position() > 0,
        "must read interactive choice"
    );
    assert_eq!(
        std::fs::read_to_string(dot_cancel.join("Cargo.toml")).unwrap(),
        "# keep me\n"
    );
    assert!(!dot_cancel.join("src/main.rs").exists());

    // 0b. Interactive Ignore (`3`) on non-empty `.` (`root == cwd`) scaffolds non-destructively.
    let dot_ignore = temp_test_dir("interactive-dot-ignore");
    std::fs::write(dot_ignore.join("Cargo.toml"), "# keep me\n").unwrap();
    let mut dot_ignore_input = Cursor::new(b"3\n".to_vec());
    let dot_ignore_code = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some(".".to_string()),
            template: Some("rust-app".to_string()),
            ..Default::default()
        },
        &dot_ignore,
        &mut dot_ignore_input,
    );
    assert_eq!(dot_ignore_code, 0);
    assert_eq!(
        std::fs::read_to_string(dot_ignore.join("Cargo.toml")).unwrap(),
        "# keep me\n"
    );
    assert!(dot_ignore.join("src/main.rs").is_file());
    assert!(dot_ignore.join("cordis.yml").is_file());

    // 0c. Interactive Remove (`2`) on non-empty `.` (`root == cwd`) is refused and preserves existing files.
    let dot_remove = temp_test_dir("interactive-dot-remove");
    std::fs::write(dot_remove.join("Cargo.toml"), "# keep me\n").unwrap();
    let mut dot_remove_input = Cursor::new(b"2\n".to_vec());
    let dot_remove_code = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some(".".to_string()),
            template: Some("rust-app".to_string()),
            ..Default::default()
        },
        &dot_remove,
        &mut dot_remove_input,
    );
    assert_eq!(dot_remove_code, 1);
    assert!(
        dot_remove_input.position() > 0,
        "must read interactive choice before refusing removal"
    );
    assert_eq!(
        std::fs::read_to_string(dot_remove.join("Cargo.toml")).unwrap(),
        "# keep me\n"
    );
    assert!(!dot_remove.join("src/main.rs").exists());

    // 1. Selecting option 3 ("Ignore files and continue") on a non-empty sibling succeeds non-destructively.
    let cwd = temp_test_dir("interactive-ignore-sibling");
    let target = cwd.join("existing-app");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("Cargo.toml"), "# keep me\n").unwrap();
    std::fs::write(target.join("notes.txt"), "do not delete").unwrap();

    let mut input = Cursor::new(b"3\n".to_vec());
    let code = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some("existing-app".to_string()),
            template: Some("rust-app".to_string()),
            ..Default::default()
        },
        &cwd,
        &mut input,
    );
    assert_eq!(code, 0);
    assert_eq!(
        std::fs::read_to_string(target.join("Cargo.toml")).unwrap(),
        "# keep me\n"
    );
    assert_eq!(
        std::fs::read_to_string(target.join("notes.txt")).unwrap(),
        "do not delete"
    );
    assert!(target.join("src/main.rs").is_file());
    assert!(target.join("cordis.yml").is_file());

    // 2. Invalid choice retries and keyword "ignore" succeeds.
    let cwd_retry = temp_test_dir("interactive-ignore-retry");
    std::fs::create_dir_all(cwd_retry.join("demo")).unwrap();
    std::fs::write(cwd_retry.join("demo/existing.txt"), "safe").unwrap();
    let mut input_retry = Cursor::new(b"9\nignore\n".to_vec());
    let code_retry = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some("demo".to_string()),
            template: Some("rust-app".to_string()),
            ..Default::default()
        },
        &cwd_retry,
        &mut input_retry,
    );
    assert_eq!(code_retry, 0);
    assert_eq!(
        std::fs::read_to_string(cwd_retry.join("demo/existing.txt")).unwrap(),
        "safe"
    );
    assert!(cwd_retry.join("demo/Cargo.toml").is_file());

    // 3. Selecting option 1 (or empty Enter) cancels cleanly without writing files.
    let cwd_cancel = temp_test_dir("interactive-cancel");
    let cancel_target = cwd_cancel.join("cancel-app");
    std::fs::create_dir_all(&cancel_target).unwrap();
    std::fs::write(cancel_target.join("keep.txt"), "still-here").unwrap();
    let mut input_cancel = Cursor::new(b"\n".to_vec());
    let code_cancel = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some("cancel-app".to_string()),
            template: Some("rust-app".to_string()),
            ..Default::default()
        },
        &cwd_cancel,
        &mut input_cancel,
    );
    assert_eq!(code_cancel, 0);
    assert_eq!(
        std::fs::read_to_string(cancel_target.join("keep.txt")).unwrap(),
        "still-here"
    );
    assert!(!cancel_target.join("Cargo.toml").exists());
}

#[test]
fn dry_run_and_yes_errors_reflect_ignore_existing_mode() {
    let cwd = temp_test_dir("dry-run-ignore-existing");
    std::fs::write(cwd.join("existing.txt"), "keep").unwrap();

    // 1. dry_run + ignore_existing on non-empty `.` succeeds and leaves disk untouched.
    let code = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some(".".to_string()),
            template: Some("rust-app".to_string()),
            dry_run: true,
            ignore_existing: true,
            ..Default::default()
        },
        &cwd,
    );
    assert_eq!(code, 0);
    assert!(!cwd.join("Cargo.toml").exists());
    assert_eq!(
        std::fs::read_to_string(cwd.join("existing.txt")).unwrap(),
        "keep"
    );

    // 2. yes without forced or ignore_existing fails (dry-run and real run).
    for dry_run in [true, false] {
        let c = run_scaffold_with_args(
            ScaffoldOptions::default(),
            CreateArgs {
                project: Some(".".to_string()),
                template: Some("rust-app".to_string()),
                yes: true,
                dry_run,
                ..Default::default()
            },
            &cwd,
        );
        assert_eq!(c, 1);
    }
}

#[test]
fn rejects_forced_and_ignore_existing_conflict_and_file_target_with_ignore_existing() {
    let cwd = temp_test_dir("conflict-and-file");

    // 1. forced + ignore_existing rejected.
    let api_code = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs {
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

    // 2. TargetState::File rejects ignore_existing in both real and dry-run modes.
    std::fs::write(cwd.join("regular-file"), "original-bytes").unwrap();
    for dry_run in [false, true] {
        let c = run_scaffold_with_args(
            ScaffoldOptions::default(),
            CreateArgs {
                project: Some("regular-file".to_string()),
                template: Some("rust-app".to_string()),
                ignore_existing: true,
                dry_run,
                ..Default::default()
            },
            &cwd,
        );
        assert_eq!(c, 1);
        assert!(cwd.join("regular-file").is_file());
        assert_eq!(
            std::fs::read_to_string(cwd.join("regular-file")).unwrap(),
            "original-bytes"
        );
    }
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
    let code = run_scaffold_with_args_reader(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some(".".to_string()),
            template: Some("rust-app".to_string()),
            ignore_existing: true,
            ..Default::default()
        },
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

    let code = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some(".".to_string()),
            template: Some("rust-app".to_string()),
            ignore_existing: true,
            ..Default::default()
        },
        &cwd,
    );
    assert_eq!(code, 1);
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside-secret");
    assert_eq!(
        std::fs::read_to_string(cwd.join("Cargo.toml")).unwrap(),
        "# preexisting cargo\n"
    );
    assert!(!cwd.join("rust-toolchain.toml").exists());
    assert!(!cwd.join("src/main.rs").exists());
    assert!(!cwd.join("src").exists());

    // 2. Symlinked parent directory (`src -> outside_dir`) must also be refused under ignore_existing.
    let base2 = temp_test_dir("ignore-symlink-parent");
    let outside_dir = base2.join("outside_dir");
    let cwd2 = base2.join("workspace");
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::create_dir_all(&cwd2).unwrap();
    std::fs::write(cwd2.join("Cargo.toml"), "# preexisting cargo\n").unwrap();
    symlink(&outside_dir, cwd2.join("src")).unwrap();

    let code2 = run_scaffold_with_args(
        ScaffoldOptions::default(),
        CreateArgs {
            project: Some(".".to_string()),
            template: Some("rust-app".to_string()),
            ignore_existing: true,
            ..Default::default()
        },
        &cwd2,
    );
    assert_eq!(code2, 1);
    assert!(!outside_dir.join("main.rs").exists());
    assert!(!cwd2.join("rust-toolchain.toml").exists());
    assert_eq!(
        std::fs::read_to_string(cwd2.join("Cargo.toml")).unwrap(),
        "# preexisting cargo\n"
    );
}
