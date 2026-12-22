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
