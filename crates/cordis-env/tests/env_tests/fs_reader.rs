use std::collections::BTreeMap;

use cordis_env::{
    DEFAULT_MAX_ENV_FILE_BYTES, EnvConfig, EnvError, FileReader, FsFileReader, load_env_with_config,
};

#[test]
fn fs_file_reader_io_error_includes_resolved_path() {
    let unique = format!(
        "cordis-env-io-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).unwrap();
    let env_path = dir.join(".env");
    // Invalid UTF-8 triggers an Io error on std::fs::read_to_string across all platforms.
    std::fs::write(&env_path, [0xff, 0xfe]).unwrap();

    let reader = FsFileReader::new(&dir);
    let direct_err = reader.read_to_string("./.env").unwrap_err();
    let cascade_err =
        load_env_with_config(&reader, &BTreeMap::new(), &EnvConfig::default()).unwrap_err();

    let _ = std::fs::remove_dir_all(&dir);

    let expected_path = dir.join("./.env").display().to_string();
    assert!(matches!(direct_err, EnvError::Io(_)), "got: {direct_err:?}");
    assert!(
        direct_err.to_string().contains(&expected_path),
        "expected path {expected_path:?} in: {direct_err}"
    );
    assert!(
        matches!(cascade_err, EnvError::Io(_)),
        "got: {cascade_err:?}"
    );
    assert!(
        cascade_err.to_string().contains(&expected_path),
        "expected path {expected_path:?} in: {cascade_err}"
    );
}

#[cfg(unix)]
#[test]
fn fs_file_reader_permission_denied_includes_resolved_path() {
    use std::os::unix::fs::PermissionsExt;

    let unique = format!(
        "cordis-env-perm-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).unwrap();
    let env_local = dir.join(".env.local");
    std::fs::write(&env_local, "SECRET=1\n").unwrap();
    std::fs::set_permissions(&env_local, std::fs::Permissions::from_mode(0o000)).unwrap();

    let reader = FsFileReader::new(&dir);
    let direct_res = reader.read_to_string("./.env.local");
    let cascade_res = load_env_with_config(&reader, &BTreeMap::new(), &EnvConfig::default());

    let _ = std::fs::set_permissions(&env_local, std::fs::Permissions::from_mode(0o644));
    let _ = std::fs::remove_dir_all(&dir);

    // Root users bypass 0o000 permissions on Unix; only assert when the OS denies access.
    if let Err(direct_err) = direct_res {
        let expected_path = dir.join("./.env.local").display().to_string();
        assert!(
            matches!(direct_err, EnvError::PermissionDenied(_)),
            "got: {direct_err:?}"
        );
        assert!(
            direct_err.to_string().contains(&expected_path),
            "expected path {expected_path:?} in: {direct_err}"
        );

        let cascade_err = cascade_res.unwrap_err();
        assert!(
            matches!(cascade_err, EnvError::PermissionDenied(_)),
            "got: {cascade_err:?}"
        );
        assert!(
            cascade_err.to_string().contains(&expected_path),
            "expected path {expected_path:?} in: {cascade_err}"
        );
    }
}

#[test]
fn fs_file_reader_missing_explicit_env_file_returns_not_found_with_path() {
    let unique = format!(
        "cordis-env-missing-explicit-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).unwrap();

    let reader = FsFileReader::new(&dir);
    let cfg = EnvConfig {
        env_file_path: vec![".env.does-not-exist".into()],
        ..Default::default()
    };
    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
    let _ = std::fs::remove_dir_all(&dir);

    let expected_path = dir.join(".env.does-not-exist").display().to_string();
    assert_eq!(err, EnvError::NotFound(expected_path));
}

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let unique = format!(
        "cordis-env-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn fs_file_reader_rejects_parent_traversal_absolute_paths_and_nul_bytes() {
    let root = unique_temp_dir("confinement");
    let base_dir = root.join("base");
    std::fs::create_dir_all(&base_dir).unwrap();
    let outside = root.join("outside.env");
    std::fs::write(&outside, "SECRET=outside\n").unwrap();

    let reader = FsFileReader::new(&base_dir);

    for bad_path in [
        "../outside.env",
        "sub/../../outside.env",
        outside.to_str().unwrap(),
        ".env\0",
    ] {
        let err = reader.read_to_string(bad_path).unwrap_err();
        assert!(
            matches!(err, EnvError::PermissionDenied(_)),
            "expected PermissionDenied for {bad_path:?}, got: {err:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn fs_file_reader_rejects_escaping_symlink_and_allows_in_tree_symlink() {
    use std::os::unix::fs::symlink;

    let root = unique_temp_dir("symlinks");
    let base_dir = root.join("base");
    let nested_dir = base_dir.join("nested");
    std::fs::create_dir_all(&nested_dir).unwrap();

    let outside_file = root.join("outside.env");
    std::fs::write(&outside_file, "OUTSIDE=1\n").unwrap();
    let escaping_link = base_dir.join(".env.escape");
    symlink(&outside_file, &escaping_link).unwrap();

    let inside_target = nested_dir.join("real.env");
    std::fs::write(&inside_target, "INSIDE=ok\n").unwrap();
    let inside_link = base_dir.join(".env.inside");
    symlink(&inside_target, &inside_link).unwrap();

    let reader = FsFileReader::new(&base_dir);

    let escape_err = reader.read_to_string(".env.escape").unwrap_err();
    assert!(
        matches!(escape_err, EnvError::PermissionDenied(_)),
        "expected PermissionDenied for escaping symlink, got: {escape_err:?}"
    );
    let expected_escape_path = base_dir.join(".env.escape").display().to_string();
    assert!(
        escape_err.to_string().contains(&expected_escape_path),
        "expected path {expected_escape_path:?} in: {escape_err}"
    );

    let inside_content = reader
        .read_to_string(".env.inside")
        .expect("in-tree symlink should be allowed");
    assert_eq!(inside_content, "INSIDE=ok\n");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn fs_file_reader_enforces_max_bytes_limit() {
    let dir = unique_temp_dir("max-bytes");
    let exact = dir.join(".env.exact");
    let oversized = dir.join(".env.oversized");
    let exact_body = format!("A={}", "x".repeat(DEFAULT_MAX_ENV_FILE_BYTES - 2));
    let oversized_body = format!("A={}", "x".repeat(DEFAULT_MAX_ENV_FILE_BYTES - 1));
    std::fs::write(&exact, &exact_body).unwrap();
    std::fs::write(&oversized, &oversized_body).unwrap();

    let reader = FsFileReader::new(&dir);

    assert_eq!(reader.read_to_string(".env.exact").unwrap(), exact_body);

    let err = reader.read_to_string(".env.oversized").unwrap_err();
    assert!(
        matches!(err, EnvError::Io(_)),
        "expected Io error for oversized file, got: {err:?}"
    );
    let expected_path = dir.join(".env.oversized").display().to_string();
    assert!(
        err.to_string().contains(&expected_path),
        "expected path {expected_path:?} in: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fs_file_reader_rejects_directory_target() {
    let dir = unique_temp_dir("dir-target");
    let subdir = dir.join("subdir");
    std::fs::create_dir_all(&subdir).unwrap();

    let reader = FsFileReader::new(&dir);
    let err = reader.read_to_string("subdir").unwrap_err();
    assert!(
        matches!(err, EnvError::Io(_)),
        "expected Io error for directory target, got: {err:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn fs_file_reader_rejects_fifo_target_without_blocking() {
    let dir = unique_temp_dir("fifo-target");
    let fifo_path = dir.join(".env.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("mkfifo should be available on unix");
    assert!(status.success(), "mkfifo failed with status: {status}");

    let reader = FsFileReader::new(&dir);
    let err = reader.read_to_string(".env.fifo").unwrap_err();
    assert!(
        matches!(err, EnvError::Io(_)),
        "expected Io error for FIFO target, got: {err:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
