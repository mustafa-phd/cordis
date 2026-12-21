use std::collections::BTreeMap;

use cordis_env::{
    EnvConfig, EnvError, FileReader, FsFileReader, load_env_with_config, load_env_with_reader,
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
    let cascade_err = load_env_with_reader(&reader, &BTreeMap::new()).unwrap_err();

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
    let cascade_res = load_env_with_reader(&reader, &BTreeMap::new());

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
