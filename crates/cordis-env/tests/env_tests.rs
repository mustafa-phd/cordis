use std::collections::BTreeMap;
use std::sync::Mutex;

use cordis_env::{
    load_env_with_reader, EnvConfig, EnvError, EnvMap, FileReader, MemoryFileReader, PopulateGuard,
};

// Serialize tests that mutate process-wide std::env.
static ENV_MUTEX: Mutex<()> = Mutex::new(());

#[test]
fn loads_files_in_priority_order() {
    let mut reader = MemoryFileReader::new();
    reader
        .insert(
            ".env",
            "CORDIS_ENV_A=env\nCORDIS_ENV_B=env\nCORDIS_ENV_C=env\n",
        )
        .insert(".env.local", "CORDIS_ENV_B=local\nCORDIS_ENV_C=local\n")
        .insert(".env.development.local", "CORDIS_ENV_C=mode-local\n");

    let process_env = BTreeMap::new();
    let loaded = load_env_with_reader(&reader, &process_env).expect("should load env");
    assert_eq!(loaded.env.get("CORDIS_ENV_A"), Some("env"));
    assert_eq!(loaded.env.get("CORDIS_ENV_B"), Some("local"));
    assert_eq!(loaded.env.get("CORDIS_ENV_C"), Some("mode-local"));
}

#[test]
fn loads_mode_specific_env_between_local_and_mode_local() {
    let mut reader = MemoryFileReader::new();
    reader
        .insert(".env", "A=1\nB=1\nC=1\nD=1\n")
        .insert(".env.local", "B=2\nC=2\nD=2\n")
        .insert(".env.production", "C=3\nD=3\n")
        .insert(".env.production.local", "D=4\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("NODE_ENV".into(), "production".into());

    let loaded = load_env_with_reader(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("A"), Some("1"));
    assert_eq!(loaded.env.get("B"), Some("2"));
    assert_eq!(loaded.env.get("C"), Some("3"));
    assert_eq!(loaded.env.get("D"), Some("4"));
}

#[test]
fn process_env_takes_precedence_over_files() {
    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "CORDIS_ENV_A=env\nCORDIS_ENV_B=env\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_ENV_A".into(), "process".into());

    let loaded = load_env_with_reader(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("CORDIS_ENV_A"), Some("process"));
    assert_eq!(loaded.env.get("CORDIS_ENV_B"), Some("env"));
}

#[test]
fn empty_process_env_takes_precedence_over_files() {
    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "CORDIS_ENV_A=env\nCORDIS_ENV_B=env\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_ENV_A".into(), String::new());

    let loaded = load_env_with_reader(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("CORDIS_ENV_A"), Some(""));
    assert_eq!(loaded.env.get("CORDIS_ENV_B"), Some("env"));
}

#[test]
fn expands_reference_to_variable_declared_before() {
    let mut reader = MemoryFileReader::new();
    reader.insert(
        ".env",
        "CORDIS_ENV_Z_HOST=localhost\nCORDIS_ENV_A_URL=http://${CORDIS_ENV_Z_HOST}/\n",
    );

    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
    assert_eq!(
        loaded.env.get("CORDIS_ENV_A_URL"),
        Some("http://localhost/")
    );
}

#[test]
fn expands_reference_to_process_env_variable() {
    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "CORDIS_ENV_URL=http://${CORDIS_ENV_HOST}/\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_ENV_HOST".into(), "localhost".into());

    let loaded = load_env_with_reader(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("CORDIS_ENV_URL"), Some("http://localhost/"));
}

#[test]
fn reloads_updated_files_on_restart() {
    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "CORDIS_ENV_A=old\nCORDIS_ENV_B=old\n");

    let first = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
    assert_eq!(first.env.get("CORDIS_ENV_A"), Some("old"));
    assert_eq!(first.env.get("CORDIS_ENV_B"), Some("old"));

    reader.write(".env", "CORDIS_ENV_A=new\n");
    let second = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
    assert_eq!(second.env.get("CORDIS_ENV_A"), Some("new"));
    assert_eq!(second.env.get("CORDIS_ENV_B"), None);
}

#[test]
fn fails_on_error_other_than_not_found() {
    struct DeniedReader;
    impl FileReader for DeniedReader {
        fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
            if path == "./.env.local" {
                Err(EnvError::PermissionDenied(format!("cannot read {path}")))
            } else {
                Err(EnvError::NotFound(path.to_string()))
            }
        }
    }

    let err = load_env_with_reader(&DeniedReader, &BTreeMap::new()).unwrap_err();
    assert!(matches!(err, EnvError::PermissionDenied(_)));
}

#[test]
fn populate_assigns_and_restores_on_drop() {
    let _lock = ENV_MUTEX.lock().unwrap();
    std::env::remove_var("CORDIS_RUST_ENV_A");
    std::env::set_var("CORDIS_RUST_ENV_B", "process");

    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "CORDIS_RUST_ENV_A=env\nCORDIS_RUST_ENV_B=env\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_RUST_ENV_B".into(), "process".into());

    let loaded = load_env_with_reader(&reader, &process_env).unwrap();
    let guard = PopulateGuard::apply(&loaded);
    assert_eq!(
        std::env::var("CORDIS_RUST_ENV_A").ok().as_deref(),
        Some("env")
    );
    assert_eq!(
        std::env::var("CORDIS_RUST_ENV_B").ok().as_deref(),
        Some("process")
    );

    guard.dispose();
    assert!(std::env::var("CORDIS_RUST_ENV_A").is_err());
    assert_eq!(
        std::env::var("CORDIS_RUST_ENV_B").ok().as_deref(),
        Some("process")
    );

    std::env::remove_var("CORDIS_RUST_ENV_B");
}

#[test]
fn populate_keeps_variable_changed_by_others() {
    let _lock = ENV_MUTEX.lock().unwrap();
    std::env::remove_var("CORDIS_RUST_ENV_OTHER");

    let mut reader = MemoryFileReader::new();
    reader.insert(".env", "CORDIS_RUST_ENV_OTHER=env\n");

    let loaded = load_env_with_reader(&reader, &BTreeMap::new()).unwrap();
    let guard = PopulateGuard::apply(&loaded);
    assert_eq!(
        std::env::var("CORDIS_RUST_ENV_OTHER").ok().as_deref(),
        Some("env")
    );

    std::env::set_var("CORDIS_RUST_ENV_OTHER", "other");
    guard.dispose();
    assert_eq!(
        std::env::var("CORDIS_RUST_ENV_OTHER").ok().as_deref(),
        Some("other")
    );

    std::env::remove_var("CORDIS_RUST_ENV_OTHER");
}

#[test]
fn postcard_round_trip_for_env_config_and_map() {
    let cfg = EnvConfig { populate: true };
    let cfg_bytes = postcard::to_allocvec(&cfg).unwrap();
    let cfg_back: EnvConfig = postcard::from_bytes(&cfg_bytes).unwrap();
    assert_eq!(cfg_back, cfg);

    let mut map = BTreeMap::new();
    map.insert("FOO".into(), "bar".into());
    let env_map = EnvMap::new(map);
    let bytes = env_map.to_postcard().unwrap();
    let decoded = EnvMap::from_postcard(&bytes).unwrap();
    assert_eq!(decoded, env_map);
}

#[test]
fn env_expansion_matches_shared_json_parity_fixture() {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureCase {
        name: String,
        files: BTreeMap<String, String>,
        process_env: BTreeMap<String, String>,
        expected: BTreeMap<String, String>,
    }

    let raw = include_str!("fixtures/env_expansion_parity.json");
    let cases: Vec<FixtureCase> = serde_json::from_str(raw).unwrap();
    for case in cases {
        let mut reader = MemoryFileReader::new();
        for (path, content) in case.files {
            reader.insert(path, content);
        }
        let loaded = load_env_with_reader(&reader, &case.process_env).unwrap();
        assert_eq!(
            loaded.env.as_map(),
            &case.expected,
            "mismatch in parity case: {}",
            case.name
        );
    }
}

#[test]
fn env_error_postcard_round_trip() {
    let errors = [
        EnvError::NotFound("/tmp/.env".into()),
        EnvError::PermissionDenied("/tmp/.env.local: permission denied".into()),
        EnvError::Io("/tmp/.env: invalid utf-8".into()),
    ];
    for err in errors {
        let bytes = postcard::to_allocvec(&err).unwrap();
        let decoded: EnvError = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, err);
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn fs_file_reader_io_error_includes_resolved_path() {
    use cordis_env::FsFileReader;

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

#[cfg(all(unix, not(target_arch = "wasm32")))]
#[test]
fn fs_file_reader_permission_denied_includes_resolved_path() {
    use cordis_env::FsFileReader;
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
