use std::collections::BTreeMap;

use cordis_cli::env::{
    EnvConfig, EnvError, EnvParseDiagnosticKind, EnvValueSource, FileReader, LoadedEnv,
    load_env_with_config, try_resolve_env_files,
};

#[derive(Default)]
struct MemReader(BTreeMap<String, String>);

impl MemReader {
    fn new() -> Self {
        Self::default()
    }

    fn insert(&mut self, path: impl Into<String>, content: impl Into<String>) -> &mut Self {
        let p = path.into();
        self.0.insert(
            p.strip_prefix("./").unwrap_or(&p).to_string(),
            content.into(),
        );
        self
    }
}

impl FileReader for MemReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
        let key = path.strip_prefix("./").unwrap_or(path);
        self.0
            .get(key)
            .cloned()
            .ok_or_else(|| EnvError::NotFound(path.to_string()))
    }
}

fn load_default(
    reader: &dyn FileReader,
    process_env: &BTreeMap<String, String>,
) -> Result<LoadedEnv, EnvError> {
    load_env_with_config(reader, process_env, &EnvConfig::default())
}

#[test]
fn loads_files_in_priority_order() {
    let mut reader = MemReader::new();
    reader
        .insert(
            ".env",
            "CORDIS_ENV_A=env\nCORDIS_ENV_B=env\nCORDIS_ENV_C=env\n",
        )
        .insert(".env.local", "CORDIS_ENV_B=local\nCORDIS_ENV_C=local\n")
        .insert(".env.development.local", "CORDIS_ENV_C=mode-local\n");

    let process_env = BTreeMap::new();
    let loaded = load_default(&reader, &process_env).expect("should load env");
    assert_eq!(loaded.env.get("CORDIS_ENV_A"), Some("env"));
    assert_eq!(loaded.env.get("CORDIS_ENV_B"), Some("local"));
    assert_eq!(loaded.env.get("CORDIS_ENV_C"), Some("mode-local"));
}

#[test]
fn loads_mode_specific_env_between_local_and_mode_local() {
    let mut reader = MemReader::new();
    reader
        .insert(".env", "A=1\nB=1\nC=1\nD=1\n")
        .insert(".env.local", "B=2\nC=2\nD=2\n")
        .insert(".env.production", "C=3\nD=3\n")
        .insert(".env.production.local", "D=4\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_ENV".into(), "production".into());

    let loaded = load_default(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("A"), Some("1"));
    assert_eq!(loaded.env.get("B"), Some("2"));
    assert_eq!(loaded.env.get("C"), Some("3"));
    assert_eq!(loaded.env.get("D"), Some("4"));

    // NODE_ENV must not trigger mode-specific .env files; blank CORDIS_ENV falls back to development.
    let mut node_only_env = BTreeMap::new();
    node_only_env.insert("NODE_ENV".into(), "production".into());
    node_only_env.insert("CORDIS_ENV".into(), "   ".into());
    let loaded_dev = load_default(&reader, &node_only_env).unwrap();
    assert_eq!(loaded_dev.env.get("A"), Some("1"));
    assert_eq!(loaded_dev.env.get("B"), Some("2"));
    assert_eq!(loaded_dev.env.get("C"), Some("2"));
    assert_eq!(loaded_dev.env.get("D"), Some("2"));
}

#[test]
fn process_env_takes_precedence_over_files() {
    let mut reader = MemReader::new();
    reader.insert(".env", "CORDIS_ENV_A=env\nCORDIS_ENV_B=env\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_ENV_A".into(), "process".into());

    let loaded = load_default(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("CORDIS_ENV_A"), Some("process"));
    assert_eq!(loaded.env.get("CORDIS_ENV_B"), Some("env"));
}

#[test]
fn empty_process_env_takes_precedence_over_files() {
    let mut reader = MemReader::new();
    reader.insert(".env", "CORDIS_ENV_A=env\nCORDIS_ENV_B=env\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_ENV_A".into(), String::new());

    let loaded = load_default(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("CORDIS_ENV_A"), Some(""));
    assert_eq!(loaded.env.get("CORDIS_ENV_B"), Some("env"));
}

#[test]
fn expands_reference_to_variable_declared_before() {
    let mut reader = MemReader::new();
    reader.insert(
        ".env",
        "CORDIS_ENV_Z_HOST=localhost\nCORDIS_ENV_A_URL=http://${CORDIS_ENV_Z_HOST}/\n",
    );

    let loaded = load_default(&reader, &BTreeMap::new()).unwrap();
    assert_eq!(
        loaded.env.get("CORDIS_ENV_A_URL"),
        Some("http://localhost/")
    );
}

#[test]
fn expands_reference_to_process_env_variable() {
    let mut reader = MemReader::new();
    reader.insert(".env", "CORDIS_ENV_URL=http://${CORDIS_ENV_HOST}/\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_ENV_HOST".into(), "localhost".into());

    let loaded = load_default(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("CORDIS_ENV_URL"), Some("http://localhost/"));
}

#[test]
fn reloads_updated_files_on_restart() {
    let mut reader = MemReader::new();
    reader.insert(".env", "CORDIS_ENV_A=old\nCORDIS_ENV_B=old\n");

    let first = load_default(&reader, &BTreeMap::new()).unwrap();
    assert_eq!(first.env.get("CORDIS_ENV_A"), Some("old"));
    assert_eq!(first.env.get("CORDIS_ENV_B"), Some("old"));

    reader.insert(".env", "CORDIS_ENV_A=new\n");
    let second = load_default(&reader, &BTreeMap::new()).unwrap();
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

    let err = load_default(&DeniedReader, &BTreeMap::new()).unwrap_err();
    assert!(matches!(err, EnvError::PermissionDenied(_)));
}

#[test]
fn explicit_env_map_merges_dotenv_and_process_precedence_without_global_mutation() {
    let mut reader = MemReader::new();
    reader.insert(
        ".env",
        "CORDIS_RUST_ENV_A=env\nCORDIS_RUST_ENV_B=env\nCORDIS_RUST_ENV_EMPTY=from-dotenv\n",
    );

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_RUST_ENV_B".into(), "process".into());
    process_env.insert("CORDIS_RUST_ENV_EMPTY".into(), String::new());

    let loaded = load_default(&reader, &process_env).unwrap();
    let map = loaded.env.as_map();
    assert_eq!(
        map.get("CORDIS_RUST_ENV_A").map(String::as_str),
        Some("env")
    );
    assert_eq!(
        map.get("CORDIS_RUST_ENV_B").map(String::as_str),
        Some("process")
    );
    assert_eq!(
        map.get("CORDIS_RUST_ENV_EMPTY").map(String::as_str),
        Some("")
    );
    // Loading into an explicit EnvMap never mutates process-wide std::env.
    assert!(std::env::var("CORDIS_RUST_ENV_A").is_err());
}

#[test]
fn explicit_env_map_tracks_file_and_process_sources_independently() {
    let mut reader = MemReader::new();
    reader.insert(
        ".env",
        "CORDIS_RUST_ENV_OTHER=env\nCORDIS_RUST_ENV_PROC=env\n",
    );

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_RUST_ENV_PROC".into(), "override".into());

    let loaded = load_default(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("CORDIS_RUST_ENV_OTHER"), Some("env"));
    assert_eq!(loaded.env.get("CORDIS_RUST_ENV_PROC"), Some("override"));
    assert_eq!(
        loaded.sources.get("CORDIS_RUST_ENV_PROC"),
        Some(&EnvValueSource::ProcessEnv)
    );
    assert!(matches!(
        loaded.sources.get("CORDIS_RUST_ENV_OTHER"),
        Some(EnvValueSource::File { .. })
    ));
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

    let raw = include_str!("../fixtures/env_expansion_parity.json");
    let cases: Vec<FixtureCase> = serde_json::from_str(raw).unwrap();
    for case in cases {
        let mut reader = MemReader::new();
        for (path, content) in case.files {
            reader.insert(path, content);
        }
        let loaded = load_default(&reader, &case.process_env).unwrap();
        assert_eq!(
            loaded.env.as_map(),
            &case.expected,
            "mismatch in parity case: {}",
            case.name
        );
    }
}

#[test]
fn mode_and_env_dir_override_default_cascade() {
    let mut reader = MemReader::new();
    reader
        .insert("deploy/.env", "A=base\nB=base\n")
        .insert("deploy/.env.staging", "B=staging\n")
        .insert("deploy/.env.staging.local", "C=local\n");

    let cfg = EnvConfig {
        mode: Some("staging".into()),
        env_dir: Some("./deploy".into()),
        ..Default::default()
    };

    let files = try_resolve_env_files(&cfg, &BTreeMap::new()).unwrap();
    assert_eq!(
        files,
        vec![
            "./deploy/.env",
            "./deploy/.env.local",
            "./deploy/.env.staging",
            "./deploy/.env.staging.local",
        ]
    );

    let loaded = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap();
    assert_eq!(loaded.env.get("A"), Some("base"));
    assert_eq!(loaded.env.get("B"), Some("staging"));
    assert_eq!(loaded.env.get("C"), Some("local"));
}

#[test]
fn explicit_env_file_path_replaces_default_cascade() {
    let mut reader = MemReader::new();
    reader
        .insert(".env", "IGNORED=1\n")
        .insert("config/base.env", "HOST=localhost\nPORT=3000\n")
        .insert("config/override.env", "PORT=8080\n");

    let cfg = EnvConfig {
        env_file_path: vec!["config/base.env".into(), "config/override.env".into()],
        ..Default::default()
    };

    let loaded = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap();
    assert_eq!(loaded.env.get("IGNORED"), None);
    assert_eq!(loaded.env.get("HOST"), Some("localhost"));
    assert_eq!(loaded.env.get("PORT"), Some("8080"));
}

#[test]
fn env_prefix_filters_secrets_after_expansion_and_ignores_empty_prefixes() {
    let mut reader = MemReader::new();
    reader.insert(
        ".env",
        "\
INTERNAL_HOST=api.internal
DATABASE_SECRET=super-secret-db-password
PUBLIC_API_URL=https://${INTERNAL_HOST}/v1
PUB_TAG=beta
VITE_APP_NAME=cordis
MALFORMED_LINE_WITHOUT_EQUALS
",
    );

    let mut process_env = BTreeMap::new();
    process_env.insert("AWS_SECRET_ACCESS_KEY".into(), "aws-secret".into());
    process_env.insert("VITE_MODE".into(), "sandbox".into());

    // Empty prefix in list must be ignored so it cannot bypass filtering.
    let cfg = EnvConfig {
        env_prefix: vec!["".into(), "PUBLIC_".into(), "PUB_".into(), "VITE_".into()],
        ..Default::default()
    };

    let loaded = load_env_with_config(&reader, &process_env, &cfg).unwrap();

    // Prefixed keys are exposed, including values expanded from unprefixed internal keys.
    assert_eq!(
        loaded.env.get("PUBLIC_API_URL"),
        Some("https://api.internal/v1")
    );
    assert_eq!(loaded.env.get("PUB_TAG"), Some("beta"));
    assert_eq!(loaded.env.get("VITE_APP_NAME"), Some("cordis"));
    assert_eq!(loaded.env.get("VITE_MODE"), Some("sandbox"));

    // Unprefixed secrets from both files and process_env are blocked.
    assert_eq!(loaded.env.get("INTERNAL_HOST"), None);
    assert_eq!(loaded.env.get("DATABASE_SECRET"), None);
    assert_eq!(loaded.env.get("AWS_SECRET_ACCESS_KEY"), None);

    // file_keys is also filtered to matching prefixes.
    assert_eq!(
        loaded.file_keys,
        vec![
            "PUBLIC_API_URL".to_string(),
            "PUB_TAG".to_string(),
            "VITE_APP_NAME".to_string(),
        ]
    );

    // Parse diagnostics are still collected from the loaded file.
    assert_eq!(loaded.diagnostics.len(), 1);
    assert_eq!(loaded.diagnostics[0].line, 6);
    assert_eq!(
        loaded.diagnostics[0].kind,
        EnvParseDiagnosticKind::MissingSeparator
    );

    // A non-empty env_prefix list containing only "" must expose nothing (no bypass).
    let empty_only_cfg = EnvConfig {
        env_prefix: vec!["".into()],
        ..Default::default()
    };
    let empty_only_loaded = load_env_with_config(&reader, &process_env, &empty_only_cfg).unwrap();
    assert!(empty_only_loaded.env.is_empty());
    assert!(empty_only_loaded.file_keys.is_empty());
}

#[test]
fn missing_explicit_env_file_path_returns_not_found() {
    let reader = MemReader::new();
    let cfg = EnvConfig {
        env_file_path: vec![".env.staging".into()],
        ..Default::default()
    };

    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
    assert_eq!(err, EnvError::NotFound(".env.staging".into()));
    assert!(err.to_string().contains(".env.staging"));

    let dir_cfg = EnvConfig {
        env_dir: Some("./deploy".into()),
        env_file_path: vec!["missing.env".into()],
        ..Default::default()
    };
    let dir_err = load_env_with_config(&reader, &BTreeMap::new(), &dir_cfg).unwrap_err();
    assert_eq!(dir_err, EnvError::NotFound("./deploy/missing.env".into()));
}

#[test]
fn multiple_explicit_env_file_paths_fail_when_any_is_missing() {
    let mut reader = MemReader::new();
    reader.insert("config/base.env", "HOST=localhost\n");

    let cfg_second_missing = EnvConfig {
        env_file_path: vec!["config/base.env".into(), "config/missing.env".into()],
        ..Default::default()
    };
    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg_second_missing).unwrap_err();
    assert_eq!(err, EnvError::NotFound("config/missing.env".into()));

    let cfg_first_missing = EnvConfig {
        env_file_path: vec!["config/missing.env".into(), "config/base.env".into()],
        ..Default::default()
    };
    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg_first_missing).unwrap_err();
    assert_eq!(err, EnvError::NotFound("config/missing.env".into()));
}

#[test]
fn whitespace_only_explicit_env_file_path_returns_config_error() {
    let reader = MemReader::new();
    let cfg = EnvConfig {
        env_file_path: vec!["".into(), "   ".into(), "\t\n".into()],
        ..Default::default()
    };

    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
    assert!(
        matches!(err, EnvError::Config(ref msg) if !msg.is_empty()),
        "expected EnvError::Config, got: {err:?}"
    );
}

#[test]
fn missing_default_cascade_files_succeed_cleanly() {
    let reader = MemReader::new();
    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_ENV".into(), "production".into());
    process_env.insert("APP_PORT".into(), "8080".into());

    let loaded = load_env_with_config(&reader, &process_env, &EnvConfig::default()).unwrap();
    assert_eq!(loaded.env.get("CORDIS_ENV"), Some("production"));
    assert_eq!(loaded.env.get("APP_PORT"), Some("8080"));
    assert!(loaded.file_keys.is_empty());
    assert!(loaded.diagnostics.is_empty());
}

#[test]
fn load_env_with_config_rejects_unsafe_env_dir_paths() {
    let reader = MemReader::new();
    for bad_dir in [
        "../outside",
        "deploy/../../outside",
        "/etc",
        "deploy\\sub",
        "deploy\0bad",
    ] {
        let cfg = EnvConfig {
            env_dir: Some(bad_dir.into()),
            ..Default::default()
        };
        let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
        assert!(
            matches!(err, EnvError::Config(_)),
            "expected EnvError::Config for env_dir={bad_dir:?}, got: {err:?}"
        );
        assert!(try_resolve_env_files(&cfg, &BTreeMap::new()).is_err());
    }
}

#[test]
fn load_env_with_config_rejects_unsafe_env_file_path() {
    let reader = MemReader::new();
    for bad_path in [
        "../secret.env",
        "config/../../secret.env",
        "/etc/passwd",
        "config\\secret.env",
        ".env\0bad",
    ] {
        let cfg = EnvConfig {
            env_file_path: vec![bad_path.into()],
            ..Default::default()
        };
        let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
        assert!(
            matches!(err, EnvError::Config(_)),
            "expected EnvError::Config for env_file_path={bad_path:?}, got: {err:?}"
        );
        assert!(try_resolve_env_files(&cfg, &BTreeMap::new()).is_err());
    }
}

#[test]
fn load_env_with_config_rejects_unsafe_mode_in_config_and_process_env() {
    let reader = MemReader::new();
    for bad_mode in [
        "../evil",
        "prod/../../etc",
        "prod\\evil",
        "a..b",
        "prod\0evil",
    ] {
        let cfg = EnvConfig {
            mode: Some(bad_mode.into()),
            ..Default::default()
        };
        let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
        assert!(
            matches!(err, EnvError::Config(_)),
            "expected EnvError::Config for config.mode={bad_mode:?}, got: {err:?}"
        );

        let mut process_env = BTreeMap::new();
        process_env.insert("CORDIS_ENV".into(), bad_mode.into());
        let env_err =
            load_env_with_config(&reader, &process_env, &EnvConfig::default()).unwrap_err();
        assert!(
            matches!(env_err, EnvError::Config(_)),
            "expected EnvError::Config for CORDIS_ENV={bad_mode:?}, got: {env_err:?}"
        );
    }
}

#[test]
fn load_env_from_files_supports_pre_resolved_paths_and_enforces_explicit_flag() {
    let mut reader = MemReader::new();
    reader
        .insert("/etc/cordis/base.env", "A=1\nB=base\n")
        .insert("/run/secrets/override.env", "B=secret\nC=${A}-${B}\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("PROC".into(), "yes".into());

    let files = vec![
        "/etc/cordis/base.env".to_string(),
        "/run/secrets/override.env".to_string(),
    ];
    let loaded = cordis_cli::env::load_env_from_files(
        &reader,
        &process_env,
        &files,
        true,
        &EnvConfig::default(),
    )
    .expect("pre-resolved absolute paths should load via load_env_from_files");
    assert_eq!(loaded.env.get("A"), Some("1"));
    assert_eq!(loaded.env.get("B"), Some("secret"));
    assert_eq!(loaded.env.get("C"), Some("1-secret"));
    assert_eq!(loaded.env.get("PROC"), Some("yes"));
    assert_eq!(
        loaded.sources.get("B"),
        Some(&EnvValueSource::File {
            file: "/run/secrets/override.env".into(),
            line: 1,
        })
    );

    // Explicit mode rejects empty file list and missing files.
    assert!(matches!(
        cordis_cli::env::load_env_from_files(
            &reader,
            &process_env,
            &[],
            true,
            &EnvConfig::default()
        ),
        Err(EnvError::Config(_))
    ));
    assert!(matches!(
        cordis_cli::env::load_env_from_files(
            &reader,
            &process_env,
            &["/missing.env".to_string()],
            true,
            &EnvConfig::default()
        ),
        Err(EnvError::NotFound(_))
    ));

    // Non-explicit mode skips missing files cleanly.
    let cascade = cordis_cli::env::load_env_from_files(
        &reader,
        &process_env,
        &[
            "/missing.env".to_string(),
            "/etc/cordis/base.env".to_string(),
        ],
        false,
        &EnvConfig::default(),
    )
    .expect("non-explicit mode should skip missing files");
    assert_eq!(cascade.env.get("A"), Some("1"));
}
