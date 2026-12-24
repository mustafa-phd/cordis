//! Consolidated `.env` parsing, loading, diagnostics, redaction, and FS reader tests.

mod diagnostics {
  use cordis_cli::cli::env::{EnvParseDiagnostic, EnvParseDiagnosticKind, ParsedEnvEntry, parse_dotenv, parse_dotenv_with_diagnostics};

  #[test]
  fn parse_dotenv_with_diagnostics_tracks_lines_and_reports_syntax_issues() {
    let src = "\
# comment on line 1
VALID=1
MISSING_SEP_LINE
=empty_key
BAD$KEY=secret_value
DUP=first
DUP=second
MULTILINE=\"line1\nline2\"
AFTER_MULTI=ok
";
    let parsed = parse_dotenv_with_diagnostics(src, Some("./.env"));

    assert_eq!(
      parsed.entries,
      vec![
        ParsedEnvEntry { key: "VALID".into(), value: "1".into(), line: 2 },
        ParsedEnvEntry { key: "DUP".into(), value: "second".into(), line: 7 },
        ParsedEnvEntry { key: "MULTILINE".into(), value: "line1\nline2".into(), line: 8 },
        ParsedEnvEntry { key: "AFTER_MULTI".into(), value: "ok".into(), line: 10 },
      ]
    );

    assert_eq!(parsed.diagnostics.len(), 3);
    assert_eq!(parsed.diagnostics[0], EnvParseDiagnostic { file: Some("./.env".into()), line: 3, kind: EnvParseDiagnosticKind::MissingSeparator, message: "missing '=' or ':' separator".into() });
    assert_eq!(parsed.diagnostics[1].line, 4);
    assert_eq!(parsed.diagnostics[1].kind, EnvParseDiagnosticKind::InvalidKey);
    assert_eq!(parsed.diagnostics[2].line, 5);
    assert_eq!(parsed.diagnostics[2].kind, EnvParseDiagnosticKind::InvalidKey);
    // Diagnostic message must not leak the value on an invalid-key line.
    assert!(!parsed.diagnostics[2].message.contains("secret_value"));

    // Thin wrapper preserves exact (key, value) output.
    assert_eq!(parse_dotenv(src), parsed.entries.into_iter().map(|e| (e.key, e.value)).collect::<Vec<_>>());
  }

  #[test]
  fn parse_dotenv_with_diagnostics_reports_unclosed_quotes_at_opening_line_without_duplicates() {
    for (quote, name) in [('"', "double"), ('\'', "single"), ('`', "backtick")] {
      let src = format!("A=1\r\nA={quote}line one\r\nline two without closing quote",);
      let parsed = parse_dotenv_with_diagnostics(&src, Some(".env"));
      assert_eq!(parsed.entries.len(), 1, "unclosed {name} quote must not duplicate existing key on EOF");
      assert_eq!(parsed.entries[0].key, "A");
      assert_eq!(parsed.entries[0].line, 2);
      assert_eq!(parsed.entries[0].value, "line one\nline two without closing quote");
      assert_eq!(parsed.diagnostics.len(), 1);
      assert_eq!(parsed.diagnostics[0].file.as_deref(), Some(".env"));
      assert_eq!(parsed.diagnostics[0].line, 2);
      assert_eq!(parsed.diagnostics[0].kind, EnvParseDiagnosticKind::UnclosedQuote);
      assert!(parsed.diagnostics[0].message.contains(quote));
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod fs_reader {
  use std::collections::BTreeMap;

  use cordis_cli::cli::env::{DEFAULT_MAX_ENV_FILE_BYTES, EnvConfig, EnvError, FileReader, FsFileReader, load_env_with_config};

  use crate::common::TempDir;

  #[test]
  fn fs_file_reader_io_error_includes_resolved_path() {
    let dir = TempDir::new("io-test");
    let env_path = dir.join(".env");
    // Invalid UTF-8 triggers an Io error on std::fs::read_to_string across all platforms.
    std::fs::write(&env_path, [0xff, 0xfe]).unwrap();

    let reader = FsFileReader::new(&dir);
    let direct_err = reader.read_to_string("./.env").unwrap_err();
    let cascade_err = load_env_with_config(&reader, &BTreeMap::new(), &EnvConfig::default()).unwrap_err();

    let expected_path = dir.join("./.env").display().to_string();
    assert!(matches!(direct_err, EnvError::Io(_)), "got: {direct_err:?}");
    assert!(direct_err.to_string().contains(&expected_path), "expected path {expected_path:?} in: {direct_err}");
    assert!(matches!(cascade_err, EnvError::Io(_)), "got: {cascade_err:?}");
    assert!(cascade_err.to_string().contains(&expected_path), "expected path {expected_path:?} in: {cascade_err}");
  }

  #[cfg(unix)]
  #[test]
  fn fs_file_reader_permission_denied_includes_resolved_path() {
    use std::os::unix::fs::symlink;

    let root = TempDir::new("perm-test");
    let base_dir = root.join("base");
    std::fs::create_dir_all(&base_dir).unwrap();
    let outside = root.join("outside.env");
    std::fs::write(&outside, "SECRET=1\n").unwrap();
    let env_local = base_dir.join(".env.local");
    symlink(&outside, &env_local).unwrap();

    let reader = FsFileReader::new(&base_dir);
    let direct_err = reader.read_to_string("./.env.local").unwrap_err();
    let cascade_err = load_env_with_config(&reader, &BTreeMap::new(), &EnvConfig::default()).unwrap_err();

    let expected_path = base_dir.join("./.env.local").display().to_string();
    assert!(matches!(direct_err, EnvError::PermissionDenied(_)), "got: {direct_err:?}");
    assert!(direct_err.to_string().contains(&expected_path), "expected path {expected_path:?} in: {direct_err}");
    assert!(matches!(cascade_err, EnvError::PermissionDenied(_)), "got: {cascade_err:?}");
    assert!(cascade_err.to_string().contains(&expected_path), "expected path {expected_path:?} in: {cascade_err}");
  }

  #[test]
  fn fs_file_reader_missing_explicit_env_file_returns_not_found_with_path() {
    let dir = TempDir::new("missing-explicit");

    let reader = FsFileReader::new(&dir);
    let cfg = EnvConfig { env_file_path: vec![".env.does-not-exist".into()], ..Default::default() };
    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();

    let expected_path = dir.join(".env.does-not-exist").display().to_string();
    assert_eq!(err, EnvError::NotFound(expected_path));
  }

  #[test]
  fn fs_file_reader_rejects_parent_traversal_absolute_paths_and_nul_bytes() {
    let root = TempDir::new("confinement");
    let base_dir = root.join("base");
    std::fs::create_dir_all(&base_dir).unwrap();
    let outside = root.join("outside.env");
    std::fs::write(&outside, "SECRET=outside\n").unwrap();

    let reader = FsFileReader::new(&base_dir);

    for bad_path in ["../outside.env", "sub/../../outside.env", outside.to_str().unwrap(), ".env\0"] {
      let err = reader.read_to_string(bad_path).unwrap_err();
      assert!(matches!(err, EnvError::PermissionDenied(_)), "expected PermissionDenied for {bad_path:?}, got: {err:?}");
    }
  }

  #[cfg(unix)]
  #[test]
  fn fs_file_reader_rejects_escaping_and_in_tree_symlinks_fail_closed() {
    use std::os::unix::fs::symlink;

    let root = TempDir::new("symlinks");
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
    assert!(matches!(escape_err, EnvError::PermissionDenied(_)), "expected PermissionDenied for escaping symlink, got: {escape_err:?}");
    let expected_escape_path = base_dir.join(".env.escape").display().to_string();
    assert!(escape_err.to_string().contains(&expected_escape_path), "expected path {expected_escape_path:?} in: {escape_err}");

    let inside_err = reader.read_to_string(".env.inside").unwrap_err();
    assert!(matches!(inside_err, EnvError::PermissionDenied(_)), "expected PermissionDenied for in-tree symlink (fail-closed O_NOFOLLOW), got: {inside_err:?}");
    let expected_inside_path = base_dir.join(".env.inside").display().to_string();
    assert!(inside_err.to_string().contains(&expected_inside_path), "expected path {expected_inside_path:?} in: {inside_err}");

    let nested_content = reader.read_to_string("nested/real.env").expect("regular nested file should be allowed");
    assert_eq!(nested_content, "INSIDE=ok\n");
  }

  #[test]
  fn fs_file_reader_enforces_max_bytes_limit() {
    let dir = TempDir::new("max-bytes");
    let exact = dir.join(".env.exact");
    let oversized = dir.join(".env.oversized");
    let exact_body = format!("A={}", "x".repeat(DEFAULT_MAX_ENV_FILE_BYTES - 2));
    let oversized_body = format!("A={}", "x".repeat(DEFAULT_MAX_ENV_FILE_BYTES - 1));
    std::fs::write(&exact, &exact_body).unwrap();
    std::fs::write(&oversized, &oversized_body).unwrap();

    let reader = FsFileReader::new(&dir);

    assert_eq!(reader.read_to_string(".env.exact").unwrap(), exact_body);

    let err = reader.read_to_string(".env.oversized").unwrap_err();
    assert!(matches!(err, EnvError::Io(_)), "expected Io error for oversized file, got: {err:?}");
    let expected_path = dir.join(".env.oversized").display().to_string();
    assert!(err.to_string().contains(&expected_path), "expected path {expected_path:?} in: {err}");
  }

  #[test]
  fn fs_file_reader_rejects_directory_target() {
    let dir = TempDir::new("dir-target");
    let subdir = dir.join("subdir");
    std::fs::create_dir_all(&subdir).unwrap();

    let reader = FsFileReader::new(&dir);
    let err = reader.read_to_string("subdir").unwrap_err();
    assert!(matches!(err, EnvError::Io(_)), "expected Io error for directory target, got: {err:?}");
  }

  #[cfg(unix)]
  #[test]
  fn fs_file_reader_rejects_fifo_target_without_blocking() {
    let dir = TempDir::new("fifo-target");
    let fifo_path = dir.join(".env.fifo");
    let status = std::process::Command::new("mkfifo").arg(&fifo_path).status().expect("mkfifo should be available on unix");
    assert!(status.success(), "mkfifo failed with status: {status}");

    let reader = FsFileReader::new(&dir);
    let err = reader.read_to_string(".env.fifo").unwrap_err();
    assert!(matches!(err, EnvError::Io(_)), "expected Io error for FIFO target, got: {err:?}");
  }
}

mod loading {
  use std::collections::BTreeMap;

  use cordis_cli::cli::env::{EnvConfig, EnvError, EnvParseDiagnosticKind, EnvValueSource, FileReader, LoadedEnv, load_env_with_config, try_resolve_env_files};

  #[derive(Default)]
  struct MemReader(BTreeMap<String, String>);

  impl MemReader {
    fn new() -> Self {
      Self::default()
    }

    fn insert(&mut self, path: impl Into<String>, content: impl Into<String>) -> &mut Self {
      let p = path.into();
      self.0.insert(p.strip_prefix("./").unwrap_or(&p).to_string(), content.into());
      self
    }
  }

  impl FileReader for MemReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
      let key = path.strip_prefix("./").unwrap_or(path);
      self.0.get(key).cloned().ok_or_else(|| EnvError::NotFound(path.to_string()))
    }
  }

  fn load_default(reader: &dyn FileReader, process_env: &BTreeMap<String, String>) -> Result<LoadedEnv, EnvError> {
    load_env_with_config(reader, process_env, &EnvConfig::default())
  }

  #[test]
  fn loads_files_in_priority_order() {
    let mut reader = MemReader::new();
    reader
      .insert(".env", "CORDIS_ENV_A=env\nCORDIS_ENV_B=env\nCORDIS_ENV_C=env\n")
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
    reader.insert(".env", "A=1\nB=1\nC=1\nD=1\n").insert(".env.local", "B=2\nC=2\nD=2\n").insert(".env.production", "C=3\nD=3\n").insert(".env.production.local", "D=4\n");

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
    reader.insert(".env", "CORDIS_ENV_Z_HOST=localhost\nCORDIS_ENV_A_URL=http://${CORDIS_ENV_Z_HOST}/\n");

    let loaded = load_default(&reader, &BTreeMap::new()).unwrap();
    assert_eq!(loaded.env.get("CORDIS_ENV_A_URL"), Some("http://localhost/"));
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
        if path == "./.env.local" { Err(EnvError::PermissionDenied(format!("cannot read {path}"))) } else { Err(EnvError::NotFound(path.to_string())) }
      }
    }

    let err = load_default(&DeniedReader, &BTreeMap::new()).unwrap_err();
    assert!(matches!(err, EnvError::PermissionDenied(_)));
  }

  #[test]
  fn explicit_env_map_merges_dotenv_and_process_precedence_without_global_mutation() {
    let mut reader = MemReader::new();
    reader.insert(".env", "CORDIS_RUST_ENV_A=env\nCORDIS_RUST_ENV_B=env\nCORDIS_RUST_ENV_EMPTY=from-dotenv\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_RUST_ENV_B".into(), "process".into());
    process_env.insert("CORDIS_RUST_ENV_EMPTY".into(), String::new());

    let loaded = load_default(&reader, &process_env).unwrap();
    let map = loaded.env.as_map();
    assert_eq!(map.get("CORDIS_RUST_ENV_A").map(String::as_str), Some("env"));
    assert_eq!(map.get("CORDIS_RUST_ENV_B").map(String::as_str), Some("process"));
    assert_eq!(map.get("CORDIS_RUST_ENV_EMPTY").map(String::as_str), Some(""));
    // Loading into an explicit EnvMap never mutates process-wide std::env.
    assert!(std::env::var("CORDIS_RUST_ENV_A").is_err());
  }

  #[test]
  fn explicit_env_map_tracks_file_and_process_sources_independently() {
    let mut reader = MemReader::new();
    reader.insert(".env", "CORDIS_RUST_ENV_OTHER=env\nCORDIS_RUST_ENV_PROC=env\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("CORDIS_RUST_ENV_PROC".into(), "override".into());

    let loaded = load_default(&reader, &process_env).unwrap();
    assert_eq!(loaded.env.get("CORDIS_RUST_ENV_OTHER"), Some("env"));
    assert_eq!(loaded.env.get("CORDIS_RUST_ENV_PROC"), Some("override"));
    assert_eq!(loaded.sources.get("CORDIS_RUST_ENV_PROC"), Some(&EnvValueSource::ProcessEnv));
    assert!(matches!(loaded.sources.get("CORDIS_RUST_ENV_OTHER"), Some(EnvValueSource::File { .. })));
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
      assert_eq!(loaded.env.as_map(), &case.expected, "mismatch in parity case: {}", case.name);
    }
  }

  #[test]
  fn mode_and_env_dir_override_default_cascade() {
    let mut reader = MemReader::new();
    reader.insert("deploy/.env", "A=base\nB=base\n").insert("deploy/.env.staging", "B=staging\n").insert("deploy/.env.staging.local", "C=local\n");

    let cfg = EnvConfig { mode: Some("staging".into()), env_dir: Some("./deploy".into()), ..Default::default() };

    let files = try_resolve_env_files(&cfg, &BTreeMap::new()).unwrap();
    assert_eq!(files, vec!["./deploy/.env", "./deploy/.env.local", "./deploy/.env.staging", "./deploy/.env.staging.local",]);

    let loaded = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap();
    assert_eq!(loaded.env.get("A"), Some("base"));
    assert_eq!(loaded.env.get("B"), Some("staging"));
    assert_eq!(loaded.env.get("C"), Some("local"));
  }

  #[test]
  fn explicit_env_file_path_replaces_default_cascade() {
    let mut reader = MemReader::new();
    reader.insert(".env", "IGNORED=1\n").insert("config/base.env", "HOST=localhost\nPORT=3000\n").insert("config/override.env", "PORT=8080\n");

    let cfg = EnvConfig { env_file_path: vec!["config/base.env".into(), "config/override.env".into()], ..Default::default() };

    let loaded = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap();
    assert_eq!(loaded.env.get("IGNORED"), None);
    assert_eq!(loaded.env.get("HOST"), Some("localhost"));
    assert_eq!(loaded.env.get("PORT"), Some("8080"));
  }

  #[test]
  fn env_prefix_filters_secrets_after_expansion_and_ignores_empty_prefixes() {
    let mut reader = MemReader::new();
    reader.insert(
      ".env", "\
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
    let cfg = EnvConfig { env_prefix: vec!["".into(), "PUBLIC_".into(), "PUB_".into(), "VITE_".into()], ..Default::default() };

    let loaded = load_env_with_config(&reader, &process_env, &cfg).unwrap();

    // Prefixed keys are exposed, including values expanded from unprefixed internal keys.
    assert_eq!(loaded.env.get("PUBLIC_API_URL"), Some("https://api.internal/v1"));
    assert_eq!(loaded.env.get("PUB_TAG"), Some("beta"));
    assert_eq!(loaded.env.get("VITE_APP_NAME"), Some("cordis"));
    assert_eq!(loaded.env.get("VITE_MODE"), Some("sandbox"));

    // Unprefixed secrets from both files and process_env are blocked.
    assert_eq!(loaded.env.get("INTERNAL_HOST"), None);
    assert_eq!(loaded.env.get("DATABASE_SECRET"), None);
    assert_eq!(loaded.env.get("AWS_SECRET_ACCESS_KEY"), None);

    // file_keys is also filtered to matching prefixes.
    assert_eq!(loaded.file_keys, vec!["PUBLIC_API_URL".to_string(), "PUB_TAG".to_string(), "VITE_APP_NAME".to_string(),]);

    // Parse diagnostics are still collected from the loaded file.
    assert_eq!(loaded.diagnostics.len(), 1);
    assert_eq!(loaded.diagnostics[0].line, 6);
    assert_eq!(loaded.diagnostics[0].kind, EnvParseDiagnosticKind::MissingSeparator);

    // A non-empty env_prefix list containing only "" must expose nothing (no bypass).
    let empty_only_cfg = EnvConfig { env_prefix: vec!["".into()], ..Default::default() };
    let empty_only_loaded = load_env_with_config(&reader, &process_env, &empty_only_cfg).unwrap();
    assert!(empty_only_loaded.env.is_empty());
    assert!(empty_only_loaded.file_keys.is_empty());
  }

  #[test]
  fn missing_explicit_env_file_path_returns_not_found() {
    let reader = MemReader::new();
    let cfg = EnvConfig { env_file_path: vec![".env.staging".into()], ..Default::default() };

    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
    assert_eq!(err, EnvError::NotFound(".env.staging".into()));
    assert!(err.to_string().contains(".env.staging"));

    let dir_cfg = EnvConfig { env_dir: Some("./deploy".into()), env_file_path: vec!["missing.env".into()], ..Default::default() };
    let dir_err = load_env_with_config(&reader, &BTreeMap::new(), &dir_cfg).unwrap_err();
    assert_eq!(dir_err, EnvError::NotFound("./deploy/missing.env".into()));
  }

  #[test]
  fn multiple_explicit_env_file_paths_fail_when_any_is_missing() {
    let mut reader = MemReader::new();
    reader.insert("config/base.env", "HOST=localhost\n");

    let cfg_second_missing = EnvConfig { env_file_path: vec!["config/base.env".into(), "config/missing.env".into()], ..Default::default() };
    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg_second_missing).unwrap_err();
    assert_eq!(err, EnvError::NotFound("config/missing.env".into()));

    let cfg_first_missing = EnvConfig { env_file_path: vec!["config/missing.env".into(), "config/base.env".into()], ..Default::default() };
    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg_first_missing).unwrap_err();
    assert_eq!(err, EnvError::NotFound("config/missing.env".into()));
  }

  #[test]
  fn whitespace_only_explicit_env_file_path_returns_config_error() {
    let reader = MemReader::new();
    let cfg = EnvConfig { env_file_path: vec!["".into(), "   ".into(), "\t\n".into()], ..Default::default() };

    let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
    assert!(matches!(err, EnvError::Config(ref msg) if !msg.is_empty()), "expected EnvError::Config, got: {err:?}");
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
    for bad_dir in ["../outside", "deploy/../../outside", "/etc", "deploy\\sub", "deploy\0bad"] {
      let cfg = EnvConfig { env_dir: Some(bad_dir.into()), ..Default::default() };
      let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
      assert!(matches!(err, EnvError::Config(_)), "expected EnvError::Config for env_dir={bad_dir:?}, got: {err:?}");
      assert!(try_resolve_env_files(&cfg, &BTreeMap::new()).is_err());
    }
  }

  #[test]
  fn load_env_with_config_rejects_unsafe_env_file_path() {
    let reader = MemReader::new();
    for bad_path in ["../secret.env", "config/../../secret.env", "/etc/passwd", "config\\secret.env", ".env\0bad"] {
      let cfg = EnvConfig { env_file_path: vec![bad_path.into()], ..Default::default() };
      let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
      assert!(matches!(err, EnvError::Config(_)), "expected EnvError::Config for env_file_path={bad_path:?}, got: {err:?}");
      assert!(try_resolve_env_files(&cfg, &BTreeMap::new()).is_err());
    }
  }

  #[test]
  fn load_env_with_config_rejects_unsafe_mode_in_config_and_process_env() {
    let reader = MemReader::new();
    for bad_mode in ["../evil", "prod/../../etc", "prod\\evil", "a..b", "prod\0evil"] {
      let cfg = EnvConfig { mode: Some(bad_mode.into()), ..Default::default() };
      let err = load_env_with_config(&reader, &BTreeMap::new(), &cfg).unwrap_err();
      assert!(matches!(err, EnvError::Config(_)), "expected EnvError::Config for config.mode={bad_mode:?}, got: {err:?}");

      let mut process_env = BTreeMap::new();
      process_env.insert("CORDIS_ENV".into(), bad_mode.into());
      let env_err = load_env_with_config(&reader, &process_env, &EnvConfig::default()).unwrap_err();
      assert!(matches!(env_err, EnvError::Config(_)), "expected EnvError::Config for CORDIS_ENV={bad_mode:?}, got: {env_err:?}");
    }
  }

  #[test]
  fn load_env_from_files_supports_pre_resolved_paths_and_enforces_explicit_flag() {
    let mut reader = MemReader::new();
    reader.insert("/etc/cordis/base.env", "A=1\nB=base\n").insert("/run/secrets/override.env", "B=secret\nC=${A}-${B}\n");

    let mut process_env = BTreeMap::new();
    process_env.insert("PROC".into(), "yes".into());

    let files = vec!["/etc/cordis/base.env".to_string(), "/run/secrets/override.env".to_string()];
    let loaded = cordis_cli::cli::env::load_env_from_files(&reader, &process_env, &files, true, &EnvConfig::default()).expect("pre-resolved absolute paths should load via load_env_from_files");
    assert_eq!(loaded.env.get("A"), Some("1"));
    assert_eq!(loaded.env.get("B"), Some("secret"));
    assert_eq!(loaded.env.get("C"), Some("1-secret"));
    assert_eq!(loaded.env.get("PROC"), Some("yes"));
    assert_eq!(loaded.sources.get("B"), Some(&EnvValueSource::File { file: "/run/secrets/override.env".into(), line: 1 }));

    // Explicit mode rejects empty file list and missing files.
    assert!(matches!(cordis_cli::cli::env::load_env_from_files(&reader, &process_env, &[], true, &EnvConfig::default()), Err(EnvError::Config(_))));
    assert!(matches!(cordis_cli::cli::env::load_env_from_files(&reader, &process_env, &["/missing.env".to_string()], true, &EnvConfig::default()), Err(EnvError::NotFound(_))));

    // Non-explicit mode skips missing files cleanly.
    let cascade = cordis_cli::cli::env::load_env_from_files(&reader, &process_env, &["/missing.env".to_string(), "/etc/cordis/base.env".to_string()], false, &EnvConfig::default())
      .expect("non-explicit mode should skip missing files");
    assert_eq!(cascade.env.get("A"), Some("1"));
  }
}

mod parser {
  use std::collections::BTreeMap;

  use cordis_cli::cli::env::parser::{MAX_EXPANDED_VALUE_BYTES, MAX_EXPANSION_DEPTH, expand_env};

  fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect()
  }

  #[test]
  fn expand_env_linear_forward_chain_500_vars() {
    let mut entries = Vec::with_capacity(500);
    for i in 0..499 {
      entries.push((format!("V{i}"), format!("${{V{}}}", i + 1)));
    }
    entries.push(("V499".to_string(), "leaf-value".to_string()));

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.len(), 500);

    let tail_start = 499 - (MAX_EXPANSION_DEPTH - 1);
    assert_eq!(expanded.get("V0").map(String::as_str), Some(""));
    assert_eq!(expanded.get("V250").map(String::as_str), Some(""));
    assert_eq!(expanded.get(&format!("V{}", tail_start - 1)).map(String::as_str), Some(""));
    assert_eq!(expanded.get(&format!("V{tail_start}")).map(String::as_str), Some("leaf-value"));
    assert_eq!(expanded.get("V499").map(String::as_str), Some("leaf-value"));
  }

  #[test]
  fn expand_env_fallback_diamond_22_levels() {
    // Non-empty leaf.
    let mut non_empty = Vec::with_capacity(23);
    for i in 0..22 {
      non_empty.push((format!("V{i}"), format!("${{V{}:-${{V{}}}}}", i + 1, i + 1)));
    }
    non_empty.push(("V22".to_string(), "ok".to_string()));

    let expanded = expand_env(&non_empty, &BTreeMap::new());
    assert_eq!(expanded.get("V0").map(String::as_str), Some("ok"));

    // Empty leaf forces both branches of `:-` at every level (2^22 paths without memoization).
    let mut empty_leaf = Vec::with_capacity(24);
    empty_leaf.push(("ROOT".to_string(), "${V0:-resolved}".to_string()));
    for i in 0..22 {
      empty_leaf.push((format!("V{i}"), format!("${{V{}:-${{V{}}}}}", i + 1, i + 1)));
    }
    empty_leaf.push(("V22".to_string(), String::new()));

    let expanded = expand_env(&empty_leaf, &BTreeMap::new());
    assert_eq!(expanded.get("V0").map(String::as_str), Some(""));
    assert_eq!(expanded.get("ROOT").map(String::as_str), Some("resolved"));
  }

  #[test]
  fn expand_env_concatenation_bomb_is_capped_and_utf8_safe() {
    // 30-level doubling chain would produce 4 * 2^30 = 4 GiB without the cap.
    let mut entries = Vec::with_capacity(31);
    for i in 0..30 {
      entries.push((format!("V{i}"), format!("${{V{}}}${{V{}}}", i + 1, i + 1)));
    }
    entries.push(("V30".to_string(), "abcd".to_string()));

    let expanded = expand_env(&entries, &BTreeMap::new());
    let v0 = expanded.get("V0").expect("V0 should exist");
    assert_eq!(v0.len(), MAX_EXPANDED_VALUE_BYTES);
    assert!(v0.starts_with("abcdabcd"));

    // Multi-byte UTF-8 seed (7 bytes: 4 + 2 + 1) ensures truncation stays on a char boundary.
    let mut utf8_entries = Vec::with_capacity(21);
    for i in 0..20 {
      utf8_entries.push((format!("U{i}"), format!("${{U{}}}${{U{}}}", i + 1, i + 1)));
    }
    utf8_entries.push(("U20".to_string(), "🦀éa".to_string()));

    let expanded_utf8 = expand_env(&utf8_entries, &BTreeMap::new());
    let u0 = expanded_utf8.get("U0").expect("U0 should exist");
    assert!(u0.len() <= MAX_EXPANDED_VALUE_BYTES);
    assert!(u0.len() >= MAX_EXPANDED_VALUE_BYTES - 3);
    assert!(u0.starts_with("🦀éa🦀éa"));
  }

  #[test]
  fn expand_env_cyclic_references_and_cycle_tainting() {
    // Self-cycle.
    let self_cycle = expand_env(&pairs(&[("SELF", "s:${SELF}")]), &BTreeMap::new());
    assert_eq!(self_cycle.get("SELF").map(String::as_str), Some("s:"));

    // Direct 2-node cycle: B must not cache its cycle-tainted value "b:" from A's DFS.
    let two_cycle = expand_env(&pairs(&[("A", "a:${B}"), ("B", "b:${A}")]), &BTreeMap::new());
    assert_eq!(two_cycle.get("A").map(String::as_str), Some("a:b:"));
    assert_eq!(two_cycle.get("B").map(String::as_str), Some("b:a:b:"));

    // Tail leading into a cycle.
    let tail_cycle = expand_env(&pairs(&[("X", "x:${A}"), ("A", "a:${B}"), ("B", "b:${A}")]), &BTreeMap::new());
    assert_eq!(tail_cycle.get("X").map(String::as_str), Some("x:a:b:"));
    assert_eq!(tail_cycle.get("A").map(String::as_str), Some("a:b:"));
    assert_eq!(tail_cycle.get("B").map(String::as_str), Some("b:a:b:"));

    // Entry point referencing both nodes of a cycle in one expression.
    let multi_entry = expand_env(&pairs(&[("C", "${A}|${B}"), ("A", "a:${B}"), ("B", "b:${A}")]), &BTreeMap::new());
    assert_eq!(multi_entry.get("C").map(String::as_str), Some("a:b:|b:a:"));
    assert_eq!(multi_entry.get("A").map(String::as_str), Some("a:b:"));
    assert_eq!(multi_entry.get("B").map(String::as_str), Some("b:a:b:"));
  }

  #[test]
  fn expand_env_escaped_dollar_and_utf8_literals() {
    let entries = pairs(&[
      ("FOO", "bar"),
      ("ESC_VAR", r"\$FOO"),
      ("ESC_BRACED", r"\${FOO}"),
      ("MIXED", r"pre_\$FOO_${FOO}_$FOO-post"),
      ("ESC_IN_FALLBACK", r"${UNSET:-\$literal}"),
      ("LITERAL_DOLLAR", "cost=$1 end=$ unclosed=${FOO"),
      ("UTF8", "héllo_${FOO}_🦀_$FOO"),
    ]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.get("ESC_VAR").map(String::as_str), Some("$FOO"));
    assert_eq!(expanded.get("ESC_BRACED").map(String::as_str), Some("${FOO}"));
    assert_eq!(expanded.get("MIXED").map(String::as_str), Some("pre_$FOO_bar_bar-post"));
    assert_eq!(expanded.get("ESC_IN_FALLBACK").map(String::as_str), Some("$literal"));
    assert_eq!(expanded.get("LITERAL_DOLLAR").map(String::as_str), Some("cost=$1 end=$ unclosed=${FOO"));
    assert_eq!(expanded.get("UTF8").map(String::as_str), Some("héllo_bar_🦀_bar"));
  }

  #[test]
  fn expand_env_braced_operators_all_four() {
    let entries = pairs(&[
      ("SET", "val"),
      ("EMPTY", ""),
      // `:-` default when unset or empty
      ("COLON_DASH_SET", "${SET:-def}"),
      ("COLON_DASH_EMPTY", "${EMPTY:-def}"),
      ("COLON_DASH_UNSET", "${UNSET:-def}"),
      // `-` default only when unset
      ("DASH_SET", "${SET-def}"),
      ("DASH_EMPTY", "${EMPTY-def}"),
      ("DASH_UNSET", "${UNSET-def}"),
      // `:+` alternate when set and non-empty
      ("COLON_PLUS_SET", "${SET:+alt}"),
      ("COLON_PLUS_EMPTY", "${EMPTY:+alt}"),
      ("COLON_PLUS_UNSET", "${UNSET:+alt}"),
      // `+` alternate when set (even if empty)
      ("PLUS_SET", "${SET+alt}"),
      ("PLUS_EMPTY", "${EMPTY+alt}"),
      ("PLUS_UNSET", "${UNSET+alt}"),
      // Nested fallback
      ("NESTED", "${UNSET:-${EMPTY:-nested_default}}"),
    ]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.get("COLON_DASH_SET").map(String::as_str), Some("val"));
    assert_eq!(expanded.get("COLON_DASH_EMPTY").map(String::as_str), Some("def"));
    assert_eq!(expanded.get("COLON_DASH_UNSET").map(String::as_str), Some("def"));
    assert_eq!(expanded.get("DASH_SET").map(String::as_str), Some("val"));
    assert_eq!(expanded.get("DASH_EMPTY").map(String::as_str), Some(""));
    assert_eq!(expanded.get("DASH_UNSET").map(String::as_str), Some("def"));
    assert_eq!(expanded.get("COLON_PLUS_SET").map(String::as_str), Some("alt"));
    assert_eq!(expanded.get("COLON_PLUS_EMPTY").map(String::as_str), Some(""));
    assert_eq!(expanded.get("COLON_PLUS_UNSET").map(String::as_str), Some(""));
    assert_eq!(expanded.get("PLUS_SET").map(String::as_str), Some("alt"));
    assert_eq!(expanded.get("PLUS_EMPTY").map(String::as_str), Some("alt"));
    assert_eq!(expanded.get("PLUS_UNSET").map(String::as_str), Some(""));
    assert_eq!(expanded.get("NESTED").map(String::as_str), Some("nested_default"));
  }

  #[test]
  fn expand_env_process_env_precedence_empty_and_non_empty() {
    let mut process_env = BTreeMap::new();
    process_env.insert("P_NONEMPTY".to_string(), "from_proc".to_string());
    process_env.insert("P_EMPTY".to_string(), String::new());
    process_env.insert("ONLY_PROC_EMPTY".to_string(), String::new());

    let entries = pairs(&[
      ("REF_NONEMPTY_BEFORE", "${P_NONEMPTY}"),
      ("REF_EMPTY_BEFORE", "${P_EMPTY:-fallback}"),
      ("P_NONEMPTY", "from_file"),
      ("P_EMPTY", "from_file"),
      ("REF_NONEMPTY_AFTER", "${P_NONEMPTY}"),
      ("REF_EMPTY_AFTER", "${P_EMPTY:-fallback}"),
      ("PROC_EMPTY_COLON_DASH", "${ONLY_PROC_EMPTY:-def}"),
      ("PROC_EMPTY_DASH", "${ONLY_PROC_EMPTY-def}"),
      ("PROC_EMPTY_COLON_PLUS", "${ONLY_PROC_EMPTY:+alt}"),
      ("PROC_EMPTY_PLUS", "${ONLY_PROC_EMPTY+alt}"),
    ]);

    let expanded = expand_env(&entries, &process_env);
    assert_eq!(expanded.get("P_NONEMPTY").map(String::as_str), Some("from_proc"));
    assert_eq!(expanded.get("P_EMPTY").map(String::as_str), Some(""));
    assert_eq!(expanded.get("REF_NONEMPTY_BEFORE").map(String::as_str), Some("from_proc"));
    assert_eq!(expanded.get("REF_NONEMPTY_AFTER").map(String::as_str), Some("from_proc"));
    assert_eq!(expanded.get("REF_EMPTY_BEFORE").map(String::as_str), Some("fallback"));
    assert_eq!(expanded.get("REF_EMPTY_AFTER").map(String::as_str), Some("from_file"));
    assert_eq!(expanded.get("PROC_EMPTY_COLON_DASH").map(String::as_str), Some("def"));
    assert_eq!(expanded.get("PROC_EMPTY_DASH").map(String::as_str), Some(""));
    assert_eq!(expanded.get("PROC_EMPTY_COLON_PLUS").map(String::as_str), Some(""));
    assert_eq!(expanded.get("PROC_EMPTY_PLUS").map(String::as_str), Some("alt"));
  }

  #[test]
  fn expand_env_unmatched_open_brace_burst() {
    let burst = "${A".repeat(8_000);
    let burst_with_tail = format!("{}${{A}}", "${A".repeat(4_000));
    let entries = pairs(&[("A", "x"), ("BURST", &burst), ("BURST_TAIL", &burst_with_tail)]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.get("BURST").map(String::as_str), Some(burst.as_str()));
    assert_eq!(expanded.get("BURST_TAIL").map(String::as_str), Some(format!("{}x", "${A".repeat(4_000)).as_str()));
  }

  #[test]
  fn expand_env_mixed_unmatched_outer_and_matched_inner_braces() {
    let entries = pairs(&[
      ("SET", "top"),
      ("B", "ok"),
      ("C", "yes"),
      ("UNMATCHED_OUTER", "${A${B}"),
      ("SANDWICH", "${A${B}${C"),
      ("UNMATCHED_DEFAULT_HEADER", "${A:-${B}${C}"),
      ("UNTAKEN_FALLBACK_THEN_NEXT", "${SET:-${B}}${C}"),
      ("NESTED_UNTAKEN_THEN_NEXT", "${SET:-${U1:-${U2:-deep}}}${C}"),
    ]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.get("UNMATCHED_OUTER").map(String::as_str), Some("${Aok"));
    assert_eq!(expanded.get("SANDWICH").map(String::as_str), Some("${Aok${C"));
    assert_eq!(expanded.get("UNMATCHED_DEFAULT_HEADER").map(String::as_str), Some("${A:-okyes"));
    assert_eq!(expanded.get("UNTAKEN_FALLBACK_THEN_NEXT").map(String::as_str), Some("topyes"));
    assert_eq!(expanded.get("NESTED_UNTAKEN_THEN_NEXT").map(String::as_str), Some("topyes"));
  }

  #[test]
  fn expand_env_escaped_braces_and_backslashes() {
    let entries = pairs(&[
      ("FOO", "bar"),
      ("DOUBLE_BS_BRACE", r"\\${FOO}"),
      ("TRIPLE_BS_BRACE", r"\\\${FOO}"),
      ("ESCAPED_CLOSE_MATCHED", r"${UNSET:-a\}}"),
      ("ESCAPED_CLOSE_UNMATCHED", r"${UNSET:-a\}"),
      ("ESCAPED_BS_BEFORE_CLOSE", r"${UNSET:-\\}"),
      ("ESCAPED_DOLLAR_IN_FALLBACK", r"${UNSET:-\${FOO}}"),
      ("DOUBLE_BS_IN_FALLBACK", r"${UNSET:-\\${FOO}}"),
      ("ESCAPED_THEN_MATCHED", r"\${A}${FOO}"),
      ("DOUBLE_BS_THEN_MATCHED", r"\\${A}${FOO}"),
    ]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.get("DOUBLE_BS_BRACE").map(String::as_str), Some(r"\${FOO}"));
    assert_eq!(expanded.get("TRIPLE_BS_BRACE").map(String::as_str), Some(r"\\${FOO}"));
    assert_eq!(expanded.get("ESCAPED_CLOSE_MATCHED").map(String::as_str), Some(r"a\}"));
    assert_eq!(expanded.get("ESCAPED_CLOSE_UNMATCHED").map(String::as_str), Some(r"${UNSET:-a\}"));
    assert_eq!(expanded.get("ESCAPED_BS_BEFORE_CLOSE").map(String::as_str), Some(r"\\"));
    assert_eq!(expanded.get("ESCAPED_DOLLAR_IN_FALLBACK").map(String::as_str), Some("${FOO}"));
    assert_eq!(expanded.get("DOUBLE_BS_IN_FALLBACK").map(String::as_str), Some(r"\${FOO}"));
    assert_eq!(expanded.get("ESCAPED_THEN_MATCHED").map(String::as_str), Some("${A}bar"));
    assert_eq!(expanded.get("DOUBLE_BS_THEN_MATCHED").map(String::as_str), Some(r"\${A}bar"));
  }

  #[test]
  fn expand_env_deeply_nested_fallbacks() {
    const DEPTH: usize = 1_000;

    let nested = build_nested_fallbacks("U", DEPTH, "leaf");
    let untaken_with_tail = format!("${{SET:-{nested}}}${{TAIL}}");
    let entries = pairs(&[("SET", "short_circuit"), ("TAIL", "_done"), ("DEEP", &nested), ("UNTAKEN_DEEP", &untaken_with_tail)]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.get("DEEP").map(String::as_str), Some(""));
    assert_eq!(expanded.get("UNTAKEN_DEEP").map(String::as_str), Some("short_circuit_done"));
  }

  #[test]
  fn expand_env_linear_time_large_unmatched_and_nested_inputs() {
    // Runs on the default thread stack now that recursion is bounded by MAX_EXPANSION_DEPTH.
    let unmatched = "${A".repeat(16_000);
    let nested = build_nested_fallbacks("N", 3_200, "resolved");

    let entries = pairs(&[("UNMATCHED", &unmatched), ("NESTED", &nested)]);
    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.get("UNMATCHED").map(String::as_str), Some(unmatched.as_str()));
    assert_eq!(expanded.get("NESTED").map(String::as_str), Some(""));
  }

  fn build_nested_fallbacks(prefix: &str, depth: usize, leaf: &str) -> String {
    let mut nested = String::with_capacity(depth * (prefix.len() + 6) + leaf.len());
    for i in 0..depth {
      nested.push_str(&format!("${{{prefix}{i}:-"));
    }
    nested.push_str(leaf);
    for _ in 0..depth {
      nested.push('}');
    }
    nested
  }

  #[test]
  fn expand_env_nested_fallbacks_at_and_above_max_depth() {
    assert_eq!(cordis_cli::cli::env::parser::MAX_EXPANSION_DEPTH, 64);
    assert_eq!(cordis_cli::cli::env::parser::MAX_EXPANSION_DEPTH, 64);

    let within_limit = build_nested_fallbacks("W", MAX_EXPANSION_DEPTH - 1, "leaf");
    let at_limit = build_nested_fallbacks("A", MAX_EXPANSION_DEPTH, "leaf");
    let above_limit = build_nested_fallbacks("B", MAX_EXPANSION_DEPTH + 10, "leaf");
    // References TAIL_VAR at depth == MAX_EXPANSION_DEPTH so TAIL_VAR hits the cutoff
    // during DEEP_REF_TAIL expansion, verifying memoization is not poisoned for TAIL_VAR.
    let deep_ref_tail = build_nested_fallbacks("T", MAX_EXPANSION_DEPTH - 1, "${TAIL_VAR}");

    let entries = pairs(&[("WITHIN", &within_limit), ("AT_LIMIT", &at_limit), ("ABOVE_LIMIT", &above_limit), ("DEEP_REF_TAIL", &deep_ref_tail), ("TAIL_VAR", "tail_ok")]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.get("WITHIN").map(String::as_str), Some("leaf"));
    assert_eq!(expanded.get("AT_LIMIT").map(String::as_str), Some(""));
    assert_eq!(expanded.get("ABOVE_LIMIT").map(String::as_str), Some(""));
    assert_eq!(expanded.get("DEEP_REF_TAIL").map(String::as_str), Some(""));
    assert_eq!(expanded.get("TAIL_VAR").map(String::as_str), Some("tail_ok"));
  }

  #[test]
  fn expand_env_acyclic_var_chain_at_and_above_max_depth() {
    let total = MAX_EXPANSION_DEPTH + 11;
    let mut entries = Vec::with_capacity(total);
    for i in 0..total - 1 {
      entries.push((format!("V{i}"), format!("$V{}", i + 1)));
    }
    entries.push((format!("V{}", total - 1), "leaf".to_string()));

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.len(), total);

    // V{tail_start} is MAX_EXPANSION_DEPTH - 1 hops from the leaf (reaches leaf at depth 63).
    let tail_start = (total - 1) - (MAX_EXPANSION_DEPTH - 1);
    assert_eq!(expanded.get("V0").map(String::as_str), Some(""));
    assert_eq!(expanded.get(&format!("V{}", tail_start - 1)).map(String::as_str), Some(""));
    assert_eq!(expanded.get(&format!("V{tail_start}")).map(String::as_str), Some("leaf"));
    assert_eq!(expanded.get(&format!("V{}", total - 1)).map(String::as_str), Some("leaf"));
  }

  #[test]
  fn expand_env_acyclic_diamond_65_levels_bounded() {
    let mut entries = Vec::with_capacity(65);
    for i in 0..64 {
      entries.push((format!("V{i}"), format!("$V{}$V{}", i + 1, i + 1)));
    }
    entries.push(("V64".to_string(), "leaf".to_string()));

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.len(), 65);
    // V0 reaches V64 at depth 64 == MAX_EXPANSION_DEPTH, so V0 is depth-capped to empty.
    assert_eq!(expanded.get("V0").map(String::as_str), Some(""));
    // V1 reaches V64 at depth 63 < MAX_EXPANSION_DEPTH, doubling "leaf" up to the byte cap.
    let v1 = expanded.get("V1").expect("V1 should exist");
    assert_eq!(v1.len(), MAX_EXPANDED_VALUE_BYTES);
    assert!(v1.starts_with("leafleaf"));
    assert_eq!(expanded.get("V64").map(String::as_str), Some("leaf"));
  }

  #[test]
  fn expand_env_cyclic_diamond_36_levels_bounded() {
    let mut entries = Vec::with_capacity(36);
    for i in 0..35 {
      entries.push((format!("V{i}"), format!("$V{}$V{}", i + 1, i + 1)));
    }
    entries.push(("V35".to_string(), "$V0".to_string()));

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.len(), 36);
    assert_eq!(expanded.get("V0").map(String::as_str), Some(""));
    assert_eq!(expanded.get("V35").map(String::as_str), Some(""));
  }

  #[test]
  fn expand_env_multi_cycle_branching_graph_bounded_and_sound() {
    // 24-node multi-cycle branching graph with overlapping forward and back edges.
    const N: usize = 24;
    let mut entries = Vec::with_capacity(N);
    for i in 0..N {
      let next1 = (i + 1) % N;
      let next2 = (i + 2) % N;
      let back = i / 2;
      entries.push((format!("C{i}"), format!("$C{next1}$C{next2}$C{back}")));
    }

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.len(), N);
    for i in 0..N {
      let val = expanded.get(&format!("C{i}")).expect("cycle node should exist");
      assert!(val.len() <= MAX_EXPANDED_VALUE_BYTES);
    }

    // Indirect sibling cycle entry: ROOT references C -> A <-> B, then B directly.
    // A's cached result under C must be invalidated when C unwinds so B does not read stale A.
    let indirect = expand_env(&pairs(&[("ROOT", "${C}|${B}"), ("C", "${A}"), ("A", "a:${B}"), ("B", "b:${A}")]), &BTreeMap::new());
    assert_eq!(indirect.get("ROOT").map(String::as_str), Some("a:b:|b:a:"));
    assert_eq!(indirect.get("C").map(String::as_str), Some("a:b:"));
    assert_eq!(indirect.get("A").map(String::as_str), Some("a:b:"));
    assert_eq!(indirect.get("B").map(String::as_str), Some("b:a:b:"));
  }

  #[test]
  fn expand_env_preserves_trailing_suffix_after_deep_inline_fallback_and_refs() {
    let deep_fallback = format!("{}_suffix", build_nested_fallbacks("U", MAX_EXPANSION_DEPTH, "leaf"));
    let deep_fallback_var_tail = format!("{}${{TAIL}}", build_nested_fallbacks("W", MAX_EXPANSION_DEPTH + 5, "leaf"));

    let mut entries = Vec::with_capacity(MAX_EXPANSION_DEPTH + 6);
    entries.push(("TAIL".to_string(), "_tail".to_string()));
    entries.push(("DEEP_FALLBACK".to_string(), deep_fallback));
    entries.push(("DEEP_FALLBACK_TAIL".to_string(), deep_fallback_var_tail));
    entries.push(("BRACED_REF".to_string(), "${DEEP_0}_suffix".to_string()));
    entries.push(("UNBRACED_REF".to_string(), "$DEEP_0-suffix".to_string()));
    for i in 0..MAX_EXPANSION_DEPTH {
      entries.push((format!("DEEP_{i}"), format!("$DEEP_{}", i + 1)));
    }
    entries.push((format!("DEEP_{MAX_EXPANSION_DEPTH}"), "leaf".to_string()));

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.get("DEEP_FALLBACK").map(String::as_str), Some("_suffix"));
    assert_eq!(expanded.get("DEEP_FALLBACK_TAIL").map(String::as_str), Some("_tail"));
    assert_eq!(expanded.get("BRACED_REF").map(String::as_str), Some("_suffix"));
    assert_eq!(expanded.get("UNBRACED_REF").map(String::as_str), Some("-suffix"));
  }

  #[test]
  fn expand_env_inline_fallback_drains_tainted_bucket() {
    // Inline fallback `:-` referencing cycle entry A must drain tainted_buckets[depth + 1]
    // before sibling B is expanded so B does not read stale (A, 2) or poison ctx.memo.
    let direct = expand_env(&pairs(&[("ROOT", "${X:-${A}}|${B}"), ("B", "b:${A}"), ("A", "a:${B}")]), &BTreeMap::new());
    assert_eq!(direct.get("ROOT").map(String::as_str), Some("a:b:|b:a:"));
    assert_eq!(direct.get("B").map(String::as_str), Some("b:a:"));
    assert_eq!(direct.get("A").map(String::as_str), Some("a:b:a:"));

    // Nested inline fallbacks with the same cycle.
    let nested = expand_env(&pairs(&[("ROOT", "${X:-${Y:-${A}}}|${Z:-${B}}"), ("B", "b:${A}"), ("A", "a:${B}")]), &BTreeMap::new());
    assert_eq!(nested.get("ROOT").map(String::as_str), Some("a:b:|b:a:"));
    assert_eq!(nested.get("B").map(String::as_str), Some("b:a:"));
    assert_eq!(nested.get("A").map(String::as_str), Some("a:b:a:"));

    // Alternate operators (`:+`, `+`, `-`) with the same cycle.
    let colon_plus = expand_env(&pairs(&[("SET", "1"), ("ROOT", "${SET:+${A}}|${B}"), ("B", "b:${A}"), ("A", "a:${B}")]), &BTreeMap::new());
    assert_eq!(colon_plus.get("ROOT").map(String::as_str), Some("a:b:|b:a:"));
    assert_eq!(colon_plus.get("B").map(String::as_str), Some("b:a:"));
    assert_eq!(colon_plus.get("A").map(String::as_str), Some("a:b:a:"));

    let plus = expand_env(&pairs(&[("EMPTY", ""), ("ROOT", "${EMPTY+${A}}|${B}"), ("B", "b:${A}"), ("A", "a:${B}")]), &BTreeMap::new());
    assert_eq!(plus.get("ROOT").map(String::as_str), Some("a:b:|b:a:"));
    assert_eq!(plus.get("B").map(String::as_str), Some("b:a:"));
    assert_eq!(plus.get("A").map(String::as_str), Some("a:b:a:"));

    let dash = expand_env(&pairs(&[("ROOT", "${UNSET-${A}}|${B}"), ("B", "b:${A}"), ("A", "a:${B}")]), &BTreeMap::new());
    assert_eq!(dash.get("ROOT").map(String::as_str), Some("a:b:|b:a:"));
    assert_eq!(dash.get("B").map(String::as_str), Some("b:a:"));
    assert_eq!(dash.get("A").map(String::as_str), Some("a:b:a:"));

    // Byte-capped fallback exit must still drain tainted entries before returning.
    let big = "x".repeat(MAX_EXPANDED_VALUE_BYTES);
    let byte_capped = expand_env(&pairs(&[("BIG", &big), ("ROOT", "${M:+ok}|${C}"), ("M", "${X:-${A}${BIG}}"), ("C", "${B}"), ("B", "b:${A}"), ("A", "a:${B}")]), &BTreeMap::new());
    assert_eq!(byte_capped.get("ROOT").map(String::as_str), Some("ok|b:a:"));
    assert_eq!(byte_capped.get("C").map(String::as_str), Some("b:a:"));
    assert_eq!(byte_capped.get("B").map(String::as_str), Some("b:a:"));
    assert_eq!(byte_capped.get("A").map(String::as_str), Some("a:b:a:"));
  }
}

mod redaction {
  use std::collections::BTreeMap;

  use cordis_cli::cli::env::{EnvMap, is_sensitive_key};

  #[test]
  fn is_sensitive_key_detects_known_secret_markers() {
    for key in ["API_TOKEN", "DB_PASSWORD", "APP_SECRET", "PRIVATE_KEY", "AWS_ACCESS_KEY_ID", "OAUTH_CREDENTIAL", "AUTH_HEADER", "stripe_api_key", "jwt_signing_key", "ENCRYPTION_KEY", "user_passwd"] {
      assert!(is_sensitive_key(key), "expected {key} to be sensitive");
    }

    for key in ["HOST", "PORT", "NODE_ENV", "LOG_LEVEL", "PUBLIC_URL"] {
      assert!(!is_sensitive_key(key), "expected {key} not to be sensitive");
    }
  }

  #[test]
  fn env_map_debug_redacts_sensitive_keys_and_preserves_postcard_round_trip() {
    let raw =
      BTreeMap::from([("HOST".into(), "127.0.0.1".into()), ("PORT".into(), "8080".into()), ("API_TOKEN".into(), "tok-super-secret-123".into()), ("DB_PASSWORD".into(), "pw-top-secret-456".into())]);
    let env_map = EnvMap::new(raw);

    let dbg = format!("{env_map:?}");
    assert!(dbg.contains("\"HOST\": \"127.0.0.1\""), "unexpected debug: {dbg}");
    assert!(dbg.contains("\"PORT\": \"8080\""), "unexpected debug: {dbg}");
    assert!(dbg.contains("\"API_TOKEN\": \"[REDACTED]\""), "unexpected debug: {dbg}");
    assert!(dbg.contains("\"DB_PASSWORD\": \"[REDACTED]\""), "unexpected debug: {dbg}");
    assert!(!dbg.contains("tok-super-secret-123"), "secret leaked: {dbg}");
    assert!(!dbg.contains("pw-top-secret-456"), "secret leaked: {dbg}");

    let bytes = postcard::to_allocvec(&env_map).expect("encode EnvMap");
    let decoded: EnvMap = postcard::from_bytes(&bytes).expect("decode EnvMap");
    assert_eq!(decoded, env_map);

    let decoded_dbg = format!("{decoded:?}");
    assert!(decoded_dbg.contains("\"HOST\": \"127.0.0.1\""));
    assert!(decoded_dbg.contains("\"API_TOKEN\": \"[REDACTED]\""));
    assert!(decoded_dbg.contains("\"DB_PASSWORD\": \"[REDACTED]\""));
    assert!(!decoded_dbg.contains("tok-super-secret-123"));
    assert!(!decoded_dbg.contains("pw-top-secret-456"));
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod cli_loader {
  use std::collections::BTreeMap;

  use cordis_cli::cli::env::{DEFAULT_MAX_ENV_FILE_BYTES, EnvConfig, EnvError, EnvParseDiagnostic, EnvParseDiagnosticKind, FileReader, FsFileReader, load_env_with_config, loader};
  use cordis_cli::runtime::config::EnvLoadOptions;

  use crate::common::TempDir;

  #[test]
  fn cli_loader_rejects_dangerous_keys_bad_env_files_and_formats_warnings() {
    let empty_penv = BTreeMap::new();
    for bad in ["", "   ", "\0", "a\0b.env"] {
      let opts = EnvLoadOptions { env_files: vec![bad.into()], ..Default::default() };
      assert!(matches!(loader::resolve_cli_env_files(&opts, &empty_penv), Err(EnvError::Config(_))), "cli env_files={bad:?} must be rejected");
    }

    let dangerous_keys = [
      "", "   ", "\t", "A=B", "=VALUE", "KEY\0NAME", "\0", "LD_PRELOAD", "ld_library_path", " LD_AUDIT ", "DYLD_INSERT_LIBRARIES", "dyld_framework_path", "RUSTC", "rustc_wrapper", "RUSTDOC",
      "rustdocflags", "CARGO_BUILD_RUSTC", "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", "CARGO_ENV_FOO", "CARGO_REGISTRIES_CRATES_IO_TOKEN", "CARGO_HTTP_PROXY", "CARGO_NET_OFFLINE", "PATH",
      "path", " PATH ", "IFS", "ENV", "BASH_ENV", "ZDOTDIR", "GCONV_PATH", "LOCPATH", "HOSTALIASES", "RESOLV_HOST_CONF", "TMPDIR", "WASI_SDK_PATH", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS",
      "CARGO_HOME", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONUSERBASE", "NODE_OPTIONS", "NODE_PATH", "GOFLAGS", "GOENV", "GOPATH", "GOCACHE", "CC", "CXX",
    ];
    for key in dangerous_keys {
      assert!(loader::is_dangerous_env_key(key), "expected dangerous env key: {key:?}");
    }
    for safe in ["CORDIS_PORT", "APP_NAME", "MY_PATH", "CUSTOM_CC_FLAG", "CARGO_PKG_NAME"] {
      assert!(!loader::is_dangerous_env_key(safe), "unexpected dangerous env key: {safe:?}");
    }

    struct MapReader(BTreeMap<String, String>);
    impl FileReader for MapReader {
      fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
        self.0.get(path).cloned().ok_or_else(|| EnvError::NotFound(path.to_string()))
      }
    }
    let reader = MapReader(BTreeMap::from([("./.env".into(), "CORDIS_OK=1\nLD_PRELOAD=/tmp/evil.so\nPATH=/evil\n".into())]));
    let loaded = load_env_with_config(&reader, &empty_penv, &EnvConfig::default()).unwrap();
    let extra = loader::extra_env_pairs(&loaded);
    assert!(extra.iter().any(|(k, v)| k == "CORDIS_OK" && v == "1"));
    assert!(!extra.iter().any(|(k, _)| k == "LD_PRELOAD" || k == "PATH"));

    let diag = EnvParseDiagnostic { file: Some(".env".into()), line: 3, kind: EnvParseDiagnosticKind::InvalidKey, message: "bad key".into() };
    assert_eq!(loader::format_env_parse_warning(&diag), "cordis warning: .env parse issue in .env:3 (invalid key): bad key");
  }

  #[test]
  fn cli_loader_enforces_no_env_nul_oversized_and_symlink_confinement() {
    let dir = TempDir::new("cli-loader-sec");
    let base = dir.join("base");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&base).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(base.join(".env"), "APP_MODE=safe\nCORDIS_OVERRIDE=from_file\n").unwrap();
    std::fs::write(base.join("oversized.env"), vec![b'X'; DEFAULT_MAX_ENV_FILE_BYTES + 1]).unwrap();
    let outside_secret = outside.join("secret.env");
    std::fs::write(&outside_secret, "OUTSIDE_SECRET=leaked\n").unwrap();

    let cfg_str = base.join("cordis.toml").to_string_lossy().to_string();
    let penv = BTreeMap::from([("CORDIS_OVERRIDE".into(), "from_proc".into())]);

    let ok_res = loader::load_cli_env_for_config_with_process_env(&cfg_str, &EnvLoadOptions::default(), &penv).unwrap();
    assert!(!ok_res.disabled);
    assert_eq!(ok_res.loaded.env.get("APP_MODE"), Some("safe"));
    assert_eq!(ok_res.loaded.env.get("CORDIS_OVERRIDE"), Some("from_proc"));

    let disabled = loader::load_cli_env_for_config_with_process_env(&cfg_str, &EnvLoadOptions { no_env: true, ..Default::default() }, &penv).unwrap();
    assert!(disabled.disabled);
    assert!(disabled.loaded.file_keys.is_empty());
    assert_eq!(disabled.loaded.env.get("APP_MODE"), None);
    assert_eq!(disabled.loaded.env.get("CORDIS_OVERRIDE"), Some("from_proc"));

    let nul_opts = EnvLoadOptions { env_files: vec!["bad\0.env".into()], ..Default::default() };
    assert!(matches!(loader::load_cli_env_for_config_with_process_env(&cfg_str, &nul_opts, &BTreeMap::new()), Err(EnvError::Config(_))));

    let big_opts = EnvLoadOptions { env_files: vec!["oversized.env".into()], ..Default::default() };
    assert!(matches!(loader::load_cli_env_for_config_with_process_env(&cfg_str, &big_opts, &BTreeMap::new()), Err(EnvError::Io(_))));

    let reader = FsFileReader::new(&base);
    let via_reader = loader::load_cli_env_with_reader(&reader, &penv, &EnvLoadOptions::default()).unwrap();
    assert_eq!(via_reader.loaded.env.get("APP_MODE"), Some("safe"));

    #[cfg(unix)]
    {
      use std::os::unix::fs::symlink;
      let cascade_dir = dir.join("cascade");
      std::fs::create_dir_all(&cascade_dir).unwrap();
      symlink(&outside_secret, cascade_dir.join(".env")).unwrap();
      let cascade_cfg = cascade_dir.join("cordis.toml").to_string_lossy().to_string();
      let res = loader::load_cli_env_for_config_with_process_env(&cascade_cfg, &EnvLoadOptions::default(), &BTreeMap::new());
      assert!(matches!(res, Err(EnvError::PermissionDenied(_))), "cascade must fail closed on escaping .env symlink, got {res:?}");

      symlink(&outside_secret, base.join("escape_leaf.env")).unwrap();
      let sym_opts = EnvLoadOptions { env_files: vec!["escape_leaf.env".into()], ..Default::default() };
      assert!(loader::load_cli_env_for_config_with_process_env(&cfg_str, &sym_opts, &BTreeMap::new()).is_err());
    }
  }
}

#[cfg(feature = "runtime")]
mod staged_env_provenance {
  use std::collections::{BTreeMap, HashMap};
  use std::sync::{Arc, Mutex};

  use crate::common::{TempDir, obj};
  use cordis_cli::EnvLoadOptions;
  use cordis_cli::cli::env::loader::load_cli_env_for_config_with_process_env;
  use cordis_cli::runtime::include::{
    ComponentMap, ConfigValue, DEFAULT_ENV_SEPARATOR, Include, IncludeConfig, PatchOptions, apply_patches, bind_cli_overrides, bind_prefixed_env, coerce_env_scalar, resolve_config_sync,
  };
  use cordis_core::{Component, Context, EffectOutput};

  #[test]
  fn empty_patches_fast_path_preserves_data_and_has_no_warnings() {
    let base = vec![obj([("id", ConfigValue::String("svc".into())), ("name", ConfigValue::String("echo".into())), ("config", obj([("port", ConfigValue::Int(8080))]))])];
    let res = apply_patches(&base, &[]);
    assert_eq!(res.data, base);
    assert!(res.warnings.is_empty());
  }

  #[test]
  fn coerce_env_scalar_handles_types_and_edge_cases() {
    assert_eq!(coerce_env_scalar(""), ConfigValue::String(String::new()));
    assert_eq!(coerce_env_scalar("null"), ConfigValue::Null);
    assert_eq!(coerce_env_scalar("NULL"), ConfigValue::Null);
    assert_eq!(coerce_env_scalar("~"), ConfigValue::Null);
    assert_eq!(coerce_env_scalar("true"), ConfigValue::Bool(true));
    assert_eq!(coerce_env_scalar("FALSE"), ConfigValue::Bool(false));
    assert_eq!(coerce_env_scalar("8080"), ConfigValue::Int(8080));
    assert_eq!(coerce_env_scalar("-42"), ConfigValue::Int(-42));
    // i64 overflow falls back safely to String
    assert_eq!(coerce_env_scalar("99999999999999999999999999999"), ConfigValue::String("99999999999999999999999999999".into()));
    assert_eq!(coerce_env_scalar("12.5"), ConfigValue::Float(12.5));
    assert_eq!(coerce_env_scalar("1e3"), ConfigValue::Float(1000.0));
    // Non-finite floats remain strings
    assert_eq!(coerce_env_scalar("NaN"), ConfigValue::String("NaN".into()));
    assert_eq!(coerce_env_scalar("inf"), ConfigValue::String("inf".into()));
    assert_eq!(coerce_env_scalar("-inf"), ConfigValue::String("-inf".into()));
    assert_eq!(coerce_env_scalar("hello-world"), ConfigValue::String("hello-world".into()));
  }

  #[test]
  fn bind_prefixed_env_handles_nesting_shorthand_custom_sep_and_malformed_paths() {
    let mut items = vec![obj([
      ("id", ConfigValue::String("http".into())),
      ("name", ConfigValue::String("server".into())),
      ("config", obj([("port", ConfigValue::Int(8080)), ("host", ConfigValue::String("127.0.0.1".into()))])),
    ])];

    let mut env = HashMap::new();
    // Explicit config path
    env.insert("CORDIS__HTTP__CONFIG__PORT".into(), "9090".into());
    // Nested new object path
    env.insert("CORDIS__HTTP__CONFIG__TLS__ENABLED".into(), "true".into());
    // Shorthand into existing config object
    env.insert("CORDIS__HTTP__HOST".into(), "0.0.0.0".into());
    // Malformed / invalid paths that must be ignored gracefully
    env.insert("CORDIS".into(), "1".into());
    env.insert("CORDIS__HTTP".into(), "1".into());
    env.insert("CORDIS____HTTP__CONFIG__PORT".into(), "1111".into());
    env.insert("CORDIS__HTTP__CONFIG__".into(), "1111".into());
    env.insert("CORDIS__HTTP__ID".into(), "hijacked".into());
    env.insert("CORDIS__UNKNOWN__CONFIG__PORT".into(), "1234".into());
    // Traversing through scalar `port` (now Int(9090)) must not panic or corrupt `port`
    env.insert("CORDIS__HTTP__CONFIG__PORT__SUB".into(), "bad".into());
    env.insert("UNRELATED__HTTP__CONFIG__PORT".into(), "7777".into());

    let bound = bind_prefixed_env(&mut items, &env, "CORDIS", DEFAULT_ENV_SEPARATOR);
    assert_eq!(bound.len(), 3);

    let cfg = items[0].get("config").expect("config object");
    assert_eq!(items[0].spec_id(), Some("http"));
    assert_eq!(cfg.get("port"), Some(&ConfigValue::Int(9090)));
    assert_eq!(cfg.get("host"), Some(&ConfigValue::String("0.0.0.0".into())));
    assert_eq!(cfg.get("tls").and_then(|t| t.get("enabled")), Some(&ConfigValue::Bool(true)));

    // Custom separator and trailing separator in prefix
    let mut custom_env = HashMap::new();
    custom_env.insert("APP_DOT_HTTP_DOT_CONFIG_DOT_PORT".into(), "443".into());
    let bound_custom = bind_prefixed_env(&mut items, &custom_env, "APP_DOT_", "_DOT_");
    assert_eq!(bound_custom, vec![("http.config.port".to_owned(), "APP_DOT_HTTP_DOT_CONFIG_DOT_PORT".to_owned())]);
    assert_eq!(items[0].get("config").and_then(|c| c.get("port")), Some(&ConfigValue::Int(443)));
  }

  #[tokio::test]
  async fn precedence_provenance_postcard_reload_invalidation_and_secret_redaction() {
    let ws = TempDir::new("prec-prov");
    ws.write_file(
      "cordis.yml",
      r#"
  - id: app
    name: echo
    config:
      baseOnly: "from-base"
      localKey: "from-base"
      modeKey: "from-base"
      modeLocalKey: "from-base"
      patchKey: "from-base"
      interpKey: "token=${SECRET_TOKEN}"
      literalKey: "$${NOT_A_VAR}"
      overrideInterpKey: "${INTERP_VAL:-fallback}"
      secretKey: "placeholder"
  "#,
    );
    ws.write_file(
      "cordis.local.yml", r#"
  - id: app
    config:
      localKey: "from-local"
      modeKey: "from-local"
      modeLocalKey: "from-local"
  "#,
    );
    ws.write_file(
      "cordis.dev.yml", r#"
  - id: app
    config:
      modeKey: "from-dev"
      modeLocalKey: "from-dev"
  "#,
    );
    ws.write_file(
      "cordis.dev.local.yml", r#"
  - id: app
    config:
      modeLocalKey: "from-dev-local"
  "#,
    );

    let ctx = Context::new();
    let comps = ComponentMap::new();
    comps.register("echo", Component::new(|_| Ok(EffectOutput::None)));

    let secret_interp = "s3cr3t-interp-DO-NOT-LEAK-11111";
    let secret_prefixed = "s3cr3t-prefixed-DO-NOT-LEAK-22222";

    let mut env = HashMap::new();
    env.insert("SECRET_TOKEN".into(), secret_interp.into());
    env.insert("INTERP_VAL".into(), "from-interp".into());
    env.insert("CORDIS__APP__CONFIG__OVERRIDEINTERPKEY".into(), "from-prefixed-env".into());
    env.insert("CORDIS__APP__CONFIG__SECRETKEY".into(), secret_prefixed.into());

    let mut patch = PatchOptions { id: Some("app".into()), ..Default::default() };
    patch.set_override("disabled".into(), ConfigValue::Bool(false));

    let (fs, _mount) = ws.local_fs();
    let config = IncludeConfig { path: "cordis.yml".into(), mode: Some("dev".into()), patches: vec![patch], ..Default::default() }.with_env(Arc::new(env)).with_env_prefix("CORDIS");

    let inc = Include::start(ctx, fs, config, comps).await.expect("start include");
    inc.settle().await.expect("settle");
    assert_eq!(inc.revision(), 1);

    let tree = inc.effective_tree();
    let app_cfg = tree[0].get("config").expect("app config");
    assert_eq!(app_cfg.get("baseOnly"), Some(&ConfigValue::String("from-base".into())));
    assert_eq!(app_cfg.get("localKey"), Some(&ConfigValue::String("from-local".into())));
    assert_eq!(app_cfg.get("modeKey"), Some(&ConfigValue::String("from-dev".into())));
    assert_eq!(app_cfg.get("modeLocalKey"), Some(&ConfigValue::String("from-dev-local".into())));
    assert_eq!(app_cfg.get("interpKey"), Some(&ConfigValue::String(format!("token={secret_interp}"))));
    // $${NOT_A_VAR} stays literal and preserves base provenance (not EnvInterpolation)
    assert_eq!(app_cfg.get("literalKey"), Some(&ConfigValue::String("${NOT_A_VAR}".into())));
    // Prefixed env wins over ${VAR} interpolation
    assert_eq!(app_cfg.get("overrideInterpKey"), Some(&ConfigValue::String("from-prefixed-env".into())));
    assert_eq!(app_cfg.get("secretKey"), Some(&ConfigValue::String(secret_prefixed.into())));

    // Reload invalidation: remove cordis.dev.local.yml and remove prefixed env override
    ws.remove_file("cordis.dev.local.yml");
    let mut env2 = HashMap::new();
    env2.insert("SECRET_TOKEN".into(), secret_interp.into());
    inc.refresh_with_env(Arc::new(env2)).await.expect("refresh after overlay removal and env change");
    inc.settle().await.expect("settle after refresh");
    assert!(inc.revision() > 1);

    let tree2 = inc.effective_tree();
    let app_cfg2 = tree2[0].get("config").expect("app config 2");
    assert_eq!(app_cfg2.get("modeLocalKey"), Some(&ConfigValue::String("from-dev".into())));
    assert_eq!(app_cfg2.get("overrideInterpKey"), Some(&ConfigValue::String("fallback".into())));
    assert_eq!(app_cfg2.get("secretKey"), Some(&ConfigValue::String("placeholder".into())));

    inc.dispose().await.expect("dispose");
  }

  #[tokio::test]
  async fn concurrent_env_and_patch_mutations_during_reload_never_lose_updates() {
    let ws = TempDir::new("concurrent-rev");
    ws.write_file(
      "cordis.yml", r#"
  - id: app
    name: echo
    config:
      port: 8000
      tag: "${TAG:-init}"
  "#,
    );

    let ctx = Context::new();
    let seen = Arc::new(Mutex::new(Vec::<(i64, String)>::new()));
    let seen_c = Arc::clone(&seen);
    let comps = ComponentMap::new();
    comps.register(
      "echo",
      Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
        let record = |c: &ConfigValue, s: &Arc<Mutex<Vec<(i64, String)>>>| {
          let port = match c.get("port") {
            Some(ConfigValue::Int(n)) => *n,
            _ => 0,
          };
          let tag = c.get("tag").and_then(ConfigValue::as_str).unwrap_or("").to_owned();
          s.lock().unwrap().push((port, tag));
        };
        record(&cfg, &seen_c);
        let sc = Arc::clone(&seen_c);
        let _ = ctx.fiber().on_update(move |next, _| {
          let sc = Arc::clone(&sc);
          Box::pin(async move {
            if let Ok(c) = next.downcast::<ConfigValue>() {
              record(&c, &sc);
            }
            Ok(())
          })
        });
        Ok(EffectOutput::None)
      }),
    );

    let (fs, _mount) = ws.local_fs();
    let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }.with_env(Arc::new(HashMap::new())).with_env_prefix("CORDIS"), comps).await.expect("start");
    inc.settle().await.expect("settle initial");
    let rev0 = inc.revision();

    // Concurrently update env, programmatic patches, and file refresh
    let inc1 = inc.clone();
    let inc2 = inc.clone();
    let inc3 = inc.clone();

    let t1 = tokio::spawn(async move {
      let mut env = HashMap::new();
      env.insert("TAG".into(), "v2".into());
      env.insert("CORDIS__APP__CONFIG__PORT".into(), "9999".into());
      inc1.refresh_with_env(Arc::new(env)).await
    });
    let t2 = tokio::spawn(async move {
      let mut p = PatchOptions { id: Some("app".into()), ..Default::default() };
      p.set_override("disabled".into(), ConfigValue::Bool(false));
      inc2.refresh_with_patches(vec![p]).await
    });
    let t3 = tokio::spawn(async move { inc3.refresh().await });

    t1.await.expect("join t1").expect("env refresh");
    t2.await.expect("join t2").expect("patch refresh");
    t3.await.expect("join t3").expect("plain refresh");
    inc.settle().await.expect("settle final");

    assert!(inc.revision() > rev0);
    let tree = inc.effective_tree();
    let cfg = tree[0].get("config").expect("config");
    assert_eq!(cfg.get("port"), Some(&ConfigValue::Int(9999)));
    assert_eq!(cfg.get("tag"), Some(&ConfigValue::String("v2".into())));
    assert_eq!(tree[0].get("disabled"), Some(&ConfigValue::Bool(false)));

    inc.dispose().await.expect("dispose");
  }

  #[tokio::test]
  async fn cli_override_stage_beats_prefixed_env_and_blocks_id_mutation() {
    // Unit-check bind_cli_overrides rules: index lookup, case-insensitive ID, id mutation blocked.
    let mut items = vec![obj([
      ("id", ConfigValue::String("AppSvc".into())),
      ("name", ConfigValue::String("echo".into())),
      ("config", obj([("mode", ConfigValue::String("base".into())), ("port", ConfigValue::Int(3000))])),
    ])];
    let bound = bind_cli_overrides(&mut items, &[("appsvc.mode".into(), "debug".into()), ("0.port".into(), "8080".into()), ("appsvc.id".into(), "hijacked".into())]);
    assert_eq!(bound, vec![("AppSvc.config.mode".into(), "appsvc.mode".into()), ("AppSvc.config.port".into(), "0.port".into())]);
    assert_eq!(items[0].spec_id(), Some("AppSvc"), "id mutation must be blocked");
    assert_eq!(items[0].get("config").and_then(|c| c.get("mode")), Some(&ConfigValue::String("debug".into())));
    assert_eq!(items[0].get("config").and_then(|c| c.get("port")), Some(&ConfigValue::Int(8080)));

    // Full Include CLI overrides + watch-mode sibling key preservation.
    let ws = TempDir::new("cli-ovr-prov");
    ws.write_file(
      "cordis.yml", r#"
  - id: app
    name: echo
    config:
      mode: "base"
      sibling: "v1"
      pattern: "default"
      api_token: "placeholder"
  "#,
    );

    // Sync resolver must also block mutating declaration `id` (both by id and by numeric index).
    let cfg_path = ws.join("cordis.yml");
    let env_res = load_cli_env_for_config_with_process_env(&cfg_path.to_string_lossy(), &EnvLoadOptions::default(), &BTreeMap::new()).expect("load cli env");
    let sync_res = resolve_config_sync(&cfg_path, &env_res, Some("CORDIS"), &[("app.id".into(), "hijacked".into()), ("0.ID".into(), "hijacked2".into()), ("app.mode".into(), "from-sync-cli".into())])
      .expect("resolve_config_sync");
    let sync_items = sync_res.value.as_array().expect("array root");
    assert_eq!(sync_items[0].spec_id(), Some("app"), "resolve_config_sync must block declaration id mutation");
    assert_eq!(sync_items[0].get("config").and_then(|c| c.get("mode")), Some(&ConfigValue::String("from-sync-cli".into())));

    let ctx = Context::new();
    let comps = ComponentMap::new();
    comps.register("echo", Component::new(|_| Ok(EffectOutput::None)));

    let cli_secret = "cli-s3cr3t-DO-NOT-LEAK-99999";
    let mut env = HashMap::new();
    env.insert("CORDIS__APP__MODE".into(), "from-prefixed-env".into());

    let (fs, _mount) = ws.local_fs();
    let config = IncludeConfig { path: "cordis.yml".into(), ..Default::default() }.with_env(Arc::new(env)).with_env_prefix("CORDIS").with_cli_overrides(vec![
      ("app.mode".into(), "from-cli".into()),
      ("app.pattern".into(), "${UNSET_VAR}".into()),
      ("app.api_token".into(), cli_secret.into()),
    ]);

    let inc = Include::start(ctx, fs, config, comps).await.expect("start include with cli_overrides");
    inc.settle().await.expect("settle");

    let tree = inc.effective_tree();
    let cfg = tree[0].get("config").expect("app config");
    assert_eq!(cfg.get("mode"), Some(&ConfigValue::String("from-cli".into())));
    assert_eq!(cfg.get("pattern"), Some(&ConfigValue::String("${UNSET_VAR}".into())));
    assert_eq!(cfg.get("sibling"), Some(&ConfigValue::String("v1".into())));

    // Sibling key edit in cordis.yml survives refresh while CLI override remains pinned.
    ws.write_file(
      "cordis.yml", r#"
  - id: app
    name: echo
    config:
      mode: "edited-base"
      sibling: "v2"
      pattern: "edited-pattern"
      api_token: "placeholder"
  "#,
    );
    inc.refresh().await.expect("refresh after sibling edit");
    let tree2 = inc.effective_tree();
    let cfg2 = tree2[0].get("config").expect("app config 2");
    assert_eq!(cfg2.get("sibling"), Some(&ConfigValue::String("v2".into())));
    assert_eq!(cfg2.get("mode"), Some(&ConfigValue::String("from-cli".into())));
    assert_eq!(cfg2.get("pattern"), Some(&ConfigValue::String("${UNSET_VAR}".into())));

    inc.dispose().await.expect("dispose");
  }
}
