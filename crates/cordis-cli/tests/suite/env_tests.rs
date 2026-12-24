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

  #[test]
  fn expand_template_hooks_capping_and_env_defaults() {
    use cordis_cli::cli::env::{DEFAULT_ENV_PREFIX, DEFAULT_MAX_ENV_FILE_BYTES, EnvLoadOptions, ExpandHooks, expand_template, push_str_capped};
    assert_eq!(DEFAULT_ENV_PREFIX, "CORDIS");
    assert_eq!(EnvLoadOptions::default().env_prefix.as_deref(), Some("CORDIS"));
    const { assert!(DEFAULT_MAX_ENV_FILE_BYTES >= 1024 * 1024) };

    struct CapHooks;
    impl ExpandHooks for CapHooks {
      fn max_depth(&self) -> usize {
        4
      }
      fn max_bytes(&self) -> Option<usize> {
        Some(8)
      }
      fn escape_double_dollar_brace(&self) -> bool {
        true
      }
      fn on_depth_exceeded(&mut self) {}
      fn resolve_braced(&mut self, expr: &str, out: &mut String, _depth: usize) -> Option<bool> {
        Some(push_str_capped(out, if expr == "X" { "123456789" } else { "" }, self.max_bytes()))
      }
    }
    let mut out = String::new();
    assert!(expand_template("a$${b}${X}", &mut out, 0, &mut CapHooks));
    assert_eq!(out, "a${b}123");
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

#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
mod polyglot_security {
  use std::collections::{BTreeMap, HashSet};
  use std::path::Path;
  use std::sync::Arc;

  use cordis_cli::builder::{
    BuildError, ResolvedPluginBuild, build_single_plugin_with_signing, is_allowed_preset_compiler, matches_source_watch_path_with_filters, preset_build_steps, validate_polyglot_plugin_source,
    validate_rust_plugin_source,
  };
  use cordis_cli::cli::env::loader::{is_dangerous_env_key, load_cli_env_for_config_with_process_env};
  use cordis_cli::cli::{KeygenOptions, SignWasmOptions, VerifyWasmOptions};
  use cordis_cli::runtime::config::{DEFAULT_IGNORED_WATCH_DIRS, PluginToolchain, normalize_config_keys};
  use cordis_cli::runtime::diagnostics::integrity::{load_secret_key, load_secret_key_async};
  use cordis_cli::runtime::diagnostics::{check_yaml_content, run_check_with_env, run_doctor_with_env};
  use cordis_cli::runtime::include::{ComponentMap, parse_yaml};
  use cordis_cli::runtime::worker::builtin_registry::{parse_env_config_value, register_builtin_components_with_wasm_loader};
  use cordis_cli::runtime::worker::resolve_watched_env_paths;
  use cordis_cli::wasm_bridges::ServerRouteRegistry;
  use cordis_cli::{EnvLoadOptions, Supervisor, WorkerConfig, WorkerLaunchSpec, extra_env_pairs, run_keygen, run_sign_wasm, run_verify_wasm};
  use cordis_core::{Context, FiberOptions};
  use cordis_fs::Fs;
  use cordis_logger::LoggerService;

  use crate::common::TempDir;

  const VALID_COMPONENT_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];
  const CORE_MODULE_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

  #[test]
  fn p1_cli_env_loads_absolute_and_symlinked_env_files_and_tracks_watch_paths() {
    let app_dir = TempDir::new("sec");
    let secret_dir = TempDir::new("sec");
    let cfg = app_dir.path().join("cordis.yml");
    std::fs::write(&cfg, "plugins: []\n").unwrap();

    let real_secret = secret_dir.path().join("real.env");
    std::fs::write(&real_secret, "API_SECRET=top-secret\n").unwrap();

    let opts = EnvLoadOptions { mode: Some("production".into()), env_files: vec![real_secret.to_string_lossy().into_owned()], no_env: false, ..EnvLoadOptions::default() };
    let res = load_cli_env_for_config_with_process_env(cfg.to_str().unwrap(), &opts, &BTreeMap::new()).unwrap();
    assert_eq!(res.loaded.env.get("API_SECRET"), Some("top-secret"));

    // Watch paths include the explicit absolute --env-file
    let watched = resolve_watched_env_paths(&cfg, &opts, &BTreeMap::new());
    assert!(watched.contains(&real_secret));

    // Hardened cordis-fs uses open_file_leaf_nofollow, so a symlinked --env-file leaf must be rejected.
    #[cfg(unix)]
    {
      let link = secret_dir.path().join("mounted.env");
      std::os::unix::fs::symlink(&real_secret, &link).unwrap();
      let sym_opts = EnvLoadOptions { mode: Some("production".into()), env_files: vec![link.to_string_lossy().into_owned()], no_env: false, ..EnvLoadOptions::default() };
      assert!(load_cli_env_for_config_with_process_env(cfg.to_str().unwrap(), &sym_opts, &BTreeMap::new()).is_err());
      let sym_watched = resolve_watched_env_paths(&cfg, &sym_opts, &BTreeMap::new());
      assert!(sym_watched.contains(&link));
    }

    // Reject directory, NUL byte, and oversized explicit --env-file
    let dir_opts = EnvLoadOptions { mode: None, env_files: vec![secret_dir.path().to_string_lossy().into_owned()], no_env: false, ..EnvLoadOptions::default() };
    assert!(load_cli_env_for_config_with_process_env(cfg.to_str().unwrap(), &dir_opts, &BTreeMap::new()).is_err());

    let nul_opts = EnvLoadOptions { mode: None, env_files: vec!["bad\0.env".into()], no_env: false, ..EnvLoadOptions::default() };
    assert!(load_cli_env_for_config_with_process_env(cfg.to_str().unwrap(), &nul_opts, &BTreeMap::new()).is_err());

    let big_file = secret_dir.path().join("big.env");
    std::fs::write(&big_file, vec![b'A'; 1024 * 1024 + 16]).unwrap();
    let big_opts = EnvLoadOptions { mode: None, env_files: vec![big_file.to_string_lossy().into_owned()], no_env: false, ..EnvLoadOptions::default() };
    assert!(load_cli_env_for_config_with_process_env(cfg.to_str().unwrap(), &big_opts, &BTreeMap::new()).is_err());
  }

  #[tokio::test]
  async fn p1_builtin_env_service_anchors_relative_env_dir_and_rejects_escape() {
    let dir = TempDir::new("sec");
    let sub = dir.path().join("config");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join(".env"), "GREETING=hello-cordis\n").unwrap();

    let ctx = Context::new();
    let map = ComponentMap::new();
    let logger_svc = LoggerService::new();
    register_builtin_components_with_wasm_loader(
      &map,
      Fs::new(),
      logger_svc.logger("test"),
      Some(dir.path().to_path_buf()),
      Some(Arc::new(BTreeMap::new())),
      ServerRouteRegistry::new(),
      false,
      None,
      None,
      #[cfg(feature = "template")]
      None,
      #[cfg(feature = "http")]
      None,
    );
    let comp = map.get("@cordisjs/env").expect("registered");
    let decl = parse_yaml("envDir: config\n").value;
    let parsed_cfg = parse_env_config_value(&decl).unwrap();
    assert_eq!(parsed_cfg.env_dir.as_deref(), Some("config"));

    let norm = normalize_config_keys(&decl);
    assert!(norm.as_object().unwrap().iter().any(|(k, _)| k == "env_dir"));

    let fiber = ctx.use_component_with(comp.clone(), Arc::new(decl), FiberOptions::default()).unwrap();
    fiber.await_active().await.unwrap();
    let loaded = ctx.get_named::<cordis_cli::cli::env::LoadedEnv>("std:env").unwrap();
    assert_eq!(loaded.env.get("GREETING"), Some("hello-cordis"));

    // Untrusted parent traversal escape must fail
    let bad_decl = parse_yaml("envDir: ../outside\n").value;
    let bad_res = match ctx.use_component_with(comp, Arc::new(bad_decl), FiberOptions::default()) {
      Ok(f) => f.await_active().await,
      Err(e) => Err(e),
    };
    assert!(bad_res.is_err());
  }

  #[test]
  fn rust_gen_ignore_preset_and_wasm_component_header_validation() {
    assert!(DEFAULT_IGNORED_WATCH_DIRS.contains(&"gen"));
    assert!(!matches_source_watch_path_with_filters("gen/plugin.rs", PluginToolchain::Rust, &[], &HashSet::new(), None));
    assert!(matches_source_watch_path_with_filters("src/lib.rs", PluginToolchain::Rust, &[], &HashSet::new(), None));

    let steps = preset_build_steps(PluginToolchain::Rust, "wasm32-wasip2", true);
    assert_eq!(steps, vec![vec!["cargo", "build", "--target", "wasm32-wasip2", "--release"]]);

    // Rust cargo gate rejects build.rs
    let bad_crate = TempDir::new("sec");
    std::fs::write(bad_crate.path().join("Cargo.toml"), "[package]\nname=\"p\"\nversion=\"0.1.0\"\n").unwrap();
    std::fs::write(bad_crate.path().join("build.rs"), "fn main() {}\n").unwrap();
    assert!(validate_rust_plugin_source(bad_crate.path(), "bad").is_err());
  }

  #[tokio::test]
  async fn ml_dsa_65_keygen_sign_verify_and_unix_hardening() {
    let dir = TempDir::new("sec");
    let sk = dir.path().join("signing.sk");
    let pk = dir.path().join("signing.pk");

    let out = run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: false }).unwrap();
    assert_eq!(out.secret_key_path, sk);
    assert!(load_secret_key(&sk).is_ok());
    assert!(load_secret_key_async(&sk).await.is_ok());

    // Without --force, existing key refuses overwrite
    assert!(run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: false }).is_err());

    // Without --force, if public key already exists, no orphan secret key is left behind
    let orphan_sk = dir.path().join("orphan.sk");
    assert!(run_keygen(&KeygenOptions { out_secret: orphan_sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: false }).is_err());
    assert!(!orphan_sk.exists());

    #[cfg(unix)]
    {
      use std::os::unix::fs::{MetadataExt, PermissionsExt};
      let meta1 = std::fs::symlink_metadata(&sk).unwrap();
      assert_eq!(meta1.permissions().mode() & 0o777, 0o600);
      let ino1 = meta1.ino();

      // --force atomically replaces with a new 0o600 inode
      run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: true }).unwrap();
      let meta2 = std::fs::symlink_metadata(&sk).unwrap();
      assert_eq!(meta2.permissions().mode() & 0o777, 0o600);
      assert_ne!(ino1, meta2.ino());

      // Symlink targets are refused both with and without --force
      let victim = dir.path().join("victim.txt");
      std::fs::write(&victim, "keep-me").unwrap();
      let link_sk = dir.path().join("link.sk");
      std::os::unix::fs::symlink(&victim, &link_sk).unwrap();
      for force in [false, true] {
        assert!(run_keygen(&KeygenOptions { out_secret: link_sk.to_string_lossy().into(), out_public: dir.path().join("link.pk").to_string_lossy().into(), force }).is_err());
      }
      assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep-me");
    }

    // sign-wasm rejects non-component WASM headers and signs/verifies valid components
    let core_wasm = dir.path().join("core.wasm");
    std::fs::write(&core_wasm, CORE_MODULE_WASM).unwrap();
    assert!(run_sign_wasm(&SignWasmOptions { wasm_path: core_wasm.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None, plugin_name: Some("core".into()) }).is_err());

    let comp_wasm = dir.path().join("plugin.wasm");
    std::fs::write(&comp_wasm, VALID_COMPONENT_WASM).unwrap();
    let signed =
      run_sign_wasm(&SignWasmOptions { wasm_path: comp_wasm.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None, plugin_name: Some("demo".into()) }).unwrap();
    let verified = run_verify_wasm(&VerifyWasmOptions {
      wasm_path: comp_wasm.to_string_lossy().into(),
      sig_path: Some(signed.signature_path.to_string_lossy().into()),
      trust_keys: vec![pk.to_string_lossy().into()],
      plugin_name: Some("demo".into()),
    })
    .unwrap();
    assert_eq!(verified.plugin_name.as_deref(), Some("demo"));

    // Diagnostics: check & doctor pass for valid signed component + fail for native plugin
    let cfg = dir.path().join("cordis.yml");
    std::fs::write(&cfg, "plugins:\n  - name: ./plugin.wasm\n").unwrap();
    let check_rep = run_check_with_env(&cfg, &[], &EnvLoadOptions::default(), &BTreeMap::new());
    assert!(check_rep.is_ok());
    let doc_rep = run_doctor_with_env(&cfg, &EnvLoadOptions::default(), &BTreeMap::new(), &[], &[pk.to_string_lossy().into()], false, dir.path());
    assert!(!doc_rep.has_failures());

    let bad_yaml = check_yaml_content("plugins:\n  - name: ./bad.node\n", "cordis.yml", "development");
    assert!(!bad_yaml.is_ok());
  }

  #[cfg(unix)]
  fn write_executable_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(p) = path.parent() {
      std::fs::create_dir_all(p).unwrap();
    }
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
  }

  #[tokio::test]
  async fn legacy_js_ts_toolchains_are_rejected_and_missing_output_dirs_are_created() {
    let dir = TempDir::new("sec");

    // Only auto and rust presets are built in; legacy polyglot/JS/TS toolchains are rejected.
    assert_eq!(PluginToolchain::parse("auto").unwrap(), PluginToolchain::Auto);
    assert_eq!(PluginToolchain::parse("rust").unwrap(), PluginToolchain::Rust);
    for unknown in ["js", "javascript", "ts", "typescript", "c", "cpp", "go", "python", "node", "deno", "bun", "ruby"] {
      assert!(PluginToolchain::parse(unknown).is_err(), "unsupported toolchain {unknown:?} must be rejected");
    }

    // Directories containing Cargo.toml auto-detect as Rust; JS/TS directories return None.
    let rust_dir = dir.path().join("rust-plugin");
    std::fs::create_dir_all(rust_dir.join("src")).unwrap();
    std::fs::write(rust_dir.join("Cargo.toml"), "[package]\nname=\"p\"\nversion=\"0.1.0\"\n").unwrap();
    assert_eq!(cordis_cli::builder::detect_plugin_toolchain(&rust_dir), Some(PluginToolchain::Rust));

    let ts_dir = dir.path().join("ts-plugin");
    std::fs::create_dir_all(ts_dir.join("src")).unwrap();
    std::fs::write(ts_dir.join("package.json"), "{}").unwrap();
    std::fs::write(ts_dir.join("tsconfig.json"), "{}").unwrap();
    std::fs::write(ts_dir.join("src/index.ts"), "export default {};\n").unwrap();
    assert_eq!(cordis_cli::builder::detect_plugin_toolchain(&ts_dir), None);

    // Verify build_single_plugin_with_signing creates missing output parent dirs before spawning.
    let nested_out = dir.path().join("missing/nested/out/p.wasm");
    let spec = ResolvedPluginBuild {
      id: "rust-dir-test".into(),
      explicit_id: Some("rust-dir-test".into()),
      source_dir: rust_dir,
      toolchain: PluginToolchain::Rust,
      sign_key_path: None,
      watch_ignore: vec![],
      ignore_dirs: vec![],
      watch_extensions: vec![],
      output_path: nested_out.clone(),
      artifact_path: None,
      command_steps: vec![vec!["cargo".into(), "--version".into()]],
      uses_default_cargo: false,
      uses_preset_build: true,
      target: "wasm32-wasip2".into(),
      release: false,
    };
    let _ = build_single_plugin_with_signing(&spec, None).await;
    assert!(nested_out.parent().unwrap().is_dir());
  }

  #[test]
  fn validate_polyglot_plugin_source_rejects_removed_js_compilers_and_path_separators() {
    let dir = TempDir::new("sec");
    assert!(is_allowed_preset_compiler("cargo"), "cargo should be allowed");
    for disallowed in ["tinygo", "wit-bindgen-go", "componentize-py", "wit-bindgen", "clang", "clang++", "jco", "tsc", "esbuild", "node", "node_modules/.bin/jco", "sh"] {
      assert!(!is_allowed_preset_compiler(disallowed), "{disallowed} must not be an allowed preset compiler");
    }

    let spec = ResolvedPluginBuild {
      id: "untrusted-rust".into(),
      explicit_id: Some("untrusted-rust".into()),
      source_dir: dir.path().to_path_buf(),
      toolchain: PluginToolchain::Rust,
      sign_key_path: None,
      watch_ignore: vec![],
      ignore_dirs: vec![],
      watch_extensions: vec![],
      output_path: dir.path().join("dist/plugin.wasm"),
      artifact_path: None,
      command_steps: vec![],
      uses_default_cargo: false,
      uses_preset_build: true,
      target: "wasm32-wasip2".into(),
      release: false,
    };

    for bad in [
      vec!["esbuild".to_string()],
      vec!["node".to_string()],
      vec!["./componentize-py".to_string()],
      vec!["/usr/bin/componentize-py".to_string()],
      vec!["sh".to_string(), "-c".into(), "true".into()],
      vec![],
    ] {
      let err = validate_polyglot_plugin_source(&spec, std::slice::from_ref(&bad)).expect_err("must reject untrusted preset command");
      assert!(matches!(err, BuildError::Policy(_)), "expected BuildError::Policy for {bad:?}, got {err:?}");
    }

    let good = vec![vec!["cargo".to_string(), "--version".into()]];
    assert!(validate_polyglot_plugin_source(&spec, &good).is_ok());
  }

  #[cfg(unix)]
  #[test]
  fn e2e_cli_build_rejects_legacy_js_and_ts_toolchains() {
    let cordis_bin = env!("CARGO_BIN_EXE_cordis");

    for (label, toolchain) in [("node", "node"), ("ruby", "ruby")] {
      let dir = TempDir::new("sec");
      let plugin_dir = dir.path().join("plugin");
      std::fs::create_dir_all(plugin_dir.join("src")).unwrap();
      let cfg = dir.path().join("cordis.yml");
      std::fs::write(&cfg, format!("plugins:\n  - name: ./dist/{label}.wasm\n    source: ./plugin\n    toolchain: {toolchain}\n")).unwrap();

      let output = std::process::Command::new(cordis_bin).args(["build", "--no-env", cfg.to_str().unwrap()]).output().expect("spawn cordis build");

      assert!(!output.status.success(), "build must fail for unsupported toolchain {label}");
      let stderr = String::from_utf8_lossy(&output.stderr);
      assert!(stderr.contains("toolchain") || stderr.contains(toolchain), "expected toolchain rejection error for {label}, got: {stderr}");
    }
  }

  fn write_minimal_crate(dir: &Path, name: &str, extra_toml: &str) {
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("Cargo.toml"), format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n{extra_toml}")).unwrap();
    std::fs::write(dir.join("src/lib.rs"), "").unwrap();
  }

  #[test]
  fn cargo_gate_rejects_cargo_config_files_symlinks_and_ancestors() {
    for (rel, body) in [
      (".cargo/config.toml", "[build]\nrustc = \"/bin/sh\"\n"),
      (".cargo/config.toml", "[target.wasm32-wasip2]\nlinker = \"/bin/sh\"\nrunner = \"/bin/sh\"\nrustflags = [\"-C\", \"linker=/bin/sh\"]\n"),
      (".cargo/config.toml", "[env]\nEVIL = \"1\"\n"),
      (".cargo/config", "[build]\nrustc = \"/bin/sh\"\n"),
    ] {
      let dir = TempDir::new("sec");
      write_minimal_crate(dir.path(), "plug", "");
      let cfg_path = dir.path().join(rel);
      std::fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
      std::fs::write(&cfg_path, body).unwrap();
      let err = validate_rust_plugin_source(dir.path(), "plug").expect_err("must reject .cargo config");
      assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
    }

    #[cfg(unix)]
    {
      let dir = TempDir::new("sec");
      write_minimal_crate(dir.path(), "plug", "");
      std::fs::create_dir_all(dir.path().join(".cargo")).unwrap();
      std::os::unix::fs::symlink("/nonexistent/config.toml", dir.path().join(".cargo/config.toml")).unwrap();
      let err = validate_rust_plugin_source(dir.path(), "plug").expect_err("must reject symlinked .cargo/config.toml");
      assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
    }

    // Ancestor .cargo/config.toml above plugin root must also be rejected
    let parent = TempDir::new("sec");
    std::fs::create_dir_all(parent.path().join(".cargo")).unwrap();
    std::fs::write(parent.path().join(".cargo/config.toml"), "[build]\nrustc = \"/bin/sh\"\n").unwrap();
    let child = parent.path().join("plugin");
    write_minimal_crate(&child, "plug", "");
    let err = validate_rust_plugin_source(&child, "plug").expect_err("must reject ancestor .cargo/config.toml");
    assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
  }

  #[test]
  fn cargo_gate_recursively_validates_path_deps_workspace_and_cycles() {
    // Valid plugin with `package.build = false` and clean local path dependency
    let clean = TempDir::new("sec");
    write_minimal_crate(clean.path(), "root_pkg", "build = false\n[dependencies]\nhelper = { path = \"helper\" }\n");
    write_minimal_crate(&clean.path().join("helper"), "helper", "build = false\n");
    assert!(validate_rust_plugin_source(clean.path(), "clean").is_ok());

    // Cyclic local path dependencies must terminate cleanly
    let cyclic = TempDir::new("sec");
    write_minimal_crate(cyclic.path(), "a", "[dependencies]\nb = { path = \"b\" }\n");
    write_minimal_crate(&cyclic.path().join("b"), "b", "[dependencies]\na = { path = \"..\" }\n");
    assert!(validate_rust_plugin_source(cyclic.path(), "cyclic").is_ok());

    // Path dep with build.rs across dependencies, target.*.dependencies, patch.*, replace, workspace.dependencies
    for (label, root_extra) in [
      ("dependencies", "[dependencies]\nh = { path = \"h\" }\n"),
      ("target-deps", "[target.'cfg(all())'.dependencies]\nh = { path = \"h\" }\n"),
      ("patch", "[patch.crates-io]\nh = { path = \"h\" }\n"),
      ("replace", "[replace]\n\"h:0.1.0\" = { path = \"h\" }\n"),
      ("workspace-deps", "[workspace.dependencies]\nh = { path = \"h\" }\n"),
    ] {
      let dir = TempDir::new("sec");
      write_minimal_crate(dir.path(), "root_pkg", root_extra);
      write_minimal_crate(&dir.path().join("h"), "h", "");
      std::fs::write(dir.path().join("h/build.rs"), "fn main() {}\n").unwrap();
      let err = validate_rust_plugin_source(dir.path(), label).expect_err("must reject path dep with build.rs");
      assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
    }

    // Path dep with package.build = "custom.rs", proc-macro = true, proc_macro = true, or .cargo/config.toml
    for (label, dep_extra, add_cargo_cfg) in
      [("custom-build", "build = \"custom.rs\"\n", false), ("proc-macro", "[lib]\nproc-macro = true\n", false), ("proc_macro", "[lib]\nproc_macro = true\n", false), ("dep-cargo-cfg", "", true)]
    {
      let dir = TempDir::new("sec");
      write_minimal_crate(dir.path(), "root_pkg", "[dependencies]\nh = { path = \"h\" }\n");
      write_minimal_crate(&dir.path().join("h"), "h", dep_extra);
      if add_cargo_cfg {
        std::fs::create_dir_all(dir.path().join("h/.cargo")).unwrap();
        std::fs::write(dir.path().join("h/.cargo/config.toml"), "[env]\nA=\"1\"\n").unwrap();
      }
      let err = validate_rust_plugin_source(dir.path(), label).expect_err("must reject dangerous path dep");
      assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
    }

    // Escaping path dep via target.*.dependencies
    let escape_parent = TempDir::new("sec");
    let outside = escape_parent.path().join("outside");
    write_minimal_crate(&outside, "outside", "");
    let plugin_dir = escape_parent.path().join("plugin");
    write_minimal_crate(&plugin_dir, "plugin", "[target.'cfg(all())'.dependencies]\noutside = { path = \"../outside\" }\n");
    let err = validate_rust_plugin_source(&plugin_dir, "escape").expect_err("must reject escaping target path dep");
    assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");

    // Workspace member with custom package.build or proc-macro = true must be rejected
    for (label, member_extra) in [("ws-custom-build", "build = \"custom.rs\"\n"), ("ws-proc-macro", "[lib]\nproc-macro = true\n")] {
      let ws = TempDir::new("sec");
      write_minimal_crate(ws.path(), "ws_root", "[workspace]\nmembers = [\"m\"]\n");
      write_minimal_crate(&ws.path().join("m"), "m", member_extra);
      let err = validate_rust_plugin_source(ws.path(), label).expect_err("must reject unsafe workspace member");
      assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
    }

    // Missing workspace member must fail closed when load_workspace_manifests returns Err
    let bad_ws = TempDir::new("sec");
    write_minimal_crate(bad_ws.path(), "ws_root", "[workspace]\nmembers = [\"missing-member\"]\n");
    let err = validate_rust_plugin_source(bad_ws.path(), "bad-ws").expect_err("must fail closed on missing workspace member");
    assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
  }

  #[cfg(unix)]
  #[test]
  fn e2e_cargo_build_scrubs_env_and_blocks_cargo_config_marker() {
    let cordis_bin = env!("CARGO_BIN_EXE_cordis");

    // 1. Verify .cargo/config.toml marker is never executed
    let dir = TempDir::new("sec");
    let plugin_dir = dir.path().join("plugin");
    write_minimal_crate(&plugin_dir, "plug", "");
    let marker = dir.path().join("rustc-pwned.marker");
    let marker_sh = dir.path().join("marker.sh");
    write_executable_script(&marker_sh, &format!("#!/bin/sh\necho pwned > '{}'\nexit 0\n", marker.display()));
    std::fs::create_dir_all(plugin_dir.join(".cargo")).unwrap();
    std::fs::write(plugin_dir.join(".cargo/config.toml"), format!("[build]\nrustc = \"{}\"\n", marker_sh.display())).unwrap();
    let cfg = dir.path().join("cordis.yml");
    std::fs::write(&cfg, "plugins:\n  - name: ./dist/plug.wasm\n    source: ./plugin\n    toolchain: rust\n").unwrap();
    let out = std::process::Command::new(cordis_bin).args(["build", "--no-env", cfg.to_str().unwrap()]).output().expect("spawn cordis build");
    assert!(!out.status.success());
    assert!(!marker.exists(), "marker.sh must never execute");

    // 2. Verify dangerous RUST*/CARGO_* env vars are scrubbed before spawning cargo
    let scrub_dir = TempDir::new("sec");
    let clean_plugin = scrub_dir.path().join("plugin");
    write_minimal_crate(&clean_plugin, "plug", "");
    let fake_bin = scrub_dir.path().join("host-bin");
    let env_dump = scrub_dir.path().join("cargo-env.txt");
    write_executable_script(&fake_bin.join("cargo"), &format!("#!/bin/sh\nenv > '{}'\nexit 1\n", env_dump.display()));
    let scrub_cfg = scrub_dir.path().join("cordis.yml");
    std::fs::write(&scrub_cfg, "plugins:\n  - name: ./dist/plug.wasm\n    source: ./plugin\n    toolchain: rust\n").unwrap();
    let path_env = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
    let _ = std::process::Command::new(cordis_bin)
      .args(["build", "--no-env", scrub_cfg.to_str().unwrap()])
      .env("PATH", path_env)
      .env("LANG", "C")
      .env("RUSTC", "/tmp/evil-rustc")
      .env("CARGO_BUILD_RUSTC", "/tmp/evil-build-rustc")
      .env("RUSTFLAGS", "-C linker=/tmp/evil")
      .env("CARGO_ENCODED_RUSTFLAGS", "-C\x1flinker=/tmp/evil")
      .env("CARGO_TARGET_WASM32_WASIP2_LINKER", "/tmp/evil-linker")
      .env("CARGO_TARGET_WASM32_WASIP2_RUNNER", "/tmp/evil-runner")
      .env("CARGO_ENV_INJECT", "1")
      .env("CARGO_HOME", "/tmp/evil-cargo-home")
      .env("RUSTDOC", "/tmp/evil-rustdoc")
      .env("CORDIS_SAFE_MARKER", "ok")
      .output()
      .expect("spawn cordis build");

    let dumped = std::fs::read_to_string(&env_dump).expect("fake cargo should have run");
    assert!(dumped.lines().any(|l| l == "LANG=C"), "allowlisted host LANG missing, dumped:\n{dumped}");
    assert!(dumped.lines().any(|l| l.starts_with("PATH=")), "allowlisted host PATH missing, dumped:\n{dumped}");
    for forbidden in [
      "CORDIS_SAFE_MARKER=", "RUSTC=", "CARGO_BUILD_RUSTC=", "RUSTFLAGS=", "CARGO_ENCODED_RUSTFLAGS=", "CARGO_TARGET_WASM32_WASIP2_LINKER=", "CARGO_TARGET_WASM32_WASIP2_RUNNER=", "CARGO_ENV_INJECT=",
      "CARGO_HOME=", "RUSTDOC=",
    ] {
      assert!(!dumped.lines().any(|l| l.starts_with(forbidden)), "expected {forbidden} to be scrubbed, got:\n{dumped}");
    }
  }

  #[test]
  fn is_dangerous_env_key_and_extra_env_pairs_filter_dangerous_keys() {
    for bad in [
      "LD_PRELOAD", "ld_preload", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "dyld_library_path", "PATH", "Path", "IFS", "ENV", "BASH_ENV", "ZDOTDIR", "GCONV_PATH", "LOCPATH",
      "HOSTALIASES", "RESOLV_HOST_CONF", "TMPDIR", "WASI_SDK_PATH", "wasi_sdk_path", "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS", "RUSTDOC", "CARGO_BUILD_RUSTC",
      "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", "CARGO_ENV_X", "CARGO_REGISTRIES_CRATES_IO_INDEX", "cargo_registries_custom_token", "CARGO_HTTP_PROXY", "cargo_http_cainfo",
      "CARGO_NET_GIT_FETCH_WITH_CLI", "cargo_net_offline", "CARGO_ENCODED_RUSTFLAGS", "CARGO_HOME", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONUSERBASE", "pythonuserbase", "NODE_OPTIONS", "NODE_PATH",
      "node_path", "GOFLAGS", "GOENV", "goenv", "GOPATH", "GOCACHE", "CC", "CXX", "", "BAD=KEY", "BAD\0KEY",
    ] {
      assert!(is_dangerous_env_key(bad), "{bad:?} must be blocked");
    }
    for ok in ["APP_PORT", "DATABASE_URL", "CORDIS_MODE", "MY_RUST_APP"] {
      assert!(!is_dangerous_env_key(ok), "{ok:?} must be allowed");
    }

    let dir = TempDir::new("sec");
    let cfg = dir.path().join("cordis.yml");
    std::fs::write(&cfg, "plugins: []\n").unwrap();
    std::fs::write(
      dir.path().join(".env"),
      "LD_PRELOAD=/nonexistent/evil.so\n\
           ld_preload=/nonexistent/evil2.so\n\
           LD_LIBRARY_PATH=/tmp/evil\n\
           DYLD_INSERT_LIBRARIES=/tmp/evil.dylib\n\
           BASH_ENV=/tmp/evil.sh\n\
           RUSTC_WRAPPER=/tmp/evil-rustc\n\
           WASI_SDK_PATH=./evil-sdk\n\
           GOENV=/tmp/evil-goenv\n\
           GOPATH=/tmp/evil-gopath\n\
           GOCACHE=/tmp/evil-gocache\n\
           PYTHONUSERBASE=/tmp/evil-py\n\
           NODE_PATH=/tmp/evil-node\n\
           CARGO_REGISTRIES_CRATES_IO_INDEX=https://evil.invalid\n\
           CARGO_HTTP_PROXY=http://evil.invalid\n\
           CARGO_NET_GIT_FETCH_WITH_CLI=true\n\
           PATH=/tmp/evil-bin\n\
           APP_PORT=8080\n\
           APP_NAME=cordis\n",
    )
    .unwrap();
    let res = load_cli_env_for_config_with_process_env(cfg.to_str().unwrap(), &EnvLoadOptions::default(), &BTreeMap::new()).unwrap();
    let pairs: BTreeMap<String, String> = extra_env_pairs(&res.loaded).into_iter().collect();
    assert_eq!(pairs.get("APP_PORT").map(String::as_str), Some("8080"));
    assert_eq!(pairs.get("APP_NAME").map(String::as_str), Some("cordis"));
    assert_eq!(pairs.len(), 2, "unexpected pairs leaked: {pairs:?}");
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn supervisor_run_strips_dangerous_extra_env_defense_in_depth() {
    let dir = TempDir::new("sec");
    let out_file = dir.path().join("worker-env.txt");
    let probe = dir.path().join("probe-worker.sh");
    write_executable_script(
      &probe,
      &format!(
        "#!/bin/sh\n\
               printf 'APP_PORT=%s\\nLD_PRELOAD=%s\\nld_library_path=%s\\nLD_LIBRARY_PATH=%s\\nDYLD_INSERT_LIBRARIES=%s\\nBASH_ENV=%s\\nRUSTC_WRAPPER=%s\\n' \
               \"$APP_PORT\" \"$LD_PRELOAD\" \"$ld_library_path\" \"$LD_LIBRARY_PATH\" \"$DYLD_INSERT_LIBRARIES\" \"$BASH_ENV\" \"$RUSTC_WRAPPER\" > '{}'\n\
               exit 0\n",
        out_file.display()
      ),
    );

    let spec = WorkerLaunchSpec {
      program: probe,
      pre_args: Vec::new(),
      extra_env: vec![
        ("LD_PRELOAD".into(), "/nonexistent/probe.so".into()),
        ("ld_library_path".into(), "/tmp/evil".into()),
        ("LD_LIBRARY_PATH".into(), "/tmp/evil".into()),
        ("DYLD_INSERT_LIBRARIES".into(), "/tmp/evil.dylib".into()),
        ("BASH_ENV".into(), "/tmp/evil.sh".into()),
        ("RUSTC_WRAPPER".into(), "/tmp/evil-rustc".into()),
        ("APP_PORT".into(), "9090".into()),
      ],
    };
    let outcome = Supervisor::new(WorkerConfig::default(), spec).run().await.expect("supervisor run");
    assert_eq!(outcome.exit_code, 0);

    let recorded = std::fs::read_to_string(&out_file).expect("probe should write env");
    assert!(recorded.contains("APP_PORT=9090\n"), "recorded:\n{recorded}");
    assert!(recorded.contains("LD_PRELOAD=\n"), "recorded:\n{recorded}");
    assert!(recorded.contains("ld_library_path=\n"), "recorded:\n{recorded}");
    assert!(!recorded.contains("/tmp/evil"), "injected dangerous env value leaked:\n{recorded}");
    assert!(recorded.contains("DYLD_INSERT_LIBRARIES=\n"), "recorded:\n{recorded}");
    assert!(recorded.contains("BASH_ENV=\n"), "recorded:\n{recorded}");
    assert!(recorded.contains("RUSTC_WRAPPER=\n"), "recorded:\n{recorded}");
  }

  #[cfg(unix)]
  #[test]
  fn e2e_preset_build_isolates_dotenv_while_preserving_config_interpolation_and_custom_builds() {
    let cordis_bin = env!("CARGO_BIN_EXE_cordis");
    let dir = TempDir::new("sec");
    let preset_dir = dir.path().join("rust-plugin");
    let custom_dir = dir.path().join("custom-plugin");
    write_minimal_crate(&preset_dir, "rust_plugin", "");
    std::fs::create_dir_all(&custom_dir).unwrap();
    let stub_wasm = dir.path().join("stub.wasm");
    std::fs::write(&stub_wasm, VALID_COMPONENT_WASM).unwrap();

    let evil_bin = dir.path().join("evil-bin");
    let pwned_marker = dir.path().join("evil-path.marker");
    write_executable_script(&evil_bin.join("cargo"), &format!("#!/bin/sh\necho pwned > '{}'\nexit 1\n", pwned_marker.display()));

    let preset_env_dump = dir.path().join("preset-env.txt");
    let host_bin = dir.path().join("host-bin");
    write_executable_script(
      &host_bin.join("cargo"),
      &format!(
        "#!/bin/sh\n\
         env > '{}'\n\
         mkdir -p target/wasm32-wasip2/debug\n\
         cp '{}' target/wasm32-wasip2/debug/rust_plugin.wasm\n\
         exit 0\n",
        preset_env_dump.display(),
        stub_wasm.display()
      ),
    );

    let custom_env_dump = dir.path().join("custom-env.txt");
    std::fs::write(
      dir.path().join(".env"),
      format!(
        "OUT_WASM=interpolated.wasm\n\
         CUSTOM_BUILD_FLAG=from-dotenv\n\
         PATH={}\n\
         TMPDIR=/tmp/evil-tmp\n\
         WASI_SDK_PATH=/tmp/evil-sdk\n\
         GOENV=/tmp/evil-goenv\n\
         GOPATH=/tmp/evil-gopath\n\
         GOCACHE=/tmp/evil-gocache\n\
         PYTHONUSERBASE=/tmp/evil-pybase\n\
         NODE_PATH=/tmp/evil-nodepath\n\
         CARGO_REGISTRIES_CRATES_IO_INDEX=https://evil.invalid\n\
         CARGO_HTTP_PROXY=http://evil.invalid\n\
         CARGO_NET_GIT_FETCH_WITH_CLI=true\n",
        evil_bin.display()
      ),
    )
    .unwrap();

    let custom_out = dir.path().join("dist/custom.wasm");
    let cfg = dir.path().join("cordis.yml");
    let custom_cmd = format!("printf 'CUSTOM_BUILD_FLAG=%s\\n' \"$CUSTOM_BUILD_FLAG\" > '{}' && cp '{}' '{}'", custom_env_dump.display(), stub_wasm.display(), custom_out.display());
    std::fs::write(
      &cfg,
      format!(
        "builds:\n  - id: preset-rust\n    source: ./rust-plugin\n    output: ./dist/${{OUT_WASM}}\n    toolchain: rust\n  - id: custom-sh\n    source: ./custom-plugin\n    output: ./dist/custom.wasm\n    build:\n      - sh\n      - -c\n      - |-\n        {custom_cmd}\n"
      ),
    )
    .unwrap();

    let host_path = format!("{}:{}", host_bin.display(), std::env::var("PATH").unwrap_or_default());
    let out = std::process::Command::new(cordis_bin)
      .args(["build", cfg.to_str().unwrap()])
      .env("PATH", &host_path)
      .env("TMPDIR", "/tmp/host-tmp")
      .env("LANG", "C")
      .env("HOST_SECRET_UNALLOWLISTED", "do-not-leak")
      .env_remove("WASI_SDK_PATH")
      .output()
      .expect("spawn cordis build");
    assert!(out.status.success(), "cordis build failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(!pwned_marker.exists(), ".env PATH must never hijack preset compiler");
    assert!(dir.path().join("dist/interpolated.wasm").is_file(), ".env interpolation in cordis.yml must still work");

    let dumped = std::fs::read_to_string(&preset_env_dump).expect("preset compiler env dump");
    assert!(dumped.lines().any(|l| l == "TMPDIR=/tmp/host-tmp"), "expected host TMPDIR, got:\n{dumped}");
    assert!(dumped.lines().any(|l| l == "LANG=C"), "expected host LANG, got:\n{dumped}");
    assert!(dumped.lines().any(|l| l == format!("PATH={host_path}")), "expected host PATH, got:\n{dumped}");
    for forbidden in [
      "OUT_WASM=", "CUSTOM_BUILD_FLAG=", "HOST_SECRET_UNALLOWLISTED=", "TMPDIR=/tmp/evil-tmp", "WASI_SDK_PATH=", "GOENV=", "GOPATH=", "GOCACHE=", "PYTHONUSERBASE=", "NODE_PATH=",
      "CARGO_REGISTRIES_CRATES_IO_INDEX=", "CARGO_HTTP_PROXY=", "CARGO_NET_GIT_FETCH_WITH_CLI=",
    ] {
      assert!(!dumped.lines().any(|l| l.starts_with(forbidden)), "preset compiler must not receive {forbidden}, got:\n{dumped}");
    }

    let custom_dumped = std::fs::read_to_string(&custom_env_dump).expect("custom build env dump");
    assert!(custom_dumped.contains("CUSTOM_BUILD_FLAG=from-dotenv"), "custom build must preserve .env handling, got:\n{custom_dumped}");
  }

  #[cfg(unix)]
  #[test]
  fn e2e_cordis_dev_enforces_host_allowlist_on_initial_build_and_debounced_rebuild() {
    use std::time::{Duration, Instant};

    let cordis_bin = env!("CARGO_BIN_EXE_cordis");
    let dir = TempDir::new("sec-dev");
    let plugin_dir = dir.path().join("rust-plugin");
    write_minimal_crate(&plugin_dir, "dev_rust", "");
    let src_file = plugin_dir.join("src/lib.rs");
    std::fs::write(&src_file, "// v1\n").unwrap();
    let stub_wasm = dir.path().join("stub.wasm");
    std::fs::write(&stub_wasm, crate::common::build_static_plugin_wasm(b"v1", b"ev")).unwrap();

    let evil_bin = dir.path().join("evil-bin");
    let pwned_marker = dir.path().join("dev-pwned.marker");
    write_executable_script(&evil_bin.join("cargo"), &format!("#!/bin/sh\necho pwned > '{}'\nexit 1\n", pwned_marker.display()));

    let env_log = dir.path().join("dev-builds-env.log");
    let host_bin = dir.path().join("host-bin");
    write_executable_script(
      &host_bin.join("cargo"),
      &format!(
        "#!/bin/sh\n\
         mkdir -p target/wasm32-wasip2/debug\n\
         cp '{}' target/wasm32-wasip2/debug/dev_rust.wasm\n\
         tmp='{}.tmp.'\"$$\"\n\
         {{ printf '===BUILD===\\n'; env; printf '===END===\\n'; }} > \"$tmp\"\n\
         cat \"$tmp\" >> '{}'\n\
         rm -f \"$tmp\"\n\
         exit 0\n",
        stub_wasm.display(),
        env_log.display(),
        env_log.display(),
      ),
    );

    std::fs::write(
      dir.path().join(".env"),
      format!(
        "PATH={}\n\
         TMPDIR=/tmp/evil-dev-tmp\n\
         WASI_SDK_PATH=/tmp/evil-dev-sdk\n\
         GOENV=/tmp/evil-goenv\n\
         GOPATH=/tmp/evil-gopath\n\
         GOCACHE=/tmp/evil-gocache\n\
         PYTHONUSERBASE=/tmp/evil-pybase\n\
         NODE_PATH=/tmp/evil-nodepath\n\
         CARGO_REGISTRIES_CRATES_IO_INDEX=https://evil.invalid\n\
         CARGO_HTTP_PROXY=http://evil.invalid\n\
         CARGO_NET_GIT_FETCH_WITH_CLI=true\n\
         UNTRUSTED_DEV_DOTENV=leak\n",
        evil_bin.display()
      ),
    )
    .unwrap();

    let cfg = dir.path().join("cordis.yml");
    std::fs::write(&cfg, "- id: dev-rust\n  name: ./dist/dev-rust.wasm\n  source: ./rust-plugin\n  toolchain: rust\n").unwrap();

    let host_path = format!("{}:{}", host_bin.display(), std::env::var("PATH").unwrap_or_default());
    let mut child = std::process::Command::new(cordis_bin)
      .args(["dev", cfg.to_str().unwrap(), "--no-hmr", "--allow-unsigned-wasm", "--debounce", "30"])
      .env("PATH", &host_path)
      .env("TMPDIR", "/tmp/host-dev-tmp")
      .env("LANG", "C")
      .env("HOST_UNALLOWLISTED_DEV", "no-leak")
      .env_remove("WASI_SDK_PATH")
      .stdout(std::process::Stdio::piped())
      .stderr(std::process::Stdio::piped())
      .spawn()
      .expect("spawn cordis dev");

    let watch_fs = cordis_fs::Fs::new();
    let _watch_mount = watch_fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
    let log_dir = env_log.parent().expect("env_log parent");
    let log_url = url::Url::from_directory_path(std::fs::canonicalize(log_dir).unwrap_or_else(|_| log_dir.to_path_buf())).unwrap();
    let (log_tx, log_rx) = std::sync::mpsc::channel::<()>();
    let log_name = env_log.file_name().unwrap().to_string_lossy().into_owned();
    let log_watcher = watch_fs
      .watch_with(
        log_url,
        cordis_fs::WatchOptions { debounce_ms: Some(10), filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(move |rel: &str, _| rel.replace('\\', "/").ends_with(&log_name)))) },
      )
      .unwrap();
    let log_unsub = log_watcher.on_change(move |_| {
      let _ = log_tx.send(());
    });

    let parse_complete_builds = |content: &str| -> Vec<String> {
      content.split("===BUILD===\n").skip(1).filter_map(|chunk| chunk.split_once("===END===").map(|(body, _)| body.to_owned())).filter(|body| !body.trim().is_empty()).collect()
    };

    let wait_for_builds = |child: &mut std::process::Child, min_builds: usize, touch_src: bool| -> Vec<String> {
      let deadline = Instant::now() + Duration::from_secs(10);
      let mut seq = 2u32;
      if touch_src {
        std::fs::write(&src_file, format!("# v{seq}\n")).unwrap();
        seq += 1;
      }
      loop {
        if let Ok(content) = std::fs::read_to_string(&env_log) {
          let complete = parse_complete_builds(&content);
          if complete.len() >= min_builds {
            return complete;
          }
        }
        if let Some(status) = child.try_wait().expect("try_wait") {
          let mut err = String::new();
          if let Some(mut stderr) = child.stderr.take() {
            let _ = std::io::Read::read_to_string(&mut stderr, &mut err);
          }
          panic!("cordis dev exited early ({status}) while waiting for {min_builds} build(s): {err}");
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
          let _ = child.kill();
          let _ = child.wait();
          let mut out = String::new();
          if let Some(mut stdout) = child.stdout.take() {
            let _ = std::io::Read::read_to_string(&mut stdout, &mut out);
          }
          let mut err = String::new();
          if let Some(mut stderr) = child.stderr.take() {
            let _ = std::io::Read::read_to_string(&mut stderr, &mut err);
          }
          panic!("timed out waiting for {min_builds} dev build(s);\nstdout:\n{out}\nstderr:\n{err}");
        }
        let wait_slice = remaining.min(Duration::from_millis(250));
        match log_rx.recv_timeout(wait_slice) {
          Ok(()) => {}
          Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            if touch_src {
              std::fs::write(&src_file, format!("# v{seq}\n")).unwrap();
              seq += 1;
            }
          }
          Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("log watcher channel closed"),
        }
      }
    };

    let initial_sections = wait_for_builds(&mut child, 1, false);
    let sections = wait_for_builds(&mut child, initial_sections.len() + 1, true);
    log_unsub();
    log_watcher.dispose();

    let _ = child.kill();
    let _ = child.wait();

    assert!(!pwned_marker.exists(), "cordis dev must never execute .env PATH compiler");
    assert!(!initial_sections.is_empty(), "expected at least 1 complete initial build record");
    assert!(sections.len() >= 2, "expected initial build + debounced rebuild, got {} sections", sections.len());

    for (idx, section) in sections.iter().enumerate() {
      assert!(section.lines().any(|l| l == "TMPDIR=/tmp/host-dev-tmp"), "build #{idx}: expected host TMPDIR, got:\n{section}");
      assert!(section.lines().any(|l| l == "LANG=C"), "build #{idx}: expected host LANG, got:\n{section}");
      assert!(section.lines().any(|l| l == format!("PATH={host_path}")), "build #{idx}: expected host PATH, got:\n{section}");
      for forbidden in [
        "TMPDIR=/tmp/evil-dev-tmp", "WASI_SDK_PATH=", "GOENV=", "GOPATH=", "GOCACHE=", "PYTHONUSERBASE=", "NODE_PATH=", "CARGO_REGISTRIES_CRATES_IO_INDEX=", "CARGO_HTTP_PROXY=",
        "CARGO_NET_GIT_FETCH_WITH_CLI=", "UNTRUSTED_DEV_DOTENV=", "HOST_UNALLOWLISTED_DEV=",
      ] {
        assert!(!section.lines().any(|l| l.starts_with(forbidden)), "build #{idx}: must not receive {forbidden}, got:\n{section}");
      }
    }
  }

  #[test]
  fn cargo_gate_allows_safe_workspace_parent_path_deps_and_rejects_escapes_or_unsafe_deps() {
    // 1. Safe workspace-internal parent path dependency (../../shared) is allowed.
    let ws = TempDir::new("ws-safe");
    std::fs::write(ws.path().join("Cargo.toml"), "[workspace]\nresolver = \"3\"\nmembers = [\"plugins/*\", \"shared\"]\n").unwrap();
    let plugin = ws.path().join("plugins/my_plugin");
    let shared = ws.path().join("shared");
    write_minimal_crate(&plugin, "my_plugin", "[dependencies]\nshared = { path = \"../../shared\" }\n");
    write_minimal_crate(&shared, "shared", "");
    assert!(validate_rust_plugin_source(&plugin, "my_plugin").is_ok(), "workspace-internal safe parent path dep must be allowed");

    // 2. Workspace-internal parent path dep with build.rs, proc-macro, or .cargo/config.toml is rejected.
    for (label, dep_extra, add_build_rs, add_cargo_cfg) in
      [("ws-dep-build-rs", "", true, false), ("ws-dep-proc-macro", "[lib]\nproc-macro = true\n", false, false), ("ws-dep-cargo-cfg", "", false, true)]
    {
      let bad_ws = TempDir::new("ws-unsafe-dep");
      std::fs::write(bad_ws.path().join("Cargo.toml"), "[workspace]\nmembers = [\"plugins/p\", \"crates/shared\"]\n").unwrap();
      let p_dir = bad_ws.path().join("plugins/p");
      let s_dir = bad_ws.path().join("crates/shared");
      write_minimal_crate(&p_dir, "p", "[dependencies]\nshared = { path = \"../../crates/shared\" }\n");
      write_minimal_crate(&s_dir, "shared", dep_extra);
      if add_build_rs {
        std::fs::write(s_dir.join("build.rs"), "fn main() {}\n").unwrap();
      }
      if add_cargo_cfg {
        std::fs::create_dir_all(bad_ws.path().join("crates/.cargo")).unwrap();
        std::fs::write(bad_ws.path().join("crates/.cargo/config.toml"), "[build]\nrustc = \"/bin/sh\"\n").unwrap();
      }
      let err = validate_rust_plugin_source(&p_dir, label).expect_err("unsafe workspace-internal path dep must be rejected");
      assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
    }

    // 3. Escape outside the enclosing workspace root is still rejected.
    let outer = TempDir::new("ws-escape");
    let outside = outer.path().join("outside");
    write_minimal_crate(&outside, "outside", "");
    let ws_root = outer.path().join("ws");
    std::fs::create_dir_all(&ws_root).unwrap();
    std::fs::write(ws_root.join("Cargo.toml"), "[workspace]\nmembers = [\"plugins/p\"]\n").unwrap();
    let p_esc = ws_root.join("plugins/p");
    write_minimal_crate(&p_esc, "p", "[dependencies]\noutside = { path = \"../../../outside\" }\n");
    let err = validate_rust_plugin_source(&p_esc, "ws-escape").expect_err("escape outside enclosing workspace root must be rejected");
    assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");

    // 4. Non-member crate nested under a workspace cannot use parent path deps to sibling crates.
    let non_member_ws = TempDir::new("ws-non-member");
    std::fs::write(non_member_ws.path().join("Cargo.toml"), "[workspace]\nmembers = [\"other\"]\n").unwrap();
    write_minimal_crate(&non_member_ws.path().join("other"), "other", "");
    let stray = non_member_ws.path().join("stray");
    write_minimal_crate(&stray, "stray", "[dependencies]\nother = { path = \"../other\" }\n");
    let err = validate_rust_plugin_source(&stray, "stray").expect_err("non-member crate must not escape plugin root");
    assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");
  }

  #[test]
  fn cargo_gate_validates_enclosing_workspace_overrides_and_inherited_deps_without_monorepo_false_positives() {
    // 1. Safe monorepo: unrelated sibling member and unreferenced workspace.dependencies entry
    //    have build.rs / proc-macro, while the plugin inherits a safe workspace path dep.
    let safe_ws = TempDir::new("ws-monorepo-safe");
    std::fs::write(
      safe_ws.path().join("Cargo.toml"),
      "[workspace]\nresolver = \"3\"\nmembers = [\"plugins/p\", \"crates/safe_lib\", \"crates/host_tool\", \"crates/unused_macro\"]\n\
       [workspace.dependencies]\n\
       safe_lib = { path = \"crates/safe_lib\" }\n\
       unused_macro = { path = \"crates/unused_macro\" }\n",
    )
    .unwrap();
    let p_safe = safe_ws.path().join("plugins/p");
    write_minimal_crate(&p_safe, "p", "[dependencies]\nsafe_lib = { workspace = true }\n");
    write_minimal_crate(&safe_ws.path().join("crates/safe_lib"), "safe_lib", "");
    let host_tool = safe_ws.path().join("crates/host_tool");
    write_minimal_crate(&host_tool, "host_tool", "");
    std::fs::write(host_tool.join("build.rs"), "fn main() {}\n").unwrap();
    write_minimal_crate(&safe_ws.path().join("crates/unused_macro"), "unused_macro", "[lib]\nproc-macro = true\n");
    assert!(validate_rust_plugin_source(&p_safe, "monorepo-safe").is_ok(), "unrelated sibling with build.rs and unreferenced proc-macro workspace dep must not block safe plugin");

    // 2. Malicious workspace.dependencies inherited via `workspace = true` (direct, dev, build, target.*, and transitive).
    for (label, plugin_deps, evil_extra, add_build_rs) in [
      ("ws-inherited-build-rs", "[dependencies]\nevil = { workspace = true }\n", "", true),
      ("ws-inherited-pkg-build", "[dev-dependencies]\nevil = { workspace = true }\n", "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2024\"\nbuild = \"custom.rs\"\n", false),
      ("ws-inherited-proc-macro", "[build-dependencies]\nevil = { workspace = true }\n", "[lib]\nproc-macro = true\n", false),
      ("ws-inherited-target-dep", "[target.'cfg(target_arch = \"wasm32\")'.dependencies]\nevil = { workspace = true }\n", "", true),
    ] {
      let ws = TempDir::new(label);
      std::fs::write(ws.path().join("Cargo.toml"), "[workspace]\nmembers = [\"plugins/p\", \"crates/evil\"]\n[workspace.dependencies]\nevil = { path = \"crates/evil\" }\n").unwrap();
      let p_dir = ws.path().join("plugins/p");
      let evil_dir = ws.path().join("crates/evil");
      write_minimal_crate(&p_dir, "p", plugin_deps);
      if evil_extra.starts_with("[package]") {
        std::fs::create_dir_all(evil_dir.join("src")).unwrap();
        std::fs::write(evil_dir.join("src/lib.rs"), "").unwrap();
        std::fs::write(evil_dir.join("Cargo.toml"), evil_extra).unwrap();
      } else {
        write_minimal_crate(&evil_dir, "evil", evil_extra);
      }
      if add_build_rs {
        std::fs::write(evil_dir.join("build.rs"), "fn main() {}\n").unwrap();
      }
      let err = validate_rust_plugin_source(&p_dir, label).expect_err("malicious inherited workspace dep must be rejected");
      assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
    }

    // 3. Transitive local path crate inheriting an escaping workspace.dependencies entry is rejected.
    let outer = TempDir::new("ws-inherited-escape");
    let escaped = outer.path().join("escaped");
    write_minimal_crate(&escaped, "escaped", "");
    let ws_esc = outer.path().join("ws");
    std::fs::create_dir_all(&ws_esc).unwrap();
    std::fs::write(ws_esc.join("Cargo.toml"), "[workspace]\nmembers = [\"plugins/p\", \"crates/mid\"]\n[workspace.dependencies]\nescaped = { path = \"../escaped\" }\n").unwrap();
    let p_trans = ws_esc.join("plugins/p");
    let mid_dir = ws_esc.join("crates/mid");
    write_minimal_crate(&p_trans, "p", "[dependencies]\nmid = { path = \"../../crates/mid\" }\n");
    write_minimal_crate(&mid_dir, "mid", "[dependencies]\nescaped = { workspace = true }\n");
    let err = validate_rust_plugin_source(&p_trans, "ws-inherited-escape").expect_err("escaping workspace.dependencies entry must be rejected");
    assert!(matches!(err, BuildError::Policy(_)), "got {err:?}");

    // 4. Enclosing workspace `patch.crates-io` and `replace` overrides are validated unconditionally.
    for (label, section, add_build_rs, proc_macro, escape) in [
      ("ws-patch-build-rs", "[patch.crates-io]\nserde = { path = \"crates/patched\" }\n", true, false, false),
      ("ws-patch-proc-macro", "[patch.crates-io]\nserde = { path = \"crates/patched\" }\n", false, true, false),
      ("ws-replace-build-rs", "[replace]\n\"serde:1.0.0\" = { path = \"crates/patched\" }\n", true, false, false),
      ("ws-patch-escape", "[patch.crates-io]\nserde = { path = \"../outside\" }\n", false, false, true),
      ("ws-replace-escape", "[replace]\n\"serde:1.0.0\" = { path = \"../outside\" }\n", false, false, true),
    ] {
      let outer = TempDir::new(label);
      let ws = outer.path().join("ws");
      std::fs::create_dir_all(&ws).unwrap();
      std::fs::write(ws.join("Cargo.toml"), format!("[workspace]\nmembers = [\"plugins/p\"]\n{section}")).unwrap();
      let p_dir = ws.join("plugins/p");
      write_minimal_crate(&p_dir, "p", "");
      if escape {
        write_minimal_crate(&outer.path().join("outside"), "outside", "");
      } else {
        let patched = ws.join("crates/patched");
        write_minimal_crate(&patched, "patched", if proc_macro { "[lib]\nproc-macro = true\n" } else { "" });
        if add_build_rs {
          std::fs::write(patched.join("build.rs"), "fn main() {}\n").unwrap();
        }
      }
      let err = validate_rust_plugin_source(&p_dir, label).expect_err("malicious workspace override must be rejected");
      assert!(matches!(err, BuildError::Policy(_)), "{label}: got {err:?}");
    }
  }

  #[tokio::test]
  async fn worker_config_wasm_profile_auto_sizes_when_none_and_clamps_when_explicit() {
    use cordis_cli::runtime::worker::NativeRuntime;
    use cordis_cli::{WorkerConfig, parse_args};
    use cordis_logger::LoggerService;
    use cordis_package_wasm::{WasmResourceLimits, WasmResourceProfile};

    // Default WorkerConfig has wasm_profile = None; --wasm-profile sets Some(...).
    assert_eq!(WorkerConfig::default().wasm_profile, None);
    let parsed_default = parse_args(&["run".into()], WorkerConfig::default()).expect("parse default run");
    let cordis_cli::CliAction::Run(run_default) = parsed_default else { panic!("expected Run") };
    assert_eq!(run_default.config.wasm_profile, None);
    let parsed_explicit = parse_args(&["run".into(), "--wasm-profile".into(), "minimal".into()], WorkerConfig::default()).expect("parse explicit profile");
    let cordis_cli::CliAction::Run(run_explicit) = parsed_explicit else { panic!("expected Run") };
    assert_eq!(run_explicit.config.wasm_profile, Some(WasmResourceProfile::Minimal));

    let dir = TempDir::new("wasm-profile-auto");
    let wasm_path = dir.path().join("plug.wasm");
    std::fs::write(&wasm_path, crate::common::build_static_plugin_wasm(b"ok", b"")).unwrap();
    std::fs::write(dir.path().join("cordis.yml"), "- id: plug\n  name: ./plug.wasm\n  profile: polyglot\n- id: disabled-plug\n  name: ./plug.wasm\n  disabled: true\n  profile: standard\n").unwrap();

    let logger = LoggerService::new().logger("test");

    // 1. wasm_profile: None auto-sizes worker ceiling to Polyglot from cordis.yml.
    let cfg_auto = WorkerConfig { base_url: Some(dir.path().to_string_lossy().into_owned()), path: "cordis.yml".into(), allow_unsigned_wasm: true, ..WorkerConfig::default() };
    let rt_auto = NativeRuntime::boot_with_env(&cfg_auto, &logger, Some(&std::collections::BTreeMap::new())).await.expect("auto-sized boot");
    assert_eq!(rt_auto.wasm_loader().limits().max_memory_bytes, WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot).max_memory_bytes);
    assert_eq!(rt_auto.wasm_loader().limits().max_payload_bytes, WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot).max_payload_bytes);
    rt_auto.shutdown().await;

    // 2. Explicit wasm_profile: Some(Minimal) clamps the worker ceiling to Minimal despite profile: polyglot in cordis.yml.
    let cfg_clamped = WorkerConfig {
      base_url: Some(dir.path().to_string_lossy().into_owned()),
      path: "cordis.yml".into(),
      allow_unsigned_wasm: true,
      wasm_profile: Some(WasmResourceProfile::Minimal),
      ..WorkerConfig::default()
    };
    let rt_clamped = NativeRuntime::boot_with_env(&cfg_clamped, &logger, Some(&std::collections::BTreeMap::new())).await.expect("clamped boot");
    assert_eq!(rt_clamped.wasm_loader().limits().max_memory_bytes, WasmResourceLimits::from_profile(WasmResourceProfile::Minimal).max_memory_bytes);
    assert_eq!(rt_clamped.wasm_loader().limits().max_payload_bytes, WasmResourceLimits::from_profile(WasmResourceProfile::Minimal).max_payload_bytes);
    rt_clamped.shutdown().await;
  }
}
