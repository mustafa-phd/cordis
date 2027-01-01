use crate::common::bmap;
#[cfg(feature = "runtime")]
use crate::common::{TestProject, cfg_val, hmap, ps, wr};
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
use crate::common::{assert_err_contains, md, rd};
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
use cordis_cli::wasm_bridges::ServerRouteRegistry;
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
use cordis_cli::{
  BuildError, DEFAULT_IGNORED_WATCH_DIRS, KeygenOptions, NativeRuntime, PluginToolchain, ResolvedPluginBuild, SignWasmOptions, Supervisor, VerifyWasmOptions, WorkerConfig, WorkerLaunchSpec,
  build_single_plugin_with_signing_and_env, check_yaml_content, is_allowed_preset_compiler, load_secret_key, load_secret_key_async, matches_source_watch_path_with_filters, normalize_config_keys,
  parse_args, parse_env_config_value, parse_yaml, preset_build_steps, register_builtin_components_with_wasm_loader, resolve_watched_env_paths, run_check, run_doctor, run_keygen, run_sign_wasm,
  run_verify_wasm, validate_polyglot_plugin_source, validate_rust_plugin_source,
};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use cordis_cli::{
  ComponentMap, ConfigValue, DEFAULT_ENV_SEPARATOR, FsFileReader, Include, IncludeConfig, PatchOptions, apply_patches, bind_cli_overrides, bind_prefixed_env, coerce_env_scalar, extra_env_pairs,
  format_env_parse_warning, is_dangerous_env_key, load_cli_env_for_config, load_cli_env_with_reader, resolve_cli_env_files, resolve_config_sync,
};
use cordis_cli::{
  DEFAULT_ENV_PREFIX, DEFAULT_MAX_ENV_FILE_BYTES, EnvConfig, EnvError, EnvLoadOptions, EnvMap, EnvParseDiagnostic, EnvParseDiagnosticKind, EnvValueSource, ExpandHooks, FileReader, LoadedEnv,
  MAX_EXPANDED_VALUE_BYTES, MAX_EXPANSION_DEPTH, ParsedEnvEntry, expand_env, expand_template, is_sensitive_key, load_env_from_files, load_env_with_config, parse_dotenv, parse_dotenv_with_diagnostics,
  push_str_capped, try_resolve_env_files,
};
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
use cordis_core::FiberOptions;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use cordis_core::{Component, Context, EffectOutput};
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
use cordis_fs::Fs;
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
use cordis_logger::LoggerService;
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
use cordis_package_wasm::{WasmResourceLimits, WasmResourceProfile};
use std::collections::BTreeMap;
#[cfg(feature = "runtime")]
use std::collections::HashMap;
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
use std::collections::HashSet;
#[cfg(all(unix, feature = "builder", not(target_arch = "wasm32")))]
use std::os::unix::fs::PermissionsExt;
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
use std::path::Path;
#[cfg(feature = "runtime")]
use std::sync::Arc;
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
use std::time::{Duration, Instant};
#[derive(Default)]
struct MemReader(BTreeMap<String, String>);
impl MemReader {
  fn from_files(files: &[(&str, &str)]) -> Self {
    let mut r = Self::default();
    for (p, c) in files {
      r.insert(*p, *c);
    }
    r
  }
  fn insert(&mut self, path: impl Into<String>, content: impl Into<String>) -> &mut Self {
    let p = path.into();
    self.0.insert(p.strip_prefix("./").unwrap_or(&p).to_string(), content.into());
    self
  }
}
impl FileReader for MemReader {
  fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
    self.0.get(path.strip_prefix("./").unwrap_or(path)).cloned().ok_or_else(|| EnvError::NotFound(path.to_string()))
  }
}
fn load_default(reader: &dyn FileReader, process_env: &BTreeMap<String, String>) -> Result<LoadedEnv, EnvError> {
  load_env_with_config(reader, process_env, &EnvConfig::default())
}
fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
  items.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect()
}
fn get<'a>(m: &'a BTreeMap<String, String>, k: &str) -> Option<&'a str> {
  m.get(k).map(String::as_str)
}
fn build_nested_fallbacks(prefix: &str, depth: usize, leaf: &str) -> String {
  let mut s = String::with_capacity(depth * (prefix.len() + 6) + leaf.len());
  for i in 0..depth {
    s.push_str(&format!("${{{prefix}{i}:-"));
  }
  s.push_str(leaf);
  s.extend(std::iter::repeat_n('}', depth));
  s
}
#[test]
fn parse_dotenv_with_diagnostics_tracks_lines_and_reports_syntax_issues() {
  let src = "# comment on line 1\nVALID=1\nMISSING_SEP_LINE\n=empty_key\nBAD$KEY=secret_value\nDUP=first\nDUP=second\nMULTILINE=\"line1\nline2\"\nAFTER_MULTI=ok\n";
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
  assert_eq!((parsed.diagnostics[1].line, parsed.diagnostics[1].kind), (4, EnvParseDiagnosticKind::InvalidKey));
  assert_eq!((parsed.diagnostics[2].line, parsed.diagnostics[2].kind), (5, EnvParseDiagnosticKind::InvalidKey));
  assert!(!parsed.diagnostics[2].message.contains("secret_value"));
  assert_eq!(parse_dotenv(src), parsed.entries.into_iter().map(|e| (e.key, e.value)).collect::<Vec<_>>());
}
#[test]
fn parse_dotenv_with_diagnostics_reports_unclosed_quotes_at_opening_line_without_duplicates() {
  for quote in ['"', '\'', '`'] {
    let parsed = parse_dotenv_with_diagnostics(&format!("A=1\r\nA={quote}line one\r\nline two without closing quote"), Some(".env"));
    assert_eq!(parsed.entries.len(), 1);
    assert_eq!((parsed.entries[0].key.as_str(), parsed.entries[0].line, parsed.entries[0].value.as_str()), ("A", 2, "line one\nline two without closing quote"));
    assert_eq!((parsed.diagnostics.len(), parsed.diagnostics[0].file.as_deref(), parsed.diagnostics[0].line, parsed.diagnostics[0].kind), (1, Some(".env"), 2, EnvParseDiagnosticKind::UnclosedQuote));
    assert!(parsed.diagnostics[0].message.contains(quote));
  }
}
#[test]
fn expand_template_hooks_capping_and_env_defaults() {
  assert_eq!((DEFAULT_ENV_PREFIX, EnvLoadOptions::default().env_prefix.as_deref()), ("CORDIS", Some("CORDIS")));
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
  assert!(expand_template("a$${b}${X}", &mut out, 0, &mut CapHooks) && out == "a${b}123");
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[test]
fn fs_file_reader_errors_bounds_and_confinement() {
  let root = TestProject::new("fs-reader").with_file("outside.env", "SECRET=outside\n").with_file("base/nested/real.env", "INSIDE=ok\n");
  let (base, nested, outside) = (root.join("base"), root.join("base/nested"), root.join("outside.env"));
  wr(base.join(".env"), [0xff, 0xfe]);
  let reader = FsFileReader::new(&base);
  let expected_env = base.join("./.env").display().to_string();
  for err in [reader.read_to_string("./.env").unwrap_err(), load_env_with_config(&reader, &BTreeMap::new(), &EnvConfig::default()).unwrap_err()] {
    assert!(matches!(err, EnvError::Io(_)) && err.to_string().contains(&expected_env), "got: {err:?}");
  }
  let _ = std::fs::remove_file(base.join(".env"));
  let missing_cfg = EnvConfig { env_file_path: vec![".env.does-not-exist".into()], ..Default::default() };
  assert_eq!(load_env_with_config(&reader, &BTreeMap::new(), &missing_cfg).unwrap_err(), EnvError::NotFound(base.join(".env.does-not-exist").display().to_string()));
  for bad in ["../outside.env", "sub/../../outside.env", outside.to_str().unwrap(), ".env\0"] {
    assert!(matches!(reader.read_to_string(bad), Err(EnvError::PermissionDenied(_))), "for {bad:?}");
  }
  let exact_body = format!("A={}", "x".repeat(DEFAULT_MAX_ENV_FILE_BYTES - 2));
  wr(base.join(".env.exact"), &exact_body);
  wr(base.join(".env.oversized"), format!("A={}", "x".repeat(DEFAULT_MAX_ENV_FILE_BYTES - 1)));
  assert_eq!(reader.read_to_string(".env.exact").unwrap(), exact_body);
  let over_err = reader.read_to_string(".env.oversized").unwrap_err();
  assert!(matches!(over_err, EnvError::Io(_)) && over_err.to_string().contains(&base.join(".env.oversized").display().to_string()));
  assert!(matches!(reader.read_to_string("nested"), Err(EnvError::Io(_))) && reader.read_to_string("nested/real.env").unwrap() == "INSIDE=ok\n");
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    symlink(&outside, base.join(".env.local")).unwrap();
    let exp_local = base.join("./.env.local").display().to_string();
    for err in [reader.read_to_string("./.env.local").unwrap_err(), load_env_with_config(&reader, &BTreeMap::new(), &EnvConfig::default()).unwrap_err()] {
      assert!(matches!(err, EnvError::PermissionDenied(_)) && err.to_string().contains(&exp_local), "got: {err:?}");
    }
    symlink(nested.join("real.env"), base.join(".env.inside")).unwrap();
    let inside_err = reader.read_to_string(".env.inside").unwrap_err();
    assert!(matches!(inside_err, EnvError::PermissionDenied(_)) && inside_err.to_string().contains(&base.join(".env.inside").display().to_string()));
    let fifo = base.join(".env.fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    assert!(matches!(reader.read_to_string(".env.fifo"), Err(EnvError::Io(_))));
  }
}
#[test]
fn cascade_priority_mode_process_precedence_and_sources() {
  let empty = BTreeMap::new();
  let r = MemReader::from_files(&[
    (".env", "A=1\nB=1\nC=1\nD=1\n"),
    (".env.local", "B=2\nC=2\nD=2\n"),
    (".env.development.local", "C=dev-local\n"),
    (".env.production", "C=3\nD=3\n"),
    (".env.production.local", "D=4\n"),
  ]);
  let dev = load_default(&r, &empty).unwrap();
  assert_eq!((dev.env.get("A"), dev.env.get("B"), dev.env.get("C")), (Some("1"), Some("2"), Some("dev-local")));
  let prod = load_default(&r, &bmap(&[("CORDIS_ENV", "production")])).unwrap();
  assert_eq!((prod.env.get("A"), prod.env.get("B"), prod.env.get("C"), prod.env.get("D")), (Some("1"), Some("2"), Some("3"), Some("4")));
  let blank = load_default(&r, &bmap(&[("NODE_ENV", "production"), ("CORDIS_ENV", "   ")])).unwrap();
  assert_eq!((blank.env.get("C"), blank.env.get("D")), (Some("dev-local"), Some("2")));
  let mut r2 = MemReader::from_files(&[(".env", "CORDIS_RUST_ENV_A=env\nCORDIS_RUST_ENV_B=env\nCORDIS_RUST_ENV_EMPTY=from-dotenv\nURL=http://${HOST}/\n")]);
  let loaded = load_default(&r2, &bmap(&[("CORDIS_RUST_ENV_B", "process"), ("CORDIS_RUST_ENV_EMPTY", ""), ("HOST", "localhost")])).unwrap();
  assert_eq!(
    (loaded.env.get("CORDIS_RUST_ENV_A"), loaded.env.get("CORDIS_RUST_ENV_B"), loaded.env.get("CORDIS_RUST_ENV_EMPTY"), loaded.env.get("URL")),
    (Some("env"), Some("process"), Some(""), Some("http://localhost/"))
  );
  assert!(
    loaded.sources.get("CORDIS_RUST_ENV_B") == Some(&EnvValueSource::ProcessEnv)
      && matches!(loaded.sources.get("CORDIS_RUST_ENV_A"), Some(EnvValueSource::File { .. }))
      && std::env::var("CORDIS_RUST_ENV_A").is_err()
  );
  r2.insert(".env", "CORDIS_RUST_ENV_A=new\nZ_HOST=localhost\nA_URL=http://${Z_HOST}/\n");
  let reloaded = load_default(&r2, &empty).unwrap();
  assert_eq!((reloaded.env.get("CORDIS_RUST_ENV_A"), reloaded.env.get("CORDIS_RUST_ENV_B"), reloaded.env.get("A_URL")), (Some("new"), None, Some("http://localhost/")));
  let missing = load_default(&MemReader::default(), &bmap(&[("CORDIS_ENV", "production"), ("APP_PORT", "8080")])).unwrap();
  assert_eq!((missing.env.get("APP_PORT"), missing.file_keys.is_empty(), missing.diagnostics.is_empty()), (Some("8080"), true, true));
  struct DeniedReader;
  impl FileReader for DeniedReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
      if path == "./.env.local" { Err(EnvError::PermissionDenied(format!("cannot read {path}"))) } else { Err(EnvError::NotFound(path.to_string())) }
    }
  }
  assert!(matches!(load_default(&DeniedReader, &empty), Err(EnvError::PermissionDenied(_))));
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
  for case in serde_json::from_str::<Vec<FixtureCase>>(include_str!("../fixtures/env_expansion_parity.json")).unwrap() {
    let mut reader = MemReader::default();
    for (path, content) in case.files {
      reader.insert(path, content);
    }
    assert_eq!(load_default(&reader, &case.process_env).unwrap().env.as_map(), &case.expected, "parity: {}", case.name);
  }
}
#[test]
fn env_dir_explicit_files_prefix_filtering_and_validation() {
  let empty = BTreeMap::new();
  let r = MemReader::from_files(&[
    ("deploy/.env", "A=base\nB=base\n"),
    ("deploy/.env.staging", "B=staging\n"),
    ("deploy/.env.staging.local", "C=local\n"),
    (".env", "INTERNAL_HOST=api.internal\nDATABASE_SECRET=super-secret\nPUBLIC_API_URL=https://${INTERNAL_HOST}/v1\nPUB_TAG=beta\nVITE_APP_NAME=cordis\nMALFORMED_LINE\n"),
    ("config/base.env", "HOST=localhost\nPORT=3000\n"),
    ("config/override.env", "PORT=8080\n"),
  ]);
  let dir_cfg = EnvConfig { mode: Some("staging".into()), env_dir: Some("./deploy".into()), ..Default::default() };
  assert_eq!(try_resolve_env_files(&dir_cfg, &empty).unwrap(), vec!["./deploy/.env", "./deploy/.env.local", "./deploy/.env.staging", "./deploy/.env.staging.local"]);
  let loaded = load_env_with_config(&r, &empty, &dir_cfg).unwrap();
  assert_eq!((loaded.env.get("A"), loaded.env.get("B"), loaded.env.get("C")), (Some("base"), Some("staging"), Some("local")));
  let exp_loaded = load_env_with_config(&r, &empty, &EnvConfig { env_file_path: vec!["config/base.env".into(), "config/override.env".into()], ..Default::default() }).unwrap();
  assert_eq!((exp_loaded.env.get("INTERNAL_HOST"), exp_loaded.env.get("HOST"), exp_loaded.env.get("PORT")), (None, Some("localhost"), Some("8080")));
  assert_eq!(load_env_with_config(&r, &empty, &EnvConfig { env_file_path: vec![".env.staging".into()], ..Default::default() }).unwrap_err(), EnvError::NotFound(".env.staging".into()));
  assert_eq!(
    load_env_with_config(&r, &empty, &EnvConfig { env_dir: Some("./deploy".into()), env_file_path: vec!["missing.env".into()], ..Default::default() }).unwrap_err(),
    EnvError::NotFound("./deploy/missing.env".into())
  );
  for paths in [vec!["config/base.env".into(), "config/missing.env".into()], vec!["config/missing.env".into(), "config/base.env".into()]] {
    assert_eq!(load_env_with_config(&r, &empty, &EnvConfig { env_file_path: paths, ..Default::default() }).unwrap_err(), EnvError::NotFound("config/missing.env".into()));
  }
  assert!(matches!(load_env_with_config(&r, &empty, &EnvConfig { env_file_path: vec!["".into(), "   ".into(), "\t\n".into()], ..Default::default() }), Err(EnvError::Config(m)) if !m.is_empty()));
  let penv = bmap(&[("AWS_SECRET_ACCESS_KEY", "aws-secret"), ("VITE_MODE", "sandbox")]);
  let pref = load_env_with_config(&r, &penv, &EnvConfig { env_prefix: vec!["".into(), "PUBLIC_".into(), "PUB_".into(), "VITE_".into()], ..Default::default() }).unwrap();
  assert_eq!(
    (pref.env.get("PUBLIC_API_URL"), pref.env.get("PUB_TAG"), pref.env.get("VITE_APP_NAME"), pref.env.get("VITE_MODE")),
    (Some("https://api.internal/v1"), Some("beta"), Some("cordis"), Some("sandbox"))
  );
  assert_eq!((pref.env.get("INTERNAL_HOST"), pref.env.get("DATABASE_SECRET"), pref.env.get("AWS_SECRET_ACCESS_KEY")), (None, None, None));
  assert_eq!(
    (pref.file_keys, pref.diagnostics.len(), pref.diagnostics[0].line, pref.diagnostics[0].kind),
    (vec!["PUBLIC_API_URL".into(), "PUB_TAG".into(), "VITE_APP_NAME".into()], 1, 6, EnvParseDiagnosticKind::MissingSeparator)
  );
  let empty_pref = load_env_with_config(&r, &penv, &EnvConfig { env_prefix: vec!["".into()], ..Default::default() }).unwrap();
  assert!(empty_pref.env.is_empty() && empty_pref.file_keys.is_empty());
  for bad in ["../outside", "deploy/../../outside", "/etc", "deploy\\sub", "deploy\0bad"] {
    let (c1, c2) = (EnvConfig { env_dir: Some(bad.into()), ..Default::default() }, EnvConfig { env_file_path: vec![bad.into()], ..Default::default() });
    assert!(matches!(load_env_with_config(&r, &empty, &c1), Err(EnvError::Config(_))) && matches!(try_resolve_env_files(&c1, &empty), Err(EnvError::Config(_))));
    assert!(matches!(load_env_with_config(&r, &empty, &c2), Err(EnvError::Config(_))) && matches!(try_resolve_env_files(&c2, &empty), Err(EnvError::Config(_))));
  }
  for bad_mode in ["../evil", "prod/../../etc", "prod\\evil", "a..b", "prod\0evil"] {
    assert!(matches!(load_env_with_config(&r, &empty, &EnvConfig { mode: Some(bad_mode.into()), ..Default::default() }), Err(EnvError::Config(_))));
    assert!(matches!(load_env_with_config(&r, &bmap(&[("CORDIS_ENV", bad_mode)]), &EnvConfig::default()), Err(EnvError::Config(_))));
  }
  let r_abs = MemReader::from_files(&[("/etc/cordis/base.env", "A=1\nB=base\n"), ("/run/secrets/override.env", "B=secret\nC=${A}-${B}\n")]);
  let abs_loaded = load_env_from_files(&r_abs, &bmap(&[("PROC", "yes")]), &["/etc/cordis/base.env".into(), "/run/secrets/override.env".into()], true, &EnvConfig::default()).unwrap();
  assert_eq!((abs_loaded.env.get("A"), abs_loaded.env.get("B"), abs_loaded.env.get("C"), abs_loaded.env.get("PROC")), (Some("1"), Some("secret"), Some("1-secret"), Some("yes")));
  assert_eq!(abs_loaded.sources.get("B"), Some(&EnvValueSource::File { file: "/run/secrets/override.env".into(), line: 1 }));
  assert!(matches!(load_env_from_files(&r_abs, &empty, &[], true, &EnvConfig::default()), Err(EnvError::Config(_))));
  assert!(matches!(load_env_from_files(&r_abs, &empty, &["/missing.env".into()], true, &EnvConfig::default()), Err(EnvError::NotFound(_))));
  assert_eq!(load_env_from_files(&r_abs, &empty, &["/missing.env".into(), "/etc/cordis/base.env".into()], false, &EnvConfig::default()).unwrap().env.get("A"), Some("1"));
}
#[test]
fn expand_env_operators_escaping_and_process_env_precedence() {
  let empty = BTreeMap::new();
  let ops = expand_env(
    &pairs(&[
      ("FOO", "bar"),
      ("SET", "val"),
      ("EMPTY", ""),
      ("ESC_VAR", r"\$FOO"),
      ("ESC_BRACED", r"\${FOO}"),
      ("MIXED", r"pre_\$FOO_${FOO}_$FOO-post"),
      ("ESC_IN_FALLBACK", r"${UNSET:-\$literal}"),
      ("LITERAL_DOLLAR", "cost=$1 end=$ unclosed=${FOO"),
      ("UTF8", "héllo_${FOO}_🦀_$FOO"),
      ("CD_SET", "${SET:-def}"),
      ("CD_EMPTY", "${EMPTY:-def}"),
      ("CD_UNSET", "${UNSET:-def}"),
      ("D_SET", "${SET-def}"),
      ("D_EMPTY", "${EMPTY-def}"),
      ("D_UNSET", "${UNSET-def}"),
      ("CP_SET", "${SET:+alt}"),
      ("CP_EMPTY", "${EMPTY:+alt}"),
      ("CP_UNSET", "${UNSET:+alt}"),
      ("P_SET", "${SET+alt}"),
      ("P_EMPTY", "${EMPTY+alt}"),
      ("P_UNSET", "${UNSET+alt}"),
      ("NESTED", "${UNSET:-${EMPTY:-nested_default}}"),
    ]),
    &empty,
  );
  for (k, exp) in [
    ("ESC_VAR", "$FOO"),
    ("ESC_BRACED", "${FOO}"),
    ("MIXED", "pre_$FOO_bar_bar-post"),
    ("ESC_IN_FALLBACK", "$literal"),
    ("LITERAL_DOLLAR", "cost=$1 end=$ unclosed=${FOO"),
    ("UTF8", "héllo_bar_🦀_bar"),
    ("CD_SET", "val"),
    ("CD_EMPTY", "def"),
    ("CD_UNSET", "def"),
    ("D_SET", "val"),
    ("D_EMPTY", ""),
    ("D_UNSET", "def"),
    ("CP_SET", "alt"),
    ("CP_EMPTY", ""),
    ("CP_UNSET", ""),
    ("P_SET", "alt"),
    ("P_EMPTY", "alt"),
    ("P_UNSET", ""),
    ("NESTED", "nested_default"),
  ] {
    assert_eq!(get(&ops, k), Some(exp), "key={k}");
  }
  let esc = expand_env(
    &pairs(&[
      ("FOO", "bar"),
      ("SET", "top"),
      ("B", "ok"),
      ("C", "yes"),
      ("DOUBLE_BS_BRACE", r"\\${FOO}"),
      ("TRIPLE_BS_BRACE", r"\\\${FOO}"),
      ("ESCAPED_CLOSE_MATCHED", r"${UNSET:-a\}}"),
      ("ESCAPED_CLOSE_UNMATCHED", r"${UNSET:-a\}"),
      ("ESCAPED_BS_BEFORE_CLOSE", r"${UNSET:-\\}"),
      ("ESCAPED_DOLLAR_IN_FALLBACK", r"${UNSET:-\${FOO}}"),
      ("DOUBLE_BS_IN_FALLBACK", r"${UNSET:-\\${FOO}}"),
      ("ESCAPED_THEN_MATCHED", r"\${A}${FOO}"),
      ("DOUBLE_BS_THEN_MATCHED", r"\\${A}${FOO}"),
      ("UNMATCHED_OUTER", "${A${B}"),
      ("SANDWICH", "${A${B}${C"),
      ("UNMATCHED_DEFAULT_HEADER", "${A:-${B}${C}"),
      ("UNTAKEN_FALLBACK_THEN_NEXT", "${SET:-${B}}${C}"),
      ("NESTED_UNTAKEN_THEN_NEXT", "${SET:-${U1:-${U2:-deep}}}${C}"),
    ]),
    &empty,
  );
  for (k, exp) in [
    ("DOUBLE_BS_BRACE", r"\${FOO}"),
    ("TRIPLE_BS_BRACE", r"\\${FOO}"),
    ("ESCAPED_CLOSE_MATCHED", r"a\}"),
    ("ESCAPED_CLOSE_UNMATCHED", r"${UNSET:-a\}"),
    ("ESCAPED_BS_BEFORE_CLOSE", r"\\"),
    ("ESCAPED_DOLLAR_IN_FALLBACK", "${FOO}"),
    ("DOUBLE_BS_IN_FALLBACK", r"\${FOO}"),
    ("ESCAPED_THEN_MATCHED", "${A}bar"),
    ("DOUBLE_BS_THEN_MATCHED", r"\${A}bar"),
    ("UNMATCHED_OUTER", "${Aok"),
    ("SANDWICH", "${Aok${C"),
    ("UNMATCHED_DEFAULT_HEADER", "${A:-okyes"),
    ("UNTAKEN_FALLBACK_THEN_NEXT", "topyes"),
    ("NESTED_UNTAKEN_THEN_NEXT", "topyes"),
  ] {
    assert_eq!(get(&esc, k), Some(exp), "key={k}");
  }
  let penv = bmap(&[("P_NONEMPTY", "from_proc"), ("P_EMPTY", ""), ("ONLY_PROC_EMPTY", "")]);
  let proc = expand_env(
    &pairs(&[
      ("REF_NONEMPTY_BEFORE", "${P_NONEMPTY}"),
      ("REF_EMPTY_BEFORE", "${P_EMPTY:-fallback}"),
      ("P_NONEMPTY", "from_file"),
      ("P_EMPTY", "from_file"),
      ("REF_NONEMPTY_AFTER", "${P_NONEMPTY}"),
      ("REF_EMPTY_AFTER", "${P_EMPTY:-fallback}"),
      ("PROC_EMPTY_CD", "${ONLY_PROC_EMPTY:-def}"),
      ("PROC_EMPTY_D", "${ONLY_PROC_EMPTY-def}"),
      ("PROC_EMPTY_CP", "${ONLY_PROC_EMPTY:+alt}"),
      ("PROC_EMPTY_P", "${ONLY_PROC_EMPTY+alt}"),
    ]),
    &penv,
  );
  for (k, exp) in [
    ("P_NONEMPTY", "from_proc"),
    ("P_EMPTY", ""),
    ("REF_NONEMPTY_BEFORE", "from_proc"),
    ("REF_NONEMPTY_AFTER", "from_proc"),
    ("REF_EMPTY_BEFORE", "fallback"),
    ("REF_EMPTY_AFTER", "fallback"),
    ("PROC_EMPTY_CD", "def"),
    ("PROC_EMPTY_D", ""),
    ("PROC_EMPTY_CP", ""),
    ("PROC_EMPTY_P", "alt"),
  ] {
    assert_eq!(get(&proc, k), Some(exp), "key={k}");
  }
}
#[test]
fn expand_env_empty_process_env_shadows_dotenv_regardless_of_key_order() {
  let penv = bmap(&[("CLEARED", "")]);
  let refs = [
    ("DIRECT_BRACED", "${CLEARED}"),
    ("DIRECT_UNBRACED", "pre:$CLEARED:post"),
    ("FALLBACK_COLON_DASH", "${CLEARED:-fallback}"),
    ("FALLBACK_DASH", "${CLEARED-fallback}"),
    ("ALT_COLON_PLUS", "${CLEARED:+alt}"),
    ("ALT_PLUS", "${CLEARED+alt}"),
  ];
  let mut first = vec![("CLEARED", "secret-default")];
  first.extend(refs);
  let mut last = refs.to_vec();
  last.push(("CLEARED", "secret-default"));
  let (cf, cl) = (expand_env(&pairs(&first), &penv), expand_env(&pairs(&last), &penv));
  for (label, expanded) in [("cleared_first", &cf), ("cleared_last", &cl)] {
    for (k, exp) in [("CLEARED", ""), ("DIRECT_BRACED", ""), ("DIRECT_UNBRACED", "pre::post"), ("FALLBACK_COLON_DASH", "fallback"), ("FALLBACK_DASH", ""), ("ALT_COLON_PLUS", ""), ("ALT_PLUS", "alt")]
    {
      assert_eq!(get(expanded, k), Some(exp), "{label}: key={k}");
    }
  }
  assert_eq!(cf, cl);
}
#[test]
fn expand_env_depth_byte_caps_and_linear_complexity_bounds() {
  let empty = BTreeMap::new();
  assert_eq!(MAX_EXPANSION_DEPTH, 64);
  let mut chain: Vec<_> = (0..499).map(|i| (format!("V{i}"), format!("${{V{}}}", i + 1))).collect();
  chain.push(("V499".into(), "leaf-value".into()));
  let exp = expand_env(&chain, &empty);
  let tail = 499 - (MAX_EXPANSION_DEPTH - 1);
  assert_eq!((exp.len(), get(&exp, "V0"), get(&exp, &format!("V{}", tail - 1)), get(&exp, &format!("V{tail}")), get(&exp, "V499")), (500, Some(""), Some(""), Some("leaf-value"), Some("leaf-value")));
  let total = MAX_EXPANSION_DEPTH + 11;
  let mut uchain: Vec<_> = (0..total - 1).map(|i| (format!("V{i}"), format!("$V{}", i + 1))).collect();
  uchain.push((format!("V{}", total - 1), "leaf".into()));
  let uexp = expand_env(&uchain, &empty);
  let utail = (total - 1) - (MAX_EXPANSION_DEPTH - 1);
  assert_eq!((get(&uexp, "V0"), get(&uexp, &format!("V{}", utail - 1)), get(&uexp, &format!("V{utail}"))), (Some(""), Some(""), Some("leaf")));
  let mut d_ok: Vec<_> = (0..22).map(|i| (format!("V{i}"), format!("${{V{}:-${{V{}}}}}", i + 1, i + 1))).collect();
  d_ok.push(("V22".into(), "ok".into()));
  assert_eq!(get(&expand_env(&d_ok, &empty), "V0"), Some("ok"));
  let mut d_empty = vec![("ROOT".into(), "${V0:-resolved}".into())];
  d_empty.extend((0..22).map(|i| (format!("V{i}"), format!("${{V{}:-${{V{}}}}}", i + 1, i + 1))));
  d_empty.push(("V22".into(), String::new()));
  let de = expand_env(&d_empty, &empty);
  assert_eq!((get(&de, "V0"), get(&de, "ROOT")), (Some(""), Some("resolved")));
  let mut bomb: Vec<_> = (0..30).map(|i| (format!("V{i}"), format!("${{V{}}}${{V{}}}", i + 1, i + 1))).collect();
  bomb.push(("V30".into(), "abcd".into()));
  let v0 = expand_env(&bomb, &empty).remove("V0").unwrap();
  assert!(v0.len() == MAX_EXPANDED_VALUE_BYTES && v0.starts_with("abcdabcd"));
  let mut ubomb: Vec<_> = (0..20).map(|i| (format!("U{i}"), format!("${{U{}}}${{U{}}}", i + 1, i + 1))).collect();
  ubomb.push(("U20".into(), "🦀éa".into()));
  let u0 = expand_env(&ubomb, &empty).remove("U0").unwrap();
  assert!(u0.len() <= MAX_EXPANDED_VALUE_BYTES && u0.len() >= MAX_EXPANDED_VALUE_BYTES - 3 && u0.starts_with("🦀éa🦀éa"));
  let mut d65: Vec<_> = (0..64).map(|i| (format!("V{i}"), format!("$V{}$V{}", i + 1, i + 1))).collect();
  d65.push(("V64".into(), "leaf".into()));
  let d65_exp = expand_env(&d65, &empty);
  assert_eq!((get(&d65_exp, "V0"), get(&d65_exp, "V64"), d65_exp.get("V1").unwrap().len()), (Some(""), Some("leaf"), MAX_EXPANDED_VALUE_BYTES));
  let (burst, burst_tail) = ("${A".repeat(16_000), format!("{}${{A}}", "${A".repeat(4_000)));
  let (n1000, n3200, within, at_lim, above, deep_ref) = (
    build_nested_fallbacks("U", 1_000, "leaf"),
    build_nested_fallbacks("N", 3_200, "resolved"),
    build_nested_fallbacks("W", MAX_EXPANSION_DEPTH - 1, "leaf"),
    build_nested_fallbacks("A", MAX_EXPANSION_DEPTH, "leaf"),
    build_nested_fallbacks("B", MAX_EXPANSION_DEPTH + 10, "leaf"),
    build_nested_fallbacks("T", MAX_EXPANSION_DEPTH - 1, "${TAIL_VAR}"),
  );
  let (untaken_1000, deep_sfx, deep_var_tail) = (
    format!("${{SET:-{n1000}}}${{TAIL}}"),
    format!("{}_suffix", build_nested_fallbacks("S", MAX_EXPANSION_DEPTH, "leaf")),
    format!("{}${{TAIL}}", build_nested_fallbacks("Q", MAX_EXPANSION_DEPTH + 5, "leaf")),
  );
  let mut big_entries = pairs(&[
    ("A", "x"),
    ("SET", "short_circuit"),
    ("TAIL", "_done"),
    ("BURST", &burst),
    ("BURST_TAIL", &burst_tail),
    ("DEEP", &n1000),
    ("UNTAKEN_DEEP", &untaken_1000),
    ("NESTED_3200", &n3200),
    ("WITHIN", &within),
    ("AT_LIMIT", &at_lim),
    ("ABOVE_LIMIT", &above),
    ("DEEP_REF_TAIL", &deep_ref),
    ("TAIL_VAR", "tail_ok"),
    ("DEEP_SFX", &deep_sfx),
    ("DEEP_VAR_TAIL", &deep_var_tail),
    ("BRACED_REF", "${DEEP_0}_suffix"),
    ("UNBRACED_REF", "$DEEP_0-suffix"),
  ]);
  big_entries.extend((0..MAX_EXPANSION_DEPTH).map(|i| (format!("DEEP_{i}"), format!("$DEEP_{}", i + 1))));
  big_entries.push((format!("DEEP_{MAX_EXPANSION_DEPTH}"), "leaf".into()));
  let big = expand_env(&big_entries, &empty);
  assert_eq!((get(&big, "BURST"), get(&big, "BURST_TAIL")), (Some(burst.as_str()), Some(format!("{}x", "${A".repeat(4_000)).as_str())));
  for (k, exp) in [
    ("DEEP", ""),
    ("UNTAKEN_DEEP", "short_circuit_done"),
    ("NESTED_3200", ""),
    ("WITHIN", "leaf"),
    ("AT_LIMIT", ""),
    ("ABOVE_LIMIT", ""),
    ("DEEP_REF_TAIL", ""),
    ("TAIL_VAR", "tail_ok"),
    ("DEEP_SFX", "_suffix"),
    ("DEEP_VAR_TAIL", "_done"),
    ("BRACED_REF", "_suffix"),
    ("UNBRACED_REF", "-suffix"),
  ] {
    assert_eq!(get(&big, k), Some(exp), "key={k}");
  }
}
#[test]
fn expand_env_cycles_tainting_and_inline_fallback_draining() {
  let empty = BTreeMap::new();
  assert_eq!(get(&expand_env(&pairs(&[("SELF", "s:${SELF}")]), &empty), "SELF"), Some("s:"));
  let two = expand_env(&pairs(&[("A", "a:${B}"), ("B", "b:${A}")]), &empty);
  assert_eq!((get(&two, "A"), get(&two, "B")), (Some("a:b:"), Some("b:a:b:")));
  let tail = expand_env(&pairs(&[("X", "x:${A}"), ("A", "a:${B}"), ("B", "b:${A}")]), &empty);
  assert_eq!((get(&tail, "X"), get(&tail, "A"), get(&tail, "B")), (Some("x:a:b:"), Some("a:b:"), Some("b:a:b:")));
  let multi = expand_env(&pairs(&[("C", "${A}|${B}"), ("A", "a:${B}"), ("B", "b:${A}")]), &empty);
  assert_eq!((get(&multi, "C"), get(&multi, "A"), get(&multi, "B")), (Some("a:b:|b:a:"), Some("a:b:"), Some("b:a:b:")));
  let indirect = expand_env(&pairs(&[("ROOT", "${C}|${B}"), ("C", "${A}"), ("A", "a:${B}"), ("B", "b:${A}")]), &empty);
  assert_eq!((get(&indirect, "ROOT"), get(&indirect, "C"), get(&indirect, "A"), get(&indirect, "B")), (Some("a:b:|b:a:"), Some("a:b:"), Some("a:b:"), Some("b:a:b:")));
  let mut cd36: Vec<_> = (0..35).map(|i| (format!("V{i}"), format!("$V{}$V{}", i + 1, i + 1))).collect();
  cd36.push(("V35".into(), "$V0".into()));
  let cd36_exp = expand_env(&cd36, &empty);
  assert_eq!((cd36_exp.len(), get(&cd36_exp, "V0"), get(&cd36_exp, "V35")), (36, Some(""), Some("")));
  let mc: Vec<_> = (0..24).map(|i| (format!("C{i}"), format!("$C{}$C{}$C{}", (i + 1) % 24, (i + 2) % 24, i / 2))).collect();
  let mc_exp = expand_env(&mc, &empty);
  assert!(mc_exp.len() == 24 && mc_exp.values().all(|v| v.len() <= MAX_EXPANDED_VALUE_BYTES));
  for case in [
    vec![("ROOT", "${X:-${A}}|${B}"), ("B", "b:${A}"), ("A", "a:${B}")],
    vec![("ROOT", "${X:-${Y:-${A}}}|${Z:-${B}}"), ("B", "b:${A}"), ("A", "a:${B}")],
    vec![("SET", "1"), ("ROOT", "${SET:+${A}}|${B}"), ("B", "b:${A}"), ("A", "a:${B}")],
    vec![("EMPTY", ""), ("ROOT", "${EMPTY+${A}}|${B}"), ("B", "b:${A}"), ("A", "a:${B}")],
    vec![("ROOT", "${UNSET-${A}}|${B}"), ("B", "b:${A}"), ("A", "a:${B}")],
  ] {
    let m = expand_env(&pairs(&case), &empty);
    assert_eq!((get(&m, "ROOT"), get(&m, "B"), get(&m, "A")), (Some("a:b:|b:a:"), Some("b:a:"), Some("a:b:a:")));
  }
  let big = "x".repeat(MAX_EXPANDED_VALUE_BYTES);
  let capped = expand_env(&pairs(&[("BIG", &big), ("ROOT", "${M:+ok}|${C}"), ("M", "${X:-${A}${BIG}}"), ("C", "${B}"), ("B", "b:${A}"), ("A", "a:${B}")]), &empty);
  assert_eq!((get(&capped, "ROOT"), get(&capped, "C"), get(&capped, "B"), get(&capped, "A")), (Some("ok|b:a:"), Some("b:a:"), Some("b:a:"), Some("a:b:a:")));
}
#[test]
fn sensitive_key_detection_debug_redaction_and_postcard_roundtrip() {
  for key in ["API_TOKEN", "DB_PASSWORD", "APP_SECRET", "PRIVATE_KEY", "AWS_ACCESS_KEY_ID", "OAUTH_CREDENTIAL", "AUTH_HEADER", "stripe_api_key", "jwt_signing_key", "ENCRYPTION_KEY", "user_passwd"] {
    assert!(is_sensitive_key(key));
  }
  for key in ["HOST", "PORT", "NODE_ENV", "LOG_LEVEL", "PUBLIC_URL"] {
    assert!(!is_sensitive_key(key));
  }
  let env_map = EnvMap::new(bmap(&[("HOST", "127.0.0.1"), ("PORT", "8080"), ("API_TOKEN", "tok-super-secret-123"), ("DB_PASSWORD", "pw-top-secret-456")]));
  let decoded: EnvMap = postcard::from_bytes(&postcard::to_allocvec(&env_map).unwrap()).unwrap();
  assert_eq!(decoded, env_map);
  for dbg in [format!("{env_map:?}"), format!("{decoded:?}")] {
    assert!(
      dbg.contains("\"HOST\": \"127.0.0.1\"")
        && dbg.contains("\"API_TOKEN\": \"[REDACTED]\"")
        && dbg.contains("\"DB_PASSWORD\": \"[REDACTED]\"")
        && !dbg.contains("tok-super-secret-123")
        && !dbg.contains("pw-top-secret-456")
    );
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[test]
fn cli_loader_rejects_dangerous_keys_bad_env_files_and_formats_warnings() {
  let empty_penv = BTreeMap::new();
  for bad in ["", "   ", "\0", "a\0b.env"] {
    assert!(matches!(resolve_cli_env_files(&EnvLoadOptions { env_files: vec![bad.into()], ..Default::default() }, &empty_penv), Err(EnvError::Config(_))));
  }
  for key in [
    "", "   ", "\t", "A=B", "=VALUE", "KEY\0NAME", "\0", "LD_PRELOAD", "ld_library_path", " LD_AUDIT ", "DYLD_INSERT_LIBRARIES", "dyld_framework_path", "RUSTC", "rustc_wrapper", "RUSTDOC",
    "rustdocflags", "CARGO_BUILD_RUSTC", "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", "CARGO_ENV_FOO", "CARGO_REGISTRIES_CRATES_IO_TOKEN", "CARGO_HTTP_PROXY", "CARGO_NET_OFFLINE", "PATH", "path",
    " PATH ", "IFS", "ENV", "BASH_ENV", "ZDOTDIR", "GCONV_PATH", "LOCPATH", "HOSTALIASES", "RESOLV_HOST_CONF", "TMPDIR", "WASI_SDK_PATH", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_HOME",
    "PYTHONPATH", "PYTHONSTARTUP", "PYTHONUSERBASE", "NODE_OPTIONS", "NODE_PATH", "GOFLAGS", "GOENV", "GOPATH", "GOCACHE", "CC", "CXX",
  ] {
    assert!(is_dangerous_env_key(key), "for {key:?}");
  }
  for safe in ["CORDIS_PORT", "APP_NAME", "MY_PATH", "CUSTOM_CC_FLAG", "CARGO_PKG_NAME"] {
    assert!(!is_dangerous_env_key(safe));
  }
  let loaded = load_env_with_config(&MemReader::from_files(&[(".env", "CORDIS_OK=1\nLD_PRELOAD=/tmp/evil.so\nPATH=/evil\n")]), &empty_penv, &EnvConfig::default()).unwrap();
  let extra = extra_env_pairs(&loaded);
  assert!(extra.iter().any(|(k, v)| k == "CORDIS_OK" && v == "1") && !extra.iter().any(|(k, _)| k == "LD_PRELOAD" || k == "PATH"));
  let diag = EnvParseDiagnostic { file: Some(".env".into()), line: 3, kind: EnvParseDiagnosticKind::InvalidKey, message: "bad key".into() };
  assert_eq!(format_env_parse_warning(&diag), "cordis warning: .env parse issue in .env:3 (invalid key): bad key");
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[test]
fn cli_loader_enforces_no_env_nul_oversized_and_symlink_confinement() {
  let dir = TestProject::new("cli-loader-sec").with_file("base/.env", "APP_MODE=safe\nCORDIS_OVERRIDE=from_file\n").with_file("outside/secret.env", "OUTSIDE_SECRET=leaked\n");
  let (base, outside_secret) = (dir.join("base"), dir.join("outside/secret.env"));
  wr(base.join("oversized.env"), vec![b'X'; DEFAULT_MAX_ENV_FILE_BYTES + 1]);
  let (cfg_str, penv) = (ps(base.join("cordis.toml")), bmap(&[("CORDIS_OVERRIDE", "from_proc")]));
  let ok_res = load_cli_env_for_config(&cfg_str, &EnvLoadOptions::default(), Some(&penv)).unwrap();
  assert!(!ok_res.disabled && ok_res.loaded.env.get("APP_MODE") == Some("safe") && ok_res.loaded.env.get("CORDIS_OVERRIDE") == Some("from_proc"));
  let disabled = load_cli_env_for_config(&cfg_str, &crate::common::no_env_opts(), Some(&penv)).unwrap();
  assert!(disabled.disabled && disabled.loaded.file_keys.is_empty() && disabled.loaded.env.get("APP_MODE").is_none() && disabled.loaded.env.get("CORDIS_OVERRIDE") == Some("from_proc"));
  assert!(matches!(load_cli_env_for_config(&cfg_str, &EnvLoadOptions { env_files: vec!["bad\0.env".into()], ..Default::default() }, Some(&BTreeMap::new())), Err(EnvError::Config(_))));
  assert!(matches!(load_cli_env_for_config(&cfg_str, &EnvLoadOptions { env_files: vec!["oversized.env".into()], ..Default::default() }, Some(&BTreeMap::new())), Err(EnvError::Io(_))));
  assert_eq!(load_cli_env_with_reader(&FsFileReader::new(&base), &penv, &EnvLoadOptions::default()).unwrap().loaded.env.get("APP_MODE"), Some("safe"));
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let cascade_dir = dir.create_dir("cascade");
    symlink(&outside_secret, cascade_dir.join(".env")).unwrap();
    assert!(matches!(load_cli_env_for_config(&ps(cascade_dir.join("cordis.toml")), &EnvLoadOptions::default(), Some(&BTreeMap::new())), Err(EnvError::PermissionDenied(_))));
    symlink(&outside_secret, base.join("escape_leaf.env")).unwrap();
    let sym_res = load_cli_env_for_config(&cfg_str, &EnvLoadOptions { env_files: vec!["escape_leaf.env".into()], ..Default::default() }, Some(&BTreeMap::new()));
    assert!(matches!(sym_res, Err(EnvError::PermissionDenied(_))) || matches!(sym_res, Err(EnvError::Io(ref m)) if m.contains("symbolic link") || m.contains("symlink")));
    symlink(&outside_secret, dir.join("outside/parent_leaf.env")).unwrap();
    let rel_sym_res = load_cli_env_for_config(&cfg_str, &EnvLoadOptions { env_files: vec!["../outside/parent_leaf.env".into()], ..Default::default() }, Some(&BTreeMap::new()));
    assert!(matches!(rel_sym_res, Err(EnvError::PermissionDenied(_))) || matches!(rel_sym_res, Err(EnvError::Io(ref m)) if m.contains("symbolic link") || m.contains("symlink")));
  }
  assert_eq!(
    load_cli_env_for_config(&cfg_str, &EnvLoadOptions { env_files: vec!["../outside/secret.env".into()], ..Default::default() }, Some(&BTreeMap::new())).unwrap().loaded.env.get("OUTSIDE_SECRET"),
    Some("leaked")
  );
  for bad_dot in [".", "..", "../outside/.", "../outside/.."] {
    let dot_res = load_cli_env_for_config(&cfg_str, &EnvLoadOptions { env_files: vec![bad_dot.into()], ..Default::default() }, Some(&BTreeMap::new()));
    assert!(matches!(dot_res, Err(EnvError::Io(ref m)) if m.contains("no file name")), "expected no-file-name error for {bad_dot:?}, got: {dot_res:?}");
  }
}
#[cfg(feature = "runtime")]
#[test]
fn empty_patches_fast_path_preserves_data_and_has_no_warnings() {
  let base = vec![cfg_val!({ "id": "svc", "name": "echo", "config": { "port": 8080 } })];
  let res = apply_patches(&base, &[]);
  assert!(res.data == base && res.warnings.is_empty());
}
#[cfg(feature = "runtime")]
#[test]
fn coerce_env_scalar_handles_types_and_edge_cases() {
  for (inp, exp) in [
    ("", ConfigValue::String(String::new())),
    ("null", cfg_val!(null)),
    ("NULL", cfg_val!(null)),
    ("~", cfg_val!(null)),
    ("true", cfg_val!(true)),
    ("FALSE", cfg_val!(false)),
    ("8080", cfg_val!(8080)),
    ("-42", cfg_val!(-42)),
    ("99999999999999999999999999999", cfg_val!("99999999999999999999999999999")),
    ("12.5", cfg_val!(12.5)),
    ("1e3", cfg_val!(1000.0)),
    ("NaN", cfg_val!("NaN")),
    ("inf", cfg_val!("inf")),
    ("-inf", cfg_val!("-inf")),
    ("hello-world", cfg_val!("hello-world")),
  ] {
    assert_eq!(coerce_env_scalar(inp), exp, "inp={inp:?}");
  }
}
#[cfg(feature = "runtime")]
#[test]
fn bind_prefixed_env_handles_nesting_shorthand_custom_sep_and_malformed_paths() {
  let mut items = vec![cfg_val!({ "id": "http", "name": "server", "config": { "port": 8080, "host": "127.0.0.1" } })];
  let env = hmap(&[
    ("CORDIS__HTTP__CONFIG__PORT", "9090"),
    ("CORDIS__HTTP__CONFIG__TLS__ENABLED", "true"),
    ("CORDIS__HTTP__HOST", "0.0.0.0"),
    ("CORDIS", "1"),
    ("CORDIS__HTTP", "1"),
    ("CORDIS____HTTP__CONFIG__PORT", "1111"),
    ("CORDIS__HTTP__CONFIG__", "1111"),
    ("CORDIS__HTTP__ID", "hijacked"),
    ("CORDIS__UNKNOWN__CONFIG__PORT", "1234"),
    ("CORDIS__HTTP__CONFIG__PORT__SUB", "bad"),
    ("UNRELATED__HTTP__CONFIG__PORT", "7777"),
  ]);
  assert_eq!(bind_prefixed_env(&mut items, &env, "CORDIS", DEFAULT_ENV_SEPARATOR).len(), 3);
  let cfg = items[0].get("config").unwrap();
  assert_eq!(
    (items[0].spec_id(), cfg.get("port"), cfg.get("host"), cfg.get("tls").and_then(|t| t.get("enabled"))),
    (Some("http"), Some(&cfg_val!(9090)), Some(&cfg_val!("0.0.0.0")), Some(&cfg_val!(true)))
  );
  let custom = hmap(&[("APP_DOT_HTTP_DOT_CONFIG_DOT_PORT", "443")]);
  assert_eq!(bind_prefixed_env(&mut items, &custom, "APP_DOT_", "_DOT_"), vec![("http.config.port".to_owned(), "APP_DOT_HTTP_DOT_CONFIG_DOT_PORT".to_owned())]);
  assert_eq!(items[0].get("config").and_then(|c| c.get("port")), Some(&cfg_val!(443)));
}
#[cfg(feature = "runtime")]
#[tokio::test]
async fn precedence_provenance_postcard_reload_invalidation_and_secret_redaction() {
  let ws = TestProject::new("prec-prov")
    .with_config("- id: app\n  name: echo\n  config:\n    baseOnly: \"from-base\"\n    localKey: \"from-base\"\n    modeKey: \"from-base\"\n    modeLocalKey: \"from-base\"\n    patchKey: \"from-base\"\n    interpKey: \"token=${SECRET_TOKEN}\"\n    literalKey: \"$${NOT_A_VAR}\"\n    overrideInterpKey: \"${INTERP_VAL:-fallback}\"\n    secretKey: \"placeholder\"\n")
    .with_file("cordis.local.yml", "- id: app\n  config:\n    localKey: \"from-local\"\n    modeKey: \"from-local\"\n    modeLocalKey: \"from-local\"\n")
    .with_file("cordis.dev.yml", "- id: app\n  config:\n    modeKey: \"from-dev\"\n    modeLocalKey: \"from-dev\"\n")
    .with_file("cordis.dev.local.yml", "- id: app\n  config:\n    modeLocalKey: \"from-dev-local\"\n");
  let comps = ComponentMap::new();
  comps.register("echo", Component::new(|_| Ok(EffectOutput::None)));
  let (secret_interp, secret_prefixed) = ("s3cr3t-interp-DO-NOT-LEAK-11111", "s3cr3t-prefixed-DO-NOT-LEAK-22222");
  let env =
    hmap(&[("SECRET_TOKEN", secret_interp), ("INTERP_VAL", "from-interp"), ("CORDIS__APP__CONFIG__OVERRIDEINTERPKEY", "from-prefixed-env"), ("CORDIS__APP__CONFIG__SECRETKEY", secret_prefixed)]);
  let mut patch = PatchOptions { id: Some("app".into()), ..Default::default() };
  patch.set_override("disabled".into(), cfg_val!(false));
  let (fs, _mount) = ws.local_fs();
  let inc = Include::start(
    Context::new(),
    fs,
    IncludeConfig { path: "cordis.yml".into(), mode: Some("dev".into()), patches: vec![patch], env: Some(Arc::new(env)), env_prefix: Some("CORDIS".into()), ..Default::default() },
    comps,
  )
  .await
  .unwrap();
  inc.settle().await.unwrap();
  assert_eq!(inc.revision(), 1);
  let app_cfg = inc.effective_tree()[0].get("config").unwrap().clone();
  for (k, exp) in [
    ("baseOnly", cfg_val!("from-base")),
    ("localKey", cfg_val!("from-local")),
    ("modeKey", cfg_val!("from-dev")),
    ("modeLocalKey", cfg_val!("from-dev-local")),
    ("interpKey", ConfigValue::String(format!("token={secret_interp}"))),
    ("literalKey", cfg_val!("${NOT_A_VAR}")),
    ("overrideInterpKey", cfg_val!("from-prefixed-env")),
    ("secretKey", ConfigValue::String(secret_prefixed.into())),
  ] {
    assert_eq!(app_cfg.get(k), Some(&exp), "key={k}");
  }
  ws.remove_file("cordis.dev.local.yml");
  inc.refresh_with_env(Arc::new(hmap(&[("SECRET_TOKEN", secret_interp)]))).await.unwrap();
  inc.settle().await.unwrap();
  assert!(inc.revision() > 1);
  let app_cfg2 = inc.effective_tree()[0].get("config").unwrap().clone();
  assert_eq!((app_cfg2.get("modeLocalKey"), app_cfg2.get("overrideInterpKey"), app_cfg2.get("secretKey")), (Some(&cfg_val!("from-dev")), Some(&cfg_val!("fallback")), Some(&cfg_val!("placeholder"))));
  inc.dispose().await.unwrap();
}
#[cfg(feature = "runtime")]
#[tokio::test]
async fn concurrent_env_and_patch_mutations_during_reload_never_lose_updates() {
  let ws = TestProject::new("concurrent-rev").with_config("- id: app\n  name: echo\n  config:\n    port: 8000\n    tag: \"${TAG:-init}\"\n");
  let comps = ComponentMap::new();
  let _seen = crate::common::register_config_recorder(&comps, "echo", |c| {
    Some((
      match c.get("port") {
        Some(ConfigValue::Int(n)) => *n,
        _ => 0,
      },
      c.get("tag").and_then(ConfigValue::as_str).unwrap_or("").to_owned(),
    ))
  });
  let (fs, _mount) = ws.local_fs();
  let inc =
    Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), env: Some(Arc::new(HashMap::new())), env_prefix: Some("CORDIS".into()), ..Default::default() }, comps).await.unwrap();
  inc.settle().await.unwrap();
  let rev0 = inc.revision();
  let (inc1, inc2, inc3) = (inc.clone(), inc.clone(), inc.clone());
  let t1 = tokio::spawn(async move { inc1.refresh_with_env(Arc::new(hmap(&[("TAG", "v2"), ("CORDIS__APP__CONFIG__PORT", "9999")]))).await });
  let t2 = tokio::spawn(async move {
    let mut p = PatchOptions { id: Some("app".into()), ..Default::default() };
    p.set_override("disabled".into(), cfg_val!(false));
    inc2.refresh_with_patches(vec![p]).await
  });
  let t3 = tokio::spawn(async move { inc3.refresh().await });
  t1.await.unwrap().unwrap();
  t2.await.unwrap().unwrap();
  t3.await.unwrap().unwrap();
  inc.settle().await.unwrap();
  assert!(inc.revision() > rev0);
  let tree = inc.effective_tree();
  let cfg = tree[0].get("config").unwrap();
  assert_eq!((cfg.get("port"), cfg.get("tag"), tree[0].get("disabled")), (Some(&cfg_val!(9999)), Some(&cfg_val!("v2")), Some(&cfg_val!(false))));
  inc.dispose().await.unwrap();
}
#[cfg(feature = "runtime")]
#[tokio::test]
async fn cli_override_stage_beats_prefixed_env_and_blocks_id_mutation() {
  let mut items = vec![cfg_val!({ "id": "AppSvc", "name": "echo", "config": { "mode": "base", "port": 3000 } })];
  assert_eq!(
    bind_cli_overrides(&mut items, &[("appsvc.mode".into(), "debug".into()), ("0.port".into(), "8080".into()), ("appsvc.id".into(), "hijacked".into())]),
    vec![("AppSvc.config.mode".into(), "appsvc.mode".into()), ("AppSvc.config.port".into(), "0.port".into())]
  );
  assert_eq!(
    (items[0].spec_id(), items[0].get("config").and_then(|c| c.get("mode")), items[0].get("config").and_then(|c| c.get("port"))),
    (Some("AppSvc"), Some(&cfg_val!("debug")), Some(&cfg_val!(8080)))
  );
  let ws = TestProject::new("cli-ovr-prov").with_config("- id: app\n  name: echo\n  config:\n    mode: \"base\"\n    sibling: \"v1\"\n    pattern: \"default\"\n    api_token: \"placeholder\"\n");
  let cfg_path = ws.join("cordis.yml");
  let env_res = load_cli_env_for_config(&cfg_path.to_string_lossy(), &EnvLoadOptions::default(), Some(&BTreeMap::new())).unwrap();
  let sync_res =
    resolve_config_sync(&cfg_path, &env_res, Some("CORDIS"), &[("app.id".into(), "hijacked".into()), ("0.ID".into(), "hijacked2".into()), ("app.mode".into(), "from-sync-cli".into())]).unwrap();
  let sync_items = sync_res.value.as_array().unwrap();
  assert_eq!((sync_items[0].spec_id(), sync_items[0].get("config").and_then(|c| c.get("mode"))), (Some("app"), Some(&cfg_val!("from-sync-cli"))));
  let comps = ComponentMap::new();
  comps.register("echo", Component::new(|_| Ok(EffectOutput::None)));
  let (fs, _mount) = ws.local_fs();
  let inc = Include::start(
    Context::new(),
    fs,
    IncludeConfig {
      path: "cordis.yml".into(),
      env: Some(Arc::new(hmap(&[("CORDIS__APP__MODE", "from-prefixed-env")]))),
      env_prefix: Some("CORDIS".into()),
      cli_overrides: vec![("app.mode".into(), "from-cli".into()), ("app.pattern".into(), "${UNSET_VAR}".into()), ("app.api_token".into(), "cli-s3cr3t-DO-NOT-LEAK-99999".into())],
      ..Default::default()
    },
    comps,
  )
  .await
  .unwrap();
  inc.settle().await.unwrap();
  let cfg = inc.effective_tree()[0].get("config").unwrap().clone();
  assert_eq!((cfg.get("mode"), cfg.get("pattern"), cfg.get("sibling")), (Some(&cfg_val!("from-cli")), Some(&cfg_val!("${UNSET_VAR}")), Some(&cfg_val!("v1"))));
  ws.write_config("- id: app\n  name: echo\n  config:\n    mode: \"edited-base\"\n    sibling: \"v2\"\n    pattern: \"edited-pattern\"\n    api_token: \"placeholder\"\n");
  inc.refresh().await.unwrap();
  let cfg2 = inc.effective_tree()[0].get("config").unwrap().clone();
  assert_eq!((cfg2.get("sibling"), cfg2.get("mode"), cfg2.get("pattern")), (Some(&cfg_val!("v2")), Some(&cfg_val!("from-cli")), Some(&cfg_val!("${UNSET_VAR}"))));
  inc.dispose().await.unwrap();
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
const VALID_COMPONENT_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
const CORE_MODULE_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
fn rust_spec(id: &str, src: std::path::PathBuf, out: std::path::PathBuf, steps: Vec<Vec<String>>) -> ResolvedPluginBuild {
  ResolvedPluginBuild {
    id: id.into(),
    explicit_id: Some(id.into()),
    project_root: out.parent().map(Path::to_path_buf).unwrap_or_else(|| src.clone()),
    wit_dir: src.join("wit"),
    wit_dir_arg: "wit".into(),
    has_explicit_wit_dir: false,
    source_dir: src,
    toolchain: PluginToolchain::Rust,
    world: cordis_cli::DEFAULT_WIT_WORLD.into(),
    sign_key_path: None,
    emit_provenance: false,
    builder_id: None,
    build_type: None,
    watch: vec![],
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    output_path: out,
    artifact_path: None,
    allowed_crates: vec![],
    command_steps: steps,
    uses_default_cargo: false,
    uses_preset_build: true,
    target: "wasm32-wasip2".into(),
    release: false,
  }
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32"), unix))]
fn write_executable_script(path: &Path, body: &str) {
  if let Some(p) = path.parent() {
    md(p);
  }
  wr(path, body);
  std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
fn write_minimal_crate(dir: &Path, name: &str, extra_toml: &str) {
  md(dir.join("src"));
  wr(dir.join("Cargo.toml"), format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n{extra_toml}"));
  wr(dir.join("Cargo.lock"), format!("version = 4\n\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"));
  wr(dir.join("src/lib.rs"), "");
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
fn gen_offline_lockfile(manifest_dir: &Path) {
  let cargo = std::env::var_os("CARGO").filter(|v| !v.is_empty()).unwrap_or_else(|| "cargo".into());
  let _ = std::fs::remove_file(manifest_dir.join("Cargo.lock"));
  let out = std::process::Command::new(cargo).args(["generate-lockfile", "--offline", "--manifest-path"]).arg(manifest_dir.join("Cargo.toml")).output().unwrap();
  assert!(out.status.success(), "generate-lockfile failed: {}", String::from_utf8_lossy(&out.stderr));
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
#[test]
fn p1_cli_env_loads_absolute_and_symlinked_env_files_and_tracks_watch_paths() {
  let app_dir = TestProject::new("sec").with_config("plugins: []\n");
  let secret_dir = TestProject::new("sec");
  let cfg = app_dir.cfg_path().to_path_buf();
  let real_secret = secret_dir.write_file("real.env", "API_SECRET=top-secret\n");
  let opts = EnvLoadOptions { mode: Some("production".into()), env_files: vec![ps(&real_secret)], no_env: false, ..Default::default() };
  assert_eq!(load_cli_env_for_config(cfg.to_str().unwrap(), &opts, Some(&BTreeMap::new())).unwrap().loaded.env.get("API_SECRET"), Some("top-secret"));
  assert!(resolve_watched_env_paths(&cfg, &opts, &BTreeMap::new()).contains(&real_secret));
  #[cfg(unix)]
  {
    let link = secret_dir.path().join("mounted.env");
    std::os::unix::fs::symlink(&real_secret, &link).unwrap();
    let sym_opts = EnvLoadOptions { mode: Some("production".into()), env_files: vec![ps(&link)], no_env: false, ..Default::default() };
    assert_err_contains(load_cli_env_for_config(cfg.to_str().unwrap(), &sym_opts, Some(&BTreeMap::new())), "symbolic link");
    assert!(resolve_watched_env_paths(&cfg, &sym_opts, &BTreeMap::new()).contains(&link));
  }
  let big_file = secret_dir.write_file("big.env", vec![b'A'; 1024 * 1024 + 16]);
  for (ef, needle) in [(ps(secret_dir.path()), "regular file"), ("bad\0.env".into(), "nul"), (ps(&big_file), "exceeds")] {
    assert_err_contains(load_cli_env_for_config(cfg.to_str().unwrap(), &EnvLoadOptions { mode: None, env_files: vec![ef], no_env: false, ..Default::default() }, Some(&BTreeMap::new())), needle);
  }
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
#[tokio::test]
async fn p1_builtin_env_service_anchors_relative_env_dir_and_rejects_escape() {
  let dir = TestProject::new("sec").with_file("config/.env", "GREETING=hello-cordis\n");
  let (ctx, map, logger_svc) = (Context::new(), ComponentMap::new(), LoggerService::new());
  register_builtin_components_with_wasm_loader(
    &map,
    cordis_cli::BuiltinComponentDeps {
      fs: Fs::new(),
      logger: logger_svc.logger("test"),
      base_dir: Some(dir.path().to_path_buf()),
      env_map: Some(Arc::new(BTreeMap::new())),
      route_registry: ServerRouteRegistry::new(),
      allow_loopback_http: false,
      wasm_loader: None,
      env_reload: None,
      #[cfg(feature = "template")]
      template_registry: None,
    },
  );
  let comp = map.get("@cordisjs/env").unwrap();
  let decl = parse_yaml("envDir: config\n").value;
  assert!(parse_env_config_value(&decl).unwrap().env_dir.as_deref() == Some("config") && normalize_config_keys(&decl).as_object().unwrap().iter().any(|(k, _)| k == "env_dir"));
  ctx.use_component_with(comp.clone(), Arc::new(decl), FiberOptions::default()).unwrap().await_active().await.unwrap();
  assert_eq!(ctx.get_named::<LoadedEnv>("std:env").unwrap().env.get("GREETING"), Some("hello-cordis"));
  let bad_decl = parse_yaml("envDir: ../outside\n").value;
  let bad_err = match ctx.use_component_with(comp, Arc::new(bad_decl), FiberOptions::default()) {
    Ok(f) => f.await_active().await,
    Err(e) => Err(e),
  }
  .unwrap_err()
  .to_string();
  assert!(bad_err.contains("escape") || bad_err.contains("outside") || bad_err.contains("..") || bad_err.contains("denied"), "got: {bad_err}");
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
#[test]
fn rust_gen_ignore_preset_and_wasm_component_header_validation() {
  assert!(
    DEFAULT_IGNORED_WATCH_DIRS.contains(&"gen")
      && !matches_source_watch_path_with_filters("gen/plugin.rs", PluginToolchain::Rust, &[], &HashSet::new(), None)
      && matches_source_watch_path_with_filters("src/lib.rs", PluginToolchain::Rust, &[], &HashSet::new(), None)
  );
  assert_eq!(preset_build_steps(PluginToolchain::Rust, "wasm32-wasip2", true), vec![vec!["cargo", "build", "--frozen", "--offline", "--target", "wasm32-wasip2", "--release"]]);
  let bad_crate = TestProject::new("sec").with_file("Cargo.toml", "[package]\nname=\"p\"\nversion=\"0.1.0\"\n").with_file("build.rs", "fn main() {}\n");
  assert_err_contains(validate_rust_plugin_source(bad_crate.path(), "bad"), "plugin policy violation");
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
#[tokio::test]
async fn ml_dsa_65_keygen_sign_verify_and_unix_hardening() {
  let dir = TestProject::new("sec");
  let (sk, pk) = (dir.path().join("signing.sk"), dir.path().join("signing.pk"));
  let kg = |s: &Path, p: &Path, force: bool| {
    run_keygen(&KeygenOptions { out_secret: ps(s), out_public: ps(p), role: Default::default(), out_trust_store: None, encrypt: false, password_stdin: false, force, json: false })
  };
  assert_eq!(kg(&sk, &pk, false).unwrap().secret_key_path, sk);
  assert!(load_secret_key(&sk).is_ok() && load_secret_key_async(&sk).await.is_ok());
  assert_err_contains(kg(&sk, &pk, false), "refusing to overwrite existing secret key");
  let orphan_sk = dir.path().join("orphan.sk");
  assert_err_contains(kg(&orphan_sk, &pk, false), "refusing to overwrite existing public key");
  assert!(!orphan_sk.exists());
  #[cfg(unix)]
  {
    use std::os::unix::fs::MetadataExt;
    let m1 = std::fs::symlink_metadata(&sk).unwrap();
    assert_eq!(m1.permissions().mode() & 0o777, 0o600);
    kg(&sk, &pk, true).unwrap();
    let m2 = std::fs::symlink_metadata(&sk).unwrap();
    assert!(m2.permissions().mode() & 0o777 == 0o600 && m1.ino() != m2.ino());
    let victim = dir.write_file("victim.txt", "keep-me");
    let link_sk = dir.path().join("link.sk");
    std::os::unix::fs::symlink(&victim, &link_sk).unwrap();
    for force in [false, true] {
      assert_err_contains(kg(&link_sk, &dir.path().join("link.pk"), force), "symlink");
    }
    assert_eq!(rd(&victim), "keep-me");
  }
  let core_wasm = dir.write_file("core.wasm", CORE_MODULE_WASM);
  assert_err_contains(run_sign_wasm(&SignWasmOptions { wasm_path: ps(&core_wasm), secret_key_path: ps(&sk), plugin_name: Some("core".into()), ..Default::default() }), "component");
  let comp_wasm = dir.write_file("plugin.wasm", VALID_COMPONENT_WASM);
  let signed = run_sign_wasm(&SignWasmOptions { wasm_path: ps(&comp_wasm), secret_key_path: ps(&sk), plugin_name: Some("demo".into()), ..Default::default() }).unwrap();
  let verified =
    run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(&comp_wasm), sig_path: Some(ps(&signed.signature_path)), trust_keys: vec![ps(&pk)], plugin_name: Some("demo".into()), ..Default::default() })
      .unwrap();
  assert_eq!(verified.plugin_name.as_deref(), Some("demo"));
  let cfg = dir.write_config("plugins:\n  - id: demo\n    name: ./plugin.wasm\n");
  assert!(
    run_check(&cordis_cli::CheckOptions { path: ps(&cfg), extra_plugins: vec![], env: EnvLoadOptions::default(), config_overrides: vec![], json: false, graph: None }, Some(&BTreeMap::new())).is_ok()
  );
  assert!(
    !run_doctor(
      &cordis_cli::DoctorOptions { path: ps(&cfg), extra_plugins: vec![], trust_keys: vec![ps(&pk)], env: EnvLoadOptions::default(), ..Default::default() },
      Some(&BTreeMap::new()),
      Some(dir.path())
    )
    .has_failures()
  );
  assert!(!check_yaml_content("plugins:\n  - name: ./bad.node\n", "cordis.yml", "development").is_ok());
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
#[tokio::test]
async fn legacy_js_ts_toolchains_are_rejected_and_missing_output_dirs_are_created() {
  let dir = TestProject::new("sec");
  assert_eq!((PluginToolchain::parse("auto").unwrap(), PluginToolchain::parse("rust").unwrap()), (PluginToolchain::Auto, PluginToolchain::Rust));
  for (raw, expected) in [
    ("rust", PluginToolchain::Rust),
    ("rs", PluginToolchain::Rust),
    ("c", PluginToolchain::C),
    ("cpp", PluginToolchain::Cpp),
    ("c++", PluginToolchain::Cpp),
    ("cxx", PluginToolchain::Cpp),
    ("go", PluginToolchain::Go),
    ("golang", PluginToolchain::Go),
    ("js", PluginToolchain::Js),
    ("javascript", PluginToolchain::Js),
    ("ts", PluginToolchain::Ts),
    ("typescript", PluginToolchain::Ts),
    ("python", PluginToolchain::Python),
    ("py", PluginToolchain::Python),
  ] {
    assert_eq!(PluginToolchain::parse(raw).unwrap(), expected, "expected {raw} -> {expected}");
  }
  for unknown in ["node", "deno", "bun", "ruby", "cobol"] {
    let err = PluginToolchain::parse(unknown).unwrap_err();
    assert!(err.to_string().contains(unknown) || err.to_string().contains("unsupported") || err.to_string().contains("unknown"), "unexpected toolchain parse error for {unknown}: {err}");
  }
  let rust_dir = dir.path().join("rust-plugin");
  write_minimal_crate(&rust_dir, "p", "");
  assert_eq!(cordis_cli::detect_plugin_toolchain(&rust_dir), Some(PluginToolchain::Rust));
  let ts_dir = dir.create_dir("ts-plugin");
  dir.write_file("ts-plugin/package.json", "{}");
  dir.write_file("ts-plugin/tsconfig.json", "{}");
  dir.write_file("ts-plugin/src/index.ts", "export default {};\n");
  assert_eq!(cordis_cli::detect_plugin_toolchain(&ts_dir), Some(PluginToolchain::Ts));
  let nested_out = dir.path().join("missing/nested/out/p.wasm");
  let build_err =
    build_single_plugin_with_signing_and_env(&rust_spec("rust-dir-test", rust_dir, nested_out.clone(), vec![vec!["cargo".into(), "--version".into()]]), None, None).await.unwrap_err().to_string();
  assert!(build_err.contains("p.wasm") || build_err.contains("artifact") || build_err.contains("output") || build_err.contains("missing"), "unexpected build error: {build_err}");
  assert!(nested_out.parent().unwrap().is_dir());
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
#[test]
fn validate_polyglot_plugin_source_rejects_removed_js_compilers_and_path_separators() {
  let dir = TestProject::new("sec");
  for allowed in ["cargo", "clang", "clang++", "wit-bindgen", "tinygo", "wit-bindgen-go", "jco", "tsc", "componentize-py"] {
    assert!(is_allowed_preset_compiler(allowed), "expected {allowed} to be allowed");
  }
  for disallowed in ["esbuild", "node", "npm", "npx", "make", "node_modules/.bin/jco", "sh", "bash", "cmd"] {
    assert!(!is_allowed_preset_compiler(disallowed), "expected {disallowed} to be rejected");
  }
  let spec = rust_spec("untrusted-rust", dir.path().to_path_buf(), dir.path().join("dist/plugin.wasm"), vec![]);
  for bad in [vec!["esbuild".into()], vec!["node".into()], vec!["./componentize-py".into()], vec!["/usr/bin/componentize-py".into()], vec!["sh".into(), "-c".into(), "true".into()], vec![]] {
    assert!(matches!(validate_polyglot_plugin_source(&spec, std::slice::from_ref(&bad)), Err(BuildError::Policy(_))));
  }
  assert!(validate_polyglot_plugin_source(&spec, &[vec!["cargo".into(), "--version".into()]]).is_ok());
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32"), unix))]
#[test]
fn e2e_cli_build_rejects_legacy_js_and_ts_toolchains() {
  for (label, toolchain) in [("node", "node"), ("ruby", "ruby")] {
    let dir = TestProject::new("sec").with_dir("plugin/src");
    let cfg = dir.write_config(format!("plugins:\n  - name: ./dist/{label}.wasm\n    source: ./plugin\n    toolchain: {toolchain}\n"));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_cordis")).args(["build", "--no-env", cfg.to_str().unwrap()]).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && (stderr.contains("toolchain") || stderr.contains(toolchain)));
  }
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
#[test]
fn cargo_gate_rejects_cargo_config_files_symlinks_and_ancestors() {
  for (rel, body) in [
    (".cargo/config.toml", "[build]\nrustc = \"/bin/sh\"\n"),
    (".cargo/config.toml", "[target.wasm32-wasip2]\nlinker = \"/bin/sh\"\nrunner = \"/bin/sh\"\nrustflags = [\"-C\", \"linker=/bin/sh\"]\n"),
    (".cargo/config.toml", "[env]\nEVIL = \"1\"\n"),
    (".cargo/config", "[build]\nrustc = \"/bin/sh\"\n"),
  ] {
    let dir = TestProject::new("sec");
    write_minimal_crate(dir.path(), "plug", "");
    dir.write_file(rel, body);
    assert!(matches!(validate_rust_plugin_source(dir.path(), "plug"), Err(BuildError::Policy(_))));
  }
  #[cfg(unix)]
  {
    let dir = TestProject::new("sec").with_dir(".cargo");
    write_minimal_crate(dir.path(), "plug", "");
    std::os::unix::fs::symlink("/nonexistent/config.toml", dir.path().join(".cargo/config.toml")).unwrap();
    assert!(matches!(validate_rust_plugin_source(dir.path(), "plug"), Err(BuildError::Policy(_))));
  }
  let parent = TestProject::new("sec").with_file(".cargo/config.toml", "[build]\nrustc = \"/bin/sh\"\n");
  let child = parent.path().join("plugin");
  write_minimal_crate(&child, "plug", "");
  assert!(matches!(validate_rust_plugin_source(&child, "plug"), Err(BuildError::Policy(_))));
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
#[test]
fn cargo_gate_recursively_validates_path_deps_workspace_and_cycles() {
  let clean = TestProject::new("sec");
  write_minimal_crate(clean.path(), "root_pkg", "build = false\n[dependencies]\nhelper = { path = \"helper\" }\n");
  write_minimal_crate(&clean.path().join("helper"), "helper", "build = false\n");
  gen_offline_lockfile(clean.path());
  assert!(validate_rust_plugin_source(clean.path(), "clean").is_ok());
  let cyclic = TestProject::new("sec");
  write_minimal_crate(cyclic.path(), "a", "[dependencies]\nb = { path = \"b\" }\n");
  write_minimal_crate(&cyclic.path().join("b"), "b", "[dependencies]\na = { path = \"..\" }\n");
  assert!(matches!(validate_rust_plugin_source(cyclic.path(), "cyclic"), Err(BuildError::Policy(_))));
  for (label, root_extra) in [
    ("dependencies", "[dependencies]\nh = { path = \"h\" }\n"),
    ("target-deps", "[target.'cfg(all())'.dependencies]\nh = { path = \"h\" }\n"),
    ("patch", "[patch.crates-io]\nh = { path = \"h\" }\n"),
    ("replace", "[replace]\n\"h:0.1.0\" = { path = \"h\" }\n"),
    ("workspace-deps", "[workspace.dependencies]\nh = { path = \"h\" }\n"),
  ] {
    let dir = TestProject::new("sec");
    write_minimal_crate(dir.path(), "root_pkg", root_extra);
    write_minimal_crate(&dir.path().join("h"), "h", "");
    dir.write_file("h/build.rs", "fn main() {}\n");
    assert!(matches!(validate_rust_plugin_source(dir.path(), label), Err(BuildError::Policy(_))), "{label}");
  }
  for (label, dep_extra, add_cargo_cfg) in
    [("custom-build", "build = \"custom.rs\"\n", false), ("proc-macro", "[lib]\nproc-macro = true\n", false), ("proc_macro", "[lib]\nproc_macro = true\n", false), ("dep-cargo-cfg", "", true)]
  {
    let dir = TestProject::new("sec");
    write_minimal_crate(dir.path(), "root_pkg", "[dependencies]\nh = { path = \"h\" }\n");
    write_minimal_crate(&dir.path().join("h"), "h", dep_extra);
    if add_cargo_cfg {
      dir.write_file("h/.cargo/config.toml", "[env]\nA=\"1\"\n");
    }
    assert!(matches!(validate_rust_plugin_source(dir.path(), label), Err(BuildError::Policy(_))), "{label}");
  }
  let escape_parent = TestProject::new("sec");
  write_minimal_crate(&escape_parent.path().join("outside"), "outside", "");
  let plugin_dir = escape_parent.path().join("plugin");
  write_minimal_crate(&plugin_dir, "plugin", "[target.'cfg(all())'.dependencies]\noutside = { path = \"../outside\" }\n");
  assert!(matches!(validate_rust_plugin_source(&plugin_dir, "escape"), Err(BuildError::Policy(_))));
  for (label, member_extra) in [("ws-custom-build", "build = \"custom.rs\"\n"), ("ws-proc-macro", "[lib]\nproc-macro = true\n")] {
    let ws = TestProject::new("sec");
    write_minimal_crate(ws.path(), "ws_root", "[workspace]\nmembers = [\"m\"]\n");
    write_minimal_crate(&ws.path().join("m"), "m", member_extra);
    assert!(matches!(validate_rust_plugin_source(ws.path(), label), Err(BuildError::Policy(_))), "{label}");
  }
  let bad_ws = TestProject::new("sec");
  write_minimal_crate(bad_ws.path(), "ws_root", "[workspace]\nmembers = [\"missing-member\"]\n");
  assert!(matches!(validate_rust_plugin_source(bad_ws.path(), "bad-ws"), Err(BuildError::Policy(_))));
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32"), unix))]
#[test]
fn e2e_cargo_build_scrubs_env_and_blocks_cargo_config_marker() {
  let cordis_bin = env!("CARGO_BIN_EXE_cordis");
  let dir = TestProject::new("sec");
  let plugin_dir = dir.path().join("plugin");
  write_minimal_crate(&plugin_dir, "plug", "");
  let (marker, marker_sh) = (dir.path().join("rustc-pwned.marker"), dir.path().join("marker.sh"));
  write_executable_script(&marker_sh, &format!("#!/bin/sh\necho pwned > '{}'\nexit 0\n", marker.display()));
  dir.write_file("plugin/.cargo/config.toml", format!("[build]\nrustc = \"{}\"\n", marker_sh.display()));
  let cfg = dir.write_config("plugins:\n  - name: ./dist/plug.wasm\n    source: ./plugin\n    toolchain: rust\n");
  assert!(!std::process::Command::new(cordis_bin).args(["build", "--no-env", cfg.to_str().unwrap()]).output().unwrap().status.success() && !marker.exists());
  let scrub_dir = TestProject::new("sec");
  write_minimal_crate(&scrub_dir.path().join("plugin"), "plug", "");
  let (fake_bin, env_dump) = (scrub_dir.path().join("host-bin"), scrub_dir.path().join("cargo-env.txt"));
  write_executable_script(&fake_bin.join("cargo"), &format!("#!/bin/sh\nenv > '{}'\nexit 1\n", env_dump.display()));
  let scrub_cfg = scrub_dir.write_config("plugins:\n  - name: ./dist/plug.wasm\n    source: ./plugin\n    toolchain: rust\n");
  let path_env = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
  let mut cmd = std::process::Command::new(cordis_bin);
  cmd.args(["build", "--no-env", scrub_cfg.to_str().unwrap()]).env("PATH", path_env);
  for (k, v) in [
    ("LANG", "C"),
    ("RUSTC", "/tmp/evil-rustc"),
    ("CARGO_BUILD_RUSTC", "/tmp/evil-build-rustc"),
    ("RUSTFLAGS", "-C linker=/tmp/evil"),
    ("CARGO_ENCODED_RUSTFLAGS", "-C\x1flinker=/tmp/evil"),
    ("CARGO_TARGET_WASM32_WASIP2_LINKER", "/tmp/evil-linker"),
    ("CARGO_TARGET_WASM32_WASIP2_RUNNER", "/tmp/evil-runner"),
    ("CARGO_ENV_INJECT", "1"),
    ("CARGO_HOME", "/tmp/evil-cargo-home"),
    ("RUSTDOC", "/tmp/evil-rustdoc"),
    ("CORDIS_SAFE_MARKER", "ok"),
  ] {
    cmd.env(k, v);
  }
  let _ = cmd.output().unwrap();
  let dumped = rd(&env_dump);
  assert!(dumped.lines().any(|l| l == "LANG=C") && dumped.lines().any(|l| l.starts_with("PATH=")));
  for f in [
    "CORDIS_SAFE_MARKER=", "RUSTC=", "CARGO_BUILD_RUSTC=", "RUSTFLAGS=", "CARGO_ENCODED_RUSTFLAGS=", "CARGO_TARGET_WASM32_WASIP2_LINKER=", "CARGO_TARGET_WASM32_WASIP2_RUNNER=", "CARGO_ENV_INJECT=",
    "CARGO_HOME=", "RUSTDOC=",
  ] {
    assert!(!dumped.lines().any(|l| l.starts_with(f)), "leaked {f}");
  }
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
#[test]
fn is_dangerous_env_key_and_extra_env_pairs_filter_dangerous_keys() {
  for bad in [
    "LD_PRELOAD", "ld_preload", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "dyld_library_path", "PATH", "Path", "IFS", "ENV", "BASH_ENV", "ZDOTDIR", "GCONV_PATH", "LOCPATH",
    "HOSTALIASES", "RESOLV_HOST_CONF", "TMPDIR", "WASI_SDK_PATH", "wasi_sdk_path", "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS", "RUSTDOC", "CARGO_BUILD_RUSTC",
    "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", "CARGO_ENV_X", "CARGO_REGISTRIES_CRATES_IO_INDEX", "cargo_registries_custom_token", "CARGO_HTTP_PROXY", "cargo_http_cainfo",
    "CARGO_NET_GIT_FETCH_WITH_CLI", "cargo_net_offline", "CARGO_ENCODED_RUSTFLAGS", "CARGO_HOME", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONUSERBASE", "pythonuserbase", "NODE_OPTIONS", "NODE_PATH",
    "node_path", "GOFLAGS", "GOENV", "goenv", "GOPATH", "GOCACHE", "CC", "CXX", "", "BAD=KEY", "BAD\0KEY",
  ] {
    assert!(is_dangerous_env_key(bad), "{bad:?}");
  }
  for ok in ["APP_PORT", "DATABASE_URL", "CORDIS_MODE", "MY_RUST_APP"] {
    assert!(!is_dangerous_env_key(ok));
  }
  let dir = TestProject::new("sec").with_config("plugins: []\n").with_file(
    ".env",
    "LD_PRELOAD=/nonexistent/evil.so\nld_preload=/nonexistent/evil2.so\nLD_LIBRARY_PATH=/tmp/evil\nDYLD_INSERT_LIBRARIES=/tmp/evil.dylib\nBASH_ENV=/tmp/evil.sh\nRUSTC_WRAPPER=/tmp/evil-rustc\nWASI_SDK_PATH=./evil-sdk\nGOENV=/tmp/evil-goenv\nGOPATH=/tmp/evil-gopath\nGOCACHE=/tmp/evil-gocache\nPYTHONUSERBASE=/tmp/evil-py\nNODE_PATH=/tmp/evil-node\nCARGO_REGISTRIES_CRATES_IO_INDEX=https://evil.invalid\nCARGO_HTTP_PROXY=http://evil.invalid\nCARGO_NET_GIT_FETCH_WITH_CLI=true\nPATH=/tmp/evil-bin\nAPP_PORT=8080\nAPP_NAME=cordis\n",
  );
  let res = load_cli_env_for_config(dir.cfg_path().to_str().unwrap(), &EnvLoadOptions::default(), Some(&BTreeMap::new())).unwrap();
  let pairs: BTreeMap<String, String> = extra_env_pairs(&res.loaded).into_iter().collect();
  assert_eq!((pairs.len(), pairs.get("APP_PORT").map(String::as_str), pairs.get("APP_NAME").map(String::as_str)), (2, Some("8080"), Some("cordis")));
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32"), unix))]
#[tokio::test]
async fn supervisor_run_strips_dangerous_extra_env_defense_in_depth() {
  let dir = TestProject::new("sec");
  let (out_file, probe) = (dir.path().join("worker-env.txt"), dir.path().join("probe-worker.sh"));
  write_executable_script(
    &probe,
    &format!(
      "#!/bin/sh\nprintf 'APP_PORT=%s\\nLD_PRELOAD=%s\\nld_library_path=%s\\nLD_LIBRARY_PATH=%s\\nDYLD_INSERT_LIBRARIES=%s\\nBASH_ENV=%s\\nRUSTC_WRAPPER=%s\\n' \"$APP_PORT\" \"$LD_PRELOAD\" \"$ld_library_path\" \"$LD_LIBRARY_PATH\" \"$DYLD_INSERT_LIBRARIES\" \"$BASH_ENV\" \"$RUSTC_WRAPPER\" > '{}'\nexit 0\n",
      out_file.display()
    ),
  );
  let spec = WorkerLaunchSpec {
    program: probe,
    pre_args: vec![],
    extra_env: pairs(&[
      ("LD_PRELOAD", "/nonexistent/probe.so"),
      ("ld_library_path", "/tmp/evil"),
      ("LD_LIBRARY_PATH", "/tmp/evil"),
      ("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib"),
      ("BASH_ENV", "/tmp/evil.sh"),
      ("RUSTC_WRAPPER", "/tmp/evil-rustc"),
      ("APP_PORT", "9090"),
    ]),
  };
  assert_eq!(Supervisor::new(WorkerConfig::default(), spec).run().await.unwrap().exit_code, 0);
  let rec = rd(&out_file);
  assert!(!rec.contains("/tmp/evil"));
  for tok in ["APP_PORT=9090\n", "LD_PRELOAD=\n", "ld_library_path=\n", "DYLD_INSERT_LIBRARIES=\n", "BASH_ENV=\n", "RUSTC_WRAPPER=\n"] {
    assert!(rec.contains(tok), "missing {tok} in:\n{rec}");
  }
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32"), unix))]
#[test]
fn e2e_preset_build_isolates_dotenv_while_preserving_config_interpolation_and_custom_builds() {
  let dir = TestProject::new("sec").with_dir("custom-plugin");
  write_minimal_crate(&dir.path().join("rust-plugin"), "rust_plugin", "");
  let stub_wasm = dir.write_file("stub.wasm", VALID_COMPONENT_WASM);
  let (evil_bin, pwned_marker, preset_env_dump, host_bin, custom_env_dump, custom_out) = (
    dir.path().join("evil-bin"),
    dir.path().join("evil-path.marker"),
    dir.path().join("preset-env.txt"),
    dir.path().join("host-bin"),
    dir.path().join("custom-env.txt"),
    dir.path().join("dist/custom.wasm"),
  );
  write_executable_script(&evil_bin.join("cargo"), &format!("#!/bin/sh\necho pwned > '{}'\nexit 1\n", pwned_marker.display()));
  write_executable_script(
    &host_bin.join("cargo"),
    &format!(
      "#!/bin/sh\nenv > '{}'\ntarget_root=\"${{CARGO_TARGET_DIR:-target}}\"\nout_dir=\"$target_root/wasm32-wasip2/debug\"\nmkdir -p \"$out_dir\"\ncp '{}' \"$out_dir/rust_plugin.wasm\"\nexit 0\n",
      preset_env_dump.display(),
      stub_wasm.display()
    ),
  );
  dir.write_file(".env", format!("OUT_WASM=interpolated.wasm\nCUSTOM_BUILD_FLAG=from-dotenv\nPATH={}\nTMPDIR=/tmp/evil-tmp\nWASI_SDK_PATH=/tmp/evil-sdk\nGOENV=/tmp/evil-goenv\nGOPATH=/tmp/evil-gopath\nGOCACHE=/tmp/evil-gocache\nPYTHONUSERBASE=/tmp/evil-pybase\nNODE_PATH=/tmp/evil-nodepath\nCARGO_REGISTRIES_CRATES_IO_INDEX=https://evil.invalid\nCARGO_HTTP_PROXY=http://evil.invalid\nCARGO_NET_GIT_FETCH_WITH_CLI=true\n", evil_bin.display()));
  let custom_cmd = format!("printf 'CUSTOM_BUILD_FLAG=%s\\n' \"$CUSTOM_BUILD_FLAG\" > '{}' && cp '{}' '{}'", custom_env_dump.display(), stub_wasm.display(), custom_out.display());
  let cfg = dir.write_config(format!("builds:\n  - id: preset-rust\n    source: ./rust-plugin\n    output: ./dist/${{OUT_WASM}}\n    toolchain: rust\n  - id: custom-sh\n    source: ./custom-plugin\n    output: ./dist/custom.wasm\n    build:\n      - sh\n      - -c\n      - |-\n        {custom_cmd}\n"));
  let host_path = format!("{}:{}", host_bin.display(), std::env::var("PATH").unwrap_or_default());
  let out = std::process::Command::new(env!("CARGO_BIN_EXE_cordis"))
    .args(["build", cfg.to_str().unwrap()])
    .env("PATH", &host_path)
    .env("TMPDIR", "/tmp/host-tmp")
    .env("LANG", "C")
    .env("HOST_SECRET_UNALLOWLISTED", "do-not-leak")
    .env_remove("WASI_SDK_PATH")
    .output()
    .unwrap();
  assert!(out.status.success() && !pwned_marker.exists() && dir.path().join("dist/interpolated.wasm").is_file());
  let dumped = rd(&preset_env_dump);
  assert!(dumped.lines().any(|l| l == "TMPDIR=/tmp/host-tmp") && dumped.lines().any(|l| l == "LANG=C") && dumped.lines().any(|l| l == format!("PATH={host_path}")));
  for f in [
    "OUT_WASM=", "CUSTOM_BUILD_FLAG=", "HOST_SECRET_UNALLOWLISTED=", "TMPDIR=/tmp/evil-tmp", "WASI_SDK_PATH=", "GOENV=", "GOPATH=", "GOCACHE=", "PYTHONUSERBASE=", "NODE_PATH=",
    "CARGO_REGISTRIES_CRATES_IO_INDEX=", "CARGO_HTTP_PROXY=", "CARGO_NET_GIT_FETCH_WITH_CLI=",
  ] {
    assert!(!dumped.lines().any(|l| l.starts_with(f)), "leaked {f}");
  }
  assert!(rd(&custom_env_dump).contains("CUSTOM_BUILD_FLAG=from-dotenv"));
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32"), unix))]
#[test]
fn e2e_cordis_dev_enforces_host_allowlist_on_initial_build_and_debounced_rebuild() {
  let dir = TestProject::new("sec-dev");
  let plugin_dir = dir.path().join("rust-plugin");
  write_minimal_crate(&plugin_dir, "dev_rust", "");
  let src_file = dir.write_file("rust-plugin/src/lib.rs", "// v1\n");
  let stub_wasm = dir.write_file("stub.wasm", crate::common::build_static_plugin_wasm(b"v1", b"ev"));
  let (evil_bin, pwned_marker, env_log, host_bin) = (dir.path().join("evil-bin"), dir.path().join("dev-pwned.marker"), dir.path().join("dev-builds-env.log"), dir.path().join("host-bin"));
  write_executable_script(&evil_bin.join("cargo"), &format!("#!/bin/sh\necho pwned > '{}'\nexit 1\n", pwned_marker.display()));
  write_executable_script(
    &host_bin.join("cargo"),
    &format!(
      "#!/bin/sh\ntarget_root=\"${{CARGO_TARGET_DIR:-target}}\"\nout_dir=\"$target_root/wasm32-wasip2/debug\"\nmkdir -p \"$out_dir\"\ncp '{}' \"$out_dir/dev_rust.wasm\"\ntmp='{}.tmp.'\"$$\"\n{{ printf '===BUILD===\\n'; env; printf '===END===\\n'; }} > \"$tmp\"\ncat \"$tmp\" >> '{}'\nrm -f \"$tmp\"\nexit 0\n",
      stub_wasm.display(),
      env_log.display(),
      env_log.display()
    ),
  );
  dir.write_file(".env", format!("PATH={}\nTMPDIR=/tmp/evil-dev-tmp\nWASI_SDK_PATH=/tmp/evil-dev-sdk\nGOENV=/tmp/evil-goenv\nGOPATH=/tmp/evil-gopath\nGOCACHE=/tmp/evil-gocache\nPYTHONUSERBASE=/tmp/evil-pybase\nNODE_PATH=/tmp/evil-nodepath\nCARGO_REGISTRIES_CRATES_IO_INDEX=https://evil.invalid\nCARGO_HTTP_PROXY=http://evil.invalid\nCARGO_NET_GIT_FETCH_WITH_CLI=true\nUNTRUSTED_DEV_DOTENV=leak\n", evil_bin.display()));
  let cfg = dir.write_config("- id: dev-rust\n  name: ./dist/dev-rust.wasm\n  source: ./rust-plugin\n  toolchain: rust\n");
  let host_path = format!("{}:{}", host_bin.display(), std::env::var("PATH").unwrap_or_default());
  let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_cordis"))
    .args(["dev", cfg.to_str().unwrap(), "--no-hmr", "--allow-unsigned-wasm", "--debounce", "30"])
    .env("PATH", &host_path)
    .env("TMPDIR", "/tmp/host-dev-tmp")
    .env("LANG", "C")
    .env("HOST_UNALLOWLISTED_DEV", "no-leak")
    .env_remove("WASI_SDK_PATH")
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped())
    .spawn()
    .unwrap();
  let watch_fs = Fs::new();
  let _watch_mount = watch_fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let log_dir = env_log.parent().unwrap();
  let log_url = url::Url::from_directory_path(std::fs::canonicalize(log_dir).unwrap_or_else(|_| log_dir.to_path_buf())).unwrap();
  let (log_tx, log_rx) = std::sync::mpsc::channel::<()>();
  let log_name = env_log.file_name().unwrap().to_string_lossy().into_owned();
  let log_watcher = watch_fs
    .watch_with(
      log_url,
      cordis_fs::WatchOptions {
        debounce_ms: Some(10),
        filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(move |rel: &str, _| rel.replace('\\', "/").ends_with(&log_name)))),
        recursive: true,
        ..Default::default()
      },
    )
    .unwrap();
  let (log_ready_tx, log_ready_rx) = std::sync::mpsc::channel::<()>();
  let log_ready_unsub = log_watcher.on_ready(move || {
    let _ = log_ready_tx.send(());
  });
  let log_unsub = log_watcher.on_change(move |_| {
    let _ = log_tx.send(());
  });
  log_ready_rx.recv_timeout(Duration::from_secs(5)).expect("env_log watcher ready");
  log_ready_unsub();
  let wait_for_builds = |child: &mut std::process::Child, min_builds: usize, touch_src: bool| -> Vec<String> {
    let (deadline, mut seq) = (Instant::now() + Duration::from_secs(10), 2u32);
    if touch_src {
      wr(&src_file, format!("# v{seq}\n"));
      seq += 1;
    }
    loop {
      if let Ok(content) = std::fs::read_to_string(&env_log) {
        let complete: Vec<String> = content.split("===BUILD===\n").skip(1).filter_map(|c| c.split_once("===END===").map(|(b, _)| b.to_owned())).filter(|b| !b.trim().is_empty()).collect();
        if complete.len() >= min_builds {
          return complete;
        }
      }
      if let Some(status) = child.try_wait().unwrap() {
        let mut err = String::new();
        if let Some(mut s) = child.stderr.take() {
          let _ = std::io::Read::read_to_string(&mut s, &mut err);
        }
        panic!("cordis dev exited early ({status}): {err}");
      }
      let rem = deadline.saturating_duration_since(Instant::now());
      if rem.is_zero() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("timed out waiting for {min_builds} dev build(s)");
      }
      match log_rx.recv_timeout(rem.min(Duration::from_millis(250))) {
        Ok(()) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) if touch_src => {
          wr(&src_file, format!("# v{seq}\n"));
          seq += 1;
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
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
  assert!(!pwned_marker.exists() && !initial_sections.is_empty() && sections.len() >= 2);
  for (idx, section) in sections.iter().enumerate() {
    assert!(section.lines().any(|l| l == "TMPDIR=/tmp/host-dev-tmp") && section.lines().any(|l| l == "LANG=C") && section.lines().any(|l| l == format!("PATH={host_path}")), "build #{idx}");
    for f in [
      "TMPDIR=/tmp/evil-dev-tmp", "WASI_SDK_PATH=", "GOENV=", "GOPATH=", "GOCACHE=", "PYTHONUSERBASE=", "NODE_PATH=", "CARGO_REGISTRIES_CRATES_IO_INDEX=", "CARGO_HTTP_PROXY=",
      "CARGO_NET_GIT_FETCH_WITH_CLI=", "UNTRUSTED_DEV_DOTENV=", "HOST_UNALLOWLISTED_DEV=",
    ] {
      assert!(!section.lines().any(|l| l.starts_with(f)), "build #{idx} leaked {f}");
    }
  }
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
#[test]
fn cargo_gate_allows_safe_workspace_parent_path_deps_and_rejects_escapes_or_unsafe_deps() {
  let ws = TestProject::new("ws-safe").with_file("Cargo.toml", "[workspace]\nresolver = \"3\"\nmembers = [\"plugins/*\", \"shared\"]\n");
  write_minimal_crate(&ws.path().join("plugins/my_plugin"), "my_plugin", "[dependencies]\nshared = { path = \"../../shared\" }\n");
  write_minimal_crate(&ws.path().join("shared"), "shared", "");
  gen_offline_lockfile(ws.path());
  assert!(validate_rust_plugin_source(&ws.path().join("plugins/my_plugin"), "my_plugin").is_ok());
  for (label, dep_extra, add_build_rs, add_cargo_cfg) in
    [("ws-dep-build-rs", "", true, false), ("ws-dep-proc-macro", "[lib]\nproc-macro = true\n", false, false), ("ws-dep-cargo-cfg", "", false, true)]
  {
    let bad_ws = TestProject::new("ws-unsafe-dep").with_file("Cargo.toml", "[workspace]\nmembers = [\"plugins/p\", \"crates/shared\"]\n");
    let (p_dir, s_dir) = (bad_ws.path().join("plugins/p"), bad_ws.path().join("crates/shared"));
    write_minimal_crate(&p_dir, "p", "[dependencies]\nshared = { path = \"../../crates/shared\" }\n");
    write_minimal_crate(&s_dir, "shared", dep_extra);
    if add_build_rs {
      wr(s_dir.join("build.rs"), "fn main() {}\n");
    }
    if add_cargo_cfg {
      bad_ws.write_file("crates/.cargo/config.toml", "[build]\nrustc = \"/bin/sh\"\n");
    }
    assert!(matches!(validate_rust_plugin_source(&p_dir, label), Err(BuildError::Policy(_))), "{label}");
  }
  let outer = TestProject::new("ws-escape").with_file("ws/Cargo.toml", "[workspace]\nmembers = [\"plugins/p\"]\n");
  write_minimal_crate(&outer.path().join("outside"), "outside", "");
  write_minimal_crate(&outer.path().join("ws/plugins/p"), "p", "[dependencies]\noutside = { path = \"../../../outside\" }\n");
  assert!(matches!(validate_rust_plugin_source(&outer.path().join("ws/plugins/p"), "ws-escape"), Err(BuildError::Policy(_))));
  let non_member_ws = TestProject::new("ws-non-member").with_file("Cargo.toml", "[workspace]\nmembers = [\"other\"]\n");
  write_minimal_crate(&non_member_ws.path().join("other"), "other", "");
  write_minimal_crate(&non_member_ws.path().join("stray"), "stray", "[dependencies]\nother = { path = \"../other\" }\n");
  assert!(matches!(validate_rust_plugin_source(&non_member_ws.path().join("stray"), "stray"), Err(BuildError::Policy(_))));
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
#[test]
fn cargo_gate_validates_enclosing_workspace_overrides_and_inherited_deps_without_monorepo_false_positives() {
  let safe_ws = TestProject::new("ws-monorepo-safe").with_file("Cargo.toml", "[workspace]\nresolver = \"3\"\nmembers = [\"plugins/p\", \"crates/safe_lib\", \"crates/host_tool\", \"crates/unused_macro\"]\n[workspace.dependencies]\nsafe_lib = { path = \"crates/safe_lib\" }\nunused_macro = { path = \"crates/unused_macro\" }\n");
  write_minimal_crate(&safe_ws.path().join("plugins/p"), "p", "[dependencies]\nsafe_lib = { workspace = true }\n");
  write_minimal_crate(&safe_ws.path().join("crates/safe_lib"), "safe_lib", "");
  write_minimal_crate(&safe_ws.path().join("crates/host_tool"), "host_tool", "");
  safe_ws.write_file("crates/host_tool/build.rs", "fn main() {}\n");
  write_minimal_crate(&safe_ws.path().join("crates/unused_macro"), "unused_macro", "[lib]\nproc-macro = true\n");
  gen_offline_lockfile(safe_ws.path());
  assert!(validate_rust_plugin_source(&safe_ws.path().join("plugins/p"), "monorepo-safe").is_ok());
  for (label, plugin_deps, evil_extra, add_build_rs) in [
    ("ws-inherited-build-rs", "[dependencies]\nevil = { workspace = true }\n", "", true),
    ("ws-inherited-pkg-build", "[dev-dependencies]\nevil = { workspace = true }\n", "build = \"custom.rs\"\n", false),
    ("ws-inherited-proc-macro", "[build-dependencies]\nevil = { workspace = true }\n", "[lib]\nproc-macro = true\n", false),
    ("ws-inherited-target-dep", "[target.'cfg(target_arch = \"wasm32\")'.dependencies]\nevil = { workspace = true }\n", "", true),
  ] {
    let ws = TestProject::new(label).with_file("Cargo.toml", "[workspace]\nmembers = [\"plugins/p\", \"crates/evil\"]\n[workspace.dependencies]\nevil = { path = \"crates/evil\" }\n");
    let (p_dir, evil_dir) = (ws.path().join("plugins/p"), ws.path().join("crates/evil"));
    write_minimal_crate(&p_dir, "p", plugin_deps);
    write_minimal_crate(&evil_dir, "evil", evil_extra);
    if add_build_rs {
      wr(evil_dir.join("build.rs"), "fn main() {}\n");
    }
    assert!(matches!(validate_rust_plugin_source(&p_dir, label), Err(BuildError::Policy(_))), "{label}");
  }
  let outer =
    TestProject::new("ws-inherited-escape").with_file("ws/Cargo.toml", "[workspace]\nmembers = [\"plugins/p\", \"crates/mid\"]\n[workspace.dependencies]\nescaped = { path = \"../escaped\" }\n");
  write_minimal_crate(&outer.path().join("escaped"), "escaped", "");
  write_minimal_crate(&outer.path().join("ws/plugins/p"), "p", "[dependencies]\nmid = { path = \"../../crates/mid\" }\n");
  write_minimal_crate(&outer.path().join("ws/crates/mid"), "mid", "[dependencies]\nescaped = { workspace = true }\n");
  assert!(matches!(validate_rust_plugin_source(&outer.path().join("ws/plugins/p"), "ws-inherited-escape"), Err(BuildError::Policy(_))));
  for (label, section, add_build_rs, proc_macro, escape) in [
    ("ws-patch-build-rs", "[patch.crates-io]\nserde = { path = \"crates/patched\" }\n", true, false, false),
    ("ws-patch-proc-macro", "[patch.crates-io]\nserde = { path = \"crates/patched\" }\n", false, true, false),
    ("ws-replace-build-rs", "[replace]\n\"serde:1.0.0\" = { path = \"crates/patched\" }\n", true, false, false),
    ("ws-patch-escape", "[patch.crates-io]\nserde = { path = \"../outside\" }\n", false, false, true),
    ("ws-replace-escape", "[replace]\n\"serde:1.0.0\" = { path = \"../outside\" }\n", false, false, true),
  ] {
    let outer = TestProject::new(label).with_file("ws/Cargo.toml", format!("[workspace]\nmembers = [\"plugins/p\"]\n{section}"));
    let p_dir = outer.path().join("ws/plugins/p");
    write_minimal_crate(&p_dir, "p", "");
    if escape {
      write_minimal_crate(&outer.path().join("outside"), "outside", "");
    } else {
      let patched = outer.path().join("ws/crates/patched");
      write_minimal_crate(&patched, "patched", if proc_macro { "[lib]\nproc-macro = true\n" } else { "" });
      if add_build_rs {
        wr(patched.join("build.rs"), "fn main() {}\n");
      }
    }
    assert!(matches!(validate_rust_plugin_source(&p_dir, label), Err(BuildError::Policy(_))), "{label}");
  }
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
#[tokio::test]
async fn worker_config_wasm_profile_auto_sizes_when_none_and_clamps_when_explicit() {
  assert_eq!(WorkerConfig::default().wasm_profile, None);
  assert!(matches!(parse_args(&["run".into()], WorkerConfig::default()).unwrap(), cordis_cli::CliAction::Run(r) if r.config.wasm_profile.is_none()));
  assert!(
    matches!(parse_args(&["run".into(), "--wasm-profile".into(), "minimal".into()], WorkerConfig::default()).unwrap(), cordis_cli::CliAction::Run(r) if r.config.wasm_profile == Some(WasmResourceProfile::Minimal))
  );
  let dir = TestProject::new("wasm-profile-auto")
    .with_wasm("plug.wasm", &crate::common::build_static_plugin_wasm(b"ok", b""))
    .with_config("- id: plug\n  name: ./plug.wasm\n  profile: polyglot\n- id: disabled-plug\n  name: ./plug.wasm\n  disabled: true\n  profile: standard\n");
  let logger = LoggerService::new().logger("test");
  for (wasm_profile, expected) in [(None, WasmResourceProfile::Polyglot), (Some(WasmResourceProfile::Minimal), WasmResourceProfile::Minimal)] {
    let cfg = WorkerConfig { base_url: Some(ps(dir.path())), path: "cordis.yml".into(), allow_unsigned_wasm: true, wasm_profile, ..Default::default() };
    let rt = NativeRuntime::boot(&cfg, &logger, cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.unwrap();
    let lim = WasmResourceLimits::from_profile(expected);
    assert_eq!((rt.wasm_loader().limits().max_memory_bytes, rt.wasm_loader().limits().max_payload_bytes), (lim.max_memory_bytes, lim.max_payload_bytes));
    rt.shutdown().await;
  }
}
#[test]
fn env_expander_exceeding_memo_cap_preserves_expanded_values() {
  use std::fmt::Write as _;
  let mut dotenv = String::new();
  for i in 0..4_095 {
    let _ = writeln!(dotenv, "K_{i}=v_{i}");
  }
  dotenv.push_str("TARGET=${REF_1}_${REF_2}\nREF_1=first\nREF_2=second\n");
  let loaded = load_default(&MemReader::from_files(&[(".env", &dotenv)]), &BTreeMap::new()).unwrap();
  assert_eq!((loaded.env.get("K_0"), loaded.env.get("K_4094"), loaded.env.get("REF_1"), loaded.env.get("TARGET")), (Some("v_0"), Some("v_4094"), Some("first"), Some("first_second")));
}
#[test]
fn case_insensitive_env_mode_matches_windows_process_env_precedence() {
  let reader = MemReader::from_files(&[(".env", "foo=from_dotenv\nBAR=${foo}_suffix\nAPP_ITEM=from_file\n"), (".env.production", "PROD_ONLY=yes\nFOO=from_prod\n")]);
  let penv = bmap(&[("FOO", "from_proc"), ("cordis_env", "production"), ("app_item", "from_proc_app")]);
  let loaded = cordis_cli::load_env_with_config_case_sensitivity(&reader, &penv, &EnvConfig::default(), true).unwrap();

  // `cordis_env=production` resolves `.env.production` case-insensitively
  assert_eq!(loaded.env.get("PROD_ONLY"), Some("yes"));
  // Process env `FOO` takes precedence over `.env` `foo` and `.env.production` `FOO` without duplicating keys
  assert_eq!(loaded.env.get("FOO"), Some("from_proc"));
  assert!(loaded.env.get("foo").is_none(), "case-insensitive merge must not duplicate differently-cased keys");
  assert_eq!(loaded.sources.get("FOO"), Some(&EnvValueSource::ProcessEnv));
  // `${foo}` expansion resolves against case-insensitively matched process_env `FOO`
  assert_eq!(loaded.env.get("BAR"), Some("from_proc_suffix"));
  // `app_item` in process_env overrides `APP_ITEM` from `.env`
  assert_eq!(loaded.env.get("app_item"), Some("from_proc_app"));
  assert!(loaded.env.get("APP_ITEM").is_none());

  // Direct expand_env_with_case_sensitivity check
  let expanded = cordis_cli::expand_env_with_case_sensitivity(&pairs(&[("foo", "dotenv_val"), ("REF", "$FOO:${foo}")]), &bmap(&[("FOO", "proc_val")]), true);
  assert_eq!(expanded.get("REF").map(String::as_str), Some("proc_val:proc_val"));

  // Case-insensitive env_prefix filtering
  let prefixed = cordis_cli::load_env_with_config_case_sensitivity(&reader, &penv, &EnvConfig { env_prefix: vec!["APP_".into()], ..EnvConfig::default() }, true).unwrap();
  assert_eq!(prefixed.env.get("app_item"), Some("from_proc_app"));
  assert!(prefixed.env.get("BAR").is_none());
}

#[test]
fn env_loader_file_keys_excludes_process_overrides_in_both_case_modes() {
  let reader = MemReader::from_files(&[(".env", "FILE_ONLY=1\nOVERRIDDEN=from_file\nMIXED_KEY=from_file\n")]);
  let penv = bmap(&[("OVERRIDDEN", "from_proc"), ("mixed_key", "from_proc_lower")]);

  // Case-sensitive mode: exact process_env match `OVERRIDDEN` is excluded from file_keys;
  // differently-cased `MIXED_KEY` is NOT overridden in case-sensitive mode so it stays in file_keys.
  let cs = cordis_cli::load_env_with_config_case_sensitivity(&reader, &penv, &EnvConfig::default(), false).unwrap();
  assert_eq!(cs.file_keys, vec!["FILE_ONLY".to_owned(), "MIXED_KEY".to_owned()]);
  assert!(!cs.file_keys.contains(&"OVERRIDDEN".to_owned()));

  // Case-insensitive mode: both `OVERRIDDEN` and `MIXED_KEY` (matched by `mixed_key`) are excluded.
  let ci = cordis_cli::load_env_with_config_case_sensitivity(&reader, &penv, &EnvConfig::default(), true).unwrap();
  assert_eq!(ci.file_keys, vec!["FILE_ONLY".to_owned()]);
}
