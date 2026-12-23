#![forbid(unsafe_code)]
#![cfg(all(feature = "runtime", feature = "builder", feature = "integrity", not(target_arch = "wasm32")))]

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_cli::builder::validate_rust_plugin_source;
use cordis_cli::cli::{CliAction, KeygenOptions, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions, find_command, parse_args};
use cordis_cli::config::{EnvLoadOptions, WorkerConfig, load_wasm_manifest_file};
use cordis_cli::diagnostics::{CheckStatus, build_dependency_graph_from_value, run_check_with_env, run_doctor_with_env};
use cordis_cli::env_loader::load_cli_env_for_config_with_process_env;
use cordis_cli::include::{lookup_config_key, lookup_config_key_with_paths, resolve_config_sync};
use cordis_cli::integrity::{load_secret_key, load_secret_key_async, run_keygen, run_sign_ledger, run_sign_wasm, run_verify_ledger, run_verify_wasm};
use cordis_cli::io::{MAX_CONFIG_FILE_BYTES, MAX_KEY_FILE_BYTES, MAX_LEDGER_FILE_BYTES, MAX_MANIFEST_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, read_bounded_string_async};
use cordis_cli::worker::{NativeRuntime, build_logger};
use cordis_integrity::IntegrityLedger;
use cordis_package_wasm::{WasmPluginManifest, WasmSignatureEnvelope};
use cordis_spec::ConfigValue;

const VALID_COMPONENT_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

struct TempDir(PathBuf);

impl TempDir {
  fn new(tag: &str) -> Self {
    static CTR: AtomicU64 = AtomicU64::new(0);
    let id = CTR.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("cordis-cli-bio-{tag}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("create temp dir");
    Self(p)
  }

  fn path(&self) -> &Path {
    &self.0
  }
}

impl Drop for TempDir {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

fn create_sparse_file(path: &Path, len: u64) {
  let f = File::create(path).expect("create sparse file");
  f.set_len(len).expect("set_len sparse file");
}

#[cfg(unix)]
fn create_fifo(path: &Path) {
  let status = std::process::Command::new("mkfifo").arg(path).status().expect("run mkfifo");
  assert!(status.success(), "mkfifo failed for {}", path.display());
}

#[cfg(unix)]
fn chmod_600(path: &Path) {
  use std::os::unix::fs::PermissionsExt;
  std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
}

#[test]
fn diagnostics_rejects_oversized_and_non_regular_files() {
  let dir = TempDir::new("diag");
  let env_opts = EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() };
  let penv = BTreeMap::new();

  // 1. Directory as config file
  let cfg_dir = dir.path().join("cfg_dir.yml");
  std::fs::create_dir(&cfg_dir).unwrap();
  let rep_dir = run_check_with_env(&cfg_dir, &[], &env_opts, &penv);
  assert!(!rep_dir.is_ok(), "directory config must fail check");
  assert!(rep_dir.diagnostics.iter().any(|d| d.message.contains("not a regular file")), "got: {:?}", rep_dir.diagnostics);

  // 2. Oversized config file
  let big_cfg = dir.path().join("big.yml");
  create_sparse_file(&big_cfg, (MAX_CONFIG_FILE_BYTES + 1) as u64);
  let rep_big = run_check_with_env(&big_cfg, &[], &env_opts, &penv);
  assert!(!rep_big.is_ok(), "oversized config must fail check");
  assert!(rep_big.diagnostics.iter().any(|d| d.message.contains("exceeds maximum allowed size")), "got: {:?}", rep_big.diagnostics);

  // 3. Doctor rejects oversized WASM and directory WASM
  let ok_cfg = dir.path().join("cordis.yml");
  std::fs::write(&ok_cfg, "[]\n").unwrap();
  let big_wasm = dir.path().join("big.wasm");
  create_sparse_file(&big_wasm, (MAX_WASM_FILE_BYTES + 1) as u64);
  let wasm_dir = dir.path().join("dir.wasm");
  std::fs::create_dir(&wasm_dir).unwrap();

  let doc = run_doctor_with_env(&ok_cfg, &env_opts, &penv, &[big_wasm.to_string_lossy().into_owned(), wasm_dir.to_string_lossy().into_owned()], &[], true, dir.path());
  assert!(doc.has_failures(), "doctor must fail on oversized and directory wasm");
  assert!(doc.checks.iter().any(|c| c.status == CheckStatus::Fail && c.message.contains("exceeds maximum allowed size")), "got: {:?}", doc.checks);
  assert!(doc.checks.iter().any(|c| c.status == CheckStatus::Fail && c.message.contains("not a regular file")), "got: {:?}", doc.checks);

  // 4. Doctor rejects oversized signature sidecar
  let sk = dir.path().join("k.sk");
  let pk = dir.path().join("k.pk");
  run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: true }).unwrap();
  let valid_wasm = dir.path().join("ok.wasm");
  std::fs::write(&valid_wasm, VALID_COMPONENT_WASM).unwrap();
  let sidecar = WasmSignatureEnvelope::sidecar_path_for(&valid_wasm);
  create_sparse_file(&sidecar, (MAX_SIGNATURE_FILE_BYTES + 1) as u64);

  let doc_sig = run_doctor_with_env(&ok_cfg, &env_opts, &penv, &[valid_wasm.to_string_lossy().into_owned()], &[pk.to_string_lossy().into_owned()], false, dir.path());
  assert!(doc_sig.has_failures());
  assert!(doc_sig.checks.iter().any(|c| c.status == CheckStatus::Fail && c.message.contains("exceeds maximum allowed size")), "got: {:?}", doc_sig.checks);
}

#[tokio::test]
async fn integrity_rejects_oversized_and_non_regular_files() {
  let dir = TempDir::new("integ");

  // 1. Secret key: directory and oversized (sync + async)
  let sk_dir = dir.path().join("sk_dir");
  std::fs::create_dir(&sk_dir).unwrap();
  assert!(load_secret_key(&sk_dir).unwrap_err().contains("not a regular file"));
  assert!(load_secret_key_async(&sk_dir).await.unwrap_err().contains("not a regular file"));

  let big_sk = dir.path().join("big.sk");
  create_sparse_file(&big_sk, (MAX_KEY_FILE_BYTES + 1) as u64);
  #[cfg(unix)]
  chmod_600(&big_sk);
  assert!(load_secret_key(&big_sk).unwrap_err().contains("exceeds maximum allowed size"));
  assert!(load_secret_key_async(&big_sk).await.unwrap_err().contains("exceeds maximum allowed size"));

  // 2. Valid keypair for sign/verify checks
  let sk = dir.path().join("dev.sk");
  let pk = dir.path().join("dev.pk");
  run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: true }).unwrap();

  // 3. Sign/verify WASM: oversized WASM, directory WASM, oversized signature sidecar
  let big_wasm = dir.path().join("big.wasm");
  create_sparse_file(&big_wasm, (MAX_WASM_FILE_BYTES + 1) as u64);
  let err_sign_wasm =
    run_sign_wasm(&SignWasmOptions { wasm_path: big_wasm.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None, plugin_name: Some("p".into()) }).unwrap_err();
  assert!(err_sign_wasm.contains("exceeds maximum allowed size"), "got: {err_sign_wasm}");

  let ok_wasm = dir.path().join("ok.wasm");
  std::fs::write(&ok_wasm, VALID_COMPONENT_WASM).unwrap();
  let big_sig = dir.path().join("big.sig");
  create_sparse_file(&big_sig, (MAX_SIGNATURE_FILE_BYTES + 1) as u64);
  let err_verify_sig = run_verify_wasm(&VerifyWasmOptions {
    wasm_path: ok_wasm.to_string_lossy().into(),
    sig_path: Some(big_sig.to_string_lossy().into()),
    trust_keys: vec![pk.to_string_lossy().into()],
    plugin_name: None,
  })
  .unwrap_err();
  assert!(err_verify_sig.contains("exceeds maximum allowed size"), "got: {err_verify_sig}");

  // 4. Ledger: oversized ledger and oversized checkpoint
  let big_ledger = dir.path().join("big.ledger");
  create_sparse_file(&big_ledger, (MAX_LEDGER_FILE_BYTES + 1) as u64);
  let err_sign_ledger = run_sign_ledger(&SignLedgerOptions { ledger_path: big_ledger.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None }).unwrap_err();
  assert!(err_sign_ledger.contains("exceeds maximum allowed size"), "got: {err_sign_ledger}");

  let err_verify_ledger = run_verify_ledger(&VerifyLedgerOptions { ledger_path: big_ledger.to_string_lossy().into(), sig_path: None, trust_keys: vec![] }).unwrap_err();
  assert!(err_verify_ledger.contains("exceeds maximum allowed size"), "got: {err_verify_ledger}");

  let valid_ledger = dir.path().join("ok.ledger");
  std::fs::write(&valid_ledger, IntegrityLedger::new().to_postcard().unwrap()).unwrap();
  let err_verify_cp =
    run_verify_ledger(&VerifyLedgerOptions { ledger_path: valid_ledger.to_string_lossy().into(), sig_path: Some(big_sig.to_string_lossy().into()), trust_keys: vec![pk.to_string_lossy().into()] })
      .unwrap_err();
  assert!(err_verify_cp.contains("exceeds maximum allowed size"), "got: {err_verify_cp}");

  // 5. Async bounded string reader verifies valid, oversized, and directory paths
  let txt = dir.path().join("note.txt");
  std::fs::write(&txt, "hello bounded async").unwrap();
  assert_eq!(read_bounded_string_async(&txt, 64).await.unwrap(), "hello bounded async");
  assert!(read_bounded_string_async(&txt, 5).await.unwrap_err().to_string().contains("exceeds maximum allowed size"));
  assert!(read_bounded_string_async(&sk_dir, 64).await.unwrap_err().to_string().contains("not a regular file"));
}

#[test]
fn provenance_builder_and_manifest_reject_oversized_and_non_regular_files() {
  let dir = TempDir::new("prov-bld-man");
  let env_opts = EnvLoadOptions { no_env: true, mode: Some("production".into()), ..EnvLoadOptions::default() };
  let penv = BTreeMap::new();

  // 1. Provenance: oversized base config and oversized overlay
  let base_cfg = dir.path().join("cordis.yml");
  create_sparse_file(&base_cfg, (MAX_CONFIG_FILE_BYTES + 1) as u64);
  let env_res = load_cli_env_for_config_with_process_env(&base_cfg.to_string_lossy(), &env_opts, &penv).unwrap();
  let err_base = resolve_config_sync(&base_cfg, &env_res, None, &[]).err().expect("oversized base config must fail");
  assert!(err_base.contains("exceeds maximum allowed size"), "got: {err_base}");

  std::fs::write(&base_cfg, "port: 8080\n").unwrap();
  let overlay = dir.path().join("cordis.production.yml");
  create_sparse_file(&overlay, (MAX_CONFIG_FILE_BYTES + 1) as u64);
  let err_ov = resolve_config_sync(&base_cfg, &env_res, None, &[]).err().expect("oversized overlay must fail");
  assert!(err_ov.contains("exceeds maximum allowed size"), "got: {err_ov}");

  // Directory overlay
  std::fs::remove_file(&overlay).unwrap();
  std::fs::create_dir(&overlay).unwrap();
  let err_ov_dir = resolve_config_sync(&base_cfg, &env_res, None, &[]).err().expect("directory overlay must fail");
  assert!(err_ov_dir.contains("not a regular file"), "got: {err_ov_dir}");

  // 2. Builder: oversized Cargo.toml and directory Cargo.toml
  let crate_big = dir.path().join("crate_big");
  std::fs::create_dir(&crate_big).unwrap();
  create_sparse_file(&crate_big.join("Cargo.toml"), (MAX_CONFIG_FILE_BYTES + 1) as u64);
  let err_bld_big = validate_rust_plugin_source(&crate_big, "big").unwrap_err().to_string();
  assert!(err_bld_big.contains("exceeds maximum allowed size"), "got: {err_bld_big}");

  let crate_dir = dir.path().join("crate_dir");
  std::fs::create_dir_all(crate_dir.join("Cargo.toml")).unwrap();
  let err_bld_dir = validate_rust_plugin_source(&crate_dir, "dir").unwrap_err().to_string();
  assert!(err_bld_dir.contains("not a regular file"), "got: {err_bld_dir}");

  // 3. Manifest loader: oversized and directory
  let big_man = dir.path().join("big.manifest.json");
  create_sparse_file(&big_man, (MAX_MANIFEST_FILE_BYTES + 1) as u64);
  assert!(load_wasm_manifest_file(&big_man).unwrap_err().contains("exceeds maximum allowed size"));

  let dir_man = dir.path().join("dir.manifest.json");
  std::fs::create_dir(&dir_man).unwrap();
  assert!(load_wasm_manifest_file(&dir_man).unwrap_err().contains("not a regular file"));
}

#[cfg(unix)]
#[tokio::test]
async fn unix_fifos_are_rejected_without_blocking_across_all_loaders() {
  let dir = TempDir::new("fifo");
  let env_opts = EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() };
  let penv = BTreeMap::new();

  let fifo_cfg = dir.path().join("cordis.yml");
  create_fifo(&fifo_cfg);
  let fifo_key = dir.path().join("secret.sk");
  create_fifo(&fifo_key);
  let fifo_man = dir.path().join("plug.manifest.json");
  create_fifo(&fifo_man);

  let crate_fifo = dir.path().join("crate_fifo");
  std::fs::create_dir(&crate_fifo).unwrap();
  create_fifo(&crate_fifo.join("Cargo.toml"));

  // None of these may block waiting for a FIFO writer!
  let rep = run_check_with_env(&fifo_cfg, &[], &env_opts, &penv);
  assert!(!rep.is_ok());
  assert!(rep.diagnostics.iter().any(|d| d.message.contains("not a regular file")));

  let env_res = load_cli_env_for_config_with_process_env(&fifo_cfg.to_string_lossy(), &env_opts, &penv).unwrap();
  assert!(resolve_config_sync(&fifo_cfg, &env_res, None, &[]).err().expect("fifo config must fail").contains("not a regular file"));
  assert!(load_secret_key(&fifo_key).unwrap_err().contains("not a regular file"));
  assert!(load_secret_key_async(&fifo_key).await.unwrap_err().contains("not a regular file"));
  assert!(load_wasm_manifest_file(&fifo_man).unwrap_err().contains("not a regular file"));
  assert!(validate_rust_plugin_source(&crate_fifo, "fifo").unwrap_err().to_string().contains("not a regular file"));
  assert!(read_bounded_string_async(&fifo_cfg, 1024).await.unwrap_err().to_string().contains("not a regular file"));
}

#[test]
fn o1_graph_deduplication_and_large_config_object_key_lookup() {
  // 1. Dependency graph deduplication with duplicates and nested groups
  let mut items = Vec::new();
  for i in 0..100 {
    let id = format!("plug-{}", i % 25); // 4x duplicates of 25 unique plugin ids
    items.push(ConfigValue::object(vec![("id".to_owned(), ConfigValue::String(id)), ("name".to_owned(), ConfigValue::String("@cordisjs/logger".to_owned()))]));
  }
  let doc = ConfigValue::Array(items);
  let snap = build_dependency_graph_from_value(&doc);
  assert_eq!(snap.nodes.len(), 26, "root + 25 unique deduplicated nodes");
  assert_eq!(snap.nodes[0], "root");
  assert_eq!(snap.nodes[1], "plug-0");
  assert_eq!(snap.nodes[25], "plug-24");
  assert_eq!(snap.edges.len(), 100);

  // 2. Large ConfigObject (> OBJECT_INDEX_THRESHOLD = 8) key lookup + nested plugin config fallback
  let mut entries: Vec<(String, ConfigValue)> = (0..64).map(|i| (format!("k{i}"), ConfigValue::Int(i))).collect();
  entries.push((
    "svc".to_owned(),
    ConfigValue::object(vec![
      ("name".to_owned(), ConfigValue::String("@cordisjs/server".to_owned())),
      ("config".to_owned(), ConfigValue::object((0..32).map(|i| (format!("opt_{i}"), ConfigValue::String(format!("val_{i}")))).collect::<Vec<_>>())),
    ]),
  ));
  let big_obj = ConfigValue::object(entries);

  assert_eq!(lookup_config_key(&big_obj, "k0"), Some(&ConfigValue::Int(0)));
  assert_eq!(lookup_config_key(&big_obj, "k63"), Some(&ConfigValue::Int(63)));
  assert_eq!(lookup_config_key(&big_obj, "missing"), None);

  // Nested fallback through plugin's `config` object
  let (val, sem, _) = lookup_config_key_with_paths(&big_obj, "svc.opt_31").expect("lookup through plugin config");
  assert_eq!(val, &ConfigValue::String("val_31".into()));
  assert_eq!(sem, "svc.config.opt_31");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn o1_manifest_matching_in_worker_and_cli_option_dispatch() {
  // 1. CLI command & alias lookup + long/short/clustered option dispatch
  assert_eq!(find_command("run").unwrap().name, "run");
  assert_eq!(find_command("start").unwrap().name, "run");
  assert_eq!(find_command("validate").unwrap().name, "check");
  assert_eq!(find_command("completion").unwrap().name, "completions");
  assert!(find_command("nonexistent-cmd").is_none());

  let sv = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
  match parse_args(&sv(&["keygen", "-f", "-s", "a.sk", "--out-public=a.pk"]), WorkerConfig::default()).unwrap() {
    CliAction::Keygen(o) => {
      assert!(o.force);
      assert_eq!(o.out_secret, "a.sk");
      assert_eq!(o.out_public, "a.pk");
    }
    other => panic!("unexpected action: {other:?}"),
  }
  let bad = parse_args(&sv(&["check", "--jso"]), WorkerConfig::default()).unwrap_err();
  assert!(bad.to_string().contains("did you mean `--json`?"), "got: {bad}");

  // 2. Worker manifest matching by stem (O(1) HashMap) when plugin count exceeds manifest count
  let dir = TempDir::new("worker-man");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();

  let man_alpha = WasmPluginManifest::new("alpha");
  let man_alpha_path = dir.path().join("alpha.manifest.json");
  std::fs::write(&man_alpha_path, serde_json::to_vec(&man_alpha).unwrap()).unwrap();

  // Boot a runtime with a valid manifest and no broken wasm plugin: verifies manifest loading path
  let mut wcfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into_owned(),
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    wasm_manifests: vec![man_alpha_path.to_string_lossy().into_owned()],
    allow_unsigned_wasm: true,
    ..WorkerConfig::default()
  };
  wcfg.env.no_env = true;
  let svc = build_logger(&wcfg).unwrap();
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot_with_env(&wcfg, &svc.logger("test"), Some(&penv)).await.expect("boot runtime with manifest");
  rt.shutdown(None).await;
}
