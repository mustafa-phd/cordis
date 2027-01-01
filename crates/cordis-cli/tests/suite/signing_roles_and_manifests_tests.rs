use crate::common::{TestProject, VALID_COMPONENT_WASM, assert_err_contains, build_static_plugin_wasm, no_env_opts, ps, sv, try_boot_runtime_with_trust_keys};
#[cfg(feature = "json")]
use cordis_cli::{CheckStatus, DoctorOptions, run_doctor};
use cordis_cli::{
  CliAction, KeygenOptions, KeygenOutput, KeygenRole, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions, WorkerConfig, build_runtime_trust_store, parse_args, run_keygen,
  run_sign_ledger, run_sign_wasm, run_verify_ledger, run_verify_wasm,
};
use cordis_integrity::{IntegrityError, IntegrityLedger, KeyRoles, MlDsa65Keypair, TrustStore, TrustStoreUpdate, blake3_hash};
use cordis_package_wasm::{WasmPluginManifest, encode_postcard, encode_wasm_envelope, sign_wasm_artifact, verify_wasm_envelope};
#[cfg(any(feature = "json", feature = "builder"))]
use cordis_package_wasm::{decode_wasm_envelope, manifest_canonical_digest, wasm_signature_sidecar_path};
use std::collections::BTreeMap;
#[cfg(any(feature = "json", feature = "builder"))]
use std::collections::HashSet;
use std::path::Path;
fn gen_key(dir: &TestProject, pfx: &str, role: KeygenRole, ts: Option<String>, force: bool) -> Result<KeygenOutput, String> {
  run_keygen(&KeygenOptions {
    out_secret: ps(dir.path().join(format!("{pfx}.sk"))),
    out_public: ps(dir.path().join(format!("{pfx}.pk"))),
    role,
    out_trust_store: ts,
    encrypt: false,
    password_stdin: false,
    force,
    json: false,
  })
}
fn sign_w(wasm: &Path, sk: &Path, out: Option<&Path>, name: Option<&str>, man: Option<&Path>) -> Result<cordis_cli::SignWasmOutput, String> {
  run_sign_wasm(&SignWasmOptions { wasm_path: ps(wasm), secret_key_path: ps(sk), out_path: out.map(ps), plugin_name: name.map(str::to_owned), manifest_path: man.map(ps), ..Default::default() })
}
fn verify_w(wasm: &Path, sig: Option<&Path>, ts: &Path, name: Option<&str>, man: Option<&Path>) -> Result<cordis_cli::VerifyWasmOutput, String> {
  run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(wasm), sig_path: sig.map(ps), trust_keys: vec![ps(ts)], plugin_name: name.map(str::to_owned), manifest_path: man.map(ps), ..Default::default() })
}
fn write_detached(dir: &TestProject, stem: &str, kp: &MlDsa65Keypair, bytes: &[u8], name: &str, sidecar: Option<&WasmPluginManifest>, write_sidecar: bool) -> std::path::PathBuf {
  let wp = dir.write_file(&format!("{stem}.wasm"), bytes);
  if write_sidecar && let Some(sc) = sidecar {
    dir.write_file(&format!("{stem}.wasm.postcard"), encode_postcard(sc).unwrap());
  }
  let env = sign_wasm_artifact(kp.secret_key(), bytes, Some(name.into()), sidecar).expect("sign detached");
  dir.write_file(&format!("{stem}.wasm.sig"), encode_wasm_envelope(&env).unwrap());
  wp
}
async fn boot_kp(cfg: &WorkerConfig, kp: &MlDsa65Keypair) -> Result<cordis_cli::NativeRuntime, cordis_cli::StartupError> {
  try_boot_runtime_with_trust_keys(cfg, Some(&BTreeMap::new()), std::slice::from_ref(kp.public_key())).await
}
fn wcfg(path: &Path, allow_unsigned_wasm: bool) -> WorkerConfig {
  WorkerConfig { path: ps(path), allow_unsigned_wasm, env: no_env_opts(), ..WorkerConfig::default() }
}
#[test]
fn cli_parses_keygen_role_trust_store_and_manifest_flags() {
  let CliAction::Keygen(o) = parse_args(&sv(&["keygen", "--role", "wasm-plugin", "--out-trust-store", "custom.trust.postcard"]), WorkerConfig::default()).unwrap() else { panic!("expected Keygen") };
  assert_eq!((o.role, o.out_trust_store.as_deref()), (KeygenRole::WasmPlugin, Some("custom.trust.postcard")));
  for (raw, exp) in [("wasm-plugin", KeygenRole::WasmPlugin), ("checkpoint", KeygenRole::Checkpoint), ("root", KeygenRole::Root), ("operational", KeygenRole::Operational)] {
    assert!(matches!(parse_args(&sv(&["keygen", "--role", raw]), WorkerConfig::default()).unwrap(), CliAction::Keygen(o) if o.role == exp));
  }
  assert_err_contains(parse_args(&sv(&["keygen", "--role", "bogus"]), WorkerConfig::default()), "invalid value `bogus` for `--role`");
  assert!(matches!(
    parse_args(&sv(&["sign-wasm", "p.wasm", "--key", "k.sk", "--manifest", "m.json"]), WorkerConfig::default()).unwrap(),
    CliAction::SignWasm(o) if o.manifest_path.as_deref() == Some("m.json")
  ));
  assert!(matches!(
    parse_args(&sv(&["verify-wasm", "p.wasm", "--trust-store", "t.trust.postcard", "--manifest", "m.postcard"]), WorkerConfig::default()).unwrap(),
    CliAction::VerifyWasm(o) if o.manifest_path.as_deref() == Some("m.postcard")
  ));
}
#[test]
fn keygen_role_scoped_trust_bundles_enforce_separation_of_duties() {
  let dir = TestProject::new("keygen-role-bundles");
  let wasm_path = dir.write_file("demo.wasm", VALID_COMPONENT_WASM);
  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"entry-0")).unwrap();
  let ledger_path = dir.write_file("audit.ledger", ledger.to_postcard().unwrap());
  let wasm_kg = gen_key(&dir, "wasm", KeygenRole::WasmPlugin, None, true).unwrap();
  let cp_kg = gen_key(&dir, "cp", KeygenRole::Checkpoint, None, true).unwrap();
  let custom_root_ts = dir.path().join("explicit-root.trust.postcard");
  let root_kg = gen_key(&dir, "root", KeygenRole::Root, Some(ps(&custom_root_ts)), true).unwrap();
  let (wasm_ts, cp_ts, root_ts) = (wasm_kg.trust_store_path.as_ref().unwrap(), cp_kg.trust_store_path.as_ref().unwrap(), root_kg.trust_store_path.as_ref().unwrap());
  assert_eq!(root_ts, &custom_root_ts);
  assert!(wasm_ts.is_file() && cp_ts.is_file() && root_ts.is_file());
  for (ts, id, role) in [(wasm_ts, wasm_kg.key_id, KeyRoles::WASM_PLUGIN), (cp_ts, cp_kg.key_id, KeyRoles::CHECKPOINT), (root_ts, root_kg.key_id, KeyRoles::ROOT)] {
    assert_eq!(cordis_package_wasm::load_trust_store_from_path(ts).unwrap().roles(&id), Some(role));
  }
  let (wasm_sig, cp_sig) = (dir.path().join("demo.wasm.sig"), dir.path().join("audit.ledger.sig"));
  for (kg, ts_path, exp_role) in [(&wasm_kg, wasm_ts, KeyRoles::WASM_PLUGIN), (&cp_kg, cp_ts, KeyRoles::CHECKPOINT), (&root_kg, root_ts, KeyRoles::ROOT)] {
    sign_w(&wasm_path, &kg.secret_key_path, Some(&wasm_sig), Some("demo"), None).unwrap();
    let wr = verify_w(&wasm_path, Some(&wasm_sig), ts_path, Some("demo"), None);
    if exp_role == KeyRoles::WASM_PLUGIN {
      assert!(wr.is_ok(), "{wr:?}");
    } else {
      let e = wr.unwrap_err();
      assert!(e.contains("lacks required role") || e.contains("WASM_PLUGIN"), "{e}");
    }
    run_sign_ledger(&SignLedgerOptions { ledger_path: ps(&ledger_path), secret_key_path: ps(&kg.secret_key_path), out_path: Some(ps(&cp_sig)), ..Default::default() }).unwrap();
    let lr = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ps(&ledger_path), sig_path: Some(ps(&cp_sig)), trust_keys: vec![ps(ts_path)], ..Default::default() });
    if exp_role == KeyRoles::CHECKPOINT {
      assert!(lr.is_ok(), "{lr:?}");
    } else {
      let e = lr.unwrap_err();
      assert!(e.contains("lacks required role") || e.contains("CHECKPOINT"), "{e}");
    }
    let sk = cordis_cli::load_secret_key(&kg.secret_key_path).unwrap();
    let mut store = cordis_package_wasm::load_trust_store_from_path(ts_path).unwrap();
    let next_store = store.clone();
    let update = TrustStoreUpdate::sign_deterministic(&sk, 1, 2_000, next_store).unwrap();
    let ur = store.apply_signed_update_at(&update, 1_000);
    if exp_role == KeyRoles::ROOT {
      assert_eq!(ur.unwrap(), kg.key_id);
      let lockout_update = TrustStoreUpdate::sign_deterministic(&sk, 2, 2_000, TrustStore::new()).unwrap();
      assert!(matches!(store.apply_signed_update_at(&lockout_update, 1_000), Err(IntegrityError::TrustStoreRootLockout { .. })));
    } else {
      assert_eq!(ur, Err(IntegrityError::UnauthorizedRole { key_id: kg.key_id, required: KeyRoles::ROOT, actual: exp_role }));
    }
  }
}
#[cfg(feature = "json")]
#[test]
fn sign_verify_and_doctor_bind_sidecar_manifests_and_reject_tamper_or_rename() {
  let dir = TestProject::new("sidecar-manifest-binding");
  let kg = gen_key(&dir, "plugin", KeygenRole::WasmPlugin, None, true).unwrap();
  let (sk, ts) = (kg.secret_key_path, kg.trust_store_path.unwrap());
  let wasm_path = dir.write_file("policy_plug.wasm", VALID_COMPONENT_WASM);
  let mut manifest = WasmPluginManifest::new("policy-plug");
  manifest.allowed_outbound_hosts = HashSet::from(["api.example.com".to_owned()]);
  let sidecar_path = dir.write_file("policy_plug.wasm.postcard", encode_postcard(&manifest).unwrap());
  let doc = |cfg: &Path| run_doctor(&DoctorOptions { path: ps(cfg), trust_keys: vec![ps(&ts)], env: no_env_opts(), ..Default::default() }, Some(&BTreeMap::new()), Some(dir.path()));
  let signed = sign_w(&wasm_path, &sk, None, None, None).unwrap();
  assert_eq!(signed.plugin_name, "policy-plug");
  assert_eq!(decode_wasm_envelope(&std::fs::read(&signed.signature_path).unwrap()).unwrap().body.manifest_digest, Some(manifest_canonical_digest(&manifest)));
  assert_eq!(verify_w(&wasm_path, None, &ts, None, None).unwrap().plugin_name.as_deref(), Some("policy-plug"));
  let cfg_path = dir.write_config("plugins:\n  - name: ./policy_plug.wasm\n");
  assert!(!doc(&cfg_path).has_failures());
  let mut tampered = manifest.clone();
  tampered.allowed_outbound_hosts.insert("evil.example.com".to_owned());
  std::fs::write(&sidecar_path, encode_postcard(&tampered).unwrap()).unwrap();
  assert!(verify_w(&wasm_path, None, &ts, None, None).unwrap_err().contains("manifest_digest"));
  let r = doc(&cfg_path);
  let pc = r.checks.iter().find(|c| c.name == "plugin:./policy_plug.wasm").unwrap();
  assert!(pc.status == CheckStatus::Fail && pc.message.contains("manifest_digest"));
  let renamed_wasm = dir.path().join("renamed_plug.wasm");
  std::fs::copy(&wasm_path, &renamed_wasm).unwrap();
  std::fs::copy(&signed.signature_path, wasm_signature_sidecar_path(&renamed_wasm)).unwrap();
  let vr = verify_w(&renamed_wasm, None, &ts, None, None).unwrap_err();
  assert!(vr.contains("mismatch") || vr.contains("renamed_plug"), "{vr}");
  let renamed_cfg = dir.write_file("renamed.yml", "plugins:\n  - name: ./renamed_plug.wasm\n");
  let dr = doc(&renamed_cfg);
  let rc = dr.checks.iter().find(|c| c.name == "plugin:./renamed_plug.wasm").unwrap();
  assert!(rc.status == CheckStatus::Fail && (rc.message.contains("mismatch") || rc.message.contains("renamed_plug")));
  let custom_man = dir.write_file("custom.manifest.json", serde_json::to_vec(&manifest).unwrap());
  let custom_wasm = dir.write_file("explicit_plug.wasm", VALID_COMPONENT_WASM);
  sign_w(&custom_wasm, &sk, None, None, Some(&custom_man)).unwrap();
  verify_w(&custom_wasm, None, &ts, None, Some(&custom_man)).unwrap();
  std::fs::write(&custom_man, serde_json::to_vec(&tampered).unwrap()).unwrap();
  assert_err_contains(verify_w(&custom_wasm, None, &ts, None, Some(&custom_man)), "manifest");
}
#[cfg(all(unix, feature = "builder"))]
#[tokio::test]
async fn build_sign_key_binds_sidecar_manifest_and_unselected_rejects_renamed_artifact() {
  use cordis_cli::{BuildRunOptions, DevExec, DevOptions, PluginBuildConfig, build_single_plugin_with_signing_and_env, load_secret_key, resolve_plugin_builds, run_dev};
  use std::sync::Arc;
  let dir = TestProject::new("build-sidecar-bind").with_dir("src_a").with_dir("src_b");
  let kg = gen_key(&dir, "build", KeygenRole::WasmPlugin, None, true).unwrap();
  let (sk, ts) = (kg.secret_key_path, kg.trust_store_path.unwrap());
  let stub = dir.write_file("stub.wasm", VALID_COMPONENT_WASM);
  let out_a = dir.path().join("plug_a.wasm");
  let mut man_a = WasmPluginManifest::new("plug-a");
  man_a.allowed_events = HashSet::from(["message".to_owned()]);
  dir.write_file("plug_a.wasm.postcard", encode_postcard(&man_a).unwrap());
  let cfg_a = PluginBuildConfig {
    id: Some("plug-a".into()),
    source: ps(dir.path().join("src_a")),
    toolchain: None,
    world: None,
    wit_dir: None,
    sign_key: None,
    watch: vec![],
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    build: vec!["sh".into(), "-c".into(), format!("cp '{}' '{}'", stub.display(), out_a.display())],
    output: "./plug_a.wasm".into(),
    artifact: None,
    allowed_crates: vec![],
  };
  let resolved = resolve_plugin_builds(dir.path(), &[cfg_a], &BuildRunOptions::default()).unwrap();
  build_single_plugin_with_signing_and_env(&resolved[0], Some(Arc::new(load_secret_key(&sk).unwrap())), None).await.unwrap();
  let sig_a = decode_wasm_envelope(&std::fs::read(wasm_signature_sidecar_path(&out_a)).unwrap()).unwrap();
  assert_eq!((sig_a.body.manifest_digest, sig_a.body.plugin_name.as_deref()), (Some(manifest_canonical_digest(&man_a)), Some("plug-a")));
  verify_w(&out_a, None, &ts, None, None).unwrap();
  let out_b = dir.path().join("plug_b.wasm");
  std::fs::copy(&out_a, &out_b).unwrap();
  std::fs::copy(wasm_signature_sidecar_path(&out_a), wasm_signature_sidecar_path(&out_b)).unwrap();
  let yml = dir.write_config(format!(
    "plugins:\n  - id: plug-a\n    name: ./plug_a.wasm\n    source: ./src_a\n    build: [sh, -c, \"cp '{}' '{}'\"]\n  - id: plug-b\n    name: ./plug_b.wasm\n    source: ./src_b\n    build: [sh, -c, \"cp '{}' '{}'\"]\n",
    stub.display(), out_a.display(), stub.display(), out_b.display()
  ));
  let dev_cfg = WorkerConfig { path: ps(&yml), trust_keys: vec![ps(&ts)], allow_unsigned_wasm: false, ..Default::default() };
  let err = run_dev(
    DevOptions {
      config: dev_cfg,
      build: BuildRunOptions { sign_key: Some(ps(&sk)), ..Default::default() },
      plugins: vec!["plug-a".into()],
      debounce_ms: 50,
      no_hmr: true,
      env: no_env_opts(),
      ..Default::default()
    },
    DevExec::default(),
    std::future::pending(),
  )
  .await
  .unwrap_err()
  .to_string();
  assert!(err.contains("plug-b"), "got: {err}");
}
#[test]
fn ephemeral_dev_keys_are_scoped_to_wasm_plugin_role_only() {
  let kp = MlDsa65Keypair::generate().unwrap();
  let key_id = kp.public_key().key_id();
  let mut store = build_runtime_trust_store(&[], std::slice::from_ref(kp.public_key()), None, None).unwrap().expect("trust store");
  assert_eq!(store.roles(&key_id), Some(KeyRoles::WASM_PLUGIN));
  let wasm_env = sign_wasm_artifact(kp.secret_key(), VALID_COMPONENT_WASM, Some("dev-plug".into()), None).unwrap();
  verify_wasm_envelope(&store, VALID_COMPONENT_WASM, &wasm_env, Some("dev-plug"), None).unwrap();
  let mut ledger = IntegrityLedger::new();
  ledger.append("dev", blake3_hash(b"x")).unwrap();
  let cp = ledger.sign_checkpoint(kp.secret_key()).unwrap();
  assert_eq!(
    ledger.verify_checkpoint(&cp, &cordis_integrity::VerifyPolicy::with_trust_store(&store).at(1_000)),
    Err(IntegrityError::UnauthorizedRole { key_id, required: KeyRoles::CHECKPOINT, actual: KeyRoles::WASM_PLUGIN })
  );
  let update = TrustStoreUpdate::sign_deterministic(kp.secret_key(), 1, 2_000, TrustStore::new()).unwrap();
  assert_eq!(store.apply_signed_update_at(&update, 1_000), Err(IntegrityError::UnauthorizedRole { key_id, required: KeyRoles::ROOT, actual: KeyRoles::WASM_PLUGIN }));
  let dir = TestProject::new("ephemeral-disjoint-role");
  let mut cp_only = TrustStore::new();
  cp_only.insert_with_roles(kp.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  let cp_path = dir.write_file("cp.trust.postcard", cp_only.to_postcard().unwrap());
  assert!(build_runtime_trust_store(&[ps(&cp_path)], std::slice::from_ref(kp.public_key()), None, None).unwrap_err().contains("disjoint roles"));
}
#[cfg(all(feature = "builder", feature = "hmr"))]
#[tokio::test]
async fn check_unselected_signed_rejects_corrupted_and_symlinked_sidecars() {
  use cordis_cli::{BuildRunOptions, DevExec, DevOptions, run_dev};
  let dir = TestProject::new("unselected-corrupt-symlink-sidecar").with_dir("src_a").with_dir("src_b");
  let kg = gen_key(&dir, "dev", KeygenRole::WasmPlugin, None, true).unwrap();
  let (sk, ts) = (kg.secret_key_path, kg.trust_store_path.unwrap());
  let (stub, out_a, out_b) = (dir.write_file("stub.wasm", VALID_COMPONENT_WASM), dir.write_file("plug_a.wasm", VALID_COMPONENT_WASM), dir.write_file("plug_b.wasm", VALID_COMPONENT_WASM));
  sign_w(&out_b, &sk, None, Some("plug-b"), None).unwrap();
  let yml = dir.write_config(format!(
    "plugins:\n  - id: plug-a\n    name: ./plug_a.wasm\n    source: ./src_a\n    build: [sh, -c, \"cp '{}' '{}'\"]\n  - id: plug-b\n    name: ./plug_b.wasm\n    source: ./src_b\n    build: [sh, -c, \"cp '{}' '{}'\"]\n",
    stub.display(), out_a.display(), stub.display(), out_b.display()
  ));
  let dev_cfg = WorkerConfig { path: ps(&yml), trust_keys: vec![ps(&ts)], allow_unsigned_wasm: false, ..Default::default() };
  let mk_dev = || DevOptions {
    config: dev_cfg.clone(),
    build: BuildRunOptions { sign_key: Some(ps(&sk)), ..Default::default() },
    plugins: vec!["plug-a".into()],
    debounce_ms: 50,
    no_hmr: true,
    env: no_env_opts(),
    ..Default::default()
  };
  let sidecar_b = dir.write_file("plug_b.wasm.postcard", b"not-valid-postcard-manifest");
  assert!(run_dev(mk_dev(), DevExec::default(), std::future::pending()).await.unwrap_err().to_string().contains("plug-b"));
  #[cfg(unix)]
  {
    let outside = dir.write_file("outside.postcard", encode_postcard(&WasmPluginManifest::new("plug-b")).unwrap());
    std::fs::remove_file(&sidecar_b).unwrap();
    std::os::unix::fs::symlink(&outside, &sidecar_b).unwrap();
    assert!(run_dev(mk_dev(), DevExec::default(), std::future::pending()).await.unwrap_err().to_string().contains("plug-b"));
  }
}
#[cfg(all(unix, feature = "builder"))]
#[tokio::test]
async fn check_unselected_signed_resolves_relative_config_and_trust_key_against_base_url() {
  use cordis_cli::{BuildRunOptions, DevExec, DevOptions, run_dev};
  let dir = TestProject::new("unselected-relative-base-url").with_dir("sub/src_a").with_dir("sub/src_b").with_dir("sub/keys");
  let trust_store_path = dir.path().join("sub/keys/dev.trust.postcard");
  let kg = gen_key(&dir, "dev", KeygenRole::WasmPlugin, Some(ps(&trust_store_path)), true).unwrap();
  let sk = kg.secret_key_path;
  let wasm_bytes = build_static_plugin_wasm(&[], &[]);
  let stub = dir.write_file("sub/stub.wasm", &wasm_bytes);
  let out_a = dir.write_file("sub/plug_a.wasm", &wasm_bytes);
  let out_b = dir.write_file("sub/plug_b.wasm", &wasm_bytes);
  sign_w(&out_b, &sk, None, Some("plug-b"), None).unwrap();
  dir.write_file(
    "sub/cordis.yml",
    format!(
      "- id: plug-a\n  name: ./plug_a.wasm\n  source: ./src_a\n  build: [sh, -c, \"cp '{}' '{}'\"]\n- id: plug-b\n  name: ./plug_b.wasm\n  source: ./src_b\n  build: [sh, -c, \"cp '{}' '{}'\"]\n",
      stub.display(),
      out_a.display(),
      stub.display(),
      out_b.display()
    ),
  );
  let dev_cfg = WorkerConfig {
    path: "sub/cordis.yml".into(),
    base_url: Some(ps(dir.path())),
    trust_keys: vec!["keys/dev.trust.postcard".into()],
    allow_unsigned_wasm: false,
    env: no_env_opts(),
    ..Default::default()
  };
  let mk_dev = || DevOptions {
    config: dev_cfg.clone(),
    build: BuildRunOptions { sign_key: Some(ps(&sk)), ..Default::default() },
    plugins: vec!["plug-a".into()],
    debounce_ms: 50,
    no_hmr: true,
    env: no_env_opts(),
    ..Default::default()
  };
  assert_eq!(run_dev(mk_dev(), DevExec::default(), std::future::ready(())).await.unwrap(), 0);
  let tampered = build_static_plugin_wasm(b"tampered", b"ev");
  std::fs::write(&out_b, &tampered).unwrap();
  assert!(run_dev(mk_dev(), DevExec::default(), std::future::pending()).await.unwrap_err().to_string().contains("plug-b"));
  std::fs::write(&out_b, &wasm_bytes).unwrap();
  std::fs::remove_file(wasm_signature_sidecar_path(&out_b)).unwrap();
  assert!(run_dev(mk_dev(), DevExec::default(), std::future::pending()).await.unwrap_err().to_string().contains("plug-b"));
}
#[cfg(feature = "builder")]
#[tokio::test]
async fn build_run_collects_and_deduplicates_per_plugin_sign_key_trust_keys() {
  use cordis_cli::{BuildOptions, BuildRunOptions, collect_build_trust_keys_for_options, load_cli_env_for_config};
  let dir = TestProject::new("build-run-per-plugin-sign-keys").with_dir("src_a").with_dir("src_b");
  let (kg_cli, kg_plug) = (gen_key(&dir, "cli", KeygenRole::WasmPlugin, None, true).unwrap(), gen_key(&dir, "plug", KeygenRole::WasmPlugin, None, true).unwrap());
  let yml = dir.write_config("plugins:\n  - id: plug-a\n    name: ./plug_a.wasm\n    source: ./src_a\n    sign_key: ./plug.sk\n    build: [sh, -c, \"true\"]\n  - id: plug-b\n    name: ./plug_b.wasm\n    source: ./src_b\n    sign_key: ./cli.sk\n    build: [sh, -c, \"true\"]\n");
  let env_res = load_cli_env_for_config(&ps(&yml), &no_env_opts(), Some(&BTreeMap::new())).unwrap();
  let opts = BuildOptions { path: ps(&yml), build: BuildRunOptions { sign_key: Some(ps(&kg_cli.secret_key_path)), ..Default::default() }, env: no_env_opts(), run: true, ..Default::default() };
  let key_ids: Vec<_> = collect_build_trust_keys_for_options(&opts, &env_res).await.unwrap().iter().map(|k| k.key_id()).collect();
  assert!(key_ids.len() == 2 && key_ids.contains(&kg_cli.key_id) && key_ids.contains(&kg_plug.key_id));
}
#[tokio::test]
async fn detached_wasm_sig_rejects_conflicting_inline_overlays_and_preserves_identical_overlays_in_strict_and_permissive_modes() {
  use cordis_package_wasm::{WasmManifestLimits, WasmResourceProfile};
  let dir = TestProject::new("detached-sig-inline-overlays");
  let (kp, wasm_bytes) = (MlDsa65Keypair::generate().unwrap(), build_static_plugin_wasm(&[], &[]));
  let mut sidecar = WasmPluginManifest::new("demo-plug").with_profile(WasmResourceProfile::Standard).with_limits(WasmManifestLimits {
    max_memory_bytes: Some(4 * 1024 * 1024),
    max_provided_services: Some(2),
    ..Default::default()
  });
  sidecar.allowed_events.insert("safe:event".into());
  sidecar.allowed_provides.insert("custom:safe".into());
  assert!(sidecar.signature.is_none());
  write_detached(&dir, "demo", &kp, &wasm_bytes, "demo-plug", Some(&sidecar), true);
  let cfg_path = dir.path().join("cordis.yml");
  let bad_cases = [
    ("limits", "- id: demo-plug\n  name: ./demo.wasm\n  limits:\n    max_memory_bytes: 8388608\n"),
    ("events", "- id: demo-plug\n  name: ./demo.wasm\n  events:\n    - evil:event\n"),
    ("inject", "- id: demo-plug\n  name: ./demo.wasm\n  inject:\n    - std:http\n"),
    ("profile", "- id: demo-plug\n  name: ./demo.wasm\n  profile: polyglot\n"),
    ("allowed_provides", "- id: demo-plug\n  name: ./demo.wasm\n  allowed_provides:\n    - custom:evil\n"),
    ("max_provided_services", "- id: demo-plug\n  name: ./demo.wasm\n  max_provided_services: 9\n"),
    #[cfg(feature = "template")]
    ("intercept.template", "- id: demo-plug\n  name: ./demo.wasm\n  intercept:\n    template: tenant_a\n"),
  ];
  let matching_yml = format!(
    "- id: demo-plug\n  name: ./demo.wasm\n  profile: standard\n  events:\n    - safe:event\n  allowed_provides:\n    - custom:safe\n  limits:\n    max_memory_bytes: 4194304\n    max_provided_services: 2\n  blake3: {}\n",
    blake3_hash(&wasm_bytes).to_hex()
  );
  for allow in [false, true] {
    for (label, yml) in bad_cases {
      std::fs::write(&cfg_path, yml).unwrap();
      let err = boot_kp(&wcfg(&cfg_path, allow), &kp).await.err().unwrap_or_else(|| panic!("allow={allow} {label} must fail")).to_string();
      assert!(err.contains("signed sidecar") && err.contains("detached signature"), "allow={allow} {label}: {err}");
    }
    std::fs::write(&cfg_path, &matching_yml).unwrap();
    let rt = boot_kp(&wcfg(&cfg_path, allow), &kp).await.unwrap_or_else(|e| panic!("allow={allow} matching must succeed: {e}"));
    let active = rt.include().wasm_plugins().all();
    assert_eq!((active.len(), active[0].signer_key_id, active[0].manifest.limits.as_ref().and_then(|l| l.max_memory_bytes)), (1, Some(kp.public_key().key_id()), Some(4 * 1024 * 1024)));
    rt.shutdown().await;
  }
  #[cfg(feature = "template")]
  {
    let mut tpl_sidecar = sidecar;
    tpl_sidecar.inject.insert("std:template".into());
    write_detached(&dir, "demo", &kp, &wasm_bytes, "demo-plug", Some(&tpl_sidecar), true);
    dir.write_config("- id: demo-plug\n  name: ./demo.wasm\n  intercept:\n    template: tenant_a\n");
    let ctx = cordis_core::Context::new();
    let _g = ctx.provide(std::sync::Arc::new(cordis_template::TemplateService::with_config(cordis_template::TemplateConfig::default()))).unwrap();
    let loader = cordis_package_wasm::WasmPluginLoader::with_profile(WasmResourceProfile::Standard).unwrap().with_trusted_key(kp.public_key().clone()).with_module_root(dir.path());
    let (fs, _m) = dir.local_fs();
    let inc =
      cordis_cli::Include::start_with_wasm_loader(ctx, fs, cordis_cli::IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, cordis_cli::ComponentMap::new(), loader).await.unwrap();
    inc.settle().await.unwrap();
    inc.dispose().await.unwrap();
  }
}
#[cfg(feature = "json")]
#[tokio::test]
async fn detached_wasm_sig_rejects_cli_manifest_override_and_wasm_inject_and_protects_capabilities() {
  use cordis_cli::resolve_worker_wasm_capabilities;
  let dir = TestProject::new("detached-sig-cli-flags");
  let (kp, wasm_bytes) = (MlDsa65Keypair::generate().unwrap(), build_static_plugin_wasm(&[], &[]));
  let mut sidecar = WasmPluginManifest::new("cli-plug");
  sidecar.allowed_events.insert("safe:event".into());
  write_detached(&dir, "cli_plug", &kp, &wasm_bytes, "cli-plug", Some(&sidecar), true);
  let (cfg_path, empty_cfg) = (dir.write_config("- id: cli-plug\n  name: ./cli_plug.wasm\n"), dir.write_file("empty.yml", "[]\n"));
  let mut bad_man = sidecar.clone();
  bad_man.allowed_events.insert("evil:event".into());
  let (bad_p, same_p) = (dir.write_file("bad.manifest.json", serde_json::to_vec(&bad_man).unwrap()), dir.write_file("same.manifest.json", serde_json::to_vec(&sidecar).unwrap()));
  for allow in [false, true] {
    let err = boot_kp(&WorkerConfig { base_url: Some(ps(dir.path())), wasm_manifests: vec![ps(&bad_p)], ..wcfg(&cfg_path, allow) }, &kp).await.err().unwrap().to_string();
    assert!(err.contains("signed sidecar") && err.contains("detached signature"), "{err}");
    boot_kp(&WorkerConfig { base_url: Some(ps(dir.path())), wasm_manifests: vec![ps(&same_p)], ..wcfg(&cfg_path, allow) }, &kp).await.unwrap().shutdown().await;
    for extra in [vec![], vec![ps(&same_p)]] {
      let err = boot_kp(
        &WorkerConfig { base_url: Some(ps(dir.path())), wasm_plugins: vec!["./cli_plug.wasm".into()], wasm_manifests: extra, wasm_inject: vec!["std:http".into()], ..wcfg(&empty_cfg, allow) },
        &kp,
      )
      .await
      .err()
      .unwrap()
      .to_string();
      assert!(err.contains("signed sidecar") && err.contains("detached signature"), "{err}");
    }
  }
  let tree = vec![crate::common::cfg_val!({ "plugins": [{ "id": "cli-plug", "name": "./cli_plug.wasm", "events": ["escalated:event"], "inject": ["std:http"] }] })];
  let policy = resolve_worker_wasm_capabilities(&["cli-injected-svc".to_owned()], &[], &tree, &std::collections::HashMap::new(), &[(Some("cli-plug".to_owned()), sidecar.clone())]).unwrap();
  let caps = &policy.per_plugin_ceilings().unwrap()["cli-plug"];
  assert!(
    caps.allowed_events().contains("safe:event")
      && !caps.allowed_events().contains("escalated:event")
      && !caps.allowed_inject().contains("std:http")
      && !caps.allowed_inject().contains("cli-injected-svc")
  );
  #[cfg(unix)]
  {
    let sym = TestProject::new("detached-sig-symlink");
    sym.write_file("plug.wasm", &wasm_bytes);
    sym.write_file("plug.wasm.postcard", encode_postcard(&sidecar).unwrap());
    let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("cli-plug".into()), Some(&sidecar)).unwrap();
    let outside = sym.write_file("outside.sig", encode_wasm_envelope(&env).unwrap());
    std::os::unix::fs::symlink(&outside, sym.path().join("plug.wasm.sig")).unwrap();
    let scfg = sym.write_config("- id: cli-plug\n  name: ./plug.wasm\n");
    assert!(try_boot_runtime_with_trust_keys(&wcfg(&scfg, true), Some(&BTreeMap::new()), &[]).await.err().unwrap().to_string().contains("symlink rejected"));
  }
}
#[cfg(feature = "hmr")]
#[tokio::test]
async fn detached_wasm_sig_hmr_reload_enforces_overlay_immutability_in_strict_and_permissive_modes() {
  use cordis_cli::{ReloadEvent, WasmHmr};
  let dir = TestProject::new("detached-sig-hmr");
  let (kp, wasm_bytes) = (MlDsa65Keypair::generate().unwrap(), build_static_plugin_wasm(&[], &[]));
  let mut sidecar = WasmPluginManifest::new("hmr-plug");
  sidecar.allowed_events.insert("safe:event".into());
  let wasm_path = write_detached(&dir, "hmr_plug", &kp, &wasm_bytes, "hmr-plug", Some(&sidecar), true);
  let cfg_path = dir.write_config("- id: hmr-plug\n  name: ./hmr_plug.wasm\n  events:\n    - safe:event\n");
  for allow in [false, true] {
    let rt = boot_kp(&wcfg(&cfg_path, allow), &kp).await.unwrap();
    let active = rt.include().wasm_plugins().all().into_iter().next().unwrap();
    let hmr = WasmHmr::with_defaults(rt.ctx().clone(), rt.wasm_loader().clone());
    let mut bad_rc = active.reload_context.clone().unwrap();
    bad_rc.decl = crate::common::cfg_val!({ "id": "hmr-plug", "name": "./hmr_plug.wasm", "events": ["evil:event"] });
    hmr.register_with_reload_context(&wasm_path, active.component.clone(), (*active.manifest).clone(), Some(active.observer.clone()), Some(bad_rc)).unwrap();
    let ReloadEvent::Failed { error, .. } = hmr.reload_path(&wasm_path).await else { panic!("expected HMR reload to fail") };
    assert!(error.message.contains("signed sidecar") && error.message.contains("detached signature"), "{}", error.message);
    hmr.register_with_reload_context(&wasm_path, active.component.clone(), (*active.manifest).clone(), Some(active.observer.clone()), active.reload_context.clone()).unwrap();
    assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Reloaded { plugin_name, .. } if plugin_name == "hmr-plug"));
    hmr.dispose();
    rt.shutdown().await;
  }
}
#[cfg(feature = "hmr")]
#[tokio::test]
async fn unsigned_plugin_overlays_and_hmr_reload_continue_working_without_regressions() {
  use cordis_cli::{ReloadEvent, WasmHmr};
  use cordis_package_wasm::WasmManifestLimits;
  let dir = TestProject::new("unsigned-overlays-regression");
  let wasm_path = dir.write_file("unsigned.wasm", build_static_plugin_wasm(&[], &[]));
  let mut sidecar = WasmPluginManifest::new("unsigned-plug").with_limits(WasmManifestLimits { max_memory_bytes: Some(2 * 1024 * 1024), ..Default::default() });
  sidecar.allowed_events.insert("base:event".into());
  dir.write_file("unsigned.wasm.postcard", encode_postcard(&sidecar).unwrap());
  let cfg_path = dir.write_config("- id: unsigned-plug\n  name: ./unsigned.wasm\n  events:\n    - override:event\n  limits:\n    max_memory_bytes: 4194304\n");
  let rt = try_boot_runtime_with_trust_keys(&wcfg(&cfg_path, true), Some(&BTreeMap::new()), &[]).await.unwrap();
  let active = rt.include().wasm_plugins().all().into_iter().next().unwrap();
  assert!(active.manifest.allowed_events.contains("override:event") && active.manifest.limits.as_ref().and_then(|l| l.max_memory_bytes) == Some(4 * 1024 * 1024));
  #[cfg(feature = "template")]
  {
    dir.write_file("tpl.yml", "- id: unsigned-plug\n  name: ./unsigned.wasm\n  intercept:\n    template: tenant_a\n");
    let ctx = cordis_core::Context::new();
    let _g = ctx.provide(std::sync::Arc::new(cordis_template::TemplateService::with_config(cordis_template::TemplateConfig::default()))).unwrap();
    let loader = crate::common::allow_unsigned_wasm_loader().with_module_root(dir.path()).with_allowed_inject(["std:template"]);
    let (fs, _m) = dir.local_fs();
    let inc = cordis_cli::Include::start_with_wasm_loader(ctx, fs, cordis_cli::IncludeConfig { path: "tpl.yml".into(), ..Default::default() }, cordis_cli::ComponentMap::new(), loader).await.unwrap();
    inc.settle().await.unwrap();
    assert!(inc.wasm_plugins().all()[0].manifest.inject.contains("std:template"));
    inc.dispose().await.unwrap();
  }
  let hmr = WasmHmr::with_defaults(rt.ctx().clone(), rt.wasm_loader().clone());
  hmr.register_with_reload_context(&wasm_path, active.component.clone(), (*active.manifest).clone(), Some(active.observer.clone()), active.reload_context.clone()).unwrap();
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Reloaded { plugin_name, .. } if plugin_name == "unsigned-plug"));
  hmr.dispose();
  rt.shutdown().await;
  let empty_cfg = dir.write_file("empty.yml", "[]\n");
  let cfg_cli = WorkerConfig { base_url: Some(ps(dir.path())), wasm_plugins: vec!["./unsigned.wasm".into()], wasm_inject: vec!["std:logger".into()], ..wcfg(&empty_cfg, true) };
  let rt_cli = try_boot_runtime_with_trust_keys(&cfg_cli, Some(&BTreeMap::new()), &[]).await.unwrap();
  assert!(rt_cli.include().wasm_plugins().all()[0].manifest.inject.contains("std:logger"));
  rt_cli.shutdown().await;
}
#[tokio::test]
async fn detached_sig_bare_wasm_rejects_inline_overlays_and_pins_deny_all_ceiling() {
  let dir = TestProject::new("detached-sig-bare-wasm");
  let (kp, wasm_bytes) = (MlDsa65Keypair::generate().unwrap(), build_static_plugin_wasm(&[], &[]));
  write_detached(&dir, "bare_plug", &kp, &wasm_bytes, "bare_plug", None, false);
  for (label, yaml) in [
    ("events", "- id: bare_plug\n  name: ./bare_plug.wasm\n  events:\n    - evil:event\n"),
    ("inject", "- id: bare_plug\n  name: ./bare_plug.wasm\n  inject:\n    - std:http\n"),
    ("profile", "- id: bare_plug\n  name: ./bare_plug.wasm\n  profile: polyglot\n"),
    ("fs_root", "- id: bare_plug\n  name: ./bare_plug.wasm\n  fs_root: ./data\n"),
  ] {
    let cfg_path = dir.write_file(&format!("bad_{label}.yml"), yaml);
    for allow in [false, true] {
      let err = boot_kp(&wcfg(&cfg_path, allow), &kp).await.err().unwrap().to_string();
      assert!(err.contains("INVALID_WASM_MANIFEST") && err.contains("detached signature"), "{label} allow={allow}: {err}");
    }
  }
  let clean_cfg = dir.write_file("clean.yml", "- id: bare_plug\n  name: ./bare_plug.wasm\n");
  let rt = boot_kp(&WorkerConfig { wasm_inject: vec!["std:http".into()], ..wcfg(&clean_cfg, false) }, &kp).await.unwrap();
  let active = &rt.include().wasm_plugins().all()[0];
  assert!(active.manifest.inject.is_empty() && active.manifest.allowed_events.is_empty());
  assert!(rt.wasm_loader().capability_ceiling().per_plugin_ceilings().unwrap()["bare_plug"].allowed_inject().is_empty());
  rt.shutdown().await;
}
#[tokio::test]
async fn query_and_fragment_specifiers_pin_verified_boot_and_reject_inline_widening() {
  let dir = TestProject::new("detached-sig-query-fragment");
  let (kp, wasm_bytes) = (MlDsa65Keypair::generate().unwrap(), build_static_plugin_wasm(&[], &[]));
  let mut sidecar = WasmPluginManifest::new("qplug");
  sidecar.allowed_events.insert("safe:event".into());
  write_detached(&dir, "qplug", &kp, &wasm_bytes, "qplug", Some(&sidecar), true);
  for (tag, spec) in [("query", "./qplug.wasm?v=1"), ("fragment", "./qplug.wasm#primary")] {
    let bad = dir.write_file(&format!("bad_{tag}.yml"), format!("- id: qplug\n  name: \"{spec}\"\n  events:\n    - evil:event\n"));
    let err = boot_kp(&wcfg(&bad, false), &kp).await.err().unwrap().to_string();
    assert!(err.contains("INVALID_WASM_MANIFEST") && err.contains("detached signature"), "{tag}: {err}");
    let good = dir.write_file(&format!("good_{tag}.yml"), format!("- id: qplug\n  name: \"{spec}\"\n"));
    let rt = boot_kp(&WorkerConfig { wasm_inject: vec!["std:http".into()], ..wcfg(&good, false) }, &kp).await.unwrap();
    let ceil = &rt.wasm_loader().capability_ceiling().per_plugin_ceilings().unwrap()["qplug"];
    assert!(ceil.allowed_events().contains("safe:event") && !ceil.allowed_inject().contains("std:http"));
    rt.shutdown().await;
  }
  let (empty, man_p) = (dir.write_file("empty.yml", "[]\n"), dir.write_file("cli_qplug.postcard", encode_postcard(&sidecar).unwrap()));
  let cfg =
    WorkerConfig { base_url: Some(ps(dir.path())), wasm_plugins: vec!["./qplug.wasm?v=1".into()], wasm_manifests: vec![ps(&man_p)], wasm_inject: vec!["std:http".into()], ..wcfg(&empty, false) };
  let err = boot_kp(&cfg, &kp).await.err().unwrap().to_string();
  assert!(err.contains("signed sidecar") && err.contains("detached signature"), "{err}");
}
#[tokio::test]
async fn cli_wasm_manifest_with_wasm_inject_stays_immutable_for_detached_signed_and_injects_unsigned() {
  let dir = TestProject::new("cli-manifest-inject-mixed");
  let (kp, wasm_bytes) = (MlDsa65Keypair::generate().unwrap(), build_static_plugin_wasm(&[], &[]));
  let mut man_a = WasmPluginManifest::new("signed-a");
  man_a.allowed_events.insert("a:event".into());
  write_detached(&dir, "signed_no_sc", &kp, &wasm_bytes, "signed-a", Some(&man_a), false);
  let man_a_p = dir.write_file("a.postcard", encode_postcard(&man_a).unwrap());
  let mut man_b = WasmPluginManifest::new("signed-b");
  man_b.allowed_events.insert("b:event".into());
  write_detached(&dir, "signed_with_sc", &kp, &wasm_bytes, "signed-b", Some(&man_b), true);
  let man_b_p = dir.write_file("b.postcard", encode_postcard(&man_b).unwrap());
  dir.write_file("unsigned_c.wasm", &wasm_bytes);
  let man_c_p = dir.write_file("c.postcard", encode_postcard(&WasmPluginManifest::new("unsigned-c")).unwrap());
  let cfg_path = dir.write_config("- id: signed-a\n  name: ./signed_no_sc.wasm\n- id: signed-b\n  name: ./signed_with_sc.wasm\n- id: unsigned-c\n  name: ./unsigned_c.wasm\n");
  let cfg = WorkerConfig { base_url: Some(ps(dir.path())), wasm_manifests: vec![ps(&man_a_p), ps(&man_b_p), ps(&man_c_p)], wasm_inject: vec!["std:logger".into()], ..wcfg(&cfg_path, true) };
  let rt = boot_kp(&cfg, &kp).await.unwrap();
  let active: std::collections::HashMap<_, _> = rt.include().wasm_plugins().all().into_iter().map(|p| (p.manifest.name.clone(), p)).collect();
  let ceilings = rt.wasm_loader().capability_ceiling().per_plugin_ceilings().unwrap();
  assert!(!active["signed-a"].manifest.inject.contains("std:logger") && !active["signed-b"].manifest.inject.contains("std:logger") && active["unsigned-c"].manifest.inject.contains("std:logger"));
  assert!(
    !ceilings["signed-a"].allowed_inject().contains("std:logger") && !ceilings["signed-b"].allowed_inject().contains("std:logger") && ceilings["unsigned-c"].allowed_inject().contains("std:logger")
  );
  rt.shutdown().await;
}
#[tokio::test]
async fn tampered_or_unreadable_sidecar_manifest_fails_closed_at_boot() {
  let dir = TestProject::new("sidecar-fail-closed");
  let kp = MlDsa65Keypair::generate().unwrap();
  dir.write_file("plug.wasm", build_static_plugin_wasm(&[], &[]));
  let cfg_path = dir.write_config("- id: plug\n  name: ./plug.wasm\n");
  let cfg = wcfg(&cfg_path, true);
  dir.write_file("plug.wasm.postcard", b"not-valid-postcard-bytes");
  let err = boot_kp(&cfg, &kp).await.err().unwrap().to_string();
  assert!(err.contains("sidecar") || err.contains("postcard") || err.contains("manifest") || err.contains("decode"), "{err}");
  dir.remove_file("plug.wasm.postcard");
  dir.write_file("plug.wasm.sig", b"corrupted-signature-envelope");
  let err2 = boot_kp(&cfg, &kp).await.err().unwrap().to_string();
  assert!(err2.contains("signature") || err2.contains("decode"), "{err2}");
}
#[test]
fn keygen_atomic_write_refuses_symlinks_and_existing_without_force() {
  let dir = TestProject::new("keygen-atomic-capdir");
  let out = gen_key(&dir, "id.ml-dsa-65", KeygenRole::WasmPlugin, None, false).unwrap();
  assert_eq!(out.secret_key_path, dir.path().join("id.ml-dsa-65.sk"));
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::symlink_metadata(&out.secret_key_path).unwrap().permissions().mode() & 0o777, 0o600);
  }
  let err = gen_key(&dir, "id.ml-dsa-65", KeygenRole::WasmPlugin, None, false).unwrap_err();
  assert!(err.contains("existing") && err.contains("--force"), "{err}");
  #[cfg(unix)]
  {
    let target = dir.write_file("victim.txt", "do-not-overwrite");
    std::os::unix::fs::symlink(&target, dir.path().join("sym.sk")).unwrap();
    assert!(gen_key(&dir, "sym", KeygenRole::WasmPlugin, None, true).unwrap_err().contains("symlink"));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "do-not-overwrite");
  }
}
#[cfg(unix)]
#[test]
fn sign_and_verify_ledger_round_trip_at_non_utf8_unix_path_without_out_or_sig() {
  use cordis_cli::{run_sign_ledger_at, run_verify_ledger_at};
  use std::ffi::OsString;
  use std::os::unix::ffi::{OsStrExt, OsStringExt};
  let dir = TestProject::new("non-utf8-ledger-sidecar");
  let kg = gen_key(&dir, "cp", KeygenRole::Checkpoint, None, true).unwrap();
  let ts = kg.trust_store_path.as_ref().unwrap();
  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"non-utf8-entry")).unwrap();
  let non_utf8_name = OsString::from_vec(b"audit-\xff\xfe.ledger".to_vec());
  let ledger_path = dir.path().join(&non_utf8_name);
  std::fs::write(&ledger_path, ledger.to_postcard().unwrap()).unwrap();
  let expected_sig = cordis_integrity::LedgerCheckpoint::sidecar_path_for(&ledger_path);
  let signed = run_sign_ledger_at(&ledger_path, &kg.secret_key_path, None).unwrap();
  let mut expected_sig_bytes = ledger_path.as_os_str().as_bytes().to_vec();
  expected_sig_bytes.extend_from_slice(b".sig");
  assert_eq!(signed.signature_path, expected_sig);
  assert_eq!(signed.signature_path.as_os_str().as_bytes(), expected_sig_bytes.as_slice());
  assert!(signed.signature_path.is_file(), "default sidecar must be created at exact raw OsString bytes + .sig");
  let verified = run_verify_ledger_at(&ledger_path, None, &[ps(ts)]).unwrap();
  assert_eq!(verified.signature_path.as_deref(), Some(signed.signature_path.as_path()));
  assert_eq!(verified.signer_key_id, Some(kg.key_id));
  assert_eq!(verified.entry_count, 1);
}
#[cfg(feature = "json")]
#[test]
fn manifest_compile_emits_postcard_sidecar_and_loads_yaml_manifests_end_to_end() {
  use cordis_cli::{ManifestAction, load_wasm_manifest_file, run_manifest, show_command_help};
  let dir = TestProject::new("manifest-yaml-and-postcard");
  for sub in ["manifest compile", "manifest inspect", "manifest validate"] {
    let help = show_command_help(sub).unwrap();
    assert!(help.contains("JSON") && help.contains("YAML") && help.contains("postcard"), "{sub} help: {help}");
  }
  let yaml_body = "name: yaml-plug\ninject:\n  - std:logger\nallowed_events:\n  - message\nallowed_provides:\n  - yaml-plug\n";
  for (src_name, expected_out) in
    [("alpha.manifest.json", "alpha.manifest.postcard"), ("beta.manifest.yaml", "beta.manifest.postcard"), ("gamma.MANIFEST.YML", "gamma.manifest.postcard"), ("delta.yml", "delta.manifest.postcard")]
  {
    let src_path =
      if src_name.ends_with(".json") { dir.write_file(src_name, r#"{"name":"json-plug","inject":["std:logger"],"allowed_events":["message"]}"#) } else { dir.write_file(src_name, yaml_body) };
    let out_msg = run_manifest(&ManifestAction::Compile { input_path: ps(&src_path), out_path: None }).unwrap();
    let expected_path = dir.path().join(expected_out);
    assert!(expected_path.is_file(), "expected default output {expected_out} (output: {out_msg})");
    let loaded = load_wasm_manifest_file(&expected_path).unwrap();
    assert!(loaded.inject.contains("std:logger") && loaded.allowed_events.contains("message"));
  }
  // Explicit --out is preserved verbatim.
  let yaml_path = dir.write_file("explicit.yaml", yaml_body);
  let custom_out = dir.path().join("custom/out.bin");
  std::fs::create_dir_all(custom_out.parent().unwrap()).unwrap();
  run_manifest(&ManifestAction::Compile { input_path: ps(&yaml_path), out_path: Some(ps(&custom_out)) }).unwrap();
  assert!(custom_out.is_file() && load_wasm_manifest_file(&custom_out).unwrap().name == "yaml-plug");
  // Validate and inspect accept .yaml and .yml directly.
  assert!(run_manifest(&ManifestAction::Validate { path: ps(&yaml_path), json: false }).unwrap().contains("OK:"));
  assert!(run_manifest(&ManifestAction::Inspect { path: ps(&yaml_path), json: false }).unwrap().contains("yaml-plug"));
  // Compiled default .manifest.postcard is automatically discovered by find_wasm_sidecar_manifest, sign-wasm, and verify-wasm.
  let kg = gen_key(&dir, "yaml-signer", KeygenRole::WasmPlugin, None, true).unwrap();
  let (sk, ts) = (kg.secret_key_path, kg.trust_store_path.unwrap());
  let demo_wasm = dir.write_file("beta.wasm", VALID_COMPONENT_WASM);
  let discovered = cordis_package_wasm::find_wasm_sidecar_manifest(&demo_wasm).expect("discover beta.manifest.postcard");
  assert_eq!(discovered, dir.path().join("beta.manifest.postcard"));
  let signed = sign_w(&demo_wasm, &sk, None, None, None).unwrap();
  assert_eq!(signed.plugin_name, "yaml-plug");
  assert_eq!(verify_w(&demo_wasm, None, &ts, None, None).unwrap().plugin_name.as_deref(), Some("yaml-plug"));
  // --manifest also accepts YAML directly for sign-wasm / verify-wasm.
  let direct_wasm = dir.write_file("direct.wasm", VALID_COMPONENT_WASM);
  sign_w(&direct_wasm, &sk, None, None, Some(&yaml_path)).unwrap();
  assert_eq!(verify_w(&direct_wasm, None, &ts, None, Some(&yaml_path)).unwrap().plugin_name.as_deref(), Some("yaml-plug"));
  // Malformed YAML returns line:column diagnostics.
  let bad_yaml = dir.write_file("broken.yaml", "name: ok\ninject:\n  - [unterminated\n");
  let bad_err = load_wasm_manifest_file(&bad_yaml).unwrap_err();
  assert!(bad_err.contains("invalid YAML manifest") && bad_err.contains(':'), "expected line:col diagnostic, got: {bad_err}");
  // Schema validation still runs on YAML manifests (e.g. invalid expected_blake3 and empty inject rejected).
  let bad_cap = dir.write_file("bad_cap.yml", "name: bad-cap\nexpected_blake3: not-a-hex-digest\n");
  assert_err_contains(load_wasm_manifest_file(&bad_cap), "invalid manifest");
  let bad_inj = dir.write_file("bad_inj.yml", "name: bad-inj\ninject:\n  - \"\"\n");
  assert_err_contains(load_wasm_manifest_file(&bad_inj), "invalid manifest");
}
#[cfg(not(feature = "json"))]
#[test]
fn yaml_manifest_loads_without_json_feature_while_json_still_requires_it() {
  let dir = TestProject::new("yaml-manifest-no-json");
  let yaml_path = dir.write_file("demo.yaml", "name: demo\ninject:\n  - std:logger\nallowed_events:\n  - message\n");
  let loaded = cordis_cli::load_wasm_manifest_file(&yaml_path).expect("YAML manifest must load without json feature");
  assert_eq!(loaded.name, "demo");
  assert!(loaded.inject.contains("std:logger") && loaded.allowed_events.contains("message"));
  let json_path = dir.write_file("demo.json", r#"{"name":"demo"}"#);
  assert_err_contains(cordis_cli::load_wasm_manifest_file(&json_path), "requires the `json` feature");
}

#[test]
fn verify_wasm_enforces_expected_blake3_and_explicit_manifest_binding() {
  let dir = TestProject::new("verify-wasm-blake3-and-explicit-manifest");
  let kg = gen_key(&dir, "verify-signer", KeygenRole::WasmPlugin, None, true).unwrap();
  let (sk, ts) = (kg.secret_key_path, kg.trust_store_path.unwrap());

  // 1. Detached-signed WASM without manifest_digest in signature, verified with explicit --manifest must fail.
  let wasm_detached = dir.write_file("detached.wasm", VALID_COMPONENT_WASM);
  sign_w(&wasm_detached, &sk, None, Some("detached-plug"), None).unwrap();
  let explicit_manifest = dir.write_file("explicit.yaml", "name: detached-plug\n");
  assert_err_contains(verify_w(&wasm_detached, None, &ts, None, Some(&explicit_manifest)), "manifest");

  // 2. Manifest with mismatched expected_blake3 must fail verify_wasm even when signature & manifest digest match.
  let wasm_mismatch = dir.write_file("mismatch.wasm", VALID_COMPONENT_WASM);
  let wrong_hash = "0".repeat(64);
  let bad_hash_manifest = dir.write_file("mismatch.yaml", format!("name: mismatch-plug\nexpected_blake3: \"{wrong_hash}\"\n"));
  sign_w(&wasm_mismatch, &sk, None, None, Some(&bad_hash_manifest)).unwrap();
  assert_err_contains(verify_w(&wasm_mismatch, None, &ts, None, Some(&bad_hash_manifest)), "BLAKE3 artifact digest mismatch");

  // 3. Manifest with matching expected_blake3 succeeds.
  let actual_hash = blake3_hash(VALID_COMPONENT_WASM).as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
  let good_hash_manifest = dir.write_file("good.yaml", format!("name: good-plug\nexpected_blake3: \"{actual_hash}\"\n"));
  let wasm_good = dir.write_file("good.wasm", VALID_COMPONENT_WASM);
  sign_w(&wasm_good, &sk, None, None, Some(&good_hash_manifest)).unwrap();
  assert_eq!(verify_w(&wasm_good, None, &ts, None, Some(&good_hash_manifest)).unwrap().plugin_name.as_deref(), Some("good-plug"));
}

#[test]
fn verify_wasm_preserves_bundle_error_context() {
  let dir = TestProject::new("verify-wasm-bundle-err-ctx");
  let kg = gen_key(&dir, "bundle-ctx-signer", KeygenRole::WasmPlugin, None, true).unwrap();
  let (sk, ts) = (kg.secret_key_path, kg.trust_store_path.unwrap());

  // 1. Missing .wasm file must report "read wasm bundle:" instead of "read sig:".
  let missing_wasm = dir.join("missing.wasm");
  let missing_err = verify_w(&missing_wasm, None, &ts, None, None).unwrap_err();
  assert!(missing_err.starts_with("read wasm bundle:"), "expected read wasm bundle prefix, got: {missing_err}");
  assert!(!missing_err.starts_with("read sig:"), "missing wasm must not report read sig: {missing_err}");

  // 2. Rejected symlinked .wasm module must report "read wasm bundle:" without mentioning signatures.
  #[cfg(unix)]
  {
    let target = dir.write_file("real.wasm", VALID_COMPONENT_WASM);
    let link = dir.join("link.wasm");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let sym_err = verify_w(&link, None, &ts, None, None).unwrap_err();
    assert!(sym_err.starts_with("read wasm bundle:"), "expected read wasm bundle prefix for symlink, got: {sym_err}");
    assert!(!sym_err.starts_with("read sig:"), "symlink wasm must not report read sig: {sym_err}");
  }

  // 3. Unreadable/oversized sidecar manifest must report "read wasm bundle:" (or verify failed) rather than "read sig:".
  let bad_manifest_wasm = dir.write_file("bad_sc.wasm", VALID_COMPONENT_WASM);
  sign_w(&bad_manifest_wasm, &sk, None, Some("bad_sc"), None).unwrap();
  dir.write_file("bad_sc.wasm.postcard", vec![0u8; cordis_cli::MAX_MANIFEST_FILE_BYTES + 16]);
  let sc_err = verify_w(&bad_manifest_wasm, None, &ts, None, None).unwrap_err();
  assert!(sc_err.starts_with("read wasm bundle:"), "expected read wasm bundle prefix for oversized sidecar, got: {sc_err}");

  // 4. Valid .wasm without detached .wasm.sig must still report "read sig:".
  let unsigned_wasm = dir.write_file("unsigned.wasm", VALID_COMPONENT_WASM);
  let sig_err = verify_w(&unsigned_wasm, None, &ts, None, None).unwrap_err();
  assert!(sig_err.starts_with("read sig:"), "expected read sig prefix for missing signature, got: {sig_err}");
}

crate::common::mt_test!(first_load_conflicting_preloaded_manifest_rejected_and_boot_profile_not_elevated, async {
  let dir = TestProject::new("sidecar-conflict-and-profile");
  let kg = gen_key(&dir, "boot-signer", KeygenRole::WasmPlugin, None, true).unwrap();
  let (sk_path, ts_path) = (kg.secret_key_path, kg.trust_store_path.unwrap());
  let wasm_bytes = build_static_plugin_wasm(b"ok", b"ev");
  let wasm_path = dir.write_file("plug.wasm", &wasm_bytes);

  // Write a signed sidecar manifest with Minimal profile.
  let mut sidecar = WasmPluginManifest::new("plug");
  sidecar.profile = Some(cordis_package_wasm::WasmResourceProfile::Minimal);
  let sidecar_path = dir.write_file("plug.wasm.postcard", cordis_cli::encode_postcard(&sidecar).unwrap());
  sign_w(&wasm_path, &sk_path, None, None, Some(&sidecar_path)).unwrap();

  // 1. Conflicting `--wasm-manifest` must be rejected on first load (cache-miss path).
  let conflict_manifest = dir.write_file("conflict.yaml", "name: plug\nprofile: polyglot\nallowed_events:\n  - elevated\n");
  let cfg_path = dir.write_file("cordis.yml", "- id: plug\n  name: ./plug.wasm\n");
  let conflict_cfg = WorkerConfig {
    base_url: Some(ps(dir.path())),
    path: ps(&cfg_path),
    wasm_manifests: vec![ps(&conflict_manifest)],
    trust_keys: vec![ps(&ts_path)],
    allow_unsigned_wasm: false,
    env: no_env_opts(),
    ..Default::default()
  };
  assert_err_contains(crate::common::try_boot_runtime(&conflict_cfg).await, "preloaded manifest conflicts with signed sidecar");

  // 2. Unverified inline `profile: polyglot` in cordis.yml must not elevate boot WasmResourceProfile for a signed plugin.
  let elevate_cfg_path = dir.write_file("elevate.yml", "- id: plug\n  name: ./plug.wasm\n  profile: polyglot\n");
  let elevate_cfg = WorkerConfig { base_url: Some(ps(dir.path())), path: ps(&elevate_cfg_path), trust_keys: vec![ps(&ts_path)], allow_unsigned_wasm: false, env: no_env_opts(), ..Default::default() };
  let err = crate::common::try_boot_runtime(&elevate_cfg).await.err().expect("inline profile must not alter signed sidecar").to_string();
  assert!(err.contains("inline `profile` cannot alter signed sidecar"), "expected exact signed sidecar profile rejection, got: {err}");

  // Clean boot with only the signed sidecar keeps Minimal profile.
  let clean_cfg = WorkerConfig { base_url: Some(ps(dir.path())), path: ps(&cfg_path), trust_keys: vec![ps(&ts_path)], allow_unsigned_wasm: false, env: no_env_opts(), ..Default::default() };
  let rt = crate::common::boot_runtime(&clean_cfg).await;
  assert_eq!(rt.wasm_loader().limits(), &cordis_package_wasm::WasmResourceLimits::from_profile(cordis_package_wasm::WasmResourceProfile::Minimal));
  rt.shutdown().await;
});

#[test]
fn signing_commands_parse_json_flag_and_serialize_hex_hashes() {
  assert!(matches!(parse_args(&sv(&["keygen", "--json"]), WorkerConfig::default()).unwrap(), CliAction::Keygen(o) if o.json));
  assert!(matches!(parse_args(&sv(&["sign-wasm", "p.wasm", "--key", "k.sk", "--json"]), WorkerConfig::default()).unwrap(), CliAction::SignWasm(o) if o.json));
  assert!(matches!(parse_args(&sv(&["sign-ledger", "a.ledger", "--key", "k.sk", "--json"]), WorkerConfig::default()).unwrap(), CliAction::SignLedger(o) if o.json));
  assert!(matches!(parse_args(&sv(&["verify-ledger", "a.ledger", "--json"]), WorkerConfig::default()).unwrap(), CliAction::VerifyLedger(o) if o.json));
  assert!(matches!(parse_args(&sv(&["verify-wasm", "p.wasm", "--trust-key", "k.pk", "--json"]), WorkerConfig::default()).unwrap(), CliAction::VerifyWasm(o) if o.json));

  let dir = TestProject::new("signing-json-ser");
  let wasm_path = dir.write_file("demo.wasm", VALID_COMPONENT_WASM);
  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"e0")).unwrap();
  let ledger_path = dir.write_file("audit.ledger", ledger.to_postcard().unwrap());

  let op_kg = gen_key(&dir, "op", KeygenRole::Operational, None, true).unwrap();
  let op_val = serde_json::to_value(&op_kg).unwrap();
  assert_eq!(op_val["role"], "operational");
  assert!(op_val["trust_store_path"].is_null());
  assert_eq!(op_val["key_id"], op_kg.key_id.to_hex());

  let wasm_kg = gen_key(&dir, "wasm", KeygenRole::WasmPlugin, None, true).unwrap();
  let wasm_kg_val = serde_json::to_value(&wasm_kg).unwrap();
  assert_eq!(wasm_kg_val["role"], "wasm-plugin");
  assert_eq!(wasm_kg_val["key_id"], wasm_kg.key_id.to_hex());
  assert!(wasm_kg_val["trust_store_path"].is_string());

  let sw = sign_w(&wasm_path, &wasm_kg.secret_key_path, None, Some("demo"), None).unwrap();
  let sw_val = serde_json::to_value(&sw).unwrap();
  assert_eq!(sw_val["plugin_name"], "demo");
  assert_eq!(sw_val["digest"], sw.digest.to_hex());
  assert_eq!(sw_val["signer_key_id"], sw.signer_key_id.to_hex());

  let vw = verify_w(&wasm_path, None, wasm_kg.trust_store_path.as_ref().unwrap(), Some("demo"), None).unwrap();
  let vw_val = serde_json::to_value(&vw).unwrap();
  assert_eq!(vw_val["plugin_name"], "demo");
  assert_eq!(vw_val["digest"], vw.digest.to_hex());
  assert_eq!(vw_val["signer_key_id"], vw.signer_key_id.to_hex());

  let sl = run_sign_ledger(&SignLedgerOptions { ledger_path: ps(&ledger_path), secret_key_path: ps(&op_kg.secret_key_path), ..Default::default() }).unwrap();
  let sl_val = serde_json::to_value(&sl).unwrap();
  assert_eq!(sl_val["entry_count"], 1);
  assert_eq!(sl_val["head_hash"], sl.head_hash.to_hex());
  assert_eq!(sl_val["signer_key_id"], sl.signer_key_id.to_hex());

  let vl_unsigned = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ps(&ledger_path), ..Default::default() }).unwrap();
  let vl_unsigned_val = serde_json::to_value(&vl_unsigned).unwrap();
  assert_eq!(vl_unsigned_val["entry_count"], 1);
  assert_eq!(vl_unsigned_val["head_hash"], vl_unsigned.head_hash.to_hex());
  assert!(vl_unsigned_val["signature_path"].is_null());
  assert!(vl_unsigned_val["signer_key_id"].is_null());

  let vl_signed = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ps(&ledger_path), trust_keys: vec![ps(&op_kg.public_key_path)], ..Default::default() }).unwrap();
  let vl_signed_val = serde_json::to_value(&vl_signed).unwrap();
  assert_eq!(vl_signed_val["signer_key_id"], op_kg.key_id.to_hex());
  assert!(vl_signed_val["signature_path"].is_string());
}

#[cfg(all(feature = "builder", feature = "json"))]
#[test]
fn signing_cli_binary_json_quiet_and_plain_text_output() {
  use std::process::Command;
  let run_cli = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_cordis")).args(args).output().unwrap();
  let dir = TestProject::new("signing-cli-json");
  let (sk, pk) = (dir.path().join("k.sk"), dir.path().join("k.pk"));
  let (sk_s, pk_s) = (ps(&sk), ps(&pk));

  // 1. keygen --json with --quiet still emits valid JSON with hex key_id and kebab-case role
  let out = run_cli(&["--quiet", "keygen", "--out-secret", &sk_s, "--out-public", &pk_s, "--role", "wasm-plugin", "--force", "--json"]);
  assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
  let kg_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid keygen JSON");
  assert_eq!(kg_json["role"], "wasm-plugin");
  let key_id = kg_json["key_id"].as_str().expect("hex key_id");
  assert_eq!(key_id.len(), 64);
  let ts_s = kg_json["trust_store_path"].as_str().expect("trust_store_path").to_owned();

  // 2. sign-wasm --json and verify-wasm --json
  let wasm_path = dir.write_file("plug.wasm", VALID_COMPONENT_WASM);
  let wasm_s = ps(&wasm_path);
  let sw_out = run_cli(&["sign-wasm", &wasm_s, "--key", &sk_s, "--plugin-name", "plug", "--json"]);
  assert!(sw_out.status.success(), "stderr: {}", String::from_utf8_lossy(&sw_out.stderr));
  let sw_json: serde_json::Value = serde_json::from_slice(&sw_out.stdout).expect("valid sign-wasm JSON");
  assert_eq!(sw_json["plugin_name"], "plug");
  assert_eq!(sw_json["signer_key_id"], key_id);
  assert_eq!(sw_json["digest"].as_str().unwrap().len(), 64);

  let vw_out = run_cli(&["--quiet", "verify-wasm", &wasm_s, "--trust-store", &ts_s, "--json"]);
  assert!(vw_out.status.success(), "stderr: {}", String::from_utf8_lossy(&vw_out.stderr));
  let vw_json: serde_json::Value = serde_json::from_slice(&vw_out.stdout).expect("valid verify-wasm JSON");
  assert_eq!(vw_json["plugin_name"], "plug");
  assert_eq!(vw_json["digest"], sw_json["digest"]);
  assert_eq!(vw_json["signer_key_id"], key_id);

  // 3. sign-ledger --json and verify-ledger --json (unsigned and signed)
  let (ck, cp_pk) = (dir.path().join("cp.sk"), dir.path().join("cp.pk"));
  let (ck_s, cp_pk_s) = (ps(&ck), ps(&cp_pk));
  let plain_kg = run_cli(&["keygen", "--out-secret", &ck_s, "--out-public", &cp_pk_s, "--force"]);
  assert!(plain_kg.status.success());
  let plain_stdout = String::from_utf8_lossy(&plain_kg.stdout);
  assert!(plain_stdout.contains("Generated ML-DSA-65 keypair") && plain_stdout.contains("Key ID"));

  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"e0")).unwrap();
  let ledger_path = dir.write_file("run.ledger", ledger.to_postcard().unwrap());
  let ledger_s = ps(&ledger_path);

  let vl_plain_json = run_cli(&["verify-ledger", &ledger_s, "--json"]);
  assert!(vl_plain_json.status.success());
  let vlu: serde_json::Value = serde_json::from_slice(&vl_plain_json.stdout).expect("valid unsigned verify-ledger JSON");
  assert_eq!(vlu["entry_count"], 1);
  assert!(vlu["signature_path"].is_null() && vlu["signer_key_id"].is_null());

  let sl_out = run_cli(&["sign-ledger", &ledger_s, "--key", &ck_s, "--json"]);
  assert!(sl_out.status.success(), "stderr: {}", String::from_utf8_lossy(&sl_out.stderr));
  let sl_json: serde_json::Value = serde_json::from_slice(&sl_out.stdout).expect("valid sign-ledger JSON");
  assert_eq!(sl_json["entry_count"], 1);
  assert_eq!(sl_json["head_hash"], vlu["head_hash"]);

  let vl_signed = run_cli(&["--quiet", "verify-ledger", &ledger_s, "--trust-key", &cp_pk_s, "--json"]);
  assert!(vl_signed.status.success(), "stderr: {}", String::from_utf8_lossy(&vl_signed.stderr));
  let vls: serde_json::Value = serde_json::from_slice(&vl_signed.stdout).expect("valid signed verify-ledger JSON");
  assert_eq!(vls["signer_key_id"], sl_json["signer_key_id"]);
  assert_eq!(vls["head_hash"], sl_json["head_hash"]);
}

#[cfg(feature = "json")]
#[test]
fn manifest_validate_json_matches_expected_wire_schema() {
  use cordis_cli::{ManifestAction, run_manifest};
  let dir = TestProject::new("manifest-validate-json-parity");
  let yaml_path = dir.write_file("demo.yaml", "name: demo-plug\ninject:\n  - std:logger\n");
  let path_str = ps(&yaml_path);
  let out = run_manifest(&ManifestAction::Validate { path: path_str.clone(), json: true }).unwrap();
  assert!(!out.contains('\n'), "manifest validate --json must emit compact JSON: {out:?}");
  let parsed: serde_json::Value = serde_json::from_str(&out).expect("valid manifest validate JSON");
  assert_eq!(parsed, serde_json::json!({ "path": path_str, "name": "demo-plug", "valid": true }));
}

#[test]
fn sign_wasm_validity_window_cli_parsing_signing_verification_and_completions() {
  use cordis_cli::{Shell, generate_completions};
  use cordis_package_wasm::{WasmHostError, decode_wasm_envelope, verify_wasm_envelope_with_digest_at};

  let CliAction::SignWasm(o) = parse_args(&sv(&["sign-wasm", "p.wasm", "--key", "k.sk", "--not-before", "1000", "--expires-at", "2000"]), WorkerConfig::default()).unwrap() else {
    panic!("expected SignWasm")
  };
  assert_eq!((o.not_before, o.expires_at), (Some(1000), Some(2000)));
  assert_err_contains(parse_args(&sv(&["sign-wasm", "p.wasm", "--key", "k.sk", "--not-before", "abc"]), WorkerConfig::default()), "invalid timestamp");
  assert_err_contains(parse_args(&sv(&["sign-wasm", "p.wasm", "--key", "k.sk", "--expires-at", "-1"]), WorkerConfig::default()), "invalid timestamp");
  assert_err_contains(parse_args(&sv(&["sign-wasm", "p.wasm", "--key", "k.sk", "--not-before", "3000", "--expires-at", "2000"]), WorkerConfig::default()), "invalid validity window");

  let dir = TestProject::new("sign-wasm-window");
  let wasm_bytes = build_static_plugin_wasm(b"win-cli", b"ok");
  let wasm_path = dir.write_file("win.wasm", &wasm_bytes);
  let kg = gen_key(&dir, "win", KeygenRole::WasmPlugin, None, true).unwrap();
  let inv_sig = dir.path().join("inv.wasm.sig");
  let inv_err = run_sign_wasm(&SignWasmOptions {
    wasm_path: ps(&wasm_path),
    secret_key_path: ps(&kg.secret_key_path),
    out_path: Some(ps(&inv_sig)),
    plugin_name: Some("win-cli".into()),
    not_before: Some(2_500),
    expires_at: Some(2_000),
    ..Default::default()
  })
  .unwrap_err();
  assert!(inv_err.contains("invalid validity window"), "{inv_err}");
  assert!(!inv_sig.exists(), "inverted window must not write any signature file");

  let sig_path = dir.path().join("win.wasm.sig");
  let out = run_sign_wasm(&SignWasmOptions {
    wasm_path: ps(&wasm_path),
    secret_key_path: ps(&kg.secret_key_path),
    out_path: Some(ps(&sig_path)),
    plugin_name: Some("win-cli".into()),
    not_before: Some(1_000),
    expires_at: Some(2_000),
    ..Default::default()
  })
  .unwrap();
  assert_eq!((out.not_before, out.expires_at), (Some(1_000), Some(2_000)));
  let rendered = out.to_string();
  assert!(rendered.contains("Not before: 1000") && rendered.contains("Expires at: 2000"), "{rendered}");
  #[cfg(feature = "json")]
  {
    let j: serde_json::Value = serde_json::from_str(&cordis_cli::format_report_json(&out).unwrap()).unwrap();
    assert_eq!(j["not_before"], 1000);
    assert_eq!(j["expires_at"], 2000);
  }

  let env = decode_wasm_envelope(&std::fs::read(&sig_path).unwrap()).unwrap();
  assert_eq!((env.body.not_before, env.body.expires_at), (Some(1_000), Some(2_000)));
  let store = cordis_package_wasm::load_trust_store_from_path(kg.trust_store_path.as_ref().unwrap()).unwrap();
  let digest = blake3_hash(&wasm_bytes);
  verify_wasm_envelope_with_digest_at(&store, digest, &env, Some("win-cli"), None, 1_000).unwrap();
  verify_wasm_envelope_with_digest_at(&store, digest, &env, Some("win-cli"), None, 1_500).unwrap();
  verify_wasm_envelope_with_digest_at(&store, digest, &env, Some("win-cli"), None, 2_000).unwrap();
  assert!(matches!(verify_wasm_envelope_with_digest_at(&store, digest, &env, Some("win-cli"), None, 999), Err(WasmHostError::SignatureNotYetValid { not_before: 1_000, now: 999, .. })));
  assert!(matches!(verify_wasm_envelope_with_digest_at(&store, digest, &env, Some("win-cli"), None, 2_001), Err(WasmHostError::SignatureExpired { expires_at: 2_000, now: 2_001, .. })));

  // End-to-end run_verify_wasm expiration & not-yet-valid rejections using deterministic extreme timestamps.
  let ts_path = ps(kg.trust_store_path.as_ref().unwrap());
  let expired_sig = dir.path().join("expired.wasm.sig");
  run_sign_wasm(&SignWasmOptions {
    wasm_path: ps(&wasm_path),
    secret_key_path: ps(&kg.secret_key_path),
    out_path: Some(ps(&expired_sig)),
    plugin_name: Some("win-cli".into()),
    expires_at: Some(1),
    ..Default::default()
  })
  .unwrap();
  assert_err_contains(
    run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(&wasm_path), sig_path: Some(ps(&expired_sig)), trust_keys: vec![ts_path.clone()], plugin_name: Some("win-cli".into()), ..Default::default() }),
    "expired",
  );
  let future_sig = dir.path().join("future.wasm.sig");
  run_sign_wasm(&SignWasmOptions {
    wasm_path: ps(&wasm_path),
    secret_key_path: ps(&kg.secret_key_path),
    out_path: Some(ps(&future_sig)),
    plugin_name: Some("win-cli".into()),
    not_before: Some(u64::MAX - 1),
    ..Default::default()
  })
  .unwrap();
  assert_err_contains(
    run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(&wasm_path), sig_path: Some(ps(&future_sig)), trust_keys: vec![ts_path], plugin_name: Some("win-cli".into()), ..Default::default() }),
    "not yet valid",
  );

  for sh in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
    let script = generate_completions(sh);
    let (nb, exp) = if sh == Shell::Fish { ("-l not-before", "-l expires-at") } else { ("--not-before", "--expires-at") };
    assert!(script.contains(nb) && script.contains(exp), "completions for {sh:?} must include {nb} and {exp}");
  }
}

#[test]
fn cli_inspect_wasm_component_text_wit_json_manifest_diff_link_check_and_completions() {
  use cordis_cli::{InspectOptions, Shell, format_inspect_text, format_inspect_wit, generate_completions, run_inspect, run_inspect_output};
  use cordis_package_wasm::DetectedWasmWorld;

  let CliAction::Inspect(o) = parse_args(&sv(&["inspect", "plug.wasm", "--json", "--wit", "--manifest", "m.yaml", "--check-link"]), WorkerConfig::default()).unwrap() else {
    panic!("expected Inspect")
  };
  assert_eq!(o, InspectOptions { wasm_path: "plug.wasm".into(), json: true, wit: true, manifest_path: Some("m.yaml".into()), check_link: true });
  assert_err_contains(parse_args(&sv(&["inspect"]), WorkerConfig::default()), "missing required <wasm> path");

  let dir = TestProject::new("cli-inspect");
  let plugin_bytes = build_static_plugin_wasm(b"inspect-plug", b"ok");
  let plugin_path = dir.write_file("plug.wasm", &plugin_bytes);
  let res = run_inspect(&InspectOptions { wasm_path: ps(&plugin_path), json: false, wit: false, manifest_path: None, check_link: true }).unwrap();
  assert_eq!(res.inspection.world, DetectedWasmWorld::CordisPlugin);
  assert_eq!(res.inspection.digest, blake3_hash(&plugin_bytes));
  assert_eq!(res.inspection.link_check.as_ref().map(|l| l.ok), Some(true));
  let text = format_inspect_text(&res);
  assert!(text.contains("cordis:plugin@1.0.0") && text.contains("cordis:plugin/guest@1.0.0") && text.contains("[PASS] compatible with Cordis host linker"), "{text}");
  let wit = format_inspect_wit(&res);
  assert!(wit.contains("world inspected {") && wit.contains("export cordis:plugin/guest@1.0.0;"), "{wit}");

  let cap_wasm = wat::parse_str(
    r#"(component
      (import "wasi:keyvalue/store@0.2.0-draft2" (instance))
      (import "wasi:cli/environment@0.2.0" (instance))
      (instance $r)
      (export "wasi:cli/run@0.2.0" (instance $r))
    )"#,
  )
  .unwrap();
  let cap_path = dir.write_file("cap.wasm", &cap_wasm);
  let man_path = dir.write_file("cap.manifest.yaml", "name: cap-plug\nallowed_kv_stores:\n  - default\nallowed_outbound_hosts:\n  - api.example.com\n");
  let cap_res = run_inspect(&InspectOptions { wasm_path: ps(&cap_path), json: false, wit: false, manifest_path: Some(ps(&man_path)), check_link: false }).unwrap();
  let diff = cap_res.manifest_diff.as_ref().expect("manifest diff present");
  assert_eq!(diff.missing_capabilities, vec!["allowed_env"]);
  assert_eq!(diff.unused_capabilities, vec!["allowed_outbound_hosts"]);

  #[cfg(feature = "json")]
  {
    let out = run_inspect_output(&InspectOptions { wasm_path: ps(&cap_path), json: true, wit: false, manifest_path: Some(ps(&man_path)), check_link: false }).unwrap().into_text();
    let j: serde_json::Value = serde_json::from_str(&out).expect("valid inspect JSON");
    assert_eq!(j["world"], "wasi-cli-command");
    assert_eq!(j["digest"], blake3_hash(&cap_wasm).to_hex());
    assert_eq!(j["manifest_diff"]["missing_capabilities"], serde_json::json!(["allowed_env"]));
    assert_eq!(j["manifest_diff"]["unused_capabilities"], serde_json::json!(["allowed_outbound_hosts"]));
  }
  #[cfg(not(feature = "json"))]
  {
    let err = run_inspect_output(&InspectOptions { wasm_path: ps(&cap_path), json: true, wit: false, manifest_path: None, check_link: false }).unwrap_err();
    assert!(err.contains("`json` feature"), "{err}");
  }

  let bad_link_wasm = wat::parse_str(r#"(component (import "cordis:missing/iface@9.9.9" (func)))"#).unwrap();
  let bad_link_path = dir.write_file("bad_link.wasm", &bad_link_wasm);
  let bad_res = run_inspect(&InspectOptions { wasm_path: ps(&bad_link_path), json: false, wit: false, manifest_path: None, check_link: true }).unwrap();
  assert_eq!(bad_res.inspection.link_check.as_ref().map(|l| l.ok), Some(false));
  assert!(bad_res.inspection.link_check.as_ref().and_then(|l| l.error.as_deref()).is_some_and(|e| e.contains("cordis:missing/iface@9.9.9")));

  let core_path = dir.write_file("core.wasm", b"\0asm\x01\x00\x00\x00");
  assert_err_contains(run_inspect(&InspectOptions { wasm_path: ps(&core_path), json: false, wit: false, manifest_path: None, check_link: false }), "Component Model");
  assert_err_contains(run_inspect(&InspectOptions { wasm_path: ps(&man_path), json: false, wit: false, manifest_path: None, check_link: false }), "WebAssembly magic header");

  // Auto-discovered postcard sidecar manifest (<wasm>.postcard).
  let auto_wasm_path = dir.write_file("auto.wasm", &cap_wasm);
  let mut auto_manifest = cordis_package_wasm::WasmPluginManifest::new("auto-plug");
  auto_manifest.allowed_kv_stores.insert("default".into());
  let auto_man_bytes = cordis_package_wasm::encode_postcard(&auto_manifest).unwrap();
  let auto_man_path = dir.write_file(&format!("auto.wasm.{}", cordis_package_wasm::WASM_MANIFEST_SIDECAR_EXT), &auto_man_bytes);
  let auto_res = run_inspect(&InspectOptions { wasm_path: ps(&auto_wasm_path), json: false, wit: false, manifest_path: None, check_link: false }).unwrap();
  assert_eq!(auto_res.manifest_path.as_deref(), Some(auto_man_path.as_path()));
  assert_eq!(auto_res.manifest_diff.as_ref().map(|d| d.missing_capabilities.as_slice()), Some(&["allowed_env"][..]));

  // Corrupt Component Model payload must fail inspection cleanly.
  let corrupt_path = dir.write_file("corrupt.wasm", b"\0asm\x0d\x00\x01\x00\xff\xff\xff\xff");
  assert_err_contains(run_inspect(&InspectOptions { wasm_path: ps(&corrupt_path), json: false, wit: false, manifest_path: None, check_link: false }), "invalid WASM component");

  // MAX_WASM_FILE_BYTES enforcement (sparse file of MAX_WASM_FILE_BYTES + 1 bytes).
  let oversized_path = dir.path().join("oversized.wasm");
  {
    let f = std::fs::File::create(&oversized_path).unwrap();
    f.set_len(cordis_cli::MAX_WASM_FILE_BYTES as u64 + 1).unwrap();
  }
  assert_err_contains(run_inspect(&InspectOptions { wasm_path: ps(&oversized_path), json: false, wit: false, manifest_path: None, check_link: false }), "exceeds maximum allowed size");

  // Unix symlink confinement on .wasm files and auto-discovered sidecar manifests.
  #[cfg(unix)]
  {
    let sym_wasm = dir.path().join("sym.wasm");
    std::os::unix::fs::symlink(&cap_path, &sym_wasm).unwrap();
    assert_err_contains(run_inspect(&InspectOptions { wasm_path: ps(&sym_wasm), json: false, wit: false, manifest_path: None, check_link: false }), "symbolic link");

    let sym_sidecar_wasm = dir.write_file("sym_sidecar.wasm", &cap_wasm);
    let sym_sidecar_man = dir.path().join(format!("sym_sidecar.wasm.{}", cordis_package_wasm::WASM_MANIFEST_SIDECAR_EXT));
    std::os::unix::fs::symlink(&auto_man_path, &sym_sidecar_man).unwrap();
    assert_err_contains(run_inspect(&InspectOptions { wasm_path: ps(&sym_sidecar_wasm), json: false, wit: false, manifest_path: None, check_link: false }), "symbolic link");
  }

  for sh in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
    let script = generate_completions(sh);
    let flag = if sh == Shell::Fish { "-l check-link" } else { "--check-link" };
    assert!(script.contains("inspect") && script.contains(flag), "completions for {sh:?} must include inspect and {flag}");
  }
}
