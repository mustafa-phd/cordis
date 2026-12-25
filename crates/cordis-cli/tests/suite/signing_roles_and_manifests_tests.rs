use crate::common::{TestProject, no_env_opts, sv};
use cordis_cli::{
  CheckStatus, CliAction, DoctorOptions, KeygenOptions, KeygenRole, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions, WorkerConfig, build_runtime_trust_store, parse_args,
  run_doctor, run_keygen, run_sign_ledger, run_sign_wasm, run_verify_ledger, run_verify_wasm,
};
use cordis_integrity::{IntegrityError, IntegrityLedger, KeyRoles, MlDsa65Keypair, TrustStore, TrustStoreUpdate, blake3_hash};
use cordis_package_wasm::{WasmPluginManifest, decode_wasm_envelope, encode_postcard, manifest_canonical_digest, sign_wasm_artifact, verify_wasm_envelope, wasm_signature_sidecar_path};
use std::collections::{BTreeMap, HashSet};

const VALID_COMPONENT_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

#[test]
fn cli_parses_keygen_role_trust_store_and_manifest_flags() {
  match parse_args(&sv(&["keygen", "--role", "wasm-plugin", "--out-trust-store", "custom.trust.postcard"]), WorkerConfig::default()).unwrap() {
    CliAction::Keygen(o) => {
      assert_eq!(o.role, KeygenRole::WasmPlugin);
      assert_eq!(o.out_trust_store.as_deref(), Some("custom.trust.postcard"));
    }
    other => panic!("expected Keygen action, got {other:?}"),
  }
  for (raw, expected) in [("wasm-plugin", KeygenRole::WasmPlugin), ("checkpoint", KeygenRole::Checkpoint), ("root", KeygenRole::Root), ("operational", KeygenRole::Operational)] {
    match parse_args(&sv(&["keygen", "--role", raw]), WorkerConfig::default()).unwrap() {
      CliAction::Keygen(o) => assert_eq!(o.role, expected),
      other => panic!("expected Keygen for {raw}, got {other:?}"),
    }
  }
  assert!(parse_args(&sv(&["keygen", "--role", "bogus"]), WorkerConfig::default()).is_err());

  match parse_args(&sv(&["sign-wasm", "p.wasm", "--key", "k.sk", "--manifest", "m.json"]), WorkerConfig::default()).unwrap() {
    CliAction::SignWasm(o) => assert_eq!(o.manifest_path.as_deref(), Some("m.json")),
    other => panic!("expected SignWasm action, got {other:?}"),
  }
  match parse_args(&sv(&["verify-wasm", "p.wasm", "--trust-store", "t.trust.postcard", "--manifest", "m.postcard"]), WorkerConfig::default()).unwrap() {
    CliAction::VerifyWasm(o) => assert_eq!(o.manifest_path.as_deref(), Some("m.postcard")),
    other => panic!("expected VerifyWasm action, got {other:?}"),
  }
}

#[test]
fn keygen_role_scoped_trust_bundles_enforce_separation_of_duties() {
  let dir = TestProject::new("keygen-role-bundles");
  let wasm_path = dir.path().join("demo.wasm");
  std::fs::write(&wasm_path, VALID_COMPONENT_WASM).unwrap();

  let ledger_path = dir.path().join("audit.ledger");
  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"entry-0")).unwrap();
  std::fs::write(&ledger_path, ledger.to_postcard().unwrap()).unwrap();

  let gen_role = |prefix: &str, role: KeygenRole, explicit_ts: Option<String>| {
    let sk = dir.path().join(format!("{prefix}.sk"));
    let pk = dir.path().join(format!("{prefix}.pk"));
    run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), role, out_trust_store: explicit_ts, force: true }).unwrap()
  };

  let wasm_kg = gen_role("wasm", KeygenRole::WasmPlugin, None);
  let cp_kg = gen_role("cp", KeygenRole::Checkpoint, None);
  let custom_root_ts = dir.path().join("explicit-root.trust.postcard");
  let root_kg = gen_role("root", KeygenRole::Root, Some(custom_root_ts.to_string_lossy().into()));

  let wasm_ts = wasm_kg.trust_store_path.as_ref().expect("wasm-plugin keygen must emit .trust.postcard");
  let cp_ts = cp_kg.trust_store_path.as_ref().expect("checkpoint keygen must emit .trust.postcard");
  let root_ts = root_kg.trust_store_path.as_ref().expect("root keygen must emit .trust.postcard");
  assert_eq!(root_ts, &custom_root_ts);
  assert!(wasm_ts.is_file() && cp_ts.is_file() && root_ts.is_file());

  let wasm_store = cordis_package_wasm::load_trust_store_from_path(wasm_ts).unwrap();
  let cp_store = cordis_package_wasm::load_trust_store_from_path(cp_ts).unwrap();
  let root_store = cordis_package_wasm::load_trust_store_from_path(root_ts).unwrap();
  assert_eq!(wasm_store.roles(&wasm_kg.key_id), Some(KeyRoles::WASM_PLUGIN));
  assert_eq!(cp_store.roles(&cp_kg.key_id), Some(KeyRoles::CHECKPOINT));
  assert_eq!(root_store.roles(&root_kg.key_id), Some(KeyRoles::ROOT));

  // Sign WASM, ledger checkpoint, and trust-store update with each key and verify role separation.
  let wasm_sig = dir.path().join("demo.wasm.sig");
  let cp_sig = dir.path().join("audit.ledger.sig");
  for (kg, ts_path, expected_role) in [(&wasm_kg, wasm_ts, KeyRoles::WASM_PLUGIN), (&cp_kg, cp_ts, KeyRoles::CHECKPOINT), (&root_kg, root_ts, KeyRoles::ROOT)] {
    run_sign_wasm(&SignWasmOptions {
      wasm_path: wasm_path.to_string_lossy().into(),
      secret_key_path: kg.secret_key_path.to_string_lossy().into(),
      out_path: Some(wasm_sig.to_string_lossy().into()),
      plugin_name: Some("demo".into()),
      manifest_path: None,
    })
    .unwrap();
    let wasm_res = run_verify_wasm(&VerifyWasmOptions {
      wasm_path: wasm_path.to_string_lossy().into(),
      sig_path: Some(wasm_sig.to_string_lossy().into()),
      trust_keys: vec![ts_path.to_string_lossy().into()],
      plugin_name: Some("demo".into()),
      manifest_path: None,
    });
    if expected_role == KeyRoles::WASM_PLUGIN {
      assert!(wasm_res.is_ok(), "WASM_PLUGIN bundle must verify WASM: {wasm_res:?}");
    } else {
      let err = wasm_res.unwrap_err();
      assert!(err.contains("lacks required role") || err.contains("WASM_PLUGIN"), "expected UnauthorizedRole for {expected_role}, got: {err}");
    }

    run_sign_ledger(&SignLedgerOptions {
      ledger_path: ledger_path.to_string_lossy().into(),
      secret_key_path: kg.secret_key_path.to_string_lossy().into(),
      out_path: Some(cp_sig.to_string_lossy().into()),
    })
    .unwrap();
    let ledger_res = run_verify_ledger(&VerifyLedgerOptions {
      ledger_path: ledger_path.to_string_lossy().into(),
      sig_path: Some(cp_sig.to_string_lossy().into()),
      trust_keys: vec![ts_path.to_string_lossy().into()],
    });
    if expected_role == KeyRoles::CHECKPOINT {
      assert!(ledger_res.is_ok(), "CHECKPOINT bundle must verify ledger checkpoint: {ledger_res:?}");
    } else {
      let err = ledger_res.unwrap_err();
      assert!(err.contains("lacks required role") || err.contains("CHECKPOINT"), "expected UnauthorizedRole for {expected_role}, got: {err}");
    }

    let sk = cordis_cli::load_secret_key(&kg.secret_key_path).unwrap();
    let update = TrustStoreUpdate::sign_deterministic(&sk, 1, 2_000, TrustStore::new()).unwrap();
    let mut store = cordis_package_wasm::load_trust_store_from_path(ts_path).unwrap();
    let upd_res = store.apply_signed_update_at(&update, 1_000);
    if expected_role == KeyRoles::ROOT {
      assert_eq!(upd_res.unwrap(), kg.key_id);
    } else {
      assert_eq!(upd_res, Err(IntegrityError::UnauthorizedRole { key_id: kg.key_id, required: KeyRoles::ROOT, actual: expected_role }));
    }
  }
}

#[test]
fn sign_verify_and_doctor_bind_sidecar_manifests_and_reject_tamper_or_rename() {
  let dir = TestProject::new("sidecar-manifest-binding");
  let sk = dir.path().join("plugin.sk");
  let pk = dir.path().join("plugin.pk");
  let kg = run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), role: KeygenRole::WasmPlugin, out_trust_store: None, force: true }).unwrap();
  let ts = kg.trust_store_path.unwrap();

  let wasm_path = dir.path().join("policy_plug.wasm");
  std::fs::write(&wasm_path, VALID_COMPONENT_WASM).unwrap();
  let mut manifest = WasmPluginManifest::new("policy-plug");
  manifest.allowed_outbound_hosts = HashSet::from(["api.example.com".to_owned()]);
  let sidecar_path = dir.path().join("policy_plug.wasm.postcard");
  std::fs::write(&sidecar_path, encode_postcard(&manifest).unwrap()).unwrap();

  // 1. sign-wasm automatically binds confined sidecar manifest_digest and manifest name.
  let signed =
    run_sign_wasm(&SignWasmOptions { wasm_path: wasm_path.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None, plugin_name: None, manifest_path: None }).unwrap();
  assert_eq!(signed.plugin_name, "policy-plug");
  let decoded_env = decode_wasm_envelope(&std::fs::read(&signed.signature_path).unwrap()).unwrap();
  assert_eq!(decoded_env.body.manifest_digest, Some(manifest_canonical_digest(&manifest)));

  // 2. verify-wasm and doctor pass with matching sidecar manifest.
  let verified =
    run_verify_wasm(&VerifyWasmOptions { wasm_path: wasm_path.to_string_lossy().into(), sig_path: None, trust_keys: vec![ts.to_string_lossy().into()], plugin_name: None, manifest_path: None })
      .unwrap();
  assert_eq!(verified.plugin_name.as_deref(), Some("policy-plug"));

  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "plugins:\n  - name: ./policy_plug.wasm\n").unwrap();
  let doc_ok = run_doctor(
    &DoctorOptions {
      path: cfg_path.to_string_lossy().into(),
      target: None,
      extra_plugins: vec![],
      trust_keys: vec![ts.to_string_lossy().into()],
      allow_unsigned_wasm: false,
      env: no_env_opts(),
      config_overrides: vec![],
      json: false,
      fix: false,
      dry_run: false,
    },
    Some(&BTreeMap::new()),
    Some(dir.path()),
  );
  assert!(!doc_ok.has_failures(), "expected doctor to pass: {:?}", doc_ok.checks);

  // 3. Tampering with sidecar manifest fails both verify-wasm and doctor.
  let mut tampered = manifest.clone();
  tampered.allowed_outbound_hosts.insert("evil.example.com".to_owned());
  std::fs::write(&sidecar_path, encode_postcard(&tampered).unwrap()).unwrap();
  let verify_tampered =
    run_verify_wasm(&VerifyWasmOptions { wasm_path: wasm_path.to_string_lossy().into(), sig_path: None, trust_keys: vec![ts.to_string_lossy().into()], plugin_name: None, manifest_path: None })
      .unwrap_err();
  assert!(verify_tampered.contains("manifest_digest"), "got: {verify_tampered}");

  let doc_tampered = run_doctor(
    &DoctorOptions {
      path: cfg_path.to_string_lossy().into(),
      target: None,
      extra_plugins: vec![],
      trust_keys: vec![ts.to_string_lossy().into()],
      allow_unsigned_wasm: false,
      env: no_env_opts(),
      config_overrides: vec![],
      json: false,
      fix: false,
      dry_run: false,
    },
    Some(&BTreeMap::new()),
    Some(dir.path()),
  );
  let pcheck = doc_tampered.checks.iter().find(|c| c.name == "plugin:./policy_plug.wasm").unwrap();
  assert_eq!(pcheck.status, CheckStatus::Fail);
  assert!(pcheck.message.contains("manifest_digest"), "got: {}", pcheck.message);

  // 4. Renaming signed .wasm + .sig without sidecar fails verify-wasm and doctor due to expected_name mismatch.
  let renamed_wasm = dir.path().join("renamed_plug.wasm");
  let renamed_sig = wasm_signature_sidecar_path(&renamed_wasm);
  std::fs::copy(&wasm_path, &renamed_wasm).unwrap();
  std::fs::copy(&signed.signature_path, &renamed_sig).unwrap();

  let verify_renamed =
    run_verify_wasm(&VerifyWasmOptions { wasm_path: renamed_wasm.to_string_lossy().into(), sig_path: None, trust_keys: vec![ts.to_string_lossy().into()], plugin_name: None, manifest_path: None })
      .unwrap_err();
  assert!(verify_renamed.contains("mismatch") || verify_renamed.contains("renamed_plug"), "got: {verify_renamed}");

  let renamed_cfg = dir.path().join("renamed.yml");
  std::fs::write(&renamed_cfg, "plugins:\n  - name: ./renamed_plug.wasm\n").unwrap();
  let doc_renamed = run_doctor(
    &DoctorOptions {
      path: renamed_cfg.to_string_lossy().into(),
      target: None,
      extra_plugins: vec![],
      trust_keys: vec![ts.to_string_lossy().into()],
      allow_unsigned_wasm: false,
      env: no_env_opts(),
      config_overrides: vec![],
      json: false,
      fix: false,
      dry_run: false,
    },
    Some(&BTreeMap::new()),
    Some(dir.path()),
  );
  let rcheck = doc_renamed.checks.iter().find(|c| c.name == "plugin:./renamed_plug.wasm").unwrap();
  assert_eq!(rcheck.status, CheckStatus::Fail);
  assert!(rcheck.message.contains("mismatch") || rcheck.message.contains("renamed_plug"), "got: {}", rcheck.message);

  // 5. Explicit --manifest <path> override works on sign-wasm and verify-wasm and detects tampering.
  let custom_manifest_path = dir.path().join("custom.manifest.json");
  let custom_wasm = dir.path().join("explicit_plug.wasm");
  std::fs::write(&custom_wasm, VALID_COMPONENT_WASM).unwrap();
  std::fs::write(&custom_manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
  run_sign_wasm(&SignWasmOptions {
    wasm_path: custom_wasm.to_string_lossy().into(),
    secret_key_path: sk.to_string_lossy().into(),
    out_path: None,
    plugin_name: None,
    manifest_path: Some(custom_manifest_path.to_string_lossy().into()),
  })
  .unwrap();
  run_verify_wasm(&VerifyWasmOptions {
    wasm_path: custom_wasm.to_string_lossy().into(),
    sig_path: None,
    trust_keys: vec![ts.to_string_lossy().into()],
    plugin_name: None,
    manifest_path: Some(custom_manifest_path.to_string_lossy().into()),
  })
  .unwrap();
  std::fs::write(&custom_manifest_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
  assert!(
    run_verify_wasm(&VerifyWasmOptions {
      wasm_path: custom_wasm.to_string_lossy().into(),
      sig_path: None,
      trust_keys: vec![ts.to_string_lossy().into()],
      plugin_name: None,
      manifest_path: Some(custom_manifest_path.to_string_lossy().into()),
    })
    .is_err()
  );
}

#[cfg(all(unix, feature = "builder"))]
#[tokio::test]
async fn build_sign_key_binds_sidecar_manifest_and_unselected_rejects_renamed_artifact() {
  use cordis_cli::{BuildRunOptions, DevExec, DevOptions, PluginBuildConfig, build_single_plugin_with_signing_and_env, load_secret_key, resolve_plugin_builds, run_dev};
  use std::sync::Arc;

  let dir = TestProject::new("build-sidecar-bind");
  let sk = dir.path().join("build.sk");
  let pk = dir.path().join("build.pk");
  let kg = run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), role: KeygenRole::WasmPlugin, out_trust_store: None, force: true }).unwrap();
  let ts = kg.trust_store_path.unwrap();

  let src_a = dir.path().join("src_a");
  let src_b = dir.path().join("src_b");
  std::fs::create_dir_all(&src_a).unwrap();
  std::fs::create_dir_all(&src_b).unwrap();
  let stub = dir.path().join("stub.wasm");
  std::fs::write(&stub, VALID_COMPONENT_WASM).unwrap();

  let out_a = dir.path().join("plug_a.wasm");
  let mut man_a = WasmPluginManifest::new("plug-a");
  man_a.allowed_events = HashSet::from(["message".to_owned()]);
  std::fs::write(dir.path().join("plug_a.wasm.postcard"), encode_postcard(&man_a).unwrap()).unwrap();

  let cfg_a = PluginBuildConfig {
    id: Some("plug-a".into()),
    source: src_a.to_string_lossy().into(),
    toolchain: None,
    world: None,
    sign_key: None,
    watch: vec![],
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    build: vec!["sh".into(), "-c".into(), format!("cp '{}' '{}'", stub.display(), out_a.display())],
    output: out_a.to_string_lossy().into(),
    artifact: None,
  };
  let resolved = resolve_plugin_builds(dir.path(), &[cfg_a], &BuildRunOptions::default()).unwrap();
  let key = Arc::new(load_secret_key(&sk).unwrap());
  build_single_plugin_with_signing_and_env(&resolved[0], Some(key), None).await.unwrap();

  let sig_a = decode_wasm_envelope(&std::fs::read(wasm_signature_sidecar_path(&out_a)).unwrap()).unwrap();
  assert_eq!(sig_a.body.manifest_digest, Some(manifest_canonical_digest(&man_a)));
  assert_eq!(sig_a.body.plugin_name.as_deref(), Some("plug-a"));
  run_verify_wasm(&VerifyWasmOptions { wasm_path: out_a.to_string_lossy().into(), sig_path: None, trust_keys: vec![ts.to_string_lossy().into()], plugin_name: None, manifest_path: None }).unwrap();

  // Place a renamed signed artifact (signed for "plug-a", saved at plug_b.wasm) and verify
  // check_unselected_signed (invoked by `cordis dev --plugin plug-a`) rejects it.
  let out_b = dir.path().join("plug_b.wasm");
  std::fs::copy(&out_a, &out_b).unwrap();
  std::fs::copy(wasm_signature_sidecar_path(&out_a), wasm_signature_sidecar_path(&out_b)).unwrap();
  let yml = dir.path().join("cordis.yml");
  std::fs::write(
    &yml,
    format!(
      "plugins:\n  - id: plug-a\n    name: ./plug_a.wasm\n    source: ./src_a\n    build: [sh, -c, \"cp '{}' '{}'\"]\n  - id: plug-b\n    name: ./plug_b.wasm\n    source: ./src_b\n    build: [sh, -c, \"cp '{}' '{}'\"]\n",
      stub.display(),
      out_a.display(),
      stub.display(),
      out_b.display(),
    ),
  )
  .unwrap();
  let dev_cfg = WorkerConfig { path: yml.to_string_lossy().into(), trust_keys: vec![ts.to_string_lossy().into()], allow_unsigned_wasm: false, ..Default::default() };
  let err = run_dev(
    DevOptions {
      config: dev_cfg,
      build: BuildRunOptions { sign_key: Some(sk.to_string_lossy().into()), ..Default::default() },
      plugins: vec!["plug-a".into()],
      skip_build: false,
      debounce_ms: 50,
      hmr_port: 0,
      hmr_port_explicit: false,
      no_hmr: true,
      env: no_env_opts(),
    },
    DevExec::default(),
    std::future::pending(),
  )
  .await
  .unwrap_err()
  .to_string();
  assert!(err.contains("plug-b"), "expected unselected renamed plug-b to fail signature check, got: {err}");
}

#[test]
fn ephemeral_dev_keys_are_scoped_to_wasm_plugin_role_only() {
  let kp = MlDsa65Keypair::generate().unwrap();
  let key_id = kp.public_key().key_id();
  let store = build_runtime_trust_store(&[], std::slice::from_ref(kp.public_key()), None, None).unwrap().expect("trust store created");
  assert_eq!(store.roles(&key_id), Some(KeyRoles::WASM_PLUGIN));

  // 1. Verifies WASM plugin envelopes.
  let wasm_env = sign_wasm_artifact(kp.secret_key(), VALID_COMPONENT_WASM, Some("dev-plug".into()), None).unwrap();
  verify_wasm_envelope(&store, VALID_COMPONENT_WASM, &wasm_env, Some("dev-plug"), None).unwrap();

  // 2. Rejects ledger checkpoints with UnauthorizedRole.
  let mut ledger = IntegrityLedger::new();
  ledger.append("dev", blake3_hash(b"x")).unwrap();
  let cp = ledger.sign_checkpoint(kp.secret_key()).unwrap();
  assert_eq!(
    ledger.verify_checkpoint(&cp, &cordis_integrity::VerifyPolicy::with_trust_store(&store).at(1_000)),
    Err(IntegrityError::UnauthorizedRole { key_id, required: KeyRoles::CHECKPOINT, actual: KeyRoles::WASM_PLUGIN })
  );

  // 3. Rejects trust-store updates with UnauthorizedRole.
  let mut store_for_update = store;
  let update = TrustStoreUpdate::sign_deterministic(kp.secret_key(), 1, 2_000, TrustStore::new()).unwrap();
  assert_eq!(store_for_update.apply_signed_update_at(&update, 1_000), Err(IntegrityError::UnauthorizedRole { key_id, required: KeyRoles::ROOT, actual: KeyRoles::WASM_PLUGIN }));

  // 4. Combining a CHECKPOINT-only trust bundle with the same key as an ephemeral WASM_PLUGIN dev key fails closed.
  let dir = TestProject::new("ephemeral-disjoint-role");
  let mut cp_only = TrustStore::new();
  cp_only.insert_with_roles(kp.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  let cp_path = dir.path().join("cp.trust.postcard");
  std::fs::write(&cp_path, cp_only.to_postcard().unwrap()).unwrap();
  let err = build_runtime_trust_store(&[cp_path.to_string_lossy().into()], std::slice::from_ref(kp.public_key()), None, None).unwrap_err();
  assert!(err.contains("disjoint roles"), "expected disjoint role rejection, got: {err}");
}

#[cfg(all(feature = "builder", feature = "hmr"))]
#[tokio::test]
async fn check_unselected_signed_rejects_corrupted_and_symlinked_sidecars() {
  use cordis_cli::{BuildRunOptions, DevExec, DevOptions, run_dev};

  let dir = TestProject::new("unselected-corrupt-symlink-sidecar");
  let sk = dir.path().join("dev.sk");
  let pk = dir.path().join("dev.pk");
  let kg = run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), role: KeygenRole::WasmPlugin, out_trust_store: None, force: true }).unwrap();
  let ts = kg.trust_store_path.unwrap();

  let stub = dir.path().join("stub.wasm");
  std::fs::write(&stub, VALID_COMPONENT_WASM).unwrap();
  std::fs::create_dir_all(dir.path().join("src_a")).unwrap();
  std::fs::create_dir_all(dir.path().join("src_b")).unwrap();
  let out_a = dir.path().join("plug_a.wasm");
  let out_b = dir.path().join("plug_b.wasm");
  std::fs::copy(&stub, &out_a).unwrap();
  std::fs::copy(&stub, &out_b).unwrap();
  run_sign_wasm(&SignWasmOptions { wasm_path: out_b.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None, plugin_name: Some("plug-b".into()), manifest_path: None })
    .unwrap();

  let yml = dir.path().join("cordis.yml");
  std::fs::write(
    &yml,
    format!(
      "plugins:\n  - id: plug-a\n    name: ./plug_a.wasm\n    source: ./src_a\n    build: [sh, -c, \"cp '{}' '{}'\"]\n  - id: plug-b\n    name: ./plug_b.wasm\n    source: ./src_b\n    build: [sh, -c, \"cp '{}' '{}'\"]\n",
      stub.display(),
      out_a.display(),
      stub.display(),
      out_b.display(),
    ),
  )
  .unwrap();

  // 1. Corrupted sidecar manifest for unselected plug-b must fail check_unselected_signed.
  let sidecar_b = dir.path().join("plug_b.wasm.postcard");
  std::fs::write(&sidecar_b, b"not-valid-postcard-manifest").unwrap();
  let dev_cfg = WorkerConfig { path: yml.to_string_lossy().into(), trust_keys: vec![ts.to_string_lossy().into()], allow_unsigned_wasm: false, ..Default::default() };
  let err_corrupt = run_dev(
    DevOptions {
      config: dev_cfg.clone(),
      build: BuildRunOptions { sign_key: Some(sk.to_string_lossy().into()), ..Default::default() },
      plugins: vec!["plug-a".into()],
      skip_build: false,
      debounce_ms: 50,
      hmr_port: 0,
      hmr_port_explicit: false,
      no_hmr: true,
      env: no_env_opts(),
    },
    DevExec::default(),
    std::future::pending(),
  )
  .await
  .unwrap_err()
  .to_string();
  assert!(err_corrupt.contains("plug-b"), "expected corrupted sidecar on plug-b to fail, got: {err_corrupt}");

  // 2. Symlinked sidecar manifest for unselected plug-b must also fail check_unselected_signed.
  #[cfg(unix)]
  {
    let outside = dir.path().join("outside.postcard");
    std::fs::write(&outside, encode_postcard(&WasmPluginManifest::new("plug-b")).unwrap()).unwrap();
    std::fs::remove_file(&sidecar_b).unwrap();
    std::os::unix::fs::symlink(&outside, &sidecar_b).unwrap();
    let err_sym = run_dev(
      DevOptions {
        config: dev_cfg,
        build: BuildRunOptions { sign_key: Some(sk.to_string_lossy().into()), ..Default::default() },
        plugins: vec!["plug-a".into()],
        skip_build: false,
        debounce_ms: 50,
        hmr_port: 0,
        hmr_port_explicit: false,
        no_hmr: true,
        env: no_env_opts(),
      },
      DevExec::default(),
      std::future::pending(),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err_sym.contains("plug-b"), "expected symlinked sidecar on plug-b to fail, got: {err_sym}");
  }
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn build_run_collects_and_deduplicates_per_plugin_sign_key_trust_keys() {
  use cordis_cli::{BuildOptions, BuildRunOptions, collect_build_trust_keys_for_options, load_cli_env_for_config};

  let dir = TestProject::new("build-run-per-plugin-sign-keys");
  let cli_sk = dir.path().join("cli.sk");
  let cli_pk = dir.path().join("cli.pk");
  let plug_sk = dir.path().join("plug.sk");
  let plug_pk = dir.path().join("plug.pk");
  let kg_cli =
    run_keygen(&KeygenOptions { out_secret: cli_sk.to_string_lossy().into(), out_public: cli_pk.to_string_lossy().into(), role: KeygenRole::WasmPlugin, out_trust_store: None, force: true }).unwrap();
  let kg_plug =
    run_keygen(&KeygenOptions { out_secret: plug_sk.to_string_lossy().into(), out_public: plug_pk.to_string_lossy().into(), role: KeygenRole::WasmPlugin, out_trust_store: None, force: true })
      .unwrap();

  std::fs::create_dir_all(dir.path().join("src_a")).unwrap();
  std::fs::create_dir_all(dir.path().join("src_b")).unwrap();
  let yml = dir.path().join("cordis.yml");
  std::fs::write(
    &yml,
    "plugins:\n  - id: plug-a\n    name: ./plug_a.wasm\n    source: ./src_a\n    sign_key: ./plug.sk\n    build: [sh, -c, \"true\"]\n  - id: plug-b\n    name: ./plug_b.wasm\n    source: ./src_b\n    sign_key: ./cli.sk\n    build: [sh, -c, \"true\"]\n",
  )
  .unwrap();

  let env_res = load_cli_env_for_config(&yml.to_string_lossy(), &no_env_opts(), Some(&BTreeMap::new())).unwrap();
  let opts = BuildOptions {
    path: yml.to_string_lossy().into(),
    build: BuildRunOptions { sign_key: Some(cli_sk.to_string_lossy().into()), ..Default::default() },
    env: no_env_opts(),
    config_overrides: vec![],
    plugins: vec![],
    trust_keys: vec![],
    allow_unsigned_wasm: false,
    json: false,
    watch: false,
    run: true,
  };
  let keys = collect_build_trust_keys_for_options(&opts, &env_res).await.expect("collect_build_trust_keys_for_options");
  let key_ids: Vec<_> = keys.iter().map(|k| k.key_id()).collect();
  assert_eq!(key_ids.len(), 2, "duplicate cli.sk key must be deduplicated");
  assert!(key_ids.contains(&kg_cli.key_id));
  assert!(key_ids.contains(&kg_plug.key_id));
}
