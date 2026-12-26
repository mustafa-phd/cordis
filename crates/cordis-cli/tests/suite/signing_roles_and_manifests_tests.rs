use crate::common::{TestProject, assert_err_contains, no_env_opts, sv};
#[cfg(feature = "json")]
use cordis_cli::{CheckStatus, DoctorOptions, run_doctor};
use cordis_cli::{
  CliAction, KeygenOptions, KeygenRole, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions, WorkerConfig, build_runtime_trust_store, parse_args, run_keygen, run_sign_ledger,
  run_sign_wasm, run_verify_ledger, run_verify_wasm,
};
use cordis_integrity::{IntegrityError, IntegrityLedger, KeyRoles, MlDsa65Keypair, TrustStore, TrustStoreUpdate, blake3_hash};
use cordis_package_wasm::{WasmPluginManifest, encode_postcard, sign_wasm_artifact, verify_wasm_envelope};
#[cfg(any(feature = "json", feature = "builder"))]
use cordis_package_wasm::{decode_wasm_envelope, manifest_canonical_digest, wasm_signature_sidecar_path};
use std::collections::BTreeMap;
#[cfg(any(feature = "json", feature = "builder"))]
use std::collections::HashSet;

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
  assert_err_contains(parse_args(&sv(&["keygen", "--role", "bogus"]), WorkerConfig::default()), "invalid value `bogus` for `--role`");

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

#[cfg(feature = "json")]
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
    &DoctorOptions { path: cfg_path.to_string_lossy().into(), trust_keys: vec![ts.to_string_lossy().into()], env: no_env_opts(), ..Default::default() },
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
    &DoctorOptions { path: cfg_path.to_string_lossy().into(), trust_keys: vec![ts.to_string_lossy().into()], env: no_env_opts(), ..Default::default() },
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
    &DoctorOptions { path: renamed_cfg.to_string_lossy().into(), trust_keys: vec![ts.to_string_lossy().into()], env: no_env_opts(), ..Default::default() },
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
  assert_err_contains(
    run_verify_wasm(&VerifyWasmOptions {
      wasm_path: custom_wasm.to_string_lossy().into(),
      sig_path: None,
      trust_keys: vec![ts.to_string_lossy().into()],
      plugin_name: None,
      manifest_path: Some(custom_manifest_path.to_string_lossy().into()),
    }),
    "manifest",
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
    run: true,
    ..Default::default()
  };
  let keys = collect_build_trust_keys_for_options(&opts, &env_res).await.expect("collect_build_trust_keys_for_options");
  let key_ids: Vec<_> = keys.iter().map(|k| k.key_id()).collect();
  assert_eq!(key_ids.len(), 2, "duplicate cli.sk key must be deduplicated");
  assert!(key_ids.contains(&kg_cli.key_id));
  assert!(key_ids.contains(&kg_plug.key_id));
}

#[tokio::test]
async fn detached_wasm_sig_rejects_conflicting_inline_overlays_and_preserves_identical_overlays_in_strict_and_permissive_modes() {
  use cordis_cli::{BootOptions, NativeRuntime, build_logger};
  use cordis_package_wasm::{WasmManifestLimits, WasmResourceProfile, encode_wasm_envelope};

  let dir = TestProject::new("detached-sig-inline-overlays");
  let kp = MlDsa65Keypair::generate().expect("keygen");
  let wasm_bytes = crate::common::build_static_plugin_wasm(&[], &[]);
  let wasm_path = dir.write_file("demo.wasm", &wasm_bytes);

  // Sidecar manifest has NO embedded signature; signature lives in sibling `demo.wasm.sig`.
  let mut sidecar = WasmPluginManifest::new("demo-plug").with_profile(WasmResourceProfile::Standard).with_limits(WasmManifestLimits {
    max_memory_bytes: Some(4 * 1024 * 1024),
    max_provided_services: Some(2),
    ..WasmManifestLimits::default()
  });
  sidecar.allowed_events.insert("safe:event".into());
  sidecar.allowed_provides.insert("custom:safe".into());
  assert!(sidecar.signature.is_none());
  dir.write_file("demo.wasm.postcard", encode_postcard(&sidecar).unwrap());

  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("demo-plug".into()), Some(&sidecar)).expect("sign detached");
  dir.write_file("demo.wasm.sig", encode_wasm_envelope(&env).unwrap());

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

  for allow_unsigned_wasm in [false, true] {
    for (label, yml) in bad_cases {
      std::fs::write(&cfg_path, yml).unwrap();
      let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), allow_unsigned_wasm, env: no_env_opts(), ..WorkerConfig::default() };
      let log_svc = build_logger(&cfg).expect("logger");
      let err = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
        .await
        .err()
        .unwrap_or_else(|| panic!("allow_unsigned={allow_unsigned_wasm} case `{label}` must fail closed"))
        .to_string();
      assert!(err.contains("signed sidecar") && err.contains("detached signature"), "allow_unsigned={allow_unsigned_wasm} case `{label}` must name signed sidecar and detached signature, got: {err}");
    }

    // Identical inline overlay + blake3 fill must succeed in both strict and permissive modes.
    let digest = blake3_hash(&wasm_bytes).to_hex();
    let matching_yml = format!(
      "- id: demo-plug\n  name: ./demo.wasm\n  profile: standard\n  events:\n    - safe:event\n  allowed_provides:\n    - custom:safe\n  limits:\n    max_memory_bytes: 4194304\n    max_provided_services: 2\n  blake3: {digest}\n"
    );
    std::fs::write(&cfg_path, matching_yml).unwrap();
    let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), allow_unsigned_wasm, env: no_env_opts(), ..WorkerConfig::default() };
    let log_svc = build_logger(&cfg).expect("logger");
    let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
      .await
      .unwrap_or_else(|e| panic!("allow_unsigned={allow_unsigned_wasm} matching inline overlay must succeed: {e}"));
    let active = rt.include().wasm_plugins().all();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].signer_key_id, Some(kp.public_key().key_id()));
    assert_eq!(active[0].manifest.limits.as_ref().and_then(|l| l.max_memory_bytes), Some(4 * 1024 * 1024));
    rt.shutdown().await;
  }

  // When the detached-signed sidecar already declares `std:template` in `inject`, `intercept.template` matches and succeeds.
  let _ = wasm_path;
  #[cfg(feature = "template")]
  {
    let mut tpl_sidecar = sidecar.clone();
    tpl_sidecar.inject.insert("std:template".into());
    dir.write_file("demo.wasm.postcard", encode_postcard(&tpl_sidecar).unwrap());
    let tpl_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("demo-plug".into()), Some(&tpl_sidecar)).expect("sign tpl");
    dir.write_file("demo.wasm.sig", encode_wasm_envelope(&tpl_env).unwrap());
    std::fs::write(&cfg_path, "- id: demo-plug\n  name: ./demo.wasm\n  intercept:\n    template: tenant_a\n").unwrap();
    let ctx = cordis_core::Context::new();
    let _tpl_guard = ctx.provide(std::sync::Arc::new(cordis_template::TemplateService::with_config(cordis_template::TemplateConfig::default()))).unwrap();
    let loader = cordis_package_wasm::WasmPluginLoader::with_profile(WasmResourceProfile::Standard).expect("loader").with_trusted_key(kp.public_key().clone()).with_module_root(dir.path());
    let (fs, _mount) = dir.local_fs();
    let inc = cordis_cli::Include::start_with_wasm_loader(ctx, fs, cordis_cli::IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, cordis_cli::ComponentMap::new(), loader)
      .await
      .expect("matching intercept.template on detached-signed sidecar with std:template must succeed");
    inc.settle().await.expect("settle matching intercept.template");
    inc.dispose().await.expect("dispose");
  }
}

#[cfg(feature = "json")]
#[tokio::test]
async fn detached_wasm_sig_rejects_cli_manifest_override_and_wasm_inject_and_protects_capabilities() {
  use cordis_cli::{BootOptions, NativeRuntime, build_logger, resolve_worker_wasm_capabilities};
  use cordis_package_wasm::encode_wasm_envelope;

  let dir = TestProject::new("detached-sig-cli-flags");
  let kp = MlDsa65Keypair::generate().expect("keygen");
  let wasm_bytes = crate::common::build_static_plugin_wasm(&[], &[]);
  dir.write_file("cli_plug.wasm", &wasm_bytes);

  let mut sidecar = WasmPluginManifest::new("cli-plug");
  sidecar.allowed_events.insert("safe:event".into());
  dir.write_file("cli_plug.wasm.postcard", encode_postcard(&sidecar).unwrap());
  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("cli-plug".into()), Some(&sidecar)).expect("sign detached");
  dir.write_file("cli_plug.wasm.sig", encode_wasm_envelope(&env).unwrap());

  let cfg_path = dir.write_file("cordis.yml", "- id: cli-plug\n  name: ./cli_plug.wasm\n");
  let empty_cfg = dir.write_file("empty.yml", "[]\n");

  let mut bad_manifest = sidecar.clone();
  bad_manifest.allowed_events.insert("evil:event".into());
  let bad_man_path = dir.write_file("bad.manifest.json", serde_json::to_vec(&bad_manifest).unwrap());
  let same_man_path = dir.write_file("same.manifest.json", serde_json::to_vec(&sidecar).unwrap());

  for allow_unsigned_wasm in [false, true] {
    // 1. Conflicting `--wasm-manifest` override against detached-signed sidecar fails closed.
    let cfg_bad_man = WorkerConfig {
      base_url: Some(dir.path().to_string_lossy().into()),
      path: cfg_path.to_string_lossy().into(),
      wasm_manifests: vec![bad_man_path.to_string_lossy().into()],
      allow_unsigned_wasm,
      env: no_env_opts(),
      ..WorkerConfig::default()
    };
    let log_svc = build_logger(&cfg_bad_man).expect("logger");
    let err =
      NativeRuntime::boot(&cfg_bad_man, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
        .await
        .err()
        .expect("conflicting --wasm-manifest must fail closed")
        .to_string();
    assert!(err.contains("signed sidecar") && err.contains("detached signature"), "allow_unsigned={allow_unsigned_wasm} got: {err}");

    // 2. Identical `--wasm-manifest` succeeds.
    let cfg_same_man = WorkerConfig {
      base_url: Some(dir.path().to_string_lossy().into()),
      path: cfg_path.to_string_lossy().into(),
      wasm_manifests: vec![same_man_path.to_string_lossy().into()],
      allow_unsigned_wasm,
      env: no_env_opts(),
      ..WorkerConfig::default()
    };
    let log_svc = build_logger(&cfg_same_man).expect("logger");
    let rt =
      NativeRuntime::boot(&cfg_same_man, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
        .await
        .expect("identical --wasm-manifest must succeed");
    rt.shutdown().await;

    // 3. `--wasm ./cli_plug.wasm --wasm-inject std:http` fails closed (both with and without `--wasm-manifest`).
    for extra_manifests in [vec![], vec![same_man_path.to_string_lossy().into_owned()]] {
      let cfg_inj = WorkerConfig {
        base_url: Some(dir.path().to_string_lossy().into()),
        path: empty_cfg.to_string_lossy().into(),
        wasm_plugins: vec!["./cli_plug.wasm".into()],
        wasm_manifests: extra_manifests,
        wasm_inject: vec!["std:http".into()],
        allow_unsigned_wasm,
        env: no_env_opts(),
        ..WorkerConfig::default()
      };
      let log_svc = build_logger(&cfg_inj).expect("logger");
      let err = NativeRuntime::boot(&cfg_inj, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
        .await
        .err()
        .expect("--wasm-inject against detached-signed plugin must fail closed")
        .to_string();
      assert!(err.contains("signed sidecar") && err.contains("detached signature"), "allow_unsigned={allow_unsigned_wasm} got: {err}");
    }
  }

  // 4. resolve_worker_wasm_capabilities never merges inline overlays or CLI --wasm-inject into verified detached-signed sidecars.
  let tree = vec![crate::common::cfg_val!({ "plugins": [{ "id": "cli-plug", "name": "./cli_plug.wasm", "events": ["escalated:event"], "inject": ["std:http"] }] })];
  let policy =
    resolve_worker_wasm_capabilities(&["cli-injected-svc".to_owned()], &[], &tree, &std::collections::HashMap::new(), &[(Some("cli-plug".to_owned()), sidecar.clone())]).expect("resolve capabilities");
  let caps = policy.per_plugin_ceilings().expect("per-plugin").get("cli-plug").expect("cli-plug ceiling");
  assert!(caps.allowed_events().contains("safe:event"));
  assert!(!caps.allowed_events().contains("escalated:event"), "inline events must not escalate verified detached-signed sidecar");
  assert!(!caps.allowed_inject().contains("std:http"), "inline inject must not escalate verified detached-signed sidecar");
  assert!(!caps.allowed_inject().contains("cli-injected-svc"), "CLI --wasm-inject must not escalate verified detached-signed sidecar");

  // 5. Symlinked detached `.wasm.sig` fails closed.
  #[cfg(unix)]
  {
    let sym_dir = TestProject::new("detached-sig-symlink");
    sym_dir.write_file("plug.wasm", &wasm_bytes);
    sym_dir.write_file("plug.wasm.postcard", encode_postcard(&sidecar).unwrap());
    let outside_sig = sym_dir.write_file("outside.sig", encode_wasm_envelope(&env).unwrap());
    std::os::unix::fs::symlink(&outside_sig, sym_dir.path().join("plug.wasm.sig")).unwrap();
    let sym_cfg = sym_dir.write_file("cordis.yml", "- id: cli-plug\n  name: ./plug.wasm\n");
    let cfg = WorkerConfig { path: sym_cfg.to_string_lossy().into(), allow_unsigned_wasm: true, env: no_env_opts(), ..WorkerConfig::default() };
    let log_svc = build_logger(&cfg).expect("logger");
    let err = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
      .await
      .err()
      .expect("symlinked detached .wasm.sig must fail closed")
      .to_string();
    assert!(err.contains("symlink rejected"), "got: {err}");
  }
}

#[cfg(feature = "hmr")]
#[tokio::test]
async fn detached_wasm_sig_hmr_reload_enforces_overlay_immutability_in_strict_and_permissive_modes() {
  use cordis_cli::{BootOptions, NativeRuntime, ReloadEvent, WasmDeclReloadContext, WasmHmr, build_logger};
  use cordis_package_wasm::encode_wasm_envelope;

  let dir = TestProject::new("detached-sig-hmr");
  let kp = MlDsa65Keypair::generate().expect("keygen");
  let wasm_bytes = crate::common::build_static_plugin_wasm(&[], &[]);
  let wasm_path = dir.write_file("hmr_plug.wasm", &wasm_bytes);

  let mut sidecar = WasmPluginManifest::new("hmr-plug");
  sidecar.allowed_events.insert("safe:event".into());
  dir.write_file("hmr_plug.wasm.postcard", encode_postcard(&sidecar).unwrap());
  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("hmr-plug".into()), Some(&sidecar)).expect("sign detached");
  dir.write_file("hmr_plug.wasm.sig", encode_wasm_envelope(&env).unwrap());

  let cfg_path = dir.write_file("cordis.yml", "- id: hmr-plug\n  name: ./hmr_plug.wasm\n  events:\n    - safe:event\n");

  for allow_unsigned_wasm in [false, true] {
    let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), allow_unsigned_wasm, env: no_env_opts(), ..WorkerConfig::default() };
    let log_svc = build_logger(&cfg).expect("logger");
    let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
      .await
      .expect("boot detached-signed plugin for HMR");
    let active = rt.include().wasm_plugins().all().into_iter().next().expect("active plugin");
    let hmr = WasmHmr::with_defaults(rt.ctx().clone(), rt.wasm_loader().clone());

    // Register with a conflicting reload context overlay (simulating an attempted config overlay mutation).
    let mut bad_rc = active.reload_context.clone().expect("reload_context");
    bad_rc.decl = crate::common::cfg_val!({ "id": "hmr-plug", "name": "./hmr_plug.wasm", "events": ["evil:event"] });
    hmr.register_with_reload_context(&wasm_path, active.component.clone(), (*active.manifest).clone(), Some(active.observer.clone()), Some(bad_rc)).expect("register bad reload ctx");

    match hmr.reload_path(&wasm_path).await {
      ReloadEvent::Failed { error, .. } => {
        assert!(
          error.message.contains("signed sidecar") && error.message.contains("detached signature"),
          "allow_unsigned={allow_unsigned_wasm} HMR reload must name signed sidecar and detached signature, got: {}",
          error.message
        );
      }
      other => panic!("allow_unsigned={allow_unsigned_wasm} expected HMR reload to fail closed, got: {other:?}"),
    }

    // Matching reload context succeeds cleanly.
    let good_rc: WasmDeclReloadContext = active.reload_context.clone().expect("reload_context");
    hmr.register_with_reload_context(&wasm_path, active.component.clone(), (*active.manifest).clone(), Some(active.observer.clone()), Some(good_rc)).expect("register good reload ctx");
    match hmr.reload_path(&wasm_path).await {
      ReloadEvent::Reloaded { plugin_name, .. } => assert_eq!(plugin_name, "hmr-plug"),
      other => panic!("allow_unsigned={allow_unsigned_wasm} expected HMR reload with matching overlay to succeed, got: {other:?}"),
    }

    hmr.dispose();
    rt.shutdown().await;
  }
}

#[cfg(feature = "hmr")]
#[tokio::test]
async fn unsigned_plugin_overlays_and_hmr_reload_continue_working_without_regressions() {
  use cordis_cli::{BootOptions, NativeRuntime, ReloadEvent, WasmHmr, build_logger};
  use cordis_package_wasm::WasmManifestLimits;

  let dir = TestProject::new("unsigned-overlays-regression");
  let wasm_bytes = crate::common::build_static_plugin_wasm(&[], &[]);
  let wasm_path = dir.write_file("unsigned.wasm", &wasm_bytes);

  let mut sidecar = WasmPluginManifest::new("unsigned-plug").with_limits(WasmManifestLimits { max_memory_bytes: Some(2 * 1024 * 1024), ..WasmManifestLimits::default() });
  sidecar.allowed_events.insert("base:event".into());
  dir.write_file("unsigned.wasm.postcard", encode_postcard(&sidecar).unwrap());

  // 1. Inline overlay (events + limits) mutates unsigned sidecar cleanly.
  let cfg_path = dir.write_file("cordis.yml", "- id: unsigned-plug\n  name: ./unsigned.wasm\n  events:\n    - override:event\n  limits:\n    max_memory_bytes: 4194304\n");
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), allow_unsigned_wasm: true, env: no_env_opts(), ..WorkerConfig::default() };
  let log_svc = build_logger(&cfg).expect("logger");
  let rt =
    NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("unsigned plugin with inline overlays must boot");
  let active = rt.include().wasm_plugins().all().into_iter().next().expect("active unsigned plugin");
  assert!(active.manifest.allowed_events.contains("override:event"));
  assert_eq!(active.manifest.limits.as_ref().and_then(|l| l.max_memory_bytes), Some(4 * 1024 * 1024));

  // 1b. Unsigned plugin with `intercept.template` still auto-injects `std:template`.
  #[cfg(feature = "template")]
  {
    let tpl_cfg = dir.write_file("tpl.yml", "- id: unsigned-plug\n  name: ./unsigned.wasm\n  intercept:\n    template: tenant_a\n");
    let _ = tpl_cfg;
    let ctx = cordis_core::Context::new();
    let _tpl_guard = ctx.provide(std::sync::Arc::new(cordis_template::TemplateService::with_config(cordis_template::TemplateConfig::default()))).unwrap();
    let loader = crate::common::allow_unsigned_wasm_loader().with_module_root(dir.path()).with_allowed_inject(["std:template"]);
    let (fs, _mount) = dir.local_fs();
    let inc = cordis_cli::Include::start_with_wasm_loader(ctx, fs, cordis_cli::IncludeConfig { path: "tpl.yml".into(), ..Default::default() }, cordis_cli::ComponentMap::new(), loader)
      .await
      .expect("unsigned plugin with intercept.template must start");
    inc.settle().await.expect("settle unsigned intercept.template");
    let tpl_active = inc.wasm_plugins().all().into_iter().next().expect("active tpl unsigned");
    assert!(tpl_active.manifest.inject.contains("std:template"));
    inc.dispose().await.expect("dispose");
  }

  // 2. HMR reload of unsigned plugin with inline overlay succeeds cleanly.
  let hmr = WasmHmr::with_defaults(rt.ctx().clone(), rt.wasm_loader().clone());
  hmr.register_with_reload_context(&wasm_path, active.component.clone(), (*active.manifest).clone(), Some(active.observer.clone()), active.reload_context.clone()).expect("register unsigned hmr");
  match hmr.reload_path(&wasm_path).await {
    ReloadEvent::Reloaded { plugin_name, .. } => assert_eq!(plugin_name, "unsigned-plug"),
    other => panic!("expected unsigned HMR reload to succeed, got: {other:?}"),
  }
  hmr.dispose();
  rt.shutdown().await;

  // 3. --wasm + --wasm-inject works on unsigned plugin without regressions.
  let empty_cfg = dir.write_file("empty.yml", "[]\n");
  let cfg_cli = WorkerConfig {
    base_url: Some(dir.path().to_string_lossy().into()),
    path: empty_cfg.to_string_lossy().into(),
    wasm_plugins: vec!["./unsigned.wasm".into()],
    wasm_inject: vec!["std:logger".into()],
    allow_unsigned_wasm: true,
    env: no_env_opts(),
    ..WorkerConfig::default()
  };
  let log_svc = build_logger(&cfg_cli).expect("logger");
  let rt_cli = NativeRuntime::boot(&cfg_cli, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
    .await
    .expect("unsigned plugin with --wasm-inject must boot");
  let active_cli = rt_cli.include().wasm_plugins().all().into_iter().next().expect("active cli unsigned");
  assert!(active_cli.manifest.inject.contains("std:logger"));
  rt_cli.shutdown().await;
}

#[tokio::test]
async fn detached_sig_bare_wasm_rejects_inline_overlays_and_pins_deny_all_ceiling() {
  use cordis_cli::{BootOptions, NativeRuntime, build_logger};
  use cordis_package_wasm::encode_wasm_envelope;

  let dir = TestProject::new("detached-sig-bare-wasm");
  let kp = MlDsa65Keypair::generate().expect("keygen");
  let wasm_bytes = crate::common::build_static_plugin_wasm(&[], &[]);
  dir.write_file("bare_plug.wasm", &wasm_bytes);
  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("bare_plug".into()), None).expect("sign bare wasm");
  dir.write_file("bare_plug.wasm.sig", encode_wasm_envelope(&env).unwrap());

  // 1. Inline cordis.yml capability overlays fail closed for bare `.wasm` + `.wasm.sig` in both strict and permissive modes.
  for (label, yaml) in [
    ("events", "- id: bare_plug\n  name: ./bare_plug.wasm\n  events:\n    - evil:event\n"),
    ("inject", "- id: bare_plug\n  name: ./bare_plug.wasm\n  inject:\n    - std:http\n"),
    ("profile", "- id: bare_plug\n  name: ./bare_plug.wasm\n  profile: polyglot\n"),
    ("fs_root", "- id: bare_plug\n  name: ./bare_plug.wasm\n  fs_root: ./data\n"),
  ] {
    let cfg_path = dir.write_file(&format!("bad_{label}.yml"), yaml);
    for allow_unsigned_wasm in [false, true] {
      let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), allow_unsigned_wasm, env: no_env_opts(), ..WorkerConfig::default() };
      let log_svc = build_logger(&cfg).expect("logger");
      let err = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
        .await
        .err()
        .unwrap_or_else(|| panic!("bare .wasm.sig with inline `{label}` (allow_unsigned={allow_unsigned_wasm}) must fail"))
        .to_string();
      assert!(err.contains("INVALID_WASM_MANIFEST") && err.contains("detached signature"), "label={label} allow_unsigned={allow_unsigned_wasm} got: {err}");
    }
  }

  // 2. Clean cordis.yml with `--wasm-inject` boots bare `.wasm.sig` into verified_boot with deny-all ceiling (no CLI inject escalation).
  let clean_cfg = dir.write_file("clean.yml", "- id: bare_plug\n  name: ./bare_plug.wasm\n");
  let cfg = WorkerConfig { path: clean_cfg.to_string_lossy().into(), wasm_inject: vec!["std:http".into()], allow_unsigned_wasm: false, env: no_env_opts(), ..WorkerConfig::default() };
  let log_svc = build_logger(&cfg).expect("logger");
  let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
    .await
    .expect("bare .wasm.sig with clean cordis.yml must boot");
  let active = rt.include().wasm_plugins().all().into_iter().next().expect("active bare plugin");
  assert!(active.manifest.inject.is_empty(), "bare detached-signed plugin must not receive --wasm-inject: {:?}", active.manifest.inject);
  assert!(active.manifest.allowed_events.is_empty());
  let ceiling = rt.wasm_loader().capability_ceiling().per_plugin_ceilings().and_then(|m| m.get("bare_plug")).expect("bare_plug ceiling");
  assert!(ceiling.allowed_inject().is_empty(), "bare detached-signed ceiling must not include --wasm-inject");
  rt.shutdown().await;
}

#[tokio::test]
async fn query_and_fragment_specifiers_pin_verified_boot_and_reject_inline_widening() {
  use cordis_cli::{BootOptions, NativeRuntime, build_logger};
  use cordis_package_wasm::encode_wasm_envelope;

  let dir = TestProject::new("detached-sig-query-fragment");
  let kp = MlDsa65Keypair::generate().expect("keygen");
  let wasm_bytes = crate::common::build_static_plugin_wasm(&[], &[]);
  dir.write_file("qplug.wasm", &wasm_bytes);

  let mut sidecar = WasmPluginManifest::new("qplug");
  sidecar.allowed_events.insert("safe:event".into());
  dir.write_file("qplug.wasm.postcard", encode_postcard(&sidecar).unwrap());
  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("qplug".into()), Some(&sidecar)).expect("sign qplug");
  dir.write_file("qplug.wasm.sig", encode_wasm_envelope(&env).unwrap());

  for (tag, spec) in [("query", "./qplug.wasm?v=1"), ("fragment", "./qplug.wasm#primary")] {
    // 1. Inline widening on query/fragment specifier fails closed.
    let bad_cfg = dir.write_file(&format!("bad_{tag}.yml"), format!("- id: qplug\n  name: \"{spec}\"\n  events:\n    - evil:event\n"));
    let cfg_bad = WorkerConfig { path: bad_cfg.to_string_lossy().into(), allow_unsigned_wasm: false, env: no_env_opts(), ..WorkerConfig::default() };
    let log_svc = build_logger(&cfg_bad).expect("logger");
    let err = NativeRuntime::boot(&cfg_bad, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
      .await
      .err()
      .unwrap_or_else(|| panic!("{tag} specifier inline widening must fail"))
      .to_string();
    assert!(err.contains("INVALID_WASM_MANIFEST") && err.contains("detached signature"), "{tag} got: {err}");

    // 2. Clean query/fragment specifier verifies at boot, locks ceiling, and ignores `--wasm-inject`.
    let good_cfg = dir.write_file(&format!("good_{tag}.yml"), format!("- id: qplug\n  name: \"{spec}\"\n"));
    let cfg_good = WorkerConfig { path: good_cfg.to_string_lossy().into(), wasm_inject: vec!["std:http".into()], allow_unsigned_wasm: false, env: no_env_opts(), ..WorkerConfig::default() };
    let log_svc = build_logger(&cfg_good).expect("logger");
    let rt = NativeRuntime::boot(&cfg_good, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
      .await
      .unwrap_or_else(|e| panic!("{tag} specifier clean boot must succeed: {e}"));
    let ceiling = rt.wasm_loader().capability_ceiling().per_plugin_ceilings().and_then(|m| m.get("qplug")).expect("qplug ceiling");
    assert!(ceiling.allowed_events().contains("safe:event"));
    assert!(!ceiling.allowed_inject().contains("std:http"), "{tag}: --wasm-inject must not widen signed plugin ceiling");
    rt.shutdown().await;
  }

  // 3. `--wasm ./qplug.wasm?v=1 --wasm-manifest m.postcard --wasm-inject std:http` fails closed without mutating manifest.
  let empty_cfg = dir.write_file("empty.yml", "[]\n");
  let man_path = dir.write_file("cli_qplug.postcard", encode_postcard(&sidecar).unwrap());
  let cfg_cli = WorkerConfig {
    base_url: Some(dir.path().to_string_lossy().into()),
    path: empty_cfg.to_string_lossy().into(),
    wasm_plugins: vec!["./qplug.wasm?v=1".into()],
    wasm_manifests: vec![man_path.to_string_lossy().into()],
    wasm_inject: vec!["std:http".into()],
    allow_unsigned_wasm: false,
    env: no_env_opts(),
    ..WorkerConfig::default()
  };
  let log_svc = build_logger(&cfg_cli).expect("logger");
  let err = NativeRuntime::boot(&cfg_cli, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
    .await
    .err()
    .expect("--wasm query specifier + --wasm-inject must fail closed")
    .to_string();
  assert!(err.contains("signed sidecar") && err.contains("detached signature"), "got: {err}");
}

#[tokio::test]
async fn cli_wasm_manifest_with_wasm_inject_stays_immutable_for_detached_signed_and_injects_unsigned() {
  use cordis_cli::{BootOptions, NativeRuntime, build_logger};
  use cordis_package_wasm::encode_wasm_envelope;

  let dir = TestProject::new("cli-manifest-inject-mixed");
  let kp = MlDsa65Keypair::generate().expect("keygen");
  let wasm_bytes = crate::common::build_static_plugin_wasm(&[], &[]);

  // Plugin A: detached-signed with NO disk sidecar, paired with `--wasm-manifest`.
  dir.write_file("signed_no_sc.wasm", &wasm_bytes);
  let mut man_a = WasmPluginManifest::new("signed-a");
  man_a.allowed_events.insert("a:event".into());
  let env_a = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("signed-a".into()), Some(&man_a)).expect("sign a");
  dir.write_file("signed_no_sc.wasm.sig", encode_wasm_envelope(&env_a).unwrap());
  let man_a_path = dir.write_file("a.postcard", encode_postcard(&man_a).unwrap());

  // Plugin B: detached-signed WITH matching disk sidecar, paired with `--wasm-manifest`.
  dir.write_file("signed_with_sc.wasm", &wasm_bytes);
  let mut man_b = WasmPluginManifest::new("signed-b");
  man_b.allowed_events.insert("b:event".into());
  dir.write_file("signed_with_sc.wasm.postcard", encode_postcard(&man_b).unwrap());
  let env_b = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("signed-b".into()), Some(&man_b)).expect("sign b");
  dir.write_file("signed_with_sc.wasm.sig", encode_wasm_envelope(&env_b).unwrap());
  let man_b_path = dir.write_file("b.postcard", encode_postcard(&man_b).unwrap());

  // Plugin C: unsigned, paired with `--wasm-manifest`.
  dir.write_file("unsigned_c.wasm", &wasm_bytes);
  let man_c = WasmPluginManifest::new("unsigned-c");
  let man_c_path = dir.write_file("c.postcard", encode_postcard(&man_c).unwrap());

  let cfg_path = dir.write_file("cordis.yml", "- id: signed-a\n  name: ./signed_no_sc.wasm\n- id: signed-b\n  name: ./signed_with_sc.wasm\n- id: unsigned-c\n  name: ./unsigned_c.wasm\n");
  let cfg = WorkerConfig {
    base_url: Some(dir.path().to_string_lossy().into()),
    path: cfg_path.to_string_lossy().into(),
    wasm_manifests: vec![man_a_path.to_string_lossy().into(), man_b_path.to_string_lossy().into(), man_c_path.to_string_lossy().into()],
    wasm_inject: vec!["std:logger".into()],
    allow_unsigned_wasm: true,
    env: no_env_opts(),
    ..WorkerConfig::default()
  };
  let log_svc = build_logger(&cfg).expect("logger");
  let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
    .await
    .expect("mixed signed and unsigned --wasm-manifest + --wasm-inject must boot");

  let active: std::collections::HashMap<_, _> = rt.include().wasm_plugins().all().into_iter().map(|p| (p.manifest.name.clone(), p)).collect();
  assert!(!active["signed-a"].manifest.inject.contains("std:logger"), "detached-signed without sidecar must not receive --wasm-inject");
  assert!(!active["signed-b"].manifest.inject.contains("std:logger"), "detached-signed with matching sidecar must not receive --wasm-inject");
  assert!(active["unsigned-c"].manifest.inject.contains("std:logger"), "unsigned plugin must still receive --wasm-inject");

  let ceilings = rt.wasm_loader().capability_ceiling().per_plugin_ceilings().expect("per-plugin ceilings");
  assert!(!ceilings["signed-a"].allowed_inject().contains("std:logger"), "signed-a ceiling must not contain --wasm-inject");
  assert!(!ceilings["signed-b"].allowed_inject().contains("std:logger"), "signed-b ceiling must not contain --wasm-inject");
  assert!(ceilings["unsigned-c"].allowed_inject().contains("std:logger"), "unsigned-c ceiling must contain --wasm-inject");

  rt.shutdown().await;
}

#[tokio::test]
async fn tampered_or_unreadable_sidecar_manifest_fails_closed_at_boot() {
  use cordis_cli::{BootOptions, NativeRuntime, build_logger};

  let dir = TestProject::new("sidecar-fail-closed");
  let kp = MlDsa65Keypair::generate().expect("keygen");
  let wasm_bytes = crate::common::build_static_plugin_wasm(&[], &[]);
  dir.write_file("plug.wasm", &wasm_bytes);
  let cfg_path = dir.write_file("cordis.yml", "- id: plug\n  name: ./plug.wasm\n");

  // 1. Corrupt `.wasm.postcard` sidecar must fail closed during boot (never silently ignored).
  dir.write_file("plug.wasm.postcard", b"not-valid-postcard-bytes");
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), allow_unsigned_wasm: true, env: no_env_opts(), ..WorkerConfig::default() };
  let log_svc = build_logger(&cfg).expect("logger");
  let err = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
    .await
    .err()
    .expect("corrupt sidecar manifest must fail closed during boot")
    .to_string();
  assert!(err.contains("sidecar") || err.contains("postcard") || err.contains("manifest") || err.contains("decode"), "unexpected error: {err}");

  // 2. Tampered `.wasm.sig` sidecar must also fail closed during boot even with allow_unsigned_wasm: true.
  dir.remove_file("plug.wasm.postcard");
  dir.write_file("plug.wasm.sig", b"corrupted-signature-envelope");
  let err2 = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
    .await
    .err()
    .expect("corrupt .wasm.sig must fail closed during boot")
    .to_string();
  assert!(err2.contains("signature") || err2.contains("decode"), "unexpected error: {err2}");
}

#[test]
fn keygen_atomic_write_refuses_symlinks_and_existing_without_force() {
  use cordis_cli::{KeygenOptions, KeygenRole, run_keygen};

  let dir = TestProject::new("keygen-atomic-capdir");
  let sk = dir.path().join("id.ml-dsa-65.sk");
  let pk = dir.path().join("id.ml-dsa-65.pk");
  let opts = KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), role: KeygenRole::WasmPlugin, out_trust_store: None, force: false };
  let out = run_keygen(&opts).expect("initial keygen");
  assert_eq!(out.secret_key_path, sk);
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::symlink_metadata(&sk).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "secret key must have 0o600 permissions");
  }
  // Without --force, writing over an existing key must fail atomically via hard_link.
  let err = run_keygen(&opts).expect_err("keygen without --force must refuse existing file").to_string();
  assert!(err.contains("existing") && err.contains("--force"), "got: {err}");

  // Even with --force, a symlink at the destination path must be refused.
  #[cfg(unix)]
  {
    let target = dir.write_file("victim.txt", "do-not-overwrite");
    let sym_sk = dir.path().join("sym.sk");
    let sym_pk = dir.path().join("sym.pk");
    std::os::unix::fs::symlink(&target, &sym_sk).unwrap();
    let force_opts = KeygenOptions { out_secret: sym_sk.to_string_lossy().into(), out_public: sym_pk.to_string_lossy().into(), role: KeygenRole::WasmPlugin, out_trust_store: None, force: true };
    let sym_err = run_keygen(&force_opts).expect_err("keygen --force must refuse symlink destination").to_string();
    assert!(sym_err.contains("symlink"), "got: {sym_err}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "do-not-overwrite");
  }
}
