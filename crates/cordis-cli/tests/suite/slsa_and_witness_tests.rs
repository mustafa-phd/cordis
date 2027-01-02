#[cfg(feature = "builder")]
use std::process::Command;

use cordis_cli::{
  CliAction, KeygenRole, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions, WorkerConfig, parse_args, run_sign_ledger, run_sign_wasm, run_verify_ledger, run_verify_wasm,
};
use cordis_integrity::{IntegrityLedger, KeyRoles, MlDsa65Keypair, PostcardCodec, TrustStore, blake3_hash};
use cordis_package_wasm::{DEFAULT_SLSA_BUILD_TYPE, DEFAULT_SLSA_BUILDER_ID, wasm_provenance_sidecar_path};

use crate::common::{TestProject, VALID_COMPONENT_WASM, gen_key, ps, sv};

#[test]
fn cli_sign_and_verify_wasm_slsa_provenance_roundtrip_and_policy_rejection() {
  // 1. CLI argument parsing for new SLSA provenance flags.
  let CliAction::SignWasm(sw_args) = parse_args(
    &sv(&["sign-wasm", "p.wasm", "--key", "k.sk", "--provenance", "--provenance-out", "p.intoto.json", "--builder-id", "https://ci.example/b1", "--build-type", "https://ci.example/t1"]),
    WorkerConfig::default(),
  )
  .unwrap() else {
    panic!("expected SignWasm")
  };
  assert!(sw_args.provenance);
  assert_eq!(sw_args.provenance_out.as_deref(), Some("p.intoto.json"));
  assert_eq!(sw_args.builder_id.as_deref(), Some("https://ci.example/b1"));
  assert_eq!(sw_args.build_type.as_deref(), Some("https://ci.example/t1"));

  let CliAction::VerifyWasm(vw_args) = parse_args(
    &sv(&["verify-wasm", "p.wasm", "--trust-key", "k.pk", "--provenance", "p.intoto.json", "--builder-id", "https://ci.example/b1", "--build-type", "https://ci.example/t1"]),
    WorkerConfig::default(),
  )
  .unwrap() else {
    panic!("expected VerifyWasm")
  };
  assert_eq!(vw_args.provenance_path.as_deref(), Some("p.intoto.json"));
  assert_eq!(vw_args.builder_id.as_deref(), Some("https://ci.example/b1"));
  assert_eq!(vw_args.build_type.as_deref(), Some("https://ci.example/t1"));

  // 2. Real ML-DSA-65 sign-wasm + verify-wasm round-trip with SLSA provenance sidecar.
  let dir = TestProject::new("cli-slsa-provenance");
  let wasm_path = dir.write_file("plug.wasm", VALID_COMPONENT_WASM);
  let kg = gen_key(&dir, "wasm", KeygenRole::WasmPlugin, None, true).unwrap();
  let ts = kg.trust_store_path.as_ref().unwrap();

  let builder_id = "https://ci.example.com/builders/cordis-release@v1";
  let build_type = "https://cordis.dev/build/release@v1";
  let signed = run_sign_wasm(&SignWasmOptions {
    wasm_path: ps(&wasm_path),
    secret_key_path: ps(&kg.secret_key_path),
    plugin_name: Some("plug".into()),
    provenance: true,
    builder_id: Some(builder_id.into()),
    build_type: Some(build_type.into()),
    ..Default::default()
  })
  .unwrap();
  let prov_path = signed.provenance_path.as_ref().expect("provenance sidecar emitted");
  assert_eq!(prov_path, &wasm_provenance_sidecar_path(&wasm_path));
  assert!(prov_path.is_file());

  // Auto-discovered provenance verification when policy flags are supplied.
  let verified = run_verify_wasm(&VerifyWasmOptions {
    wasm_path: ps(&wasm_path),
    trust_keys: vec![ps(ts)],
    plugin_name: Some("plug".into()),
    builder_id: Some(builder_id.into()),
    build_type: Some(build_type.into()),
    ..Default::default()
  })
  .unwrap();
  assert_eq!(verified.provenance_path.as_deref(), Some(prov_path.as_path()));
  assert_eq!(verified.provenance_builder_id.as_deref(), Some(builder_id));
  assert_eq!(verified.provenance_build_type.as_deref(), Some(build_type));
  let rendered = verified.to_string();
  assert!(rendered.contains("Provenance") && rendered.contains("Builder ID") && rendered.contains(builder_id), "{rendered}");

  // Policy violation: wrong builder ID.
  let err = run_verify_wasm(&VerifyWasmOptions {
    wasm_path: ps(&wasm_path),
    trust_keys: vec![ps(ts)],
    plugin_name: Some("plug".into()),
    builder_id: Some("https://ci.example.com/builders/wrong".into()),
    ..Default::default()
  })
  .unwrap_err();
  assert!(err.contains("builder.id") && err.contains("is not allowed"), "{err}");

  // Policy violation: wrong build type.
  let err = run_verify_wasm(&VerifyWasmOptions {
    wasm_path: ps(&wasm_path),
    trust_keys: vec![ps(ts)],
    plugin_name: Some("plug".into()),
    build_type: Some("https://cordis.dev/build/wrong@v9".into()),
    ..Default::default()
  })
  .unwrap_err();
  assert!(err.contains("buildType") && err.contains("is not allowed"), "{err}");

  // Tampered provenance sidecar must fail verification (mutate first char of base64 DSSE signature).
  let mut dsse = cordis_package_wasm::DsseEnvelope::from_json(&std::fs::read_to_string(prov_path).unwrap()).unwrap();
  let mut sig_chars: Vec<char> = dsse.signatures[0].sig.chars().collect();
  sig_chars[0] = if sig_chars[0] == 'A' { 'B' } else { 'A' };
  dsse.signatures[0].sig = sig_chars.into_iter().collect();
  let bad_prov = dir.write_file("tampered.intoto.json", dsse.to_json().unwrap());
  let err = run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(&wasm_path), trust_keys: vec![ps(ts)], plugin_name: Some("plug".into()), provenance_path: Some(ps(&bad_prov)), ..Default::default() })
    .unwrap_err();
  assert!(err.contains("signature or subject"), "{err}");
}

#[cfg(all(unix, feature = "builder"))]
#[test]
fn cli_build_emits_verified_slsa_provenance_sidecar() {
  let dir = TestProject::new("cli-build-slsa");
  let _ = dir.create_dir("src");
  let _ = dir.create_dir("out");
  let kg = gen_key(&dir, "build", KeygenRole::WasmPlugin, None, true).unwrap();
  let ts = kg.trust_store_path.as_ref().unwrap();
  let fixture = dir.write_file("fixture.wasm", VALID_COMPONENT_WASM);
  let built_wasm = dir.join("out/demo.wasm");
  let cfg_path = dir.write_file("cordis.yml", format!("- id: demo\n  name: ./out/demo.wasm\n  source: ./src\n  build: [cp, {}, {}]\n", ps(&fixture), ps(&built_wasm)));
  let bin = env!("CARGO_BIN_EXE_cordis");
  let out = Command::new(bin).args(["build", "--no-env", "--sign-key", &ps(&kg.secret_key_path), "--provenance", &ps(&cfg_path)]).output().unwrap();
  assert!(out.status.success(), "build --provenance failed:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));

  let built_prov = wasm_provenance_sidecar_path(&built_wasm);
  assert!(built_wasm.is_file() && built_prov.is_file(), "expected {} and {} to exist", built_wasm.display(), built_prov.display());

  let verified = run_verify_wasm(&VerifyWasmOptions {
    wasm_path: ps(&built_wasm),
    trust_keys: vec![ps(ts)],
    provenance_path: Some(ps(&built_prov)),
    builder_id: Some(DEFAULT_SLSA_BUILDER_ID.into()),
    build_type: Some(DEFAULT_SLSA_BUILD_TYPE.into()),
    ..Default::default()
  })
  .unwrap();
  assert_eq!(verified.provenance_path.as_deref(), Some(built_prov.as_path()));
  assert_eq!(verified.provenance_builder_id.as_deref(), Some(DEFAULT_SLSA_BUILDER_ID));
  assert_eq!(verified.provenance_build_type.as_deref(), Some(DEFAULT_SLSA_BUILD_TYPE));
}

#[test]
fn cli_sign_and_verify_ledger_c2sp_witness_quorum_split_view_and_tiles() {
  // 1. CLI argument parsing for C2SP witness & tile flags.
  let CliAction::SignLedger(sl_args) = parse_args(
    &sv(&["sign-ledger", "run.ledger", "--key", "cp.sk", "--origin", "example.com/audit", "--witness-key", "w1.sk", "--witness-name", "w1", "--witness-store", "wstore", "--tile-dir", "tiles"]),
    WorkerConfig::default(),
  )
  .unwrap() else {
    panic!("expected SignLedger")
  };
  assert_eq!(sl_args.origin.as_deref(), Some("example.com/audit"));
  assert_eq!(sl_args.witness_keys, vec!["w1.sk"]);
  assert_eq!(sl_args.witness_names, vec!["w1"]);
  assert_eq!(sl_args.witness_store.as_deref(), Some("wstore"));
  assert_eq!(sl_args.tile_dir.as_deref(), Some("tiles"));

  let CliAction::VerifyLedger(vl_args) = parse_args(
    &sv(&[
      "verify-ledger", "run.ledger", "--trust-key", "cp.pk", "--origin", "example.com/audit", "--min-witnesses", "2", "--witness-trust-key", "w1.pk", "--witness-trust-key", "w2.pk",
      "--max-witness-skew", "120", "--tile-dir", "tiles",
    ]),
    WorkerConfig::default(),
  )
  .unwrap() else {
    panic!("expected VerifyLedger")
  };
  assert_eq!(vl_args.origin.as_deref(), Some("example.com/audit"));
  assert_eq!(vl_args.min_witnesses, 2);
  assert_eq!(vl_args.witness_trust_keys, vec!["w1.pk", "w2.pk"]);
  assert_eq!(vl_args.max_witness_skew, Some(120));
  assert_eq!(vl_args.tile_dir.as_deref(), Some("tiles"));

  // 2. Real ML-DSA-65 ledger checkpoint + 2-of-2 C2SP witness cosignatures + PosixTileStore export.
  let dir = TestProject::new("cli-c2sp-witness-tiles");
  let mut ledger = IntegrityLedger::new();
  for i in 0..5u32 {
    ledger.append("audit.event", blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let ledger_path = dir.write_file("audit.ledger.postcard", ledger.to_postcard().unwrap());
  let cp_kg = gen_key(&dir, "cp", KeygenRole::Checkpoint, None, true).unwrap();
  let w1_kg = gen_key(&dir, "w1", KeygenRole::Checkpoint, None, true).unwrap();
  let w2_kg = gen_key(&dir, "w2", KeygenRole::Checkpoint, None, true).unwrap();
  let witness_store = dir.join("witness-store");
  let tile_dir = dir.join("tiles");
  let origin = "example.com/cordis/audit-log";

  let signed = run_sign_ledger(&SignLedgerOptions {
    ledger_path: ps(&ledger_path),
    secret_key_path: ps(&cp_kg.secret_key_path),
    origin: Some(origin.into()),
    witness_keys: vec![ps(&w1_kg.secret_key_path), ps(&w2_kg.secret_key_path)],
    witness_names: vec!["witness-alpha".into(), "witness-beta".into()],
    witness_store: Some(ps(&witness_store)),
    tile_dir: Some(ps(&tile_dir)),
    ..Default::default()
  })
  .unwrap();
  assert_eq!(signed.origin, origin);
  assert_eq!(signed.witness_count, 2);
  assert_eq!(signed.tile_dir.as_deref(), Some(tile_dir.as_path()));

  // Full verification with 2-of-2 witness quorum and tile verification.
  let verified = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    min_witnesses: 2,
    witness_trust_keys: vec![ps(&w1_kg.public_key_path), ps(&w2_kg.public_key_path)],
    max_witness_skew: Some(300),
    tile_dir: Some(ps(&tile_dir)),
    ..Default::default()
  })
  .unwrap();
  assert_eq!(verified.verified_witnesses, 2);
  assert!(verified.tiles_verified);
  let v_rendered = verified.to_string();
  assert!(v_rendered.contains("Witnesses") && v_rendered.contains("2"), "{v_rendered}");
  assert!(v_rendered.contains("Tiles") && v_rendered.contains("verified"), "{v_rendered}");

  // Insufficient quorum: only 1 trusted witness key when min_witnesses = 2.
  let err = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    min_witnesses: 2,
    witness_trust_keys: vec![ps(&w1_kg.public_key_path)],
    ..Default::default()
  })
  .unwrap_err();
  assert!(err.contains("ML-DSA-65 signature"), "expected quorum rejection, got: {err}");

  // Revoked witness key in TrustStore must fail 2-of-2 quorum.
  let mut rev_ts = TrustStore::new();
  let w1_pk = cordis_integrity::MlDsa65PublicKey::from_postcard(&std::fs::read(&w1_kg.public_key_path).unwrap()).unwrap();
  let w2_pk = cordis_integrity::MlDsa65PublicKey::from_postcard(&std::fs::read(&w2_kg.public_key_path).unwrap()).unwrap();
  let w1_id = rev_ts.insert_with_roles(w1_pk, KeyRoles::WITNESS).unwrap();
  rev_ts.insert_with_roles(w2_pk, KeyRoles::WITNESS).unwrap();
  rev_ts.revoke(w1_id);
  let rev_ts_path = dir.write_file("revoked-witnesses.trust.postcard", postcard::to_allocvec(&rev_ts).unwrap());
  let err = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    min_witnesses: 2,
    witness_trust_keys: vec![ps(&rev_ts_path)],
    ..Default::default()
  })
  .unwrap_err();
  assert!(err.contains("is revoked"), "expected revoked witness error, got: {err}");

  // Mismatched origin must be rejected with exact OriginMismatch error.
  let origin_err = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some("example.com/cordis/wrong-origin".into()),
    min_witnesses: 2,
    witness_trust_keys: vec![ps(&w1_kg.public_key_path), ps(&w2_kg.public_key_path)],
    ..Default::default()
  })
  .unwrap_err();
  assert!(origin_err.contains("origin mismatch"), "expected origin mismatch error, got: {origin_err}");

  // Malformed checkpoint file must be rejected with invalid checkpoint error.
  let bad_cp_path = dir.write_file("malformed.checkpoint.sig", b"\xff\xfe\xfdnot-a-checkpoint");
  let malformed_err = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    sig_path: Some(ps(&bad_cp_path)),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    ..Default::default()
  })
  .unwrap_err();
  assert!(malformed_err.contains("invalid checkpoint"), "expected invalid checkpoint error, got: {malformed_err}");

  // Tampered witness cosignature must fail 2-of-2 quorum.
  let orig_cp = cordis_integrity::LedgerCheckpoint::from_postcard(&std::fs::read(&signed.signature_path).unwrap()).unwrap();
  let tampered_cp = orig_cp.clone();
  let mut bad_cosig = tampered_cp.cosignatures()[0].clone();
  let mut bad_sig_bytes = *bad_cosig.signature.as_bytes();
  bad_sig_bytes[0] ^= 0xFF;
  bad_cosig.signature = cordis_integrity::MlDsa65Signature::from_bytes(bad_sig_bytes);
  let mut rebuilt_tampered = ledger
    .sign_checkpoint_for_origin(
      &cordis_integrity::MlDsa65SecretKey::try_from_slice(&{
        let raw = std::fs::read(&cp_kg.secret_key_path).unwrap();
        let (_, rest) = raw.split_at(raw.len() - cordis_integrity::ML_DSA_65_SECRET_KEY_LEN);
        rest.to_vec()
      })
      .unwrap(),
      origin,
    )
    .unwrap();
  rebuilt_tampered.add_cosignature(bad_cosig).unwrap();
  rebuilt_tampered.add_cosignature(orig_cp.cosignatures()[1].clone()).unwrap();
  let tampered_cp_path = dir.write_file("tampered-cosig.sig", rebuilt_tampered.to_postcard().unwrap());
  let tamper_err = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    sig_path: Some(ps(&tampered_cp_path)),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    min_witnesses: 2,
    witness_trust_keys: vec![ps(&w1_kg.public_key_path), ps(&w2_kg.public_key_path)],
    ..Default::default()
  })
  .unwrap_err();
  assert!(tamper_err.contains("ML-DSA-65 signature"), "expected tampered cosignature rejection, got: {tamper_err}");

  // Exceeded max_witness_skew must reject cosignature whose timestamp is far in the past.
  let w1_sk = {
    let raw = std::fs::read(&w1_kg.secret_key_path).unwrap();
    cordis_integrity::MlDsa65SecretKey::try_from_slice(&raw[raw.len() - cordis_integrity::ML_DSA_65_SECRET_KEY_LEN..]).unwrap()
  };
  let mut stale_cp = ledger
    .sign_checkpoint_for_origin(
      &{
        let raw = std::fs::read(&cp_kg.secret_key_path).unwrap();
        cordis_integrity::MlDsa65SecretKey::try_from_slice(&raw[raw.len() - cordis_integrity::ML_DSA_65_SECRET_KEY_LEN..]).unwrap()
      },
      origin,
    )
    .unwrap();
  let stale_cosig = cordis_integrity::WitnessCosignature::sign(&w1_sk, "witness-alpha", 1_000_000, &stale_cp).unwrap();
  stale_cp.add_cosignature(stale_cosig).unwrap();
  stale_cp.add_cosignature(orig_cp.cosignatures()[1].clone()).unwrap();
  let stale_cp_path = dir.write_file("stale-skew.sig", stale_cp.to_postcard().unwrap());
  // Without max_witness_skew, the stale-timestamp cosignature is cryptographically valid.
  run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    sig_path: Some(ps(&stale_cp_path)),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    min_witnesses: 2,
    witness_trust_keys: vec![ps(&w1_kg.public_key_path), ps(&w2_kg.public_key_path)],
    max_witness_skew: None,
    ..Default::default()
  })
  .unwrap();
  // With max_witness_skew=60, the stale cosignature is excluded and 2-of-2 quorum fails.
  let skew_err = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    sig_path: Some(ps(&stale_cp_path)),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    min_witnesses: 2,
    witness_trust_keys: vec![ps(&w1_kg.public_key_path), ps(&w2_kg.public_key_path)],
    max_witness_skew: Some(60),
    ..Default::default()
  })
  .unwrap_err();
  assert!(skew_err.contains("ML-DSA-65 signature verification failed"), "expected exceeded skew rejection, got: {skew_err}");

  // Split-view conflict detection via persistent PosixWitnessStore:
  // A conflicting ledger of the same size with different content must be rejected by the witness!
  let mut fork_ledger = IntegrityLedger::new();
  for i in 0..5u32 {
    fork_ledger.append("audit.fork", blake3_hash(&(i + 100).to_le_bytes())).unwrap();
  }
  let fork_path = dir.write_file("fork.ledger.postcard", fork_ledger.to_postcard().unwrap());
  let fork_err = run_sign_ledger(&SignLedgerOptions {
    ledger_path: ps(&fork_path),
    secret_key_path: ps(&cp_kg.secret_key_path),
    origin: Some(origin.into()),
    witness_keys: vec![ps(&w1_kg.secret_key_path), ps(&w2_kg.secret_key_path)],
    witness_names: vec!["witness-alpha".into(), "witness-beta".into()],
    witness_store: Some(ps(&witness_store)),
    ..Default::default()
  })
  .unwrap_err();
  assert!(fork_err.contains("rejected checkpoint (inconsistent)"), "expected split-view conflict error, got: {fork_err}");

  // Tampered hash tile detection (partial 5-entry tile lives in the tile WAL).
  let tile_store_ro = cordis_integrity::PosixTileStore::new(&tile_dir).unwrap();
  let hash_tile_path = tile_store_ro.tile_wal_path(0, 0).unwrap();
  assert!(hash_tile_path.is_file(), "expected hash tile WAL at {}", hash_tile_path.display());
  let orig_hash_tile = std::fs::read(&hash_tile_path).unwrap();
  let mut bad_hash_tile = orig_hash_tile.clone();
  bad_hash_tile[0] ^= 0xFF;
  std::fs::write(&hash_tile_path, &bad_hash_tile).unwrap();
  let tile_err = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    tile_dir: Some(ps(&tile_dir)),
    ..Default::default()
  })
  .unwrap_err();
  assert!(tile_err.contains("verify tile store root failed"), "expected hash tile error, got: {tile_err}");
  if let Some(parent) = hash_tile_path.parent() {
    std::fs::create_dir_all(parent).unwrap();
  }
  std::fs::write(&hash_tile_path, &orig_hash_tile).unwrap();

  // Tampered data tile detection.
  let data_tile_wal = tile_store_ro.data_tile_wal_path(0).unwrap();
  let data_tile_path = if data_tile_wal.is_file() { data_tile_wal } else { tile_store_ro.data_tile_path(0, 5).unwrap() };
  assert!(data_tile_path.is_file(), "expected data tile at {}", data_tile_path.display());
  let orig_data_tile = std::fs::read(&data_tile_path).unwrap();
  let mut bad_data_tile = orig_data_tile.clone();
  let last = bad_data_tile.len() - 1;
  bad_data_tile[last] ^= 0xFF;
  std::fs::write(&data_tile_path, &bad_data_tile).unwrap();
  let data_err = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    tile_dir: Some(ps(&tile_dir)),
    ..Default::default()
  })
  .unwrap_err();
  assert!(data_err.contains("data tile"), "expected data tile error, got: {data_err}");

  // Sanity check: unrelated keypair cannot verify checkpoint.
  let other_kp = MlDsa65Keypair::generate().unwrap();
  let other_pk = dir.write_file("other.pk", other_kp.public_key().to_bytes());
  let wrong_key_err = run_verify_ledger(&VerifyLedgerOptions { ledger_path: ps(&ledger_path), trust_keys: vec![ps(&other_pk)], origin: Some(origin.into()), ..Default::default() }).unwrap_err();
  let wrong_key_lower = wrong_key_err.to_ascii_lowercase();
  assert!(
    wrong_key_lower.contains("signature") || wrong_key_lower.contains("key") || wrong_key_lower.contains("verify") || wrong_key_lower.contains("trust"),
    "expected signature/key verification error, got: {wrong_key_err}"
  );
}

#[test]
fn cli_verify_wasm_binds_slsa_subject_name_and_accepts_multi_subject() {
  use std::collections::BTreeMap;

  use cordis_integrity::{DsseEnvelope, InTotoStatement, ResourceDescriptor, SlsaBuildDefinition, SlsaBuilder, SlsaProvenanceV1, SlsaRunDetails};
  use cordis_package_wasm::sign_wasm_slsa_provenance;

  let dir = TestProject::new("cli-slsa-subject-binding");
  let wasm_path = dir.write_file("plug.wasm", VALID_COMPONENT_WASM);
  let kp = MlDsa65Keypair::generate().unwrap();
  let sk_path = dir.write_file("wasm.sk", kp.secret_key().try_to_bytes().unwrap());
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&sk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  let mut trust = TrustStore::new();
  trust.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  let ts = dir.write_file("wasm.trust.postcard", postcard::to_allocvec(&trust).unwrap());
  let sk = kp.secret_key();

  let _signed = run_sign_wasm(&SignWasmOptions { wasm_path: ps(&wasm_path), secret_key_path: ps(&sk_path), plugin_name: Some("plug".into()), ..Default::default() }).unwrap();

  // 1. Single-subject provenance with matching digest but mismatched subject name must fail.
  let wrong_dsse = sign_wasm_slsa_provenance(sk, VALID_COMPONENT_WASM, "other-plugin", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
  let wrong_prov = dir.write_file("wrong-subject.intoto.json", wrong_dsse.to_json().unwrap());
  let err = run_verify_wasm(&VerifyWasmOptions {
    wasm_path: ps(&wasm_path),
    trust_keys: vec![ps(&ts)],
    plugin_name: Some("plug".into()),
    provenance_path: Some(ps(&wrong_prov)),
    builder_id: Some(DEFAULT_SLSA_BUILDER_ID.into()),
    build_type: Some(DEFAULT_SLSA_BUILD_TYPE.into()),
    ..Default::default()
  })
  .unwrap_err();
  assert!(err.contains("in-toto subject \"plug\" not found"), "expected subject mismatch error, got: {err}");

  // 2. Multi-subject in-toto statement containing verified plugin name must succeed.
  let provenance = SlsaProvenanceV1 {
    build_definition: SlsaBuildDefinition { build_type: DEFAULT_SLSA_BUILD_TYPE.into(), external_parameters: BTreeMap::new(), internal_parameters: None, resolved_dependencies: Vec::new() },
    run_details: SlsaRunDetails { builder: SlsaBuilder { id: DEFAULT_SLSA_BUILDER_ID.into(), version: BTreeMap::new(), builder_dependencies: Vec::new() }, metadata: None, byproducts: Vec::new() },
  };
  let multi_stmt =
    InTotoStatement::slsa_v1(vec![ResourceDescriptor::with_blake3("other-plugin", blake3_hash(b"other")), ResourceDescriptor::with_blake3("plug", blake3_hash(VALID_COMPONENT_WASM))], provenance);
  let multi_dsse = DsseEnvelope::sign_statement(sk, &multi_stmt).unwrap();
  let multi_prov = dir.write_file("multi.intoto.json", multi_dsse.to_json().unwrap());
  let verified = run_verify_wasm(&VerifyWasmOptions {
    wasm_path: ps(&wasm_path),
    trust_keys: vec![ps(&ts)],
    plugin_name: Some("plug".into()),
    provenance_path: Some(ps(&multi_prov)),
    builder_id: Some(DEFAULT_SLSA_BUILDER_ID.into()),
    build_type: Some(DEFAULT_SLSA_BUILD_TYPE.into()),
    ..Default::default()
  })
  .unwrap();
  assert_eq!(verified.provenance_builder_id.as_deref(), Some(DEFAULT_SLSA_BUILDER_ID));
  assert_eq!(verified.provenance_build_type.as_deref(), Some(DEFAULT_SLSA_BUILD_TYPE));
}

#[test]
fn cli_verify_ledger_witness_directory_roles_and_min_witnesses_zero() {
  let dir = TestProject::new("cli-witness-dir-roles");
  let mut ledger = IntegrityLedger::new();
  for i in 0..4u32 {
    ledger.append("dir.event", blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let ledger_path = dir.write_file("dir.ledger.postcard", ledger.to_postcard().unwrap());
  let cp_kg = gen_key(&dir, "cp", KeygenRole::Checkpoint, None, true).unwrap();
  let w1_kg = gen_key(&dir, "w1", KeygenRole::Checkpoint, None, true).unwrap();
  let w2_kg = gen_key(&dir, "w2", KeygenRole::Checkpoint, None, true).unwrap();
  let origin = "example.com/cordis/witness-dir";

  run_sign_ledger(&SignLedgerOptions {
    ledger_path: ps(&ledger_path),
    secret_key_path: ps(&cp_kg.secret_key_path),
    origin: Some(origin.into()),
    witness_keys: vec![ps(&w1_kg.secret_key_path), ps(&w2_kg.secret_key_path)],
    witness_names: vec!["w1".into(), "w2".into()],
    ..Default::default()
  })
  .unwrap();

  let w1_pk = cordis_integrity::MlDsa65PublicKey::from_postcard(&std::fs::read(&w1_kg.public_key_path).unwrap()).unwrap();
  let w2_pk = cordis_integrity::MlDsa65PublicKey::from_postcard(&std::fs::read(&w2_kg.public_key_path).unwrap()).unwrap();

  // 1. Directory containing raw .pk and .pub witness keys grants KeyRoles::WITNESS.
  let witness_dir = dir.create_dir("witnesses");
  std::fs::write(witness_dir.join("w1.pk"), w1_pk.to_bytes()).unwrap();
  std::fs::write(witness_dir.join("w2.pub"), w2_pk.to_bytes()).unwrap();

  let verified_quorum = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    min_witnesses: 2,
    witness_trust_keys: vec![ps(&witness_dir)],
    ..Default::default()
  })
  .unwrap();
  assert_eq!(verified_quorum.verified_witnesses, 2);

  // 2. Single-pass verification with min_witnesses == 0 and witness_store still counts witnesses.
  let verified_zero = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    min_witnesses: 0,
    witness_trust_keys: vec![ps(&witness_dir)],
    ..Default::default()
  })
  .unwrap();
  assert_eq!(verified_zero.verified_witnesses, 2);

  // 3. Mixed directory with .pk + .trust.postcard preserves explicit roles and revocations.
  let mixed_dir = dir.create_dir("witnesses-mixed");
  std::fs::write(mixed_dir.join("w1.pk"), w1_pk.to_bytes()).unwrap();
  let mut w2_store = TrustStore::new();
  w2_store.insert_with_roles(w2_pk.clone(), KeyRoles::WITNESS).unwrap();
  std::fs::write(mixed_dir.join("w2.trust.postcard"), postcard::to_allocvec(&w2_store).unwrap()).unwrap();
  let verified_mixed = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    min_witnesses: 2,
    witness_trust_keys: vec![ps(&mixed_dir)],
    ..Default::default()
  })
  .unwrap();
  assert_eq!(verified_mixed.verified_witnesses, 2);

  // 4. Revoked witness key in .trust.postcard within directory must fail 2-of-2 quorum.
  let revoked_dir = dir.create_dir("witnesses-revoked");
  std::fs::write(revoked_dir.join("w1.pk"), w1_pk.to_bytes()).unwrap();
  std::fs::write(revoked_dir.join("w2.pub"), w2_pk.to_bytes()).unwrap();
  let mut rev_store = TrustStore::new();
  let w1_id = rev_store.insert_with_roles(w1_pk, KeyRoles::WITNESS).unwrap();
  rev_store.revoke(w1_id);
  std::fs::write(revoked_dir.join("z-revocations.trust.postcard"), postcard::to_allocvec(&rev_store).unwrap()).unwrap();
  let rev_err = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    min_witnesses: 2,
    witness_trust_keys: vec![ps(&revoked_dir)],
    ..Default::default()
  })
  .unwrap_err();
  assert!(rev_err.contains("is revoked"), "expected revoked error, got: {rev_err}");

  // 5. Untrusted primary key preserves "checkpoint signed by untrusted key ..." error format.
  let other_kp = MlDsa65Keypair::generate().unwrap();
  let other_pk = dir.write_file("untrusted-primary.pk", other_kp.public_key().to_bytes());
  let untrusted_err = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    trust_keys: vec![ps(&other_pk)],
    origin: Some(origin.into()),
    min_witnesses: 2,
    witness_trust_keys: vec![ps(&witness_dir)],
    ..Default::default()
  })
  .unwrap_err();
  assert!(untrusted_err.contains("checkpoint signed by untrusted key"), "unexpected error: {untrusted_err}");
}

#[tokio::test]
async fn cli_provenance_flags_native_runtime_boot_and_witness_keygen() {
  use cordis_cli::NativeRuntime;

  // 1. CLI parsing for `run` and `dev` provenance flags.
  let CliAction::Run(run_opts) = parse_args(
    &sv(&[
      "run", "cordis.yml", "--require-provenance", "--provenance-builder", "https://ci.example.com/b1", "--provenance-builder", "https://ci.example.com/b2", "--provenance-build-type",
      "https://cordis.dev/build/v1",
    ]),
    WorkerConfig::default(),
  )
  .unwrap() else {
    panic!("expected Run")
  };
  assert!(run_opts.config.require_provenance);
  assert_eq!(run_opts.config.provenance_builders, vec!["https://ci.example.com/b1", "https://ci.example.com/b2"]);
  assert_eq!(run_opts.config.provenance_build_types, vec!["https://cordis.dev/build/v1"]);

  let CliAction::Dev(dev_opts) = parse_args(
    &sv(&["dev", "cordis.yml", "--require-provenance", "--provenance-builder", "https://ci.example.com/dev", "--provenance-build-type", "https://cordis.dev/build/dev"]),
    WorkerConfig::default(),
  )
  .unwrap() else {
    panic!("expected Dev")
  };
  assert!(dev_opts.config.require_provenance);
  assert_eq!(dev_opts.config.provenance_builders, vec!["https://ci.example.com/dev"]);
  assert_eq!(dev_opts.config.provenance_build_types, vec!["https://cordis.dev/build/dev"]);

  // 2. NativeRuntime::boot enforces SLSA provenance sidecar at startup (valid passes; missing, tampered, and disallowed-builder fail).
  let dir = TestProject::new("cli-boot-provenance");
  let wasm_kg = gen_key(&dir, "plug", KeygenRole::WasmPlugin, None, true).unwrap();
  let wasm_path = dir.write_file("demo.wasm", crate::common::wasm_helpers::build_minimal_plugin_wasm());
  let builder_id = "https://ci.example.com/cordis-builder/v1";
  let build_type = "https://cordis.dev/build/wasm/v1";
  let signed = run_sign_wasm(&SignWasmOptions {
    wasm_path: ps(&wasm_path),
    secret_key_path: ps(&wasm_kg.secret_key_path),
    provenance: true,
    builder_id: Some(builder_id.into()),
    build_type: Some(build_type.into()),
    ..Default::default()
  })
  .unwrap();
  let prov_path = signed.provenance_path.expect("provenance sidecar must be created");
  let valid_prov_bytes = std::fs::read(&prov_path).unwrap();
  let cfg_path = dir.write_config("- id: demo\n  name: ./demo.wasm\n");

  let boot_cfg = |builders: Vec<String>, build_types: Vec<String>| WorkerConfig {
    path: ps(&cfg_path),
    trust_keys: vec![ps(wasm_kg.trust_store_path.as_ref().unwrap())],
    require_provenance: true,
    provenance_builders: builders,
    provenance_build_types: build_types,
    ..Default::default()
  };
  let empty_env = std::collections::BTreeMap::new();
  let log_svc = cordis_logger::LoggerService::default();
  let boot_opts = || cordis_cli::BootOptions { base_process_env: Some(&empty_env), ..Default::default() };

  // 2a. Valid sidecar with matching builder and buildType boots cleanly.
  let rt = NativeRuntime::boot(&boot_cfg(vec![builder_id.into()], vec![build_type.into()]), &log_svc.logger("cordis"), boot_opts()).await.expect("valid provenance sidecar must boot cleanly");
  rt.shutdown().await;

  // 2b. Disallowed builder ID fails closed at boot.
  let wrong_builder_err = NativeRuntime::boot(&boot_cfg(vec!["https://other-ci.example.com/v2".into()], vec![build_type.into()]), &log_svc.logger("cordis"), boot_opts())
    .await
    .err()
    .expect("disallowed builder must fail boot");
  assert!(wrong_builder_err.to_string().contains("builder") || wrong_builder_err.to_string().contains("provenance"), "unexpected error: {wrong_builder_err}");

  // 2b2. Disallowed buildType against a valid builder fails closed at boot.
  let wrong_bt_err = NativeRuntime::boot(&boot_cfg(vec![builder_id.into()], vec!["https://cordis.dev/build/other/v2".into()]), &log_svc.logger("cordis"), boot_opts())
    .await
    .err()
    .expect("disallowed buildType must fail boot");
  assert!(wrong_bt_err.to_string().contains("build") || wrong_bt_err.to_string().contains("provenance"), "unexpected error: {wrong_bt_err}");

  // 2b3. Implicit activation when require_provenance is false: setting only provenance_builders or only provenance_build_types enforces provenance.
  let implicit_builder_cfg = WorkerConfig {
    path: ps(&cfg_path),
    trust_keys: vec![ps(wasm_kg.trust_store_path.as_ref().unwrap())],
    require_provenance: false,
    provenance_builders: vec![builder_id.into()],
    ..Default::default()
  };
  let rt = NativeRuntime::boot(&implicit_builder_cfg, &log_svc.logger("cordis"), boot_opts()).await.expect("implicit builder allowlist must accept matching provenance");
  rt.shutdown().await;
  let implicit_builder_bad = WorkerConfig { provenance_builders: vec!["https://other-ci.example.com/v2".into()], ..implicit_builder_cfg.clone() };
  let err = NativeRuntime::boot(&implicit_builder_bad, &log_svc.logger("cordis"), boot_opts()).await.err().expect("implicit builder allowlist must reject mismatched builder");
  assert!(err.to_string().contains("builder") || err.to_string().contains("provenance"), "unexpected error: {err}");

  let implicit_bt_cfg = WorkerConfig {
    path: ps(&cfg_path),
    trust_keys: vec![ps(wasm_kg.trust_store_path.as_ref().unwrap())],
    require_provenance: false,
    provenance_build_types: vec![build_type.into()],
    ..Default::default()
  };
  let rt = NativeRuntime::boot(&implicit_bt_cfg, &log_svc.logger("cordis"), boot_opts()).await.expect("implicit buildType allowlist must accept matching provenance");
  rt.shutdown().await;
  let implicit_bt_bad = WorkerConfig { provenance_build_types: vec!["https://cordis.dev/build/other/v2".into()], ..implicit_bt_cfg.clone() };
  let err = NativeRuntime::boot(&implicit_bt_bad, &log_svc.logger("cordis"), boot_opts()).await.err().expect("implicit buildType allowlist must reject mismatched buildType");
  assert!(err.to_string().contains("build") || err.to_string().contains("provenance"), "unexpected error: {err}");

  // 2b4. require_provenance: true with empty allowlists accepts a valid sidecar and fails closed when missing.
  let rt = NativeRuntime::boot(&boot_cfg(Vec::new(), Vec::new()), &log_svc.logger("cordis"), boot_opts()).await.expect("require_provenance with empty allowlists must accept valid sidecar");
  rt.shutdown().await;

  // 2c. Tampered sidecar fails closed at boot.
  std::fs::write(&prov_path, b"{\"payloadType\":\"tampered\",\"payload\":\"\",\"signatures\":[]}").unwrap();
  let tampered_err =
    NativeRuntime::boot(&boot_cfg(vec![builder_id.into()], vec![build_type.into()]), &log_svc.logger("cordis"), boot_opts()).await.err().expect("tampered provenance sidecar must fail boot");
  assert!(tampered_err.to_string().contains("provenance") || tampered_err.to_string().contains("DSSE") || tampered_err.to_string().contains("signature"), "unexpected error: {tampered_err}");

  // 2d. Missing sidecar fails closed at boot (both with allowlists and with empty allowlists).
  std::fs::remove_file(&prov_path).unwrap();
  let missing_err =
    NativeRuntime::boot(&boot_cfg(vec![builder_id.into()], vec![build_type.into()]), &log_svc.logger("cordis"), boot_opts()).await.err().expect("missing provenance sidecar must fail boot");
  assert!(missing_err.to_string().contains("provenance"), "unexpected error: {missing_err}");
  let missing_empty_err =
    NativeRuntime::boot(&boot_cfg(Vec::new(), Vec::new()), &log_svc.logger("cordis"), boot_opts()).await.err().expect("missing provenance sidecar with empty allowlists must fail boot");
  assert!(missing_empty_err.to_string().contains("provenance"), "unexpected error: {missing_empty_err}");

  // 2e. Symlink-escaping provenance sidecar fails closed on Unix.
  #[cfg(unix)]
  {
    let outside = TestProject::new("cli-boot-provenance-outside");
    let outside_prov = outside.write_file("escaped.intoto.json", &valid_prov_bytes);
    std::os::unix::fs::symlink(&outside_prov, &prov_path).unwrap();
    let symlink_err = NativeRuntime::boot(&boot_cfg(vec![builder_id.into()], vec![build_type.into()]), &log_svc.logger("cordis"), boot_opts())
      .await
      .err()
      .expect("symlink-escaping provenance sidecar must fail closed");
    let err_str = symlink_err.to_string();
    assert!(err_str.contains("symlink") || err_str.contains("provenance") || err_str.contains("capability"), "unexpected symlink error: {err_str}");
    std::fs::remove_file(&prov_path).unwrap();
  }
  std::fs::write(&prov_path, &valid_prov_bytes).unwrap();

  // 3. `cordis keygen --role witness` creates a valid KeyRoles::WITNESS trust store accepted by `cordis verify-ledger`.
  let CliAction::Keygen(kg_args) = parse_args(&sv(&["keygen", "--role", "witness"]), WorkerConfig::default()).unwrap() else { panic!("expected Keygen") };
  assert_eq!(kg_args.role, KeygenRole::Witness);
  assert_eq!(KeygenRole::Witness.to_key_roles(), KeyRoles::WITNESS);

  let cp_kg = gen_key(&dir, "cp-w", KeygenRole::Checkpoint, None, true).unwrap();
  let witness_kg = gen_key(&dir, "wit-role", KeygenRole::Witness, None, true).unwrap();
  let witness_ts_path = witness_kg.trust_store_path.as_ref().expect("witness trust store must be generated");
  let witness_ts = TrustStore::from_postcard(&std::fs::read(witness_ts_path).unwrap()).unwrap();
  assert_eq!(witness_ts.len(), 1);
  let (wit_kid, _, _) = witness_ts.entries().next().expect("witness key entry");
  assert_eq!(witness_ts.roles(wit_kid), Some(KeyRoles::WITNESS), "witness trust store must authorize only KeyRoles::WITNESS");

  let mut ledger = IntegrityLedger::new();
  ledger.append("audit.witness_keygen", blake3_hash(b"ok")).unwrap();
  let ledger_path = dir.write_file("witness-keygen.ledger.postcard", ledger.to_postcard().unwrap());
  let origin = "example.com/cordis/witness-keygen";
  run_sign_ledger(&SignLedgerOptions {
    ledger_path: ps(&ledger_path),
    secret_key_path: ps(&cp_kg.secret_key_path),
    origin: Some(origin.into()),
    witness_keys: vec![ps(&witness_kg.secret_key_path)],
    witness_names: vec!["witness-keygen-1".into()],
    ..Default::default()
  })
  .unwrap();
  let verified = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some(origin.into()),
    min_witnesses: 1,
    witness_trust_keys: vec![ps(witness_ts_path)],
    ..Default::default()
  })
  .unwrap();
  assert_eq!(verified.verified_witnesses, 1);
}

#[tokio::test]
async fn blank_provenance_flags_fail_closed_and_standalone_run_forwards_provenance() {
  use cordis_cli::{NativeRuntime, RunWasmOptions, run_wasm_command_with_io};

  // 1. CLI parsing rejects empty/whitespace --provenance-builder and --provenance-build-type on run, dev, and standalone wasm run.
  for args in [
    &["run", "cordis.yml", "--provenance-builder", ""][..],
    &["run", "cordis.yml", "--provenance-builder", "   "][..],
    &["run", "cordis.yml", "--provenance-build-type", ""][..],
    &["run", "cordis.yml", "--provenance-build-type", "\t  "][..],
    &["dev", "cordis.yml", "--provenance-builder", "   "][..],
    &["run", "--provenance-builder", "", "./tool.wasm"][..],
    &["run", "--provenance-build-type", "  ", "./tool.wasm"][..],
  ] {
    let err = parse_args(&sv(args), WorkerConfig::default()).unwrap_err();
    assert!(err.to_string().contains("non-empty"), "expected non-empty error for {args:?}, got: {err}");
  }

  // 2. Standalone `run` parses and forwards SLSA provenance flags & WorkerConfig defaults.
  let base =
    WorkerConfig { require_provenance: true, provenance_builders: vec!["https://ci.example.com/base".into()], provenance_build_types: vec!["https://cordis.dev/base".into()], ..Default::default() };
  let CliAction::RunWasm(rw) = parse_args(&sv(&["run", "--provenance-builder", "https://ci.example.com/cli", "./tool.wasm"]), base).unwrap() else {
    panic!("expected RunWasm");
  };
  assert!(rw.require_provenance);
  assert_eq!(rw.provenance_builders, vec!["https://ci.example.com/base", "https://ci.example.com/cli"]);
  assert_eq!(rw.provenance_build_types, vec!["https://cordis.dev/base"]);

  // 3. Programmatic WorkerConfig with blank/mixed provenance entries fails NativeRuntime::boot closed.
  let dir = TestProject::new("blank-prov-boot");
  let cfg_path = dir.write_config("- id: demo\n  name: ./demo.wasm\n");
  let empty_env = std::collections::BTreeMap::new();
  let log_svc = cordis_logger::LoggerService::default();
  let boot_opts = || cordis_cli::BootOptions { base_process_env: Some(&empty_env), ..Default::default() };
  for (builders, build_types) in
    [(vec!["".into()], vec![]), (vec!["https://ci.example.com/ok".into(), "   ".into()], vec![]), (vec![], vec!["  ".into()]), (vec![], vec!["https://cordis.dev/ok".into(), "".into()])]
  {
    let cfg = WorkerConfig { path: ps(&cfg_path), require_provenance: true, provenance_builders: builders, provenance_build_types: build_types, ..Default::default() };
    let err = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), boot_opts()).await.err().expect("blank provenance entry must fail boot");
    assert!(err.to_string().contains("empty") || err.to_string().contains("whitespace"), "unexpected error: {err}");
  }

  // 4. Standalone `run_wasm_command_with_io` enforces SLSA provenance (valid passes; missing/wrong builder fails).
  let kg = gen_key(&dir, "standalone-prov", KeygenRole::WasmPlugin, None, true).unwrap();
  let echo_wasm = wat::parse_str(
    r#"(component
      (core module $m
        (func (export "run") (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m))
      (func $run (result (result)) (canon lift (core func $i "run")))
      (instance $run_inst (export "run" (func $run)))
      (export "wasi:cli/run@0.2.0" (instance $run_inst))
    )"#,
  )
  .unwrap();
  let wasm_path = dir.write_file("cmd.wasm", &echo_wasm);
  let builder_id = "https://ci.example.com/standalone";
  let build_type = "https://cordis.dev/build/v1";
  let signed = run_sign_wasm(&SignWasmOptions {
    wasm_path: ps(&wasm_path),
    secret_key_path: ps(&kg.secret_key_path),
    provenance: true,
    builder_id: Some(builder_id.into()),
    build_type: Some(build_type.into()),
    ..Default::default()
  })
  .unwrap();
  let prov_path = signed.provenance_path.expect("provenance file");
  let ts = ps(kg.trust_store_path.as_ref().unwrap());

  // Wildcard (--require-provenance with empty builders/build_types) succeeds.
  let ok_wild = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&wasm_path), trust_keys: vec![ts.clone()], require_provenance: true, ..Default::default() }, None, None).await.unwrap();
  assert_eq!(ok_wild.exit_code, 0);

  // Matching builder & buildType succeeds.
  let ok_pin = run_wasm_command_with_io(
    &RunWasmOptions {
      wasm_path: ps(&wasm_path),
      trust_keys: vec![ts.clone()],
      require_provenance: true,
      provenance_builders: vec![builder_id.into()],
      provenance_build_types: vec![build_type.into()],
      ..Default::default()
    },
    None,
    None,
  )
  .await
  .unwrap();
  assert_eq!(ok_pin.exit_code, 0);

  // Disallowed builder fails.
  let bad_builder = run_wasm_command_with_io(
    &RunWasmOptions { wasm_path: ps(&wasm_path), trust_keys: vec![ts.clone()], require_provenance: true, provenance_builders: vec!["https://other.example/b".into()], ..Default::default() },
    None,
    None,
  )
  .await
  .unwrap_err();
  assert!(bad_builder.contains("builder") || bad_builder.contains("provenance"), "unexpected error: {bad_builder}");

  // Missing provenance fails.
  std::fs::remove_file(&prov_path).unwrap();
  let missing_prov = run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&wasm_path), trust_keys: vec![ts], require_provenance: true, ..Default::default() }, None, None).await.unwrap_err();
  assert!(missing_prov.contains("provenance"), "unexpected error: {missing_prov}");
}

#[cfg(feature = "builder")]
#[tokio::test]
async fn provenance_build_validates_signing_keys_upfront_before_running_commands() {
  use cordis_cli::{BuildRunOptions, PluginBuildConfig, build_all_plugins_with_signing_and_env, resolve_plugin_builds};

  let dir = TestProject::new("prov-key-preflight");
  let kg = gen_key(&dir, "p1-key", KeygenRole::WasmPlugin, None, false).unwrap();
  let marker_a = dir.path().join("plugin-a-ran.txt");
  let marker_b = dir.path().join("plugin-b-ran.txt");
  let out_a = dir.path().join("build/a.wasm");
  let out_b = dir.path().join("build/b.wasm");

  let mk_cfg = |id: &str, out: &str, marker: &std::path::Path, sign_key: Option<String>| PluginBuildConfig {
    id: Some(id.into()),
    source: ".".into(),
    output: out.into(),
    artifact: None,
    toolchain: None,
    world: None,
    wit_dir: None,
    build: vec!["sh".into(), "-c".into(), format!("echo ran > '{}'", marker.display())],
    sign_key,
    watch: vec![],
    watch_ignore: vec![],
    ignore_dirs: vec![],
    watch_extensions: vec![],
    allowed_crates: vec![],
  };

  // 1. resolve_plugin_builds fails immediately when --provenance is set and any plugin lacks a signing key.
  let mixed = vec![mk_cfg("a", "./build/a.wasm", &marker_a, Some(ps(&kg.secret_key_path))), mk_cfg("b", "./build/b.wasm", &marker_b, None)];
  let err = resolve_plugin_builds(dir.path(), &mixed, &BuildRunOptions { provenance: true, ..Default::default() }).unwrap_err();
  assert!(err.to_string().contains("--provenance") && err.to_string().contains("signing key"), "unexpected error: {err}");

  // 2. build_all_plugins_with_signing_and_env fails before running any command in a mixed config if emit_provenance is true without a key.
  let mut resolved = resolve_plugin_builds(dir.path(), &mixed, &BuildRunOptions { provenance: false, ..Default::default() }).unwrap();
  for spec in &mut resolved {
    spec.emit_provenance = true;
  }
  let summary = build_all_plugins_with_signing_and_env(&resolved, None, None, None).await;
  assert!(!summary.all_succeeded(), "mixed provenance build without key for plugin b must fail");
  assert!(!marker_a.exists(), "plugin a build command must NOT run when plugin b fails provenance key preflight");
  assert!(!marker_b.exists(), "plugin b build command must NOT run when provenance key is missing");
  assert!(!out_a.exists() && !out_b.exists(), "no .wasm files may be written on provenance key preflight failure");
}

#[tokio::test]
async fn cli_slsa_provenance_finished_on_and_freshness_policy_in_verify_and_run() {
  use std::collections::BTreeMap;

  use cordis_cli::{CliAction, OciAction, RunWasmOptions, WorkerConfig, parse_args, run_wasm_command_with_io};
  use cordis_integrity::{DsseEnvelope, PathDelegation, SlsaProvenanceV1};
  use cordis_package_wasm::sign_wasm_slsa_provenance_at;

  // 1. CLI parser accepts --provenance-max-age and --provenance-min-finished-on on verify-wasm, run (config & wasm), dev, and oci pull.
  let CliAction::VerifyWasm(vw) = parse_args(
    &["verify-wasm".into(), "a.wasm".into(), "--trust-key".into(), "k.pk".into(), "--provenance-max-age".into(), "120".into(), "--provenance-min-finished-on".into(), "1700000000".into()],
    WorkerConfig::default(),
  )
  .unwrap() else {
    panic!("expected VerifyWasm")
  };
  assert_eq!((vw.provenance_max_age_secs, vw.provenance_min_finished_on_unix_secs), (Some(120), Some(1_700_000_000)));

  let CliAction::RunWasm(rw) =
    parse_args(&["run".into(), "--provenance-max-age".into(), "300".into(), "--provenance-min-finished-on".into(), "1700000005".into(), "a.wasm".into()], WorkerConfig::default()).unwrap()
  else {
    panic!("expected RunWasm")
  };
  assert_eq!((rw.provenance_max_age_secs, rw.provenance_min_finished_on_unix_secs), (Some(300), Some(1_700_000_005)));

  let CliAction::Run(rc) =
    parse_args(&["run".into(), "cordis.yml".into(), "--provenance-max-age".into(), "600".into(), "--provenance-min-finished-on".into(), "1700000010".into()], WorkerConfig::default()).unwrap()
  else {
    panic!("expected Run")
  };
  assert_eq!((rc.config.provenance_max_age_secs, rc.config.provenance_min_finished_on_unix_secs), (Some(600), Some(1_700_000_010)));

  let CliAction::Oci(OciAction::Pull(op)) = parse_args(
    &["oci".into(), "pull".into(), "ghcr.io/org/plug:v1".into(), "--provenance-max-age".into(), "90".into(), "--provenance-min-finished-on".into(), "1700000020".into()],
    WorkerConfig::default(),
  )
  .unwrap() else {
    panic!("expected Oci Pull")
  };
  assert_eq!((op.provenance_max_age_secs, op.provenance_min_finished_on_unix_secs), (Some(90), Some(1_700_000_020)));

  // 2. sign-wasm --provenance emits RFC 3339 UTC finishedOn and passes verify-wasm freshness check.
  let dir = TestProject::new("cli-slsa-freshness");
  let wasm_path = dir.write_file("allowed-plug.wasm", VALID_COMPONENT_WASM);
  let kp = MlDsa65Keypair::generate().unwrap();
  let sk_path = dir.write_file("wasm.sk", kp.secret_key().try_to_bytes().unwrap());
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&sk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  let mut trust = TrustStore::new();
  let key_id = trust.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  trust.add_delegation(PathDelegation::new("allow-plug", KeyRoles::WASM_PLUGIN, vec![key_id], vec!["allowed-plug".into()], true).unwrap()).unwrap();
  let ts = dir.write_file("wasm.trust.postcard", postcard::to_allocvec(&trust).unwrap());

  let signed = run_sign_wasm(&SignWasmOptions { wasm_path: ps(&wasm_path), secret_key_path: ps(&sk_path), plugin_name: Some("allowed-plug".into()), provenance: true, ..Default::default() }).unwrap();
  let prov_path = signed.provenance_path.expect("provenance sidecar must be emitted");
  let env = DsseEnvelope::from_json(&std::fs::read_to_string(&prov_path).unwrap()).unwrap();
  let stmt = env.decode_statement::<SlsaProvenanceV1>().unwrap();
  assert!(stmt.predicate.finished_on_unix_secs().is_some(), "sign-wasm must emit metadata.finishedOn");

  run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(&wasm_path), trust_keys: vec![ps(&ts)], plugin_name: Some("allowed-plug".into()), provenance_max_age_secs: Some(3600), ..Default::default() })
    .unwrap();

  // 3. Stale provenance (finishedOn in the distant past) is rejected by both verify-wasm and standalone run.
  let stale_dsse =
    sign_wasm_slsa_provenance_at(kp.secret_key(), VALID_COMPONENT_WASM, "allowed-plug", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new(), Some(1_000_000)).unwrap();
  std::fs::write(&prov_path, stale_dsse.to_json().unwrap()).unwrap();

  let err_age =
    run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(&wasm_path), trust_keys: vec![ps(&ts)], plugin_name: Some("allowed-plug".into()), provenance_max_age_secs: Some(60), ..Default::default() })
      .unwrap_err();
  assert!(err_age.contains("exceeds max_age_secs 60"), "expected max_age failure, got: {err_age}");

  let err_min = run_verify_wasm(&VerifyWasmOptions {
    wasm_path: ps(&wasm_path),
    trust_keys: vec![ps(&ts)],
    plugin_name: Some("allowed-plug".into()),
    provenance_min_finished_on_unix_secs: Some(2_000_000),
    ..Default::default()
  })
  .unwrap_err();
  assert!(err_min.contains("precedes policy minimum"), "expected min_finished_on failure, got: {err_min}");

  let run_err =
    run_wasm_command_with_io(&RunWasmOptions { wasm_path: ps(&wasm_path), trust_keys: vec![ps(&ts)], require_provenance: true, provenance_max_age_secs: Some(60), ..Default::default() }, None, None)
      .await
      .unwrap_err();
  assert!(run_err.contains("exceeds max_age_secs 60") || run_err.contains("provenance"), "expected run provenance freshness rejection, got: {run_err}");

  // 4. TUF delegation rejects verify-wasm when expected plugin name is outside the delegation.
  let denied_wasm = dir.write_file("denied-plug.wasm", VALID_COMPONENT_WASM);
  run_sign_wasm(&SignWasmOptions { wasm_path: ps(&denied_wasm), secret_key_path: ps(&sk_path), plugin_name: Some("denied-plug".into()), ..Default::default() }).unwrap();
  let del_err = run_verify_wasm(&VerifyWasmOptions { wasm_path: ps(&denied_wasm), trust_keys: vec![ps(&ts)], plugin_name: Some("denied-plug".into()), ..Default::default() }).unwrap_err();
  assert!(del_err.contains("denied-plug") && del_err.contains("not delegated"), "expected TUF delegation error, got: {del_err}");
}

#[cfg(unix)]
#[test]
#[ignore = "worker invoked by signed_update_and_ledger_checkpoint_sigkill_recover_cleanly"]
fn cli_atomic_writes_sigkill_worker() {
  use cordis_cli::{TrustAddOptions, run_trust_add};
  use std::io::Write as _;

  let Ok(mode) = std::env::var("CORDIS_CLI_ATOMIC_SIGKILL_MODE") else { return };
  let Ok(target_path) = std::env::var("CORDIS_CLI_ATOMIC_SIGKILL_TARGET") else { return };
  let max_count: u64 = std::env::var("CORDIS_CLI_ATOMIC_SIGKILL_MAX").ok().and_then(|s| s.parse().ok()).unwrap_or(5_000);
  let mut stdout = std::io::stdout().lock();

  match mode.as_str() {
    "signed_update" => {
      let store_path = std::env::var("CORDIS_CLI_ATOMIC_SIGKILL_STORE").expect("store path");
      let root_sk = std::env::var("CORDIS_CLI_ATOMIC_SIGKILL_KEY").expect("root sk");
      let pk_path = std::env::var("CORDIS_CLI_ATOMIC_SIGKILL_PK").expect("pk path");
      for step in 1..max_count {
        run_trust_add(&TrustAddOptions {
          store_path: store_path.clone(),
          public_key_path: pk_path.clone(),
          role: Some("wasm-plugin".into()),
          not_before: None,
          key_expires_at: None,
          signer_name: None,
          root_key_path: Some(root_sk.clone()),
          key_env: None,
          password_stdin: false,
          expires_at: Some(9_000_000_000 + step),
          out_path: Some(target_path.clone()),
          json: false,
        })
        .unwrap();
        writeln!(stdout, "PROGRESS:{step}").unwrap();
        stdout.flush().unwrap();
      }
    }
    "ledger_checkpoint" => {
      let ledger_path = std::env::var("CORDIS_CLI_ATOMIC_SIGKILL_LEDGER").expect("ledger path");
      let cp_sk = std::env::var("CORDIS_CLI_ATOMIC_SIGKILL_KEY").expect("cp sk");
      for step in 1..max_count {
        run_sign_ledger(&SignLedgerOptions {
          ledger_path: ledger_path.clone(),
          secret_key_path: cp_sk.clone(),
          out_path: Some(target_path.clone()),
          origin: Some("example.com/sigkill-ledger".into()),
          ..Default::default()
        })
        .unwrap();
        writeln!(stdout, "PROGRESS:{step}").unwrap();
        stdout.flush().unwrap();
      }
    }
    other => panic!("unknown CORDIS_CLI_ATOMIC_SIGKILL_MODE: {other}"),
  }
}

#[cfg(unix)]
#[test]
fn signed_update_and_ledger_checkpoint_sigkill_recover_cleanly() {
  use cordis_cli::{TrustAddOptions, TrustInitOptions, run_trust_add, run_trust_init};
  use std::io::{BufRead as _, BufReader};
  use std::os::unix::process::ExitStatusExt as _;
  use std::process::{Command as StdCommand, Stdio};

  let dir = TestProject::new("cli-atomic-sigkill");
  let exe = std::env::current_exe().unwrap();

  let run_sigkill_round = |mode: &str, target: &std::path::Path, extra_env: &[(&str, String)], kill_after: u64| {
    let mut cmd = StdCommand::new(&exe);
    cmd
      .args(["--exact", "slsa_and_witness_tests::cli_atomic_writes_sigkill_worker", "--ignored", "--nocapture"])
      .env("CORDIS_CLI_ATOMIC_SIGKILL_MODE", mode)
      .env("CORDIS_CLI_ATOMIC_SIGKILL_TARGET", target)
      .env("CORDIS_CLI_ATOMIC_SIGKILL_MAX", (kill_after + 5_000).to_string())
      .stdin(Stdio::null())
      .stdout(Stdio::piped())
      .stderr(Stdio::inherit());
    for (k, v) in extra_env {
      cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let mut last = 0u64;
    loop {
      line.clear();
      let n = reader.read_line(&mut line).unwrap();
      assert!(n > 0, "{mode}: SIGKILL worker exited before PROGRESS:{kill_after} (last={last})");
      if let Some(rest) = line.trim().strip_prefix("PROGRESS:")
        && let Ok(step) = rest.parse::<u64>()
      {
        last = step;
        if step >= kill_after {
          break;
        }
      }
    }
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "{mode}: expected worker killed by SIGKILL (9), got {status:?}");
    last
  };

  // 1. write_signed_update_atomic SIGKILL crash recovery
  let store_path = dir.path().join("trust.postcard");
  let update_path = dir.path().join("signed.update.postcard");
  let root_kg = gen_key(&dir, "root", KeygenRole::Root, None, true).unwrap();
  let wasm_kg = gen_key(&dir, "wasm", KeygenRole::WasmPlugin, None, true).unwrap();
  run_trust_init(&TrustInitOptions {
    store_path: ps(&store_path),
    public_key_path: Some(ps(&root_kg.public_key_path)),
    role: Some("root".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: None,
    force: true,
    json: false,
  })
  .unwrap();
  let _ = run_sigkill_round(
    "signed_update",
    &update_path,
    &[("CORDIS_CLI_ATOMIC_SIGKILL_STORE", ps(&store_path)), ("CORDIS_CLI_ATOMIC_SIGKILL_KEY", ps(&root_kg.secret_key_path)), ("CORDIS_CLI_ATOMIC_SIGKILL_PK", ps(&wasm_kg.public_key_path))],
    8,
  );
  let applied = cordis_cli::run_trust_apply(&cordis_cli::TrustApplyOptions { store_path: ps(&store_path), update_path: ps(&update_path), now: Some(2_000), json: false })
    .expect("signed update written before SIGKILL must decode, verify, and apply cleanly");
  assert_eq!(applied.version, 1);
  run_trust_add(&TrustAddOptions {
    store_path: ps(&store_path),
    public_key_path: ps(&wasm_kg.public_key_path),
    role: Some("wasm-plugin".into()),
    not_before: None,
    key_expires_at: None,
    signer_name: None,
    root_key_path: Some(ps(&root_kg.secret_key_path)),
    key_env: None,
    password_stdin: false,
    expires_at: Some(9_999_999_999),
    out_path: Some(ps(&update_path)),
    json: false,
  })
  .unwrap();

  // 2. sign_and_write_ledger_checkpoint SIGKILL crash recovery
  let mut ledger = IntegrityLedger::new();
  for i in 0..4u32 {
    ledger.append("sigkill.ev", blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let ledger_path = dir.write_file("audit.ledger.postcard", ledger.to_postcard().unwrap());
  let checkpoint_path = dir.path().join("audit.checkpoint.postcard");
  let cp_kg = gen_key(&dir, "cp", KeygenRole::Checkpoint, None, true).unwrap();
  let _ = run_sigkill_round("ledger_checkpoint", &checkpoint_path, &[("CORDIS_CLI_ATOMIC_SIGKILL_LEDGER", ps(&ledger_path)), ("CORDIS_CLI_ATOMIC_SIGKILL_KEY", ps(&cp_kg.secret_key_path))], 8);
  let verified = run_verify_ledger(&VerifyLedgerOptions {
    ledger_path: ps(&ledger_path),
    sig_path: Some(ps(&checkpoint_path)),
    trust_keys: vec![ps(cp_kg.trust_store_path.as_ref().unwrap())],
    origin: Some("example.com/sigkill-ledger".into()),
    ..Default::default()
  })
  .expect("ledger checkpoint must remain intact and verifiable after SIGKILL");
  assert_eq!(verified.entry_count, 4);
}
