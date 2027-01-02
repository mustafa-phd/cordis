use std::sync::{
  Arc,
  atomic::{AtomicU64, Ordering},
};

use cordis_integrity::{KeyRoles, MlDsa65Keypair, SnapshotEntry, SnapshotMeta, TargetEntry, TargetsMeta, TimestampMeta, TrustStore, blake3_hash};
use cordis_package_wasm::{
  CompileOptions, TUF_SNAPSHOT_FILENAME, TUF_TARGETS_FILENAME, TUF_TIMESTAMP_FILENAME, TufFreshnessPolicy, TufMetadataBundle, WasmHostError, WasmPluginLoader, WasmResourceLimits, WasmSource,
  WasmTrustPolicy, load_tuf_state, sign_wasm_artifact,
};

use super::common::{TempDir, build_static_plugin_wasm};

struct TufFixture {
  ts_kp: MlDsa65Keypair,
  snap_kp: MlDsa65Keypair,
  tgt_kp: MlDsa65Keypair,
  plugin_kp: MlDsa65Keypair,
  trust: TrustStore,
}

impl TufFixture {
  fn new() -> Self {
    let ts_kp = MlDsa65Keypair::generate().unwrap();
    let snap_kp = MlDsa65Keypair::generate().unwrap();
    let tgt_kp = MlDsa65Keypair::generate().unwrap();
    let plugin_kp = MlDsa65Keypair::generate().unwrap();
    let mut trust = TrustStore::new();
    trust.insert_with_roles(ts_kp.public_key().clone(), KeyRoles::TIMESTAMP).unwrap();
    trust.insert_with_roles(snap_kp.public_key().clone(), KeyRoles::SNAPSHOT).unwrap();
    trust.insert_with_roles(tgt_kp.public_key().clone(), KeyRoles::TARGETS).unwrap();
    trust.insert_with_roles(plugin_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
    Self { ts_kp, snap_kp, tgt_kp, plugin_kp, trust }
  }

  fn build_bundle(&self, target_path: &str, wasm: &[u8], (ts_ver, snap_ver, tgt_ver): (u64, u64, u64), (ts_exp, snap_exp, tgt_exp): (u64, u64, u64)) -> TufMetadataBundle {
    let target = TargetEntry::for_bytes(target_path, wasm).unwrap();
    let targets = TargetsMeta::new(tgt_ver, tgt_exp, vec![target]).unwrap();
    let signed_targets = TargetsMeta::sign(self.tgt_kp.secret_key(), targets).unwrap();
    let targets_bytes = signed_targets.to_postcard().unwrap();

    let snap_entry = SnapshotEntry::new("targets", tgt_ver, Some(targets_bytes.len() as u64), Some(blake3_hash(&targets_bytes))).unwrap();
    let snapshot = SnapshotMeta::new(snap_ver, snap_exp, vec![snap_entry]).unwrap();
    let signed_snapshot = SnapshotMeta::sign(self.snap_kp.secret_key(), snapshot).unwrap();
    let snapshot_bytes = signed_snapshot.to_postcard().unwrap();

    let timestamp = TimestampMeta::for_snapshot_bytes(ts_ver, ts_exp, snap_ver, &snapshot_bytes);
    let signed_timestamp = TimestampMeta::sign(self.ts_kp.secret_key(), timestamp).unwrap();
    let timestamp_bytes = signed_timestamp.to_postcard().unwrap();

    TufMetadataBundle::new(timestamp_bytes, snapshot_bytes, targets_bytes)
  }
}

fn unwrap_err_inner(mut err: &WasmHostError) -> &WasmHostError {
  while let WasmHostError::Plugin { source, .. } = err {
    err = source.as_ref();
  }
  err
}

#[tokio::test]
async fn tuf_freshness_valid_chain_persists_state_and_rejects_rollback_across_restarts() {
  let fx = TufFixture::new();
  let dir = TempDir::new("tuf-freshness-rollback");
  let state_path = dir.join("tuf-state.postcard");
  let wasm_v1 = build_static_plugin_wasm(b"tuf-v1", b"ev");
  let wasm_v2 = build_static_plugin_wasm(b"tuf-v2", b"ev");
  let clock = Arc::new(AtomicU64::new(1_000));

  let loader =
    WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trust_store(fx.trust.clone()).with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&state_path)).unwrap().with_clock(
      Arc::new({
        let c = Arc::clone(&clock);
        move || c.load(Ordering::Acquire)
      }),
    );

  // v1 compiles cleanly (with strict signature + TUF freshness) and persists state to disk.
  let env_v1 = sign_wasm_artifact(fx.plugin_kp.secret_key(), &wasm_v1, Some("demo-plugin".into()), None).unwrap();
  let env_v2 = sign_wasm_artifact(fx.plugin_kp.secret_key(), &wasm_v2, Some("demo-plugin".into()), None).unwrap();
  let b1 = fx.build_bundle("demo-plugin", &wasm_v1, (1, 1, 1), (5_000, 5_000, 5_000));
  let compiled_v1 = loader.compile(WasmSource::bytes("demo-plugin", wasm_v1.clone()), CompileOptions::default().with_envelope(env_v1.clone()).with_tuf_metadata(b1.clone())).await.unwrap().unwrap();
  assert_eq!(compiled_v1.digest(), blake3_hash(&wasm_v1));
  let persisted = load_tuf_state(&state_path).unwrap();
  assert_eq!(persisted.timestamp_version, 1);
  assert_eq!(persisted.snapshot_version, 1);
  assert_eq!(persisted.target_role_versions.get("targets").copied(), Some(1));

  // v2 advances all three roles cleanly.
  let b2 = fx.build_bundle("demo-plugin", &wasm_v2, (2, 2, 2), (6_000, 6_000, 6_000));
  let compiled_v2 = loader.compile(WasmSource::bytes("demo-plugin", wasm_v2.clone()), CompileOptions::default().with_envelope(env_v2.clone()).with_tuf_metadata(b2)).await.unwrap().unwrap();
  assert_eq!(compiled_v2.digest(), blake3_hash(&wasm_v2));
  let persisted = load_tuf_state(&state_path).unwrap();
  assert_eq!(persisted.timestamp_version, 2);
  assert_eq!(persisted.snapshot_version, 2);
  assert_eq!(persisted.target_role_versions.get("targets").copied(), Some(2));

  // Simulate process restart with a brand-new loader backed by the same persisted state file.
  let restarted =
    WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trust_store(fx.trust.clone()).with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&state_path)).unwrap().with_clock(
      Arc::new({
        let c = Arc::clone(&clock);
        move || c.load(Ordering::Acquire)
      }),
    );

  // 1) Timestamp rollback (v1 < persisted v2) rejected.
  let err =
    restarted.compile(WasmSource::bytes("demo-plugin", wasm_v1.clone()), CompileOptions::default().with_envelope(env_v1.clone()).with_tuf_metadata(b1)).await.err().expect("expected rollback error");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("rolls back")), "unexpected error: {err}");

  // 2) Snapshot rollback (ts=3, snap=1 < persisted 2) rejected.
  let snap_rollback = fx.build_bundle("demo-plugin", &wasm_v2, (3, 1, 2), (7_000, 7_000, 7_000));
  let err = restarted
    .compile(WasmSource::bytes("demo-plugin", wasm_v2.clone()), CompileOptions::default().with_envelope(env_v2).with_tuf_metadata(snap_rollback))
    .await
    .err()
    .expect("expected snapshot rollback");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("rolls back")), "unexpected error: {err}");

  // 3) Targets rollback (ts=3, snap=3, targets=1 < persisted 2) rejected.
  let tgt_rollback = fx.build_bundle("demo-plugin", &wasm_v1, (3, 3, 1), (7_000, 7_000, 7_000));
  let err =
    restarted.compile(WasmSource::bytes("demo-plugin", wasm_v1), CompileOptions::default().with_envelope(env_v1).with_tuf_metadata(tgt_rollback)).await.err().expect("expected targets rollback");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("rolls back")), "unexpected error: {err}");
}

#[tokio::test]
async fn tuf_freshness_rejects_expired_mix_and_match_and_missing_with_ledger_events() {
  let fx = TufFixture::new();
  let dir = TempDir::new("tuf-freshness-faults");
  let state_path = dir.join("tuf-state.postcard");
  let wasm_a = build_static_plugin_wasm(b"tuf-a", b"ev");
  let wasm_b = build_static_plugin_wasm(b"tuf-b", b"ev");
  let clock = Arc::new(AtomicU64::new(2_000));

  let loader = WasmPluginLoader::new(WasmResourceLimits::default())
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_trust_store(fx.trust.clone())
    .with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&state_path))
    .unwrap()
    .with_clock(Arc::new({
      let c = Arc::clone(&clock);
      move || c.load(Ordering::Acquire)
    }));

  // Missing TUF metadata when required -> rejected and recorded in ledger.
  let err = loader.compile(WasmSource::bytes("demo-plugin", wasm_a.clone()), CompileOptions::default()).await.err().expect("expected missing TUF error");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("no TUF metadata bundle")), "unexpected error: {err}");

  // Expired Timestamp (expires_at=1_999 < now=2_000) -> rejected.
  let exp_ts = fx.build_bundle("demo-plugin", &wasm_a, (1, 1, 1), (1_999, 5_000, 5_000));
  let err = loader.compile(WasmSource::bytes("demo-plugin", wasm_a.clone()), CompileOptions::default().with_tuf_metadata(exp_ts)).await.err().expect("expected expired timestamp");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("expired")), "unexpected error: {err}");

  // Expired Snapshot -> rejected.
  let exp_snap = fx.build_bundle("demo-plugin", &wasm_a, (1, 1, 1), (5_000, 1_999, 5_000));
  let err = loader.compile(WasmSource::bytes("demo-plugin", wasm_a.clone()), CompileOptions::default().with_tuf_metadata(exp_snap)).await.err().expect("expected expired snapshot");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("expired")), "unexpected error: {err}");

  // Expired Targets -> rejected.
  let exp_tgt = fx.build_bundle("demo-plugin", &wasm_a, (1, 1, 1), (5_000, 5_000, 1_999));
  let err = loader.compile(WasmSource::bytes("demo-plugin", wasm_a.clone()), CompileOptions::default().with_tuf_metadata(exp_tgt)).await.err().expect("expected expired targets");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("expired")), "unexpected error: {err}");

  // Mix-and-match: snapshot bytes swapped with another bundle's snapshot.
  let good_a = fx.build_bundle("demo-plugin", &wasm_a, (1, 1, 1), (5_000, 5_000, 5_000));
  let good_b = fx.build_bundle("demo-plugin", &wasm_b, (1, 1, 1), (5_000, 5_000, 5_000));
  let swapped_snap = TufMetadataBundle::new(good_a.timestamp_bytes.clone(), good_b.snapshot_bytes.clone(), good_a.targets_bytes.clone());
  let err = loader.compile(WasmSource::bytes("demo-plugin", wasm_a.clone()), CompileOptions::default().with_tuf_metadata(swapped_snap)).await.err().expect("expected mix-and-match snapshot error");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { .. }), "unexpected error: {err}");

  // Mix-and-match: targets bytes swapped with another bundle's targets.
  let swapped_tgt = TufMetadataBundle::new(good_a.timestamp_bytes.clone(), good_a.snapshot_bytes.clone(), good_b.targets_bytes.clone());
  let err = loader.compile(WasmSource::bytes("demo-plugin", wasm_a.clone()), CompileOptions::default().with_tuf_metadata(swapped_tgt)).await.err().expect("expected mix-and-match targets error");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { .. }), "unexpected error: {err}");

  // Mix-and-match: WASM bytes swapped against valid TUF bundle for wasm_a.
  let err = loader.compile(WasmSource::bytes("demo-plugin", wasm_b), CompileOptions::default().with_tuf_metadata(good_a)).await.err().expect("expected mix-and-match wasm error");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { .. }), "unexpected error: {err}");

  // Verify ledger recorded wasm.rejected events.
  let rejected_count = loader.ledger_snapshot().iter().filter(|e| e.kind == "wasm.rejected").count();
  assert!(rejected_count >= 7, "expected >= 7 wasm.rejected ledger events, got {rejected_count}");
}

#[tokio::test]
async fn tuf_freshness_auto_discovers_sidecar_bundle_and_rejects_partial_bundle() {
  let fx = TufFixture::new();
  let dir = TempDir::new("tuf-sidecar-autodiscover");
  let state_path = dir.join("tuf-state.postcard");
  let wasm = build_static_plugin_wasm(b"tuf-sidecar", b"ev");
  let wasm_path = dir.join("sidecar-plugin.wasm");
  std::fs::write(&wasm_path, &wasm).unwrap();

  let bundle = fx.build_bundle("sidecar-plugin.wasm", &wasm, (1, 1, 1), (9_000, 9_000, 9_000));
  std::fs::write(dir.join(TUF_TIMESTAMP_FILENAME), &bundle.timestamp_bytes).unwrap();
  std::fs::write(dir.join(TUF_SNAPSHOT_FILENAME), &bundle.snapshot_bytes).unwrap();
  std::fs::write(dir.join(TUF_TARGETS_FILENAME), &bundle.targets_bytes).unwrap();

  let loader = WasmPluginLoader::new(WasmResourceLimits::default())
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_trust_store(fx.trust.clone())
    .with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&state_path))
    .unwrap()
    .with_clock(Arc::new(|| 1_000));

  let compiled = loader.compile(WasmSource::file(&wasm_path), CompileOptions::default()).await.unwrap().unwrap();
  assert_eq!(compiled.digest(), blake3_hash(&wasm));

  // Remove targets.postcard -> partial sidecar bundle must be rejected cleanly.
  std::fs::remove_file(dir.join(TUF_TARGETS_FILENAME)).unwrap();
  let err = loader.compile(WasmSource::file(&wasm_path), CompileOptions::default()).await.err().expect("expected partial bundle error");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("incomplete TUF metadata bundle")), "unexpected error: {err}");
}
