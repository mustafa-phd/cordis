use std::sync::{
  Arc, Mutex,
  atomic::{AtomicU64, Ordering},
};

use cordis_integrity::{IntegrityError, KeyRoles, MlDsa65Keypair, SnapshotEntry, SnapshotMeta, TargetEntry, TargetsMeta, TimestampMeta, TrustStore, blake3_hash};
use cordis_package_wasm::{
  CompileOptions, MAX_TUF_METADATA_BYTES, MAX_TUF_STATE_BYTES, TUF_SNAPSHOT_FILENAME, TUF_TARGETS_FILENAME, TUF_TIMESTAMP_FILENAME, TufFreshnessPolicy, TufMetadataBundle, TufMetadataState,
  WasmHostError, WasmPluginLoader, WasmResourceLimits, WasmSource, WasmTrustPolicy, discover_tuf_bundle_in_dir, load_tuf_state, save_tuf_state_atomic, sign_wasm_artifact,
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

#[cfg(unix)]
#[test]
#[ignore = "worker invoked by tuf_state_sigkill_mid_atomic_save_recovers_cleanly"]
fn tuf_state_sigkill_worker() {
  use std::io::Write as _;

  let Ok(path) = std::env::var("CORDIS_TUF_SIGKILL_PATH") else { return };
  let start: u64 = std::env::var("CORDIS_TUF_SIGKILL_START").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
  let max_count: u64 = std::env::var("CORDIS_TUF_SIGKILL_MAX").ok().and_then(|s| s.parse().ok()).unwrap_or(5_000);
  let state_path = std::path::PathBuf::from(path);
  let mut stdout = std::io::stdout().lock();

  for ver in start..max_count {
    let mut state = TufMetadataState::new();
    state.timestamp_version = ver;
    state.snapshot_version = ver;
    state.timestamp_blake3 = Some(blake3_hash(&ver.to_le_bytes()));
    state.snapshot_blake3 = Some(blake3_hash(&(ver ^ 0x55aa_55aa).to_le_bytes()));
    state.target_role_versions.insert("targets".to_owned(), ver);
    save_tuf_state_atomic(&state_path, &state).unwrap();
    writeln!(stdout, "PROGRESS:{ver}").unwrap();
    stdout.flush().unwrap();
  }
}

#[cfg(unix)]
#[tokio::test]
async fn tuf_state_sigkill_mid_atomic_save_recovers_cleanly() {
  use std::io::{BufRead as _, BufReader};
  use std::os::unix::process::ExitStatusExt as _;
  use std::process::{Command, Stdio};

  let fx = TufFixture::new();
  let dir = TempDir::new("tuf-state-sigkill");
  let state_path = dir.join("tuf-state.postcard");
  let wasm = build_static_plugin_wasm(b"tuf-sigkill", b"ev");
  let exe = std::env::current_exe().unwrap();

  let mut start = 1u64;
  for round in 0..2u64 {
    let kill_after = start + 15;
    let mut child = Command::new(&exe)
      .args(["--exact", "tuf_freshness::tuf_state_sigkill_worker", "--ignored", "--nocapture"])
      .env("CORDIS_TUF_SIGKILL_PATH", &state_path)
      .env("CORDIS_TUF_SIGKILL_START", start.to_string())
      .env("CORDIS_TUF_SIGKILL_MAX", (start + 10_000).to_string())
      .stdin(Stdio::null())
      .stdout(Stdio::piped())
      .stderr(Stdio::inherit())
      .spawn()
      .unwrap();

    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let mut last_reported = 0u64;
    loop {
      line.clear();
      let n = reader.read_line(&mut line).unwrap();
      assert!(n > 0, "round {round}: TUF SIGKILL worker exited before PROGRESS:{kill_after} (last={last_reported})");
      if let Some(rest) = line.trim().strip_prefix("PROGRESS:")
        && let Ok(ver) = rest.parse::<u64>()
      {
        last_reported = ver;
        if ver >= kill_after {
          break;
        }
      }
    }

    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "round {round}: expected worker killed by SIGKILL (9), got {status:?}");

    let recovered = load_tuf_state(&state_path).expect("persisted TUF state must remain valid after SIGKILL");
    assert!(recovered.timestamp_version >= last_reported, "round {round}: state regressed below acknowledged version {last_reported}: {recovered:?}");
    assert_eq!(recovered.timestamp_version, recovered.snapshot_version, "round {round}: torn timestamp/snapshot versions after SIGKILL");
    assert_eq!(recovered.target_role_versions.get("targets").copied(), Some(recovered.timestamp_version), "round {round}: torn target role version after SIGKILL");
    assert_eq!(recovered.timestamp_blake3, Some(blake3_hash(&recovered.timestamp_version.to_le_bytes())));
    assert_eq!(recovered.snapshot_blake3, Some(blake3_hash(&(recovered.snapshot_version ^ 0x55aa_55aa).to_le_bytes())));

    // Verify a restarted WasmPluginLoader enforces rollback protection against the recovered version
    // and can cleanly advance to recovered + 1.
    let loader = WasmPluginLoader::new(WasmResourceLimits::default())
      .unwrap()
      .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
      .with_trust_store(fx.trust.clone())
      .with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&state_path))
      .unwrap()
      .with_clock(Arc::new(|| 1_000));

    let rollback_ver = recovered.timestamp_version - 1;
    let rollback_bundle = fx.build_bundle("sigkill-plugin", &wasm, (rollback_ver, rollback_ver, rollback_ver), (9_000, 9_000, 9_000));
    let err =
      loader.compile(WasmSource::bytes("sigkill-plugin", wasm.clone()), CompileOptions::default().with_tuf_metadata(rollback_bundle)).await.err().expect("expected rollback rejection after SIGKILL");
    assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("rolls back")), "round {round}: unexpected error: {err}");

    let next_ver = recovered.timestamp_version + 1;
    let next_bundle = fx.build_bundle("sigkill-plugin", &wasm, (next_ver, next_ver, next_ver), (9_000, 9_000, 9_000));
    let compiled = loader.compile(WasmSource::bytes("sigkill-plugin", wasm.clone()), CompileOptions::default().with_tuf_metadata(next_bundle)).await.unwrap().unwrap();
    assert_eq!(compiled.digest(), blake3_hash(&wasm));
    assert_eq!(load_tuf_state(&state_path).unwrap().timestamp_version, next_ver);

    start = next_ver + 1;
  }
}

#[tokio::test]
async fn tuf_freshness_rejects_corrupt_truncated_oversized_and_symlinked_files() {
  let fx = TufFixture::new();
  let dir = TempDir::new("tuf-negative-files");
  let wasm = build_static_plugin_wasm(b"tuf-neg", b"ev");

  // Prepare a valid persisted state file to derive truncated & symlink cases from.
  let valid_state_path = dir.join("valid-state.postcard");
  let mut valid_state = TufMetadataState::new();
  valid_state.timestamp_version = 3;
  valid_state.snapshot_version = 3;
  valid_state.timestamp_blake3 = Some(blake3_hash(b"ts-3"));
  valid_state.snapshot_blake3 = Some(blake3_hash(b"snap-3"));
  valid_state.target_role_versions.insert("targets".to_owned(), 3);
  save_tuf_state_atomic(&valid_state_path, &valid_state).unwrap();
  let valid_state_bytes = std::fs::read(&valid_state_path).unwrap();
  assert!(valid_state_bytes.len() > 8);

  // 1. Corrupt tuf-state.postcard.
  let corrupt_state = dir.join("corrupt-state.postcard");
  std::fs::write(&corrupt_state, b"\xff\xfe\xfdnot-valid-postcard").unwrap();
  assert!(matches!(load_tuf_state(&corrupt_state), Err(IntegrityError::Serialization(_))));
  let err = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&corrupt_state)).err().expect("corrupt state must fail");
  assert!(matches!(err, WasmHostError::IntegrityMismatch { .. }), "unexpected corrupt state error: {err}");

  // 2. Truncated tuf-state.postcard.
  let truncated_state = dir.join("truncated-state.postcard");
  std::fs::write(&truncated_state, &valid_state_bytes[..valid_state_bytes.len() / 2]).unwrap();
  assert!(matches!(load_tuf_state(&truncated_state), Err(IntegrityError::Serialization(_))));
  let err = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&truncated_state)).err().expect("truncated state must fail");
  assert!(matches!(err, WasmHostError::IntegrityMismatch { .. }), "unexpected truncated state error: {err}");

  // 3. Oversized tuf-state.postcard (> MAX_TUF_STATE_BYTES).
  let oversized_state = dir.join("oversized-state.postcard");
  std::fs::write(&oversized_state, vec![0x42u8; MAX_TUF_STATE_BYTES + 1]).unwrap();
  assert!(matches!(load_tuf_state(&oversized_state), Err(IntegrityError::Io { .. })));
  let err = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&oversized_state)).err().expect("oversized state must fail");
  assert!(matches!(err, WasmHostError::IntegrityMismatch { .. }), "unexpected oversized state error: {err}");

  // 4. Symlinked tuf-state.postcard.
  #[cfg(unix)]
  {
    let symlink_state = dir.join("symlink-state.postcard");
    std::os::unix::fs::symlink(&valid_state_path, &symlink_state).unwrap();
    assert!(matches!(load_tuf_state(&symlink_state), Err(IntegrityError::Io { .. })));
    let err = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&symlink_state)).err().expect("symlinked state must fail");
    assert!(matches!(err, WasmHostError::IntegrityMismatch { .. }), "unexpected symlink state error: {err}");
  }

  // 5. Corrupt, truncated, and oversized sidecar metadata files.
  let bundle = fx.build_bundle("neg-plugin.wasm", &wasm, (1, 1, 1), (9_000, 9_000, 9_000));
  let sidecar_dir = dir.join("sidecars");
  std::fs::create_dir_all(&sidecar_dir).unwrap();
  let wasm_path = sidecar_dir.join("neg-plugin.wasm");
  std::fs::write(&wasm_path, &wasm).unwrap();

  let write_sidecars = |ts: &[u8], snap: &[u8], tgt: &[u8]| {
    std::fs::write(sidecar_dir.join(TUF_TIMESTAMP_FILENAME), ts).unwrap();
    std::fs::write(sidecar_dir.join(TUF_SNAPSHOT_FILENAME), snap).unwrap();
    std::fs::write(sidecar_dir.join(TUF_TARGETS_FILENAME), tgt).unwrap();
  };

  let loader = WasmPluginLoader::new(WasmResourceLimits::default())
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_trust_store(fx.trust.clone())
    .with_tuf_policy(TufFreshnessPolicy::new().with_metadata_dir(&sidecar_dir))
    .unwrap()
    .with_clock(Arc::new(|| 1_000));

  // Corrupt targets sidecar.
  write_sidecars(&bundle.timestamp_bytes, &bundle.snapshot_bytes, b"\xff\x00corrupt-targets");
  let err = loader.compile(WasmSource::file(&wasm_path), CompileOptions::default()).await.err().expect("corrupt targets sidecar must fail");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { .. }), "unexpected corrupt sidecar error: {err}");

  // Truncated snapshot sidecar.
  write_sidecars(&bundle.timestamp_bytes, &bundle.snapshot_bytes[..bundle.snapshot_bytes.len() / 2], &bundle.targets_bytes);
  let err = loader.compile(WasmSource::file(&wasm_path), CompileOptions::default()).await.err().expect("truncated snapshot sidecar must fail");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { .. }), "unexpected truncated sidecar error: {err}");

  // Oversized timestamp sidecar (> MAX_TUF_METADATA_BYTES).
  let oversized_meta = vec![0x55u8; MAX_TUF_METADATA_BYTES + 1];
  write_sidecars(&oversized_meta, &bundle.snapshot_bytes, &bundle.targets_bytes);
  let err = discover_tuf_bundle_in_dir(&sidecar_dir).expect_err("oversized sidecar must fail discovery");
  assert!(matches!(err, WasmHostError::IntegrityMismatch { .. }), "unexpected oversized sidecar error: {err}");

  // 6. Symlinked sidecar files (both valid target and dangling symlink) must fail explicitly.
  #[cfg(unix)]
  {
    let backing_dir = dir.join("backing");
    std::fs::create_dir_all(&backing_dir).unwrap();
    std::fs::write(backing_dir.join(TUF_TIMESTAMP_FILENAME), &bundle.timestamp_bytes).unwrap();
    std::fs::write(backing_dir.join(TUF_SNAPSHOT_FILENAME), &bundle.snapshot_bytes).unwrap();
    std::fs::write(backing_dir.join(TUF_TARGETS_FILENAME), &bundle.targets_bytes).unwrap();

    for sidecar_name in [TUF_TIMESTAMP_FILENAME, TUF_SNAPSHOT_FILENAME, TUF_TARGETS_FILENAME] {
      let sym_dir = dir.join(format!("sym-{sidecar_name}"));
      std::fs::create_dir_all(&sym_dir).unwrap();
      for name in [TUF_TIMESTAMP_FILENAME, TUF_SNAPSHOT_FILENAME, TUF_TARGETS_FILENAME] {
        let dst = sym_dir.join(name);
        if name == sidecar_name {
          std::os::unix::fs::symlink(backing_dir.join(name), &dst).unwrap();
        } else {
          std::fs::copy(backing_dir.join(name), &dst).unwrap();
        }
      }
      let err = discover_tuf_bundle_in_dir(&sym_dir).expect_err("symlinked sidecar must be rejected");
      assert!(matches!(err, WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("symlink")), "expected symlink IntegrityMismatch for {sidecar_name}, got: {err}");

      let sym_loader = WasmPluginLoader::new(WasmResourceLimits::default())
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_trust_store(fx.trust.clone())
        .with_tuf_policy(TufFreshnessPolicy::new().with_metadata_dir(&sym_dir))
        .unwrap()
        .with_clock(Arc::new(|| 1_000));
      let compile_err = sym_loader.compile(WasmSource::file(&wasm_path), CompileOptions::default()).await.err().expect("compile with symlinked sidecar must fail");
      assert!(matches!(unwrap_err_inner(&compile_err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("symlink")), "unexpected compile error for {sidecar_name}: {compile_err}");
    }

    // Dangling symlink alone (no other sidecars present) must still fail explicitly instead of Ok(None).
    let dangling_dir = dir.join("sym-dangling");
    std::fs::create_dir_all(&dangling_dir).unwrap();
    std::os::unix::fs::symlink(backing_dir.join("does-not-exist.postcard"), dangling_dir.join(TUF_TIMESTAMP_FILENAME)).unwrap();
    let err = discover_tuf_bundle_in_dir(&dangling_dir).expect_err("dangling symlink sidecar must be rejected");
    assert!(matches!(err, WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("symlink")), "expected symlink IntegrityMismatch for dangling sidecar, got: {err}");
  }
}

#[tokio::test(flavor = "current_thread")]
async fn tuf_freshness_compile_offloads_verification_and_state_io_off_tokio_worker() {
  let fx = TufFixture::new();
  let dir = TempDir::new("tuf-async-offload");
  let state_path = dir.join("tuf-state.postcard");
  let wasm = build_static_plugin_wasm(b"tuf-offload", b"ev");
  assert!(wasm.len() <= 256 * 1024, "test payload must be small enough to hit inline threshold if unguarded");

  let runtime_tid = std::thread::current().id();
  let recorded_tid = Arc::new(Mutex::new(None));

  // Case 1: tuf_policy is configured (with state persistence) + small WasmSource::Bytes + AllowUnsigned.
  let loader_with_policy = WasmPluginLoader::new(WasmResourceLimits::default())
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_trust_store(fx.trust.clone())
    .with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&state_path))
    .unwrap()
    .with_clock(Arc::new({
      let slot = Arc::clone(&recorded_tid);
      move || {
        *slot.lock().unwrap() = Some(std::thread::current().id());
        1_000
      }
    }));

  let bundle = fx.build_bundle("offload-plugin", &wasm, (1, 1, 1), (9_000, 9_000, 9_000));
  loader_with_policy.compile(WasmSource::bytes("offload-plugin", wasm.clone()), CompileOptions::default().with_tuf_metadata(bundle.clone())).await.unwrap().unwrap();
  let policy_tid = recorded_tid.lock().unwrap().take().expect("clock must be invoked during TUF verification");
  assert_ne!(policy_tid, runtime_tid, "TUF policy verification and state persistence must run on a blocking thread, not the Tokio worker");

  // Case 2: tuf_policy is None, but options.tuf_metadata is provided.
  let loader_no_policy = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_trust_store(fx.trust.clone()).with_clock(Arc::new({
    let slot = Arc::clone(&recorded_tid);
    move || {
      *slot.lock().unwrap() = Some(std::thread::current().id());
      1_000
    }
  }));

  loader_no_policy.compile(WasmSource::bytes("offload-plugin", wasm), CompileOptions::default().with_tuf_metadata(bundle)).await.unwrap().unwrap();
  let opt_tid = recorded_tid.lock().unwrap().take().expect("clock must be invoked during per-call TUF metadata verification");
  assert_ne!(opt_tid, runtime_tid, "per-call options.tuf_metadata verification must run on a blocking thread, not the Tokio worker");
}

#[tokio::test]
async fn tuf_freshness_enforces_m_of_n_targets_threshold_and_rejects_duplicates() {
  let ts_kp = MlDsa65Keypair::generate().unwrap();
  let snap_kp = MlDsa65Keypair::generate().unwrap();
  let tgt_kp_1 = MlDsa65Keypair::generate().unwrap();
  let tgt_kp_2 = MlDsa65Keypair::generate().unwrap();
  let tgt_kp_3 = MlDsa65Keypair::generate().unwrap();

  let mut trust = TrustStore::new();
  trust.insert_with_roles(ts_kp.public_key().clone(), KeyRoles::TIMESTAMP).unwrap();
  trust.insert_with_roles(snap_kp.public_key().clone(), KeyRoles::SNAPSHOT).unwrap();
  trust.insert_with_roles(tgt_kp_1.public_key().clone(), KeyRoles::TARGETS).unwrap();
  trust.insert_with_roles(tgt_kp_2.public_key().clone(), KeyRoles::TARGETS).unwrap();
  trust.insert_with_roles(tgt_kp_3.public_key().clone(), KeyRoles::TARGETS).unwrap();

  let build_bundle_from_targets_bytes = |targets_bytes: Vec<u8>, ver: u64| -> TufMetadataBundle {
    let snap_entry = SnapshotEntry::new("targets", ver, Some(targets_bytes.len() as u64), Some(blake3_hash(&targets_bytes))).unwrap();
    let snapshot = SnapshotMeta::new(ver, 9_000, vec![snap_entry]).unwrap();
    let snapshot_bytes = SnapshotMeta::sign(snap_kp.secret_key(), snapshot).unwrap().to_postcard().unwrap();

    let timestamp = TimestampMeta::for_snapshot_bytes(ver, 9_000, ver, &snapshot_bytes);
    let timestamp_bytes = TimestampMeta::sign(ts_kp.secret_key(), timestamp).unwrap().to_postcard().unwrap();

    TufMetadataBundle::new(timestamp_bytes, snapshot_bytes, targets_bytes)
  };

  let dir = TempDir::new("tuf-m-of-n");
  let state_path = dir.join("tuf-state.postcard");
  let wasm_v1 = build_static_plugin_wasm(b"tuf-quorum-v1", b"ev");
  let wasm_v2 = build_static_plugin_wasm(b"tuf-quorum-v2", b"ev");

  let loader = WasmPluginLoader::new(WasmResourceLimits::default())
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_trust_store(trust)
    .with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&state_path).with_targets_threshold(2))
    .unwrap()
    .with_clock(Arc::new(|| 1_000));

  // 1. Valid 2-of-3 quorum (signers 1 & 3) succeeds and persists version 1.
  let targets_v1 = TargetsMeta::new(1, 9_000, vec![TargetEntry::for_bytes("quorum-plugin", &wasm_v1).unwrap()]).unwrap();
  let signed_v1 = TargetsMeta::sign_multi(&[tgt_kp_1.secret_key(), tgt_kp_3.secret_key()], targets_v1).unwrap();
  let bundle_v1 = build_bundle_from_targets_bytes(signed_v1.to_postcard().unwrap(), 1);
  let compiled_v1 = loader.compile(WasmSource::bytes("quorum-plugin", wasm_v1.clone()), CompileOptions::default().with_tuf_metadata(bundle_v1)).await.unwrap().unwrap();
  assert_eq!(compiled_v1.digest(), blake3_hash(&wasm_v1));
  assert_eq!(load_tuf_state(&state_path).unwrap().timestamp_version, 1);

  // 2. Insufficient 1-of-2 signatures for version 2 is rejected; persisted state stays at version 1.
  let targets_v2 = TargetsMeta::new(2, 9_000, vec![TargetEntry::for_bytes("quorum-plugin", &wasm_v2).unwrap()]).unwrap();
  let single_sig_v2 = TargetsMeta::sign(tgt_kp_1.secret_key(), targets_v2.clone()).unwrap();
  let insufficient_bundle = build_bundle_from_targets_bytes(single_sig_v2.to_postcard().unwrap(), 2);
  let err = loader
    .compile(WasmSource::bytes("quorum-plugin", wasm_v2.clone()), CompileOptions::default().with_tuf_metadata(insufficient_bundle))
    .await
    .err()
    .expect("1-of-2 signatures must be rejected when targets_threshold = 2");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { .. }), "unexpected insufficient quorum error: {err}");
  assert_eq!(load_tuf_state(&state_path).unwrap().timestamp_version, 1);

  // 3. Duplicate signer rejected at signing time AND during verification if forged into postcard bytes.
  let dup_sign_err = TargetsMeta::sign_multi(&[tgt_kp_1.secret_key(), tgt_kp_1.secret_key()], targets_v2.clone()).expect_err("sign_multi must reject duplicate signers");
  assert!(dup_sign_err.to_string().contains("duplicate"), "unexpected duplicate sign_multi error: {dup_sign_err}");

  let mut forged_dup = TargetsMeta::sign(tgt_kp_1.secret_key(), targets_v2.clone()).unwrap();
  forged_dup.signatures.push(forged_dup.signatures[0].clone());
  let forged_bytes = postcard::to_allocvec(&forged_dup).unwrap();
  let forged_bundle = build_bundle_from_targets_bytes(forged_bytes, 2);
  let err =
    loader.compile(WasmSource::bytes("quorum-plugin", wasm_v2.clone()), CompileOptions::default().with_tuf_metadata(forged_bundle)).await.err().expect("duplicate signer payload must be rejected");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { .. }), "unexpected duplicate signer verification error: {err}");
  assert_eq!(load_tuf_state(&state_path).unwrap().timestamp_version, 1);

  // 4. Valid 2-of-3 quorum (signers 2 & 3) advances cleanly to version 2.
  let signed_v2 = TargetsMeta::sign_multi(&[tgt_kp_2.secret_key(), tgt_kp_3.secret_key()], targets_v2).unwrap();
  let bundle_v2 = build_bundle_from_targets_bytes(signed_v2.to_postcard().unwrap(), 2);
  let compiled_v2 = loader.compile(WasmSource::bytes("quorum-plugin", wasm_v2.clone()), CompileOptions::default().with_tuf_metadata(bundle_v2)).await.unwrap().unwrap();
  assert_eq!(compiled_v2.digest(), blake3_hash(&wasm_v2));
  assert_eq!(load_tuf_state(&state_path).unwrap().timestamp_version, 2);
}

#[tokio::test]
async fn tuf_freshness_enforces_composed_dependencies_and_revalidates_cached_reuse() {
  use cordis_package_wasm::{ComponentOptions, WasmComponentDependency};

  let fx = TufFixture::new();
  let dir = TempDir::new("tuf-composed-and-cached");
  let state_path = dir.join("tuf-state.postcard");
  let clock = Arc::new(AtomicU64::new(1_000));

  let leaf_wasm = wat::parse_str(
    r#"(component
      (component $iface
        (core module $impl (func (export "val") (result i32) (i32.const 7)))
        (core instance $i (instantiate $impl))
        (func $f (result u32) (canon lift (core func $i "val")))
        (export "val" (func $f))
      )
      (instance $exp (instantiate $iface))
      (export "acme:tuf/leaf@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse leaf");
  let root_wasm = wat::parse_str(format!(
    r#"(component
      (import "acme:tuf/leaf@0.1.0" (instance $leaf (export "val" (func (result u32)))))
      (alias export $leaf "val" (func $val))
      {mem}
      (core func $c_val (canon lower (func $val)))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "l" "val" (func $val (result i32)))
        (func (export "apply") (param i32 i32) (result i32) {ok})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {ok})
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (i32.store (i32.const 256) (call $val))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 256))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512)
        )
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "l" (instance (export "val" (func $c_val))))
      ))
      {lifts}
    )"#,
    mem = super::common::mem_mod_wat(1, 1024, ""),
    ok = super::common::OK_UNIT_WAT,
    lifts = super::common::GUEST_LIFTS_AND_EXPORT_WAT,
  ))
  .expect("parse root");

  let root_env = sign_wasm_artifact(fx.plugin_kp.secret_key(), &root_wasm, Some("root-comp".into()), None).unwrap();
  let leaf_env = sign_wasm_artifact(fx.plugin_kp.secret_key(), &leaf_wasm, Some("leaf-dep".into()), None).unwrap();

  // 1. Root-only TUF bundle (omitting leaf-dep) must fail closed when compiling composed plugin.
  let root_only_bundle = fx.build_bundle("root-comp", &root_wasm, (1, 1, 1), (5_000, 5_000, 5_000));
  let loader_missing = WasmPluginLoader::new(WasmResourceLimits::default())
    .unwrap()
    .with_trust_store(fx.trust.clone())
    .with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&state_path))
    .unwrap()
    .with_clock(Arc::new({
      let c = Arc::clone(&clock);
      move || c.load(Ordering::Acquire)
    }))
    .with_dependency(WasmComponentDependency::new("leaf-dep", leaf_wasm.clone()).with_envelope(leaf_env.clone()));
  let err = loader_missing
    .compile(WasmSource::bytes("root-comp", root_wasm.clone()), CompileOptions::default().with_envelope(root_env.clone()).with_tuf_metadata(root_only_bundle))
    .await
    .err()
    .expect("composed dependency missing from TUF targets must fail closed");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { .. }), "unexpected error: {err}");

  // 2. Shared TUF TargetsMeta containing BOTH root-comp and leaf-dep compiles cleanly.
  let both_targets = TargetsMeta::new(2, 5_000, vec![TargetEntry::for_bytes("root-comp", &root_wasm).unwrap(), TargetEntry::for_bytes("leaf-dep", &leaf_wasm).unwrap()]).unwrap();
  let both_targets_bytes = TargetsMeta::sign(fx.tgt_kp.secret_key(), both_targets).unwrap().to_postcard().unwrap();
  let snap_entry = SnapshotEntry::new("targets", 2, Some(both_targets_bytes.len() as u64), Some(blake3_hash(&both_targets_bytes))).unwrap();
  let snap_bytes = SnapshotMeta::sign(fx.snap_kp.secret_key(), SnapshotMeta::new(2, 5_000, vec![snap_entry]).unwrap()).unwrap().to_postcard().unwrap();
  let ts_bytes = TimestampMeta::sign(fx.ts_kp.secret_key(), TimestampMeta::for_snapshot_bytes(2, 5_000, 2, &snap_bytes)).unwrap().to_postcard().unwrap();
  let shared_bundle = TufMetadataBundle::new(ts_bytes, snap_bytes, both_targets_bytes);

  let compiled = loader_missing
    .compile(WasmSource::bytes("root-comp", root_wasm.clone()), CompileOptions::default().with_envelope(root_env.clone()).with_tuf_metadata(shared_bundle))
    .await
    .expect("shared TUF targets covering root + dep must compile")
    .expect("compiled");

  // 3. Cached CompiledWasmPlugin reuse via into_component succeeds while fresh.
  loader_missing.into_component(compiled.clone(), ComponentOptions::default()).expect("fresh cached plugin must mount");

  // 4. Advancing clock past TUF expiry (5_000) rejects cached reuse in O(1) without recompiling.
  clock.store(5_001, Ordering::Release);
  let exp_err = loader_missing.into_component(compiled.clone(), ComponentOptions::default()).err().expect("expired cached TUF metadata must fail closed");
  assert!(matches!(unwrap_err_inner(&exp_err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("expired")), "unexpected expiry error: {exp_err}");

  // 5. Rewind clock, but revoke targets signer key in TrustStore -> cached reuse must fail closed.
  clock.store(1_500, Ordering::Release);
  let mut revoked_trust = fx.trust.clone();
  revoked_trust.revoke(fx.tgt_kp.public_key().key_id());
  loader_missing.replace_trust_store(revoked_trust);
  let rev_err = loader_missing.into_component(compiled, ComponentOptions::default()).err().expect("revoked TUF targets signer must reject cached plugin");
  assert!(matches!(unwrap_err_inner(&rev_err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("threshold")), "unexpected revocation error: {rev_err}");
}

#[test]
fn tuf_locked_state_conflict_and_symlink_discovery_rejected() {
  use cordis_package_wasm::update_tuf_state_locked;

  let dir = TempDir::new("tuf-locked-and-symlink");
  let state_path = dir.join("state.postcard");

  // First locked update persists version 3 with snapshot_blake3 = hash A.
  let mut mem_a = TufMetadataState::default();
  update_tuf_state_locked(&state_path, &mut mem_a, |s| {
    s.timestamp_version = 3;
    s.timestamp_blake3 = Some(blake3_hash(b"ts-3"));
    s.snapshot_version = 3;
    s.snapshot_blake3 = Some(blake3_hash(b"hash-A"));
    s.target_role_versions.insert("targets".into(), 3);
    Ok(())
  })
  .expect("initial locked state write");

  // Equal-version in-memory state with conflicting snapshot_blake3 = hash B must be rejected and leave hash A intact.
  let mut mem_conflict = TufMetadataState {
    timestamp_version: 3,
    snapshot_version: 3,
    timestamp_blake3: Some(blake3_hash(b"ts-3")),
    snapshot_blake3: Some(blake3_hash(b"hash-B")),
    target_role_versions: [("targets".to_owned(), 3)].into_iter().collect(),
  };
  let err = update_tuf_state_locked(&state_path, &mut mem_conflict, |_| Ok(())).expect_err("equal-version hash conflict must fail");
  assert!(err.to_string().contains("conflict") || err.to_string().contains("mismatch") || err.to_string().contains("differs"), "unexpected conflict error: {err}");
  assert_eq!(load_tuf_state(&state_path).unwrap().snapshot_blake3, Some(blake3_hash(b"hash-A")));

  #[cfg(unix)]
  {
    let bundle_dir = dir.join("bundle");
    std::fs::create_dir_all(&bundle_dir).unwrap();
    let outside = dir.join("outside.bin");
    std::fs::write(&outside, b"symlink-target").unwrap();
    std::os::unix::fs::symlink(&outside, bundle_dir.join(TUF_TIMESTAMP_FILENAME)).unwrap();
    std::fs::write(bundle_dir.join(TUF_SNAPSHOT_FILENAME), b"snap").unwrap();
    std::fs::write(bundle_dir.join(TUF_TARGETS_FILENAME), b"tgts").unwrap();
    let sym_err = discover_tuf_bundle_in_dir(&bundle_dir).expect_err("symlinked TUF metadata file must be rejected");
    assert!(matches!(sym_err, WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("symlink")), "expected symlink IntegrityMismatch, got: {sym_err:?}");
  }
}

#[tokio::test]
async fn tuf_freshness_auto_discovers_sidecars_for_bare_relative_path_with_module_root() {
  use std::path::Path;

  let fx = TufFixture::new();
  let dir = TempDir::new("tuf-bare-rel-confined");
  let state_path = dir.join("tuf-state.postcard");
  let wasm = build_static_plugin_wasm(b"tuf-bare-rel-confined", b"ev");
  std::fs::write(dir.join("plugin.wasm"), &wasm).unwrap();

  let bundle = fx.build_bundle("plugin.wasm", &wasm, (1, 1, 1), (9_000, 9_000, 9_000));
  std::fs::write(dir.join(TUF_TIMESTAMP_FILENAME), &bundle.timestamp_bytes).unwrap();
  std::fs::write(dir.join(TUF_SNAPSHOT_FILENAME), &bundle.snapshot_bytes).unwrap();
  std::fs::write(dir.join(TUF_TARGETS_FILENAME), &bundle.targets_bytes).unwrap();

  let loader = WasmPluginLoader::new(WasmResourceLimits::default())
    .unwrap()
    .with_module_root(dir.path())
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_trust_store(fx.trust.clone())
    .with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&state_path))
    .unwrap()
    .with_clock(Arc::new(|| 1_000));

  let compiled = loader.compile(WasmSource::file(Path::new("plugin.wasm")), CompileOptions::default()).await.unwrap().unwrap();
  assert_eq!(compiled.digest(), blake3_hash(&wasm));
  assert_eq!(load_tuf_state(&state_path).unwrap().timestamp_version, 1);

  // Removing targets.postcard in module_root root must reject the partial bundle cleanly.
  std::fs::remove_file(dir.join(TUF_TARGETS_FILENAME)).unwrap();
  let err = loader.compile(WasmSource::file(Path::new("plugin.wasm")), CompileOptions::default()).await.err().expect("expected partial bundle error");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("incomplete TUF metadata bundle")), "unexpected error: {err}");
}

#[tokio::test]
#[ignore = "worker invoked by tuf_freshness_auto_discovers_sidecars_for_bare_relative_path_without_module_root"]
async fn tuf_bare_relative_unconfined_worker() {
  use std::path::Path;

  if std::env::var_os("CORDIS_TUF_BARE_REL_WORKER").is_none() {
    return;
  }

  let fx = TufFixture::new();
  let state_path = Path::new("tuf-state.postcard");
  let wasm = build_static_plugin_wasm(b"tuf-bare-rel-unconfined", b"ev");
  std::fs::write(Path::new("plugin.wasm"), &wasm).unwrap();

  let bundle = fx.build_bundle("plugin.wasm", &wasm, (1, 1, 1), (9_000, 9_000, 9_000));
  std::fs::write(Path::new(TUF_TIMESTAMP_FILENAME), &bundle.timestamp_bytes).unwrap();
  std::fs::write(Path::new(TUF_SNAPSHOT_FILENAME), &bundle.snapshot_bytes).unwrap();
  std::fs::write(Path::new(TUF_TARGETS_FILENAME), &bundle.targets_bytes).unwrap();

  let loader = WasmPluginLoader::new(WasmResourceLimits::default())
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_trust_store(fx.trust.clone())
    .with_tuf_policy(TufFreshnessPolicy::new().with_state_path(state_path))
    .unwrap()
    .with_clock(Arc::new(|| 1_000));

  let compiled = loader.compile(WasmSource::file(Path::new("plugin.wasm")), CompileOptions::default()).await.unwrap().unwrap();
  assert_eq!(compiled.digest(), blake3_hash(&wasm));
  assert_eq!(load_tuf_state(state_path).unwrap().timestamp_version, 1);

  // Removing targets.postcard in cwd must reject the partial bundle cleanly.
  std::fs::remove_file(Path::new(TUF_TARGETS_FILENAME)).unwrap();
  let err = loader.compile(WasmSource::file(Path::new("plugin.wasm")), CompileOptions::default()).await.err().expect("expected partial bundle error");
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("incomplete TUF metadata bundle")), "unexpected error: {err}");
}

#[test]
fn tuf_freshness_auto_discovers_sidecars_for_bare_relative_path_without_module_root() {
  use std::process::Command;

  let dir = TempDir::new("tuf-bare-rel-unconfined");
  let exe = std::env::current_exe().expect("resolve current test binary");
  let output = Command::new(&exe)
    .current_dir(dir.path())
    .args(["--exact", "tuf_freshness::tuf_bare_relative_unconfined_worker", "--ignored", "--nocapture"])
    .env("CORDIS_TUF_BARE_REL_WORKER", "1")
    .output()
    .expect("spawn bare relative unconfined TUF worker");
  assert!(
    output.status.success(),
    "bare relative unconfined TUF worker failed ({}):\nstdout:\n{}\nstderr:\n{}",
    output.status,
    String::from_utf8_lossy(&output.stdout),
    String::from_utf8_lossy(&output.stderr),
  );
}

#[tokio::test]
async fn tuf_cached_revalidation_rejects_rollback_and_honors_delegated_target_paths() {
  use cordis_integrity::PathDelegation;
  use cordis_package_wasm::ComponentOptions;

  let fx = TufFixture::new();
  let dir = TempDir::new("tuf-cached-rollback-delegation");
  let state_path = dir.join("tuf-state.postcard");
  let wasm = build_static_plugin_wasm(b"tuf-cached-rollback", b"ev");

  // 1. Add a path delegation restricting targets signer to `plugins/*`.
  let mut delegated_trust = fx.trust.clone();
  delegated_trust.add_delegation(PathDelegation::new("plugins-team", KeyRoles::TARGETS, vec![fx.tgt_kp.public_key().key_id()], vec!["plugins/*".into()], true).unwrap()).unwrap();

  let loader = WasmPluginLoader::new(WasmResourceLimits::default())
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_trust_store(delegated_trust)
    .with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&state_path))
    .unwrap()
    .with_clock(Arc::new(|| 1_000));

  let bundle_v1 = fx.build_bundle("plugins/alpha.wasm", &wasm, (1, 1, 1), (9_000, 9_000, 9_000));
  let compiled_v1 = loader
    .compile(WasmSource::bytes("plugins/alpha.wasm", wasm.clone()), CompileOptions::default().with_tuf_metadata(bundle_v1))
    .await
    .expect("delegated target path must compile")
    .expect("compiled v1");

  // Revalidating cached plugin on an authorized delegated path must succeed.
  loader.into_component(compiled_v1.clone(), ComponentOptions::default()).expect("delegated target revalidation must pass");

  // 2. Advance persisted TUF state to v2 via a second loader sharing state_path; cached v1 must be rejected as a rollback!
  let loader_v2 = WasmPluginLoader::new(WasmResourceLimits::default())
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_trust_store(fx.trust.clone())
    .with_tuf_policy(TufFreshnessPolicy::new().with_state_path(&state_path))
    .unwrap()
    .with_clock(Arc::new(|| 1_000));
  let bundle_v2 = fx.build_bundle("plugins/alpha.wasm", &wasm, (2, 2, 2), (9_000, 9_000, 9_000));
  let compiled_v2 =
    loader_v2.compile(WasmSource::bytes("plugins/alpha.wasm", wasm), CompileOptions::default().with_tuf_metadata(bundle_v2)).await.expect("v2 compile must succeed").expect("compiled v2");

  // Original loader (even though its in-memory state was v1) merges persisted disk state v2 and rejects cached v1!
  let rb_err = loader.into_component(compiled_v1, ComponentOptions::default()).err().expect("cached v1 plugin must fail rollback check after state advances to v2");
  assert!(matches!(unwrap_err_inner(&rb_err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("rolls back")), "expected rollback IntegrityMismatch, got: {rb_err}");

  // 3. Restricting TrustStore delegation to a non-matching path (`other/*`) must reject cached v2 revalidation.
  let mut mismatched_trust = fx.trust.clone();
  mismatched_trust.add_delegation(PathDelegation::new("other-team", KeyRoles::TARGETS, vec![fx.tgt_kp.public_key().key_id()], vec!["other/*".into()], true).unwrap()).unwrap();
  loader_v2.replace_trust_store(mismatched_trust);
  let del_err = loader_v2.into_component(compiled_v2, ComponentOptions::default()).err().expect("cached plugin with revoked/re-scoped delegation must fail");
  assert!(matches!(unwrap_err_inner(&del_err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("threshold")), "expected delegation threshold IntegrityMismatch, got: {del_err}");
}

#[tokio::test]
async fn tuf_policy_metadata_dir_outside_module_root_and_sidecar_helper() {
  use cordis_package_wasm::manifest::sidecar_io::read_confined_wasm_tuf_bundle_in_dir;

  let fx = TufFixture::new();
  let parent = TempDir::new("tuf-external-meta-dir");
  let module_root = parent.join("plugins");
  let external_meta = parent.join("tuf-meta");
  let state_path = parent.join("tuf-state.postcard");
  std::fs::create_dir_all(&module_root).unwrap();
  std::fs::create_dir_all(&external_meta).unwrap();

  let wasm = build_static_plugin_wasm(b"tuf-ext-meta", b"ev");
  let wasm_path = module_root.join("ext-plugin.wasm");
  std::fs::write(&wasm_path, &wasm).unwrap();

  let bundle = fx.build_bundle("ext-plugin.wasm", &wasm, (1, 1, 1), (9_000, 9_000, 9_000));
  std::fs::write(external_meta.join(TUF_TIMESTAMP_FILENAME), &bundle.timestamp_bytes).unwrap();
  std::fs::write(external_meta.join(TUF_SNAPSHOT_FILENAME), &bundle.snapshot_bytes).unwrap();
  std::fs::write(external_meta.join(TUF_TARGETS_FILENAME), &bundle.targets_bytes).unwrap();

  // Host-configured metadata_dir outside module_root must succeed without failing module_root confinement.
  let loader = WasmPluginLoader::new(WasmResourceLimits::default())
    .unwrap()
    .with_module_root(&module_root)
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_trust_store(fx.trust.clone())
    .with_tuf_policy(TufFreshnessPolicy::new().with_metadata_dir(&external_meta).with_state_path(&state_path))
    .unwrap()
    .with_clock(Arc::new(|| 1_000));

  let compiled = loader.compile(WasmSource::file(&wasm_path), CompileOptions::default()).await.expect("compile with external metadata_dir must succeed").expect("compiled");
  assert_eq!(compiled.digest(), blake3_hash(&wasm));

  // Sidecar helper with explicit metadata_dir reads the bundle and attaches target_path from wasm_path.
  let read_bundle = read_confined_wasm_tuf_bundle_in_dir(&wasm_path, Some(&external_meta)).expect("sidecar helper must read external metadata_dir").expect("bundle present");
  assert_eq!(read_bundle.target_path.as_deref(), Some("ext-plugin.wasm"));
  assert_eq!(read_bundle.targets_bytes, bundle.targets_bytes);
}
