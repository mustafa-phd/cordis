use crate::common;

use cordis_integrity::{ML_DSA_65_SEED_LEN, MlDsa65Keypair};
use cordis_package_wasm::{
  WasmHostError, WasmLifecycleStage, WasmPluginLoader, WasmPluginManifest, WasmResourceLimits, WasmSignatureEnvelope, WasmTrustPolicy, WasmTrustStore, read_regular_file_bounded_io,
};
use std::time::{Duration, Instant};

fn assert_compile_payload_too_large(err: WasmHostError, expected_plugin: &str, expected_actual: usize, expected_max: usize) {
  assert_eq!(err.stage(), Some(WasmLifecycleStage::Compile));
  assert_eq!(err.plugin_name(), Some(expected_plugin));
  match err {
    WasmHostError::Plugin { source, .. } => match *source {
      WasmHostError::PayloadTooLarge { actual_bytes, max_bytes } => {
        assert_eq!(actual_bytes, expected_actual);
        assert_eq!(max_bytes, expected_max);
      }
      other => panic!("expected PayloadTooLarge inner error, got {other:?}"),
    },
    other => panic!("expected WasmHostError::Plugin wrapper, got {other:?}"),
  }
}

#[tokio::test]
async fn in_memory_compile_methods_reject_oversized_bytes_before_hashing_or_compiling() {
  let valid_bytes = common::build_static_plugin_wasm(&[], &[]);
  assert!(valid_bytes.len() > 64);
  let max_bytes = 64usize;
  let oversized = vec![0xAAu8; max_bytes + 17];

  let kp = MlDsa65Keypair::from_seed(&[0x42u8; ML_DSA_65_SEED_LEN]);
  let trust_store = WasmTrustStore::new().with_key(kp.public_key().clone());
  let envelope = WasmSignatureEnvelope::sign(kp.secret_key(), b"small", Some("oversized-signed".into())).expect("sign envelope");

  let strict_loader = WasmPluginLoader::new(WasmResourceLimits { max_wasm_module_bytes: max_bytes, ..WasmResourceLimits::default() })
    .expect("create strict loader")
    .with_trust_policy(WasmTrustPolicy::Strict)
    .with_trust_store(trust_store);

  let manifest = WasmPluginManifest::new("oversized-manifest");

  let err = strict_loader.compile_bytes_async("oversized-async", oversized.clone()).await.err().expect("compile_bytes_async must reject oversized slice");
  assert_compile_payload_too_large(err, "oversized-async", oversized.len(), max_bytes);

  let err = strict_loader.compile_signed_bytes_async("oversized-signed", oversized.clone(), envelope).await.err().expect("compile_signed_bytes_async must reject oversized slice");
  assert_compile_payload_too_large(err, "oversized-signed", oversized.len(), max_bytes);

  let err = strict_loader.compile_bytes_with_manifest_async(&manifest, oversized.clone()).await.err().expect("compile_bytes_with_manifest_async must reject oversized slice");
  assert_compile_payload_too_large(err, "oversized-manifest", oversized.len(), max_bytes);

  assert_eq!(strict_loader.compile_count(), 0, "oversized bytes must never reach compilation");
  assert_eq!(strict_loader.ledger_len(), 0, "oversized bytes must be rejected before hashing or recording ledger events");

  let ok_loader = WasmPluginLoader::new(WasmResourceLimits { max_wasm_module_bytes: valid_bytes.len(), ..WasmResourceLimits::default() })
    .expect("create ok loader")
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  assert!(ok_loader.compile_bytes_async("exact-fit", valid_bytes).await.is_ok());
}

#[test]
fn trust_store_load_from_path_enforces_file_size_symlink_and_dir_entry_bounds() {
  let dir = common::TempDir::new("hardening-trust-bounds");

  let oversized_single = dir.join("oversized.pk");
  let oversized_len = WasmTrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES + 1;
  std::fs::write(&oversized_single, vec![0x55u8; oversized_len]).unwrap();

  let err = WasmTrustStore::load_from_path(&oversized_single).expect_err("oversized single trust key file must be rejected");
  assert!(matches!(
    err,
    WasmHostError::FileTooLarge { actual_bytes, max_bytes, .. }
      if actual_bytes == oversized_len as u64 && max_bytes == WasmTrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES
  ));

  let dir_oversized = dir.join("dir-with-oversized");
  std::fs::create_dir_all(&dir_oversized).unwrap();
  std::fs::write(dir_oversized.join("bad.pub"), vec![0x77u8; oversized_len]).unwrap();
  let err = WasmTrustStore::load_from_path(&dir_oversized).expect_err("oversized key file in directory must be rejected");
  assert!(matches!(
    err,
    WasmHostError::FileTooLarge { actual_bytes, max_bytes, .. }
      if actual_bytes == oversized_len as u64 && max_bytes == WasmTrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES
  ));

  let dir_too_many = dir.join("dir-too-many");
  std::fs::create_dir_all(&dir_too_many).unwrap();
  for i in 0..=WasmTrustStore::DEFAULT_MAX_TRUST_STORE_DIR_FILES {
    std::fs::write(dir_too_many.join(format!("entry-{i:04}.txt")), b"x").unwrap();
  }
  let err = WasmTrustStore::load_from_path(&dir_too_many).expect_err("directory exceeding max entries must be rejected");
  assert!(matches!(err, WasmHostError::InvalidSignatureEnvelope { .. }));

  #[cfg(unix)]
  {
    let kp = MlDsa65Keypair::from_seed(&[0x19u8; ML_DSA_65_SEED_LEN]);
    let real_key = dir.join("real.pub");
    std::fs::write(&real_key, kp.public_key().to_bytes()).unwrap();

    let sym_single = dir.join("link.pub");
    std::os::unix::fs::symlink(&real_key, &sym_single).unwrap();
    let err = WasmTrustStore::load_from_path(&sym_single).expect_err("symlinked single trust file must be rejected");
    assert!(matches!(err, WasmHostError::Io { .. }));

    let dir_with_symlink = dir.join("dir-with-symlink");
    std::fs::create_dir_all(&dir_with_symlink).unwrap();
    std::os::unix::fs::symlink(&real_key, dir_with_symlink.join("evil.pub")).unwrap();
    let err = WasmTrustStore::load_from_path(&dir_with_symlink).expect_err("symlinked key inside directory must be rejected");
    assert!(matches!(err, WasmHostError::Io { .. }));
  }

  let small = dir.join("small.bin");
  std::fs::write(&small, b"hello-bounded").unwrap();
  let got = read_regular_file_bounded_io(&small, 64).expect("read small regular file");
  assert_eq!(got, b"hello-bounded");
  let err = read_regular_file_bounded_io(&small, 4).expect_err("must reject > max_bytes");
  assert!(matches!(err, WasmHostError::FileTooLarge { actual_bytes: 13, max_bytes: 4, .. }));

  let dir_err = read_regular_file_bounded_io(&dir, 64).expect_err("must reject directory as non-regular file");
  assert!(matches!(dir_err, WasmHostError::Io { .. }));

  #[cfg(unix)]
  {
    let sym_small = dir.join("small.link");
    std::os::unix::fs::symlink(&small, &sym_small).unwrap();
    let sym_err = read_regular_file_bounded_io(&sym_small, 64).expect_err("must reject symlink atomically via O_NOFOLLOW");
    assert!(matches!(sym_err, WasmHostError::Io { .. }));
  }
}

#[tokio::test]
async fn shared_epoch_ticker_advances_multiple_loaders_without_spawning_per_loader_threads_and_prunes_dropped_engines() {
  let primer = WasmPluginLoader::new(WasmResourceLimits { epoch_tick_interval: Some(Duration::from_millis(5)), ..WasmResourceLimits::default() }).expect("create primer loader");
  drop(primer);

  let loader_count = 16usize;
  let loaders: Vec<WasmPluginLoader> = (0..loader_count)
    .map(|i| {
      let interval_ms = if i % 2 == 0 { 5 } else { 8 };
      WasmPluginLoader::new(WasmResourceLimits { epoch_tick_interval: Some(Duration::from_millis(interval_ms)), ..WasmResourceLimits::default() }).expect("create loader")
    })
    .collect();

  let tick_handles: Vec<_> = loaders.iter().map(WasmPluginLoader::tick_epoch_weak).collect();

  let deadline = Instant::now() + Duration::from_secs(3);
  loop {
    if loaders.iter().all(|l| l.tick_epoch() >= 2) {
      break;
    }
    assert!(Instant::now() < deadline, "timed out waiting for all {loader_count} loaders to advance epochs");
    tokio::task::yield_now().await;
  }

  assert!(WasmPluginLoader::shared_epoch_ticker_entry_count() >= loader_count);
  assert!(tick_handles.iter().all(|w| w.strong_count() >= 2), "expected each active loader to remain registered with the shared epoch ticker");
  drop(loaders);

  let prune_deadline = Instant::now() + Duration::from_secs(3);
  loop {
    if tick_handles.iter().all(|w| w.upgrade().is_none()) {
      break;
    }
    let remaining = tick_handles.iter().filter(|w| w.upgrade().is_some()).count();
    assert!(Instant::now() < prune_deadline, "timed out waiting for dropped engines to be pruned; remaining entries = {remaining}");
    tokio::task::yield_now().await;
  }
}
