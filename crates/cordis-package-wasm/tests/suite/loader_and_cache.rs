use crate::common::{self, TempDir, build_gated_loop_plugin_wasm, build_service_dispatch_plugin_wasm, build_static_plugin_wasm};
use cordis_core::{Context, FiberSnapshot, Inject};
use cordis_integrity::{MlDsa65Keypair, blake3_hash};
use cordis_package_wasm::error::{WasmHostError, WasmLifecycleStage};
use cordis_package_wasm::limits::{DEFAULT_DISK_CACHE_CLEANUP_INTERVAL, DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT, WasmDiskCacheConfig, WasmResourceLimits};
use cordis_package_wasm::loader::*;
use cordis_package_wasm::manifest::WasmPluginManifest;
use cordis_package_wasm::signature::{TrustStore, WasmTrustPolicy, encode_wasm_envelope, sign_wasm_artifact};
use cordis_package_wasm::{WasmLogLevel, WasmLogSink, WasmPluginObserver, WasmRpcService, WasmTrapKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

fn minimal_component_bytes(tag: u8) -> Vec<u8> {
  crate::common::build_static_plugin_wasm(&[tag], &[tag])
}

#[tokio::test]
async fn component_lru_cache_evicts_least_recently_used_and_supports_remove_and_clear() {
  let loader = WasmPluginLoader::new(WasmResourceLimits { max_cached_components: 2, ..WasmResourceLimits::default() }).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let a = minimal_component_bytes(1);
  let b = minimal_component_bytes(2);
  let c = minimal_component_bytes(3);

  loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("a").into(), bytes: (a.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("b").into(), bytes: (b.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert_eq!(loader.cached_component_count(), 2);

  // Touch `a` so `b` becomes LRU.
  loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("a-hit").into(), bytes: (a.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  // Insert `c` -> evicts `b`, keeping `a` and `c`.
  loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("c").into(), bytes: (c) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert_eq!(loader.cached_component_count(), 2);

  // `b` was evicted, so explicit eviction of `b` returns false while `a` returns true.
  assert!(!loader.evict_cached_component(&b));
  assert!(loader.evict_cached_component(&a));
  assert_eq!(loader.cached_component_count(), 1);

  loader.clear_component_cache();
  assert_eq!(loader.cached_component_count(), 0);
}

#[tokio::test]
async fn default_loader_verifies_inline_ml_dsa_65_manifest_signature_without_custom_verifier() {
  use cordis_integrity::MlDsa65Keypair;

  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm_bytes = minimal_component_bytes(7);
  let base_manifest = WasmPluginManifest::new("inline-signed-plugin").with_inject(["logger"]).with_allowed_events(["ping"]);
  let sig = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, None, Some(&base_manifest)).unwrap();
  let manifest = base_manifest.with_signature(sig);

  // Loader constructed via `WasmPluginLoader::new` with a trusted key (NO `with_signature_verifier`).
  let loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trusted_key(kp.public_key().clone());

  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (wasm_bytes.clone()) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .expect("default loader must verify inline ml-dsa-65 signature");
  assert_eq!(compiled.name(), "inline-signed-plugin");
  assert_eq!(compiled.signer_key_id(), Some(kp.public_key().key_id()));

  // Tampered bytes must be rejected.
  let tampered = minimal_component_bytes(8);
  let err = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (tampered) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("tampered bytes must fail inline ml-dsa-65 verification");
  assert!(matches!(err, WasmHostError::DigestMismatch { .. }));

  // Replaying the same signature under a different name or escalated capability must fail.
  let mut renamed_manifest = manifest.clone();
  renamed_manifest.name = "replayed-plugin".to_owned();
  assert!(matches!(
    loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: renamed_manifest.name.clone(), bytes: (wasm_bytes.clone()) },
        cordis_package_wasm::CompileOptions { manifest: Some(renamed_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::PluginNameMismatch { .. } | WasmHostError::IntegrityMismatch { .. })
  ));

  let mut escalated_manifest = manifest.clone();
  escalated_manifest.inject.insert("http".to_owned());
  assert!(matches!(
    loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: escalated_manifest.name.clone(), bytes: (wasm_bytes.clone()) },
        cordis_package_wasm::CompileOptions { manifest: Some(escalated_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::IntegrityMismatch { .. })
  ));

  // Untrusted key under Strict policy must be rejected.
  let untrusted_loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap();
  let untrusted_err = untrusted_loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (wasm_bytes) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("untrusted key must be rejected under strict policy");
  assert!(matches!(untrusted_err, WasmHostError::UntrustedKey { .. }));
}

/// Builds a `cordis:plugin@1.0.0` component that subscribes to `topic` during `apply`
/// and forwards every `on-event` call to `host.call(service_name, topic, payload)`.
fn subscribing_rpc_component_bytes(topic: &str, service_name: &str) -> Vec<u8> {
  crate::common::build_event_pubsub_plugin_wasm(topic, service_name)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cold_compile_bytes_async_deduplicates_singleflight() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let bytes = minimal_component_bytes(42);

  let barrier = Arc::new(tokio::sync::Barrier::new(4));
  let mut tasks = tokio::task::JoinSet::new();
  for idx in 0..4usize {
    let loader = loader.clone();
    let bytes = bytes.clone();
    let barrier = Arc::clone(&barrier);
    tasks.spawn(async move {
      barrier.wait().await;
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: format!("singleflight-{idx}"), bytes: (bytes) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap())
    });
  }

  let mut compiled = Vec::with_capacity(4);
  while let Some(res) = tasks.join_next().await {
    compiled.push(res.expect("task joined").expect("compile ok"));
  }

  assert_eq!(loader.compile_count(), 1);
  assert_eq!(loader.cached_component_count(), 1);
  assert!(loader.in_flight_len() == 0);
  for item in &compiled[1..] {
    assert!(compiled[0].same_pre(item));
    assert_eq!(compiled[0].digest(), item.digest());
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn singleflight_cleans_up_in_flight_on_failure_and_cancellation() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  // 1. Failure cleanup: concurrent invalid compiles all error and leave `in_flight` empty.
  let invalid_bytes = b"\0asm\x0d\x00\x01\x00invalid-component".to_vec();
  let (r1, r2) = tokio::join!(
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("bad-1").into(), bytes: (invalid_bytes.clone()) }, cordis_package_wasm::CompileOptions::default()),
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("bad-2").into(), bytes: (invalid_bytes.clone()) }, cordis_package_wasm::CompileOptions::default()),
  );
  assert!(r1.is_err());
  assert!(r2.is_err());
  assert_eq!(loader.in_flight_len(), 0);

  // 2. Subsequent valid compile succeeds cleanly and populates cache.
  let valid_bytes = minimal_component_bytes(55);
  let digest = blake3_hash(&valid_bytes);
  let compiled = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("after-failure").into(), bytes: (valid_bytes) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("compile after failure must succeed");
  assert_eq!(compiled.digest(), digest);
  assert_eq!(loader.in_flight_len(), 0);
  assert_eq!(loader.cached_component_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compile_with_manifest_async_verifies_blake3_and_sha256() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let bytes = minimal_component_bytes(99);
  let blake3_hex = blake3_hash(&bytes).to_hex();
  let sha256_str = sha256_hex(&bytes);

  // Valid expected_blake3 + expected_sha256
  let manifest_both = WasmPluginManifest::new("both-pins").with_expected_blake3(blake3_hex.clone()).with_expected_sha256(sha256_str.clone());
  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest_both.name.clone(), bytes: (bytes.clone()) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest_both.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .expect("valid blake3 + sha256 manifest must compile");
  assert_eq!(compiled.name(), "both-pins");

  // Mismatched expected_blake3
  let wrong_blake3 = "0".repeat(64);
  let manifest_bad_b3 = WasmPluginManifest::new("bad-b3").with_expected_blake3(wrong_blake3);
  let err = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest_bad_b3.name.clone(), bytes: (bytes.clone()) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest_bad_b3.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("mismatched expected_blake3 must fail");
  assert!(matches!(err, WasmHostError::DigestMismatch { .. }));

  // Mismatched expected_sha256
  let wrong_sha256 = "f".repeat(64);
  let manifest_bad_sha = WasmPluginManifest::new("bad-sha").with_expected_sha256(wrong_sha256);
  let err = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest_bad_sha.name.clone(), bytes: (bytes.clone()) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest_bad_sha.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("mismatched expected_sha256 must fail");
  assert!(matches!(err, WasmHostError::IntegrityMismatch { .. }));

  // File-based async manifest verification
  let tmp_dir = crate::common::TempDir::new("loader-async-manifest");
  let tmp_path = tmp_dir.join("plugin.wasm");
  std::fs::write(&tmp_path, &bytes).unwrap();
  let compiled_file = loader
    .compile(
      cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&tmp_path)),
      cordis_package_wasm::CompileOptions { manifest: Some(manifest_both.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .expect("compile_file_with_manifest_async must succeed");
  assert_eq!(compiled_file.digest(), compiled.digest());
  assert!(compiled.has_computed_sha256(), "expected_sha256 manifest must compute sha256 during prepare");
  assert!(compiled_file.has_computed_sha256(), "file manifest with expected_sha256 must compute sha256 during prepare");
}

#[tokio::test]
async fn sha256_is_computed_eagerly_without_retaining_raw_wasm() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let bytes = minimal_component_bytes(101);
  let expected_bytes = sha256_bytes(&bytes);
  let expected_hex = sha256_hex(&bytes);

  // 1. Plain bytes compile (cold + cached) computes SHA-256 eagerly during load.
  let compiled_cold =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("eager-cold").into(), bytes: (bytes.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert!(compiled_cold.has_computed_sha256(), "cold compile must compute sha256 during load");
  assert_eq!(compiled_cold.sha256(), expected_bytes);

  let compiled_cached =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("eager-cached").into(), bytes: (bytes.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert!(compiled_cached.has_computed_sha256(), "cached compile must retain computed sha256");
  assert_eq!(compiled_cached.sha256(), expected_bytes);

  // 2. Manifest without expected_sha256 still has SHA-256 precomputed.
  let plain_manifest = WasmPluginManifest::new("eager-plain");
  let compiled_manifest = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: plain_manifest.name.clone(), bytes: (bytes.clone()) },
      cordis_package_wasm::CompileOptions { manifest: Some(plain_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  assert!(compiled_manifest.has_computed_sha256());
  assert_eq!(compiled_manifest.sha256(), expected_bytes);
  let _comp = loader.into_component(compiled_manifest.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(plain_manifest.clone()), observer: None }).unwrap();

  // 3. File compile computes SHA-256 eagerly.
  let tmp_dir = crate::common::TempDir::new("loader-eager-sha256");
  let tmp_path = tmp_dir.join("eager.wasm");
  std::fs::write(&tmp_path, &bytes).unwrap();
  let compiled_file = loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&tmp_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert!(compiled_file.has_computed_sha256());
  assert_eq!(compiled_file.sha256(), expected_bytes);

  // 4. Clones share the precomputed digest.
  let cold_clone = compiled_cold.clone();
  assert_eq!(cold_clone.sha256(), expected_bytes);

  // 5. into_component_with_manifest with expected_sha256 verifies against the precomputed digest.
  let pinned_manifest = WasmPluginManifest::new("eager-pinned").with_expected_sha256(expected_hex);
  let _comp = loader.into_component(compiled_cached.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(pinned_manifest.clone()), observer: None }).unwrap();
  assert_eq!(compiled_cached.sha256(), expected_bytes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn call_event_bytes_invokes_guest_without_cloning_payload() {
  use cordis_core::{FiberOptions, FiberSnapshot};
  use cordis_package_wasm::host::WasmRpcService;

  let ctx = Context::new();
  let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
  let seen_clone = Arc::clone(&seen);
  ctx
    .provide_named(
      "echo",
      Arc::new(WasmRpcService::new("echo", move |_method, payload| {
        let seen = Arc::clone(&seen_clone);
        Box::pin(async move {
          seen.lock().unwrap().push(payload.clone());
          Ok(payload)
        })
      })),
    )
    .unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["ping"]);
  let bytes = subscribing_rpc_component_bytes("ping", "echo");
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("echo-plugin").into(), bytes: (bytes) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let component = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["echo"]), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let fiber = ctx.components().use_component_with(component, Arc::new(()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let handle = observer.latest_handle().expect("handle");
  let payload = b"borrowed-payload".to_vec();
  handle.call_event_bytes("ping", &payload).await.unwrap();
  assert_eq!(*seen.lock().unwrap(), vec![payload]);

  fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribed_event_delivery_runs_concurrently_up_to_max_instances() {
  use cordis_core::{FiberOptions, FiberSnapshot};
  use cordis_package_wasm::host::WasmRpcService;
  use std::sync::atomic::AtomicUsize;

  let ctx = Context::new();
  let active = Arc::new(AtomicUsize::new(0));
  let peak = Arc::new(AtomicUsize::new(0));
  let completed = Arc::new(AtomicUsize::new(0));
  let barrier = Arc::new(tokio::sync::Barrier::new(4));
  let done_notify = Arc::new(tokio::sync::Notify::new());

  {
    let active = Arc::clone(&active);
    let peak = Arc::clone(&peak);
    let completed = Arc::clone(&completed);
    let barrier = Arc::clone(&barrier);
    let done_notify = Arc::clone(&done_notify);
    ctx
      .provide_named(
        "work",
        Arc::new(WasmRpcService::new("work", move |_method, payload| {
          let active = Arc::clone(&active);
          let peak = Arc::clone(&peak);
          let completed = Arc::clone(&completed);
          let barrier = Arc::clone(&barrier);
          let done_notify = Arc::clone(&done_notify);
          Box::pin(async move {
            let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
            peak.fetch_max(cur, Ordering::AcqRel);
            barrier.wait().await;
            active.fetch_sub(1, Ordering::AcqRel);
            if completed.fetch_add(1, Ordering::AcqRel) + 1 == 4 {
              done_notify.notify_one();
            }
            Ok(payload)
          })
        })),
      )
      .unwrap();
  }

  let loader =
    WasmPluginLoader::new(WasmResourceLimits { max_concurrent_instances: 4, ..WasmResourceLimits::default() }).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["job"]);
  let bytes = subscribing_rpc_component_bytes("job", "work");
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("concurrent-sub").into(), bytes: (bytes) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let component = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["work"]), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let fiber = ctx.components().use_component_with(component, Arc::new(()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  for i in 0u8..4 {
    ctx.events().emit::<cordis_package_wasm::WasmEvent>(&cordis_package_wasm::WasmEventEnvelope { event_name: "job".to_owned(), payload: Arc::from([i]), hops: 0 }).unwrap();
  }

  tokio::time::timeout(Duration::from_secs(5), done_notify.notified()).await.expect("all 4 concurrent deliveries must meet at the 4-party barrier");
  assert_eq!(peak.load(Ordering::Acquire), 4);
  assert_eq!(completed.load(Ordering::Acquire), 4);

  fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribed_event_delivery_is_strictly_serial_when_max_instances_is_one() {
  use cordis_core::{FiberOptions, FiberSnapshot};
  use cordis_package_wasm::host::WasmRpcService;
  use std::sync::atomic::AtomicUsize;

  let ctx = Context::new();
  let active = Arc::new(AtomicUsize::new(0));
  let peak = Arc::new(AtomicUsize::new(0));
  let order = Arc::new(Mutex::new(Vec::new()));
  let done_notify = Arc::new(tokio::sync::Notify::new());

  {
    let active = Arc::clone(&active);
    let peak = Arc::clone(&peak);
    let order = Arc::clone(&order);
    let done_notify = Arc::clone(&done_notify);
    ctx
      .provide_named(
        "serial",
        Arc::new(WasmRpcService::new("serial", move |_method, payload| {
          let active = Arc::clone(&active);
          let peak = Arc::clone(&peak);
          let order = Arc::clone(&order);
          let done_notify = Arc::clone(&done_notify);
          Box::pin(async move {
            let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
            peak.fetch_max(cur, Ordering::AcqRel);
            tokio::task::yield_now().await;
            let len = {
              let mut guard = order.lock().unwrap();
              guard.push(payload[0]);
              guard.len()
            };
            active.fetch_sub(1, Ordering::AcqRel);
            if len == 4 {
              done_notify.notify_one();
            }
            Ok(payload)
          })
        })),
      )
      .unwrap();
  }

  let loader =
    WasmPluginLoader::new(WasmResourceLimits { max_concurrent_instances: 1, ..WasmResourceLimits::default() }).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["fifo"]);
  let bytes = subscribing_rpc_component_bytes("fifo", "serial");
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("serial-sub").into(), bytes: (bytes) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let component = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["serial"]), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let fiber = ctx.components().use_component_with(component, Arc::new(()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  for i in 0u8..4 {
    ctx.events().emit::<cordis_package_wasm::WasmEvent>(&cordis_package_wasm::WasmEventEnvelope { event_name: "fifo".to_owned(), payload: Arc::from([i]), hops: 0 }).unwrap();
  }

  tokio::time::timeout(Duration::from_secs(5), done_notify.notified()).await.expect("serial deliveries must finish");
  assert_eq!(peak.load(Ordering::Acquire), 1);
  assert_eq!(*order.lock().unwrap(), vec![0, 1, 2, 3]);

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn component_lru_cache_edge_cases_capacity_zero_one_and_repeated_hits() {
  let a = minimal_component_bytes(11);
  let b = minimal_component_bytes(12);
  let c = minimal_component_bytes(13);

  // Capacity 0 never caches anything.
  let cap0 = WasmPluginLoader::new(WasmResourceLimits { max_cached_components: 0, ..WasmResourceLimits::default() }).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  cap0.compile(cordis_package_wasm::WasmSource::Bytes { name: ("a0").into(), bytes: (a.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert_eq!(cap0.cached_component_count(), 0);
  assert!(!cap0.evict_cached_component(&a));

  // Capacity 1 handles repeated hits, single-slot eviction, and explicit remove cleanly.
  let cap1 = WasmPluginLoader::new(WasmResourceLimits { max_cached_components: 1, ..WasmResourceLimits::default() }).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let c1 = cap1.compile(cordis_package_wasm::WasmSource::Bytes { name: ("a1").into(), bytes: (a.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let c1_hit = cap1.compile(cordis_package_wasm::WasmSource::Bytes { name: ("a1-hit").into(), bytes: (a.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert!(c1.same_pre(&c1_hit));
  assert_eq!(cap1.compile_count(), 1);
  assert_eq!(cap1.cached_component_count(), 1);

  cap1.compile(cordis_package_wasm::WasmSource::Bytes { name: ("b1").into(), bytes: (b.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert_eq!(cap1.cached_component_count(), 1);
  assert!(!cap1.evict_cached_component(&a));
  assert!(cap1.evict_cached_component(&b));
  assert_eq!(cap1.cached_component_count(), 0);

  // Capacity 3: verify repeated hits + middle removal + tail eviction.
  let cap3 = WasmPluginLoader::new(WasmResourceLimits { max_cached_components: 3, ..WasmResourceLimits::default() }).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let d = minimal_component_bytes(14);
  cap3.compile(cordis_package_wasm::WasmSource::Bytes { name: ("a").into(), bytes: (a.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  cap3.compile(cordis_package_wasm::WasmSource::Bytes { name: ("b").into(), bytes: (b.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  cap3.compile(cordis_package_wasm::WasmSource::Bytes { name: ("c").into(), bytes: (c.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  // Repeatedly hit `a` (tail -> head -> head).
  cap3.compile(cordis_package_wasm::WasmSource::Bytes { name: ("a-hit1").into(), bytes: (a.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  cap3.compile(cordis_package_wasm::WasmSource::Bytes { name: ("a-hit2").into(), bytes: (a.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  // Now order MRU->LRU is [a, c, b]. Inserting `d` evicts `b`.
  cap3.compile(cordis_package_wasm::WasmSource::Bytes { name: ("d").into(), bytes: (d.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert!(!cap3.evict_cached_component(&b));
  // Remove middle (`c`), then clear.
  assert!(cap3.evict_cached_component(&c));
  assert_eq!(cap3.cached_component_count(), 2);
  cap3.clear_component_cache();
  assert_eq!(cap3.cached_component_count(), 0);
}

fn core_wasm_module_bytes() -> Vec<u8> {
  // Minimal valid core WebAssembly 1.0 module (`\0asm\x01\x00\x00\x00`).
  b"\0asm\x01\x00\x00\x00".to_vec()
}

fn assert_core_module_guidance(err: &WasmHostError, expect_plugin_context: bool) {
  let msg = err.to_string();
  assert!(msg.contains("Component Model"), "expected Component Model guidance in error: {msg}");
  assert!(msg.contains("core WebAssembly 1.0 module"), "expected core module description in error: {msg}");
  if expect_plugin_context {
    assert_eq!(err.stage(), Some(WasmLifecycleStage::Compile));
    match err {
      WasmHostError::Plugin { source, .. } => {
        assert!(matches!(source.as_ref(), WasmHostError::UnsupportedCoreModule { .. }), "expected UnsupportedCoreModule source, got: {source:?}");
      }
      other => panic!("expected contextualized Plugin error, got: {other:?}"),
    }
  } else {
    assert!(matches!(err, WasmHostError::UnsupportedCoreModule { path: Some(_) }), "expected UnsupportedCoreModule with file path, got: {err:?}");
  }
}

#[tokio::test]
async fn rejects_core_wasm_modules_across_file_byte_signed_and_manifest_entrypoints() {
  let tmp = TempDir::new("core-reject");
  let core_bytes = core_wasm_module_bytes();
  let core_path = tmp.path().join("legacy-core.wasm");
  std::fs::write(&core_path, &core_bytes).expect("write core wasm");

  let kp = MlDsa65Keypair::generate().expect("generate keypair");
  let mut trust_store = TrustStore::new();
  trust_store.insert(kp.public_key().clone()).unwrap();

  let allow_unsigned_loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  // 1. File entrypoints reject core 1.0 modules with UnsupportedCoreModule.
  let file_async_err = allow_unsigned_loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&core_path)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("compile_file_async must reject core module");
  assert_core_module_guidance(&file_async_err, false);

  // 2. Manifest file entrypoints reject core 1.0 modules.
  let manifest = WasmPluginManifest::new("legacy-core").with_expected_blake3(blake3_hash(&core_bytes).to_hex());
  let manifest_file_async_err = allow_unsigned_loader
    .compile(
      cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&core_path)),
      cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("compile_file_with_manifest_async must reject core module");
  assert_core_module_guidance(&manifest_file_async_err, false);

  // 3. Byte entrypoints attach Compile context + UnsupportedCoreModule.
  let bytes_async_err = allow_unsigned_loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("legacy-core").into(), bytes: (core_bytes.clone()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("compile_bytes_async must reject core module");
  assert_core_module_guidance(&bytes_async_err, true);

  // 4. Manifest byte entrypoints preserve digest verification ordering, then
  //    reject valid-digest core modules with UnsupportedCoreModule.
  let bad_manifest = WasmPluginManifest::new("legacy-core").with_expected_blake3(blake3_hash(b"different").to_hex());
  assert!(matches!(
    allow_unsigned_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: bad_manifest.name.clone(), bytes: (core_bytes.clone()) },
        cordis_package_wasm::CompileOptions { manifest: Some(bad_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::DigestMismatch { .. })
  ));

  let manifest_bytes_async_err = allow_unsigned_loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (core_bytes.clone()) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("compile_bytes_with_manifest_async must reject core module");
  assert_core_module_guidance(&manifest_bytes_async_err, true);

  // 5. Strict signed byte entrypoints reject unsigned core modules with UnsignedPluginRejected,
  //    and reject validly signed core modules with UnsupportedCoreModule.
  let strict_loader = WasmPluginLoader::with_defaults().expect("strict loader").with_trust_store(trust_store);
  assert!(matches!(
    strict_loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("legacy-core").into(), bytes: (core_bytes.clone()) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::UnsignedPluginRejected { .. })
  ));

  let envelope = sign_wasm_artifact(kp.secret_key(), &core_bytes, Some("legacy-core".to_owned()), None).expect("sign core module");
  let signed_async_err = strict_loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: ("legacy-core").into(), bytes: (core_bytes) },
      cordis_package_wasm::CompileOptions { envelope: Some((envelope).clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("compile_signed_bytes_async must reject signed core module");
  assert_core_module_guidance(&signed_async_err, true);
}

#[tokio::test]
async fn rejects_truncated_and_unknown_version_headers_without_panicking() {
  let tmp = TempDir::new("bad-headers");
  let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  for (label, bytes) in [("empty", b"".as_slice()), ("magic-only", b"\0asm".as_slice()), ("seven-bytes", b"\0asm\x01\x00\x00".as_slice()), ("unknown-version", b"\0asm\x99\x00\x00\x00".as_slice())] {
    let file_path = tmp.path().join(format!("{label}.wasm"));
    std::fs::write(&file_path, bytes).expect("write fixture");

    let file_err = loader
      .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&file_path)), cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .err()
      .expect("compile_file_async must reject invalid header");
    assert!(matches!(file_err, WasmHostError::InvalidArtifact { .. }), "case {label}: expected InvalidArtifact, got {file_err:?}");

    let bytes_err = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: (label).into(), bytes: (bytes.to_vec()) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .err()
      .expect("compile_bytes_async must reject invalid header");
    assert_eq!(bytes_err.stage(), Some(WasmLifecycleStage::Compile));
    match bytes_err {
      WasmHostError::Plugin { source, .. } => assert!(matches!(source.as_ref(), WasmHostError::InvalidArtifact { .. }), "case {label}: expected InvalidArtifact source, got {source:?}"),
      other => panic!("case {label}: expected Plugin error, got {other:?}"),
    }
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribed_event_delivery_reports_errors_and_disposes_cleanly_while_in_flight() {
  use cordis_core::{FiberOptions, FiberSnapshot};
  use cordis_package_wasm::host::WasmRpcService;
  use std::sync::atomic::AtomicUsize;

  // Part A: Error observation under concurrent delivery.
  let ctx = Context::new();
  ctx.provide_named("fail_svc", Arc::new(WasmRpcService::new("fail_svc", |_method, _payload| Box::pin(async move { Err("simulated delivery failure".to_owned()) })))).unwrap();

  let err_notify = Arc::new(tokio::sync::Notify::new());
  let err_seen = Arc::new(AtomicUsize::new(0));
  let observer = {
    let err_notify = Arc::clone(&err_notify);
    let err_seen = Arc::clone(&err_seen);
    WasmPluginObserver::new().with_on_error(move |_err| {
      if err_seen.fetch_add(1, Ordering::AcqRel) + 1 == 4 {
        err_notify.notify_one();
      }
    })
  };

  let loader = WasmPluginLoader::new(WasmResourceLimits { max_concurrent_instances: 4, ..WasmResourceLimits::default() })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_events(["err.ev"]);
  let bytes = subscribing_rpc_component_bytes("err.ev", "fail_svc");
  let compiled = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("err-sub").into(), bytes: (bytes) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let component = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["fail_svc"]), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let fiber = ctx.components().use_component_with(component, Arc::new(()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  for i in 0u8..4 {
    ctx.events().emit::<cordis_package_wasm::WasmEvent>(&cordis_package_wasm::WasmEventEnvelope { event_name: "err.ev".to_owned(), payload: Arc::from([i]), hops: 0 }).unwrap();
  }

  tokio::time::timeout(Duration::from_secs(5), err_notify.notified()).await.expect("all 4 delivery errors must be observed");
  assert_eq!(observer.error_count(), 4);
  fiber.dispose().await.unwrap();

  // Part B: Clean fiber disposal while 4 concurrent events are blocked in-flight.
  let ctx2 = Context::new();
  let in_flight = Arc::new(AtomicUsize::new(0));
  let all_entered = Arc::new(tokio::sync::Notify::new());
  {
    let in_flight = Arc::clone(&in_flight);
    let all_entered = Arc::clone(&all_entered);
    ctx2
      .provide_named(
        "hang_svc",
        Arc::new(WasmRpcService::new("hang_svc", move |_method, _payload| {
          let in_flight = Arc::clone(&in_flight);
          let all_entered = Arc::clone(&all_entered);
          Box::pin(async move {
            if in_flight.fetch_add(1, Ordering::AcqRel) + 1 == 4 {
              all_entered.notify_one();
            }
            std::future::pending::<Result<Vec<u8>, String>>().await
          })
        })),
      )
      .unwrap();
  }

  let bytes2 = subscribing_rpc_component_bytes("hang.ev", "hang_svc");
  let loader2 = WasmPluginLoader::new(WasmResourceLimits { max_concurrent_instances: 4, ..WasmResourceLimits::default() })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_events(["hang.ev"]);
  let compiled2 =
    loader2.compile(cordis_package_wasm::WasmSource::Bytes { name: ("hang-sub").into(), bytes: (bytes2) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer2 = WasmPluginObserver::new();
  let component2 = loader2.into_component(compiled2, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["hang_svc"]), manifest: None, observer: Some(observer2.clone()) }).unwrap();

  let fiber2 = ctx2.components().use_component_with(component2, Arc::new(()), FiberOptions::default()).unwrap();
  assert_eq!(fiber2.settle().await, FiberSnapshot::Active);

  for i in 0u8..4 {
    ctx2.events().emit::<cordis_package_wasm::WasmEvent>(&cordis_package_wasm::WasmEventEnvelope { event_name: "hang.ev".to_owned(), payload: Arc::from([i]), hops: 0 }).unwrap();
  }

  tokio::time::timeout(Duration::from_secs(5), all_entered.notified()).await.expect("all 4 events must be in-flight concurrently");

  tokio::time::timeout(Duration::from_secs(5), fiber2.dispose()).await.expect("disposal must not hang with in-flight deliveries").unwrap();
}

#[tokio::test]
async fn loader_module_root_enforces_canonical_containment_in_sync_and_async_compile() {
  let base = crate::common::TempDir::new("module-root");
  let root_dir = base.join("workspace");
  let nested_dir = root_dir.join("plugins");
  let outside_dir = base.join("outside");
  std::fs::create_dir_all(&nested_dir).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();

  let wasm_bytes = minimal_component_bytes(11);
  let valid_path = nested_dir.join("valid.wasm");
  let outside_path = outside_dir.join("escape.wasm");
  std::fs::write(&valid_path, &wasm_bytes).unwrap();
  std::fs::write(&outside_path, &wasm_bytes).unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_module_root(&root_dir);
  assert_eq!(loader.module_root(), Some(root_dir.as_path()));

  let manifest = WasmPluginManifest::new("confined-plugin");

  // Valid paths (both absolute and relative to module_root) succeed.
  loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&valid_path)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("async compile_file_async inside module_root must succeed");
  loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from("plugins/valid.wasm")), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("async compile_file_async with relative path inside module_root must succeed");
  loader
    .compile(
      cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&valid_path)),
      cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .expect("async compile_file_with_manifest_async inside module_root must succeed");
  loader
    .compile(
      cordis_package_wasm::WasmSource::File(std::path::PathBuf::from("plugins/valid.wasm")),
      cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .expect("async compile_file_with_manifest_async inside module_root must succeed");

  // Escaping paths (../ traversal and absolute outside path) fail closed with CapabilityDenied.
  let mut escaping_paths = vec![std::path::PathBuf::from("../outside/escape.wasm"), outside_path.clone()];

  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let escape_link = root_dir.join("escape-link.wasm");
    symlink(&outside_path, &escape_link).unwrap();
    escaping_paths.push(escape_link);

    let broken_link = root_dir.join("broken-link.wasm");
    symlink(outside_dir.join("missing.wasm"), &broken_link).unwrap();
    escaping_paths.push(broken_link);
  }

  for bad_path in &escaping_paths {
    assert!(
      matches!(
        loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(bad_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
        Err(WasmHostError::CapabilityDenied(_))
      ),
      "async compile_file_async must reject {} with CapabilityDenied",
      bad_path.display()
    );
    assert!(
      matches!(
        loader
          .compile(
            cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(bad_path)),
            cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
          )
          .await
          .map(|o| o.unwrap()),
        Err(WasmHostError::CapabilityDenied(_))
      ),
      "async compile_file_with_manifest_async must reject {} with CapabilityDenied",
      bad_path.display()
    );
  }

  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let native_target = root_dir.join("fake.so");
    std::fs::write(&native_target, b"\0asm").unwrap();
    let disguised_link = root_dir.join("disguised.wasm");
    symlink(&native_target, &disguised_link).unwrap();
    assert!(
      matches!(
        loader
          .compile(
            cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&disguised_link)),
            cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
          )
          .await
          .map(|o| o.unwrap()),
        Err(WasmHostError::NativeAddonForbidden { .. })
      ),
      "symlink inside module_root pointing to .so must be rejected as NativeAddonForbidden"
    );
  }
}

#[tokio::test]
async fn loader_module_root_confines_sidecar_sig_and_preserves_missing_signature() {
  use cordis_integrity::MlDsa65Keypair;

  let base = crate::common::TempDir::new("sidecar-root");
  let root_dir = base.join("workspace");
  let outside_dir = base.join("outside");
  std::fs::create_dir_all(&root_dir).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();

  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm_bytes = minimal_component_bytes(19);
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone()).with_module_root(&root_dir);

  // 1. Missing .wasm.sig inside module_root must still return MissingSignature.
  let missing_wasm = root_dir.join("missing.wasm");
  std::fs::write(&missing_wasm, &wasm_bytes).unwrap();
  let missing_manifest = WasmPluginManifest::new("missing");
  assert!(matches!(
    loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&missing_wasm)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
    Err(WasmHostError::MissingSignature { .. })
  ));
  assert!(matches!(
    loader
      .compile(
        cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&missing_wasm)),
        cordis_package_wasm::CompileOptions { manifest: Some(missing_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::MissingSignature { .. })
  ));

  // 2. Valid in-root .wasm.sig succeeds.
  let valid_wasm = root_dir.join("valid.wasm");
  let valid_sig = cordis_package_wasm::wasm_signature_sidecar_path(&valid_wasm);
  std::fs::write(&valid_wasm, &wasm_bytes).unwrap();
  let valid_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("valid".to_owned()), None).unwrap();
  std::fs::write(&valid_sig, encode_wasm_envelope(&valid_env).unwrap()).unwrap();
  loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&valid_wasm)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("in-root signed wasm must succeed async");

  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;

    // 3. Symlinked .wasm.sig escaping module_root -> CapabilityDenied.
    let escaped_wasm = root_dir.join("escaped.wasm");
    std::fs::write(&escaped_wasm, &wasm_bytes).unwrap();
    let outside_sig = outside_dir.join("escaped.wasm.sig");
    let escaped_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("escaped".to_owned()), None).unwrap();
    std::fs::write(&outside_sig, encode_wasm_envelope(&escaped_env).unwrap()).unwrap();
    symlink(&outside_sig, cordis_package_wasm::wasm_signature_sidecar_path(&escaped_wasm)).unwrap();

    let escaped_manifest = WasmPluginManifest::new("escaped");
    assert!(matches!(
      loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&escaped_wasm)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
      Err(WasmHostError::CapabilityDenied(_))
    ));
    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&escaped_wasm)),
          cordis_package_wasm::CompileOptions { manifest: Some(escaped_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::CapabilityDenied(_))
    ));

    // 4. Symlinked .wasm.sig inside module_root pointing to non-.wasm.sig target -> CapabilityDenied.
    let bad_suffix_wasm = root_dir.join("bad-suffix.wasm");
    std::fs::write(&bad_suffix_wasm, &wasm_bytes).unwrap();
    let raw_target = root_dir.join("disguised.txt");
    let bad_suffix_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("bad-suffix".to_owned()), None).unwrap();
    std::fs::write(&raw_target, encode_wasm_envelope(&bad_suffix_env).unwrap()).unwrap();
    symlink(&raw_target, cordis_package_wasm::wasm_signature_sidecar_path(&bad_suffix_wasm)).unwrap();
    assert!(matches!(
      loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&bad_suffix_wasm)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
      Err(WasmHostError::CapabilityDenied(_))
    ));

    // 5. Symlinked .wasm.sig pointing to module_root itself -> CapabilityDenied.
    let root_link_wasm = root_dir.join("root-link.wasm");
    std::fs::write(&root_link_wasm, &wasm_bytes).unwrap();
    symlink(&root_dir, cordis_package_wasm::wasm_signature_sidecar_path(&root_link_wasm)).unwrap();
    assert!(matches!(
      loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&root_link_wasm)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
      Err(WasmHostError::CapabilityDenied(_))
    ));

    // 6. Broken symlink .wasm.sig -> CapabilityDenied.
    let broken_link_wasm = root_dir.join("broken-link.wasm");
    std::fs::write(&broken_link_wasm, &wasm_bytes).unwrap();
    symlink(outside_dir.join("nonexistent.wasm.sig"), cordis_package_wasm::wasm_signature_sidecar_path(&broken_link_wasm)).unwrap();
    assert!(matches!(
      loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&broken_link_wasm)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
      Err(WasmHostError::CapabilityDenied(_))
    ));
  }
}

#[tokio::test]
async fn single_pass_manifest_verification_propagates_signer_key_id_and_rejects_tamper_and_untrusted() {
  use cordis_integrity::MlDsa65Keypair;

  let kp = MlDsa65Keypair::generate().unwrap();
  let expected_key_id = kp.public_key().key_id();
  let wasm_bytes = minimal_component_bytes(42);
  let expected_digest = blake3_hash(&wasm_bytes);

  let base_manifest = WasmPluginManifest::new("single-pass-manifest-plugin").with_inject(["logger"]).with_allowed_events(["ping"]);
  let sig = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, None, Some(&base_manifest)).expect("sign manifest");
  let signed_manifest = base_manifest.with_signature(sig);

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone());

  // 1. Async bytes path propagates digest and signer_key_id.
  let compiled_async = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: signed_manifest.name.clone(), bytes: (wasm_bytes.clone()) },
      cordis_package_wasm::CompileOptions { manifest: Some(signed_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  assert_eq!(compiled_async.digest(), expected_digest);
  assert_eq!(compiled_async.signer_key_id(), Some(expected_key_id));

  // 2. Async file paths propagate digest and signer_key_id.
  let dir = crate::common::TempDir::new("single-pass-manifest");
  let wasm_path = dir.join("plugin.wasm");
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();

  let file_loader = loader.clone().with_module_root(&dir);
  let compiled_file = file_loader
    .compile(
      cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
      cordis_package_wasm::CompileOptions { manifest: Some(signed_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  assert_eq!(compiled_file.digest(), expected_digest);
  assert_eq!(compiled_file.signer_key_id(), Some(expected_key_id));

  let compiled_file_async = file_loader
    .compile(
      cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
      cordis_package_wasm::CompileOptions { manifest: Some(signed_manifest.clone()), skip_if_digest: None, ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .unwrap()
    .expect("must compile when skip_if_digest is None");
  assert_eq!(compiled_file_async.digest(), expected_digest);
  assert_eq!(compiled_file_async.signer_key_id(), Some(expected_key_id));

  // 3. Tampered bytes fail with DigestMismatch and record wasm.rejected on ledger.
  let mut tampered_bytes = wasm_bytes.clone();
  tampered_bytes.push(0x00);
  let ledger_before = loader.ledger_len();
  assert!(matches!(
    loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: signed_manifest.name.clone(), bytes: (tampered_bytes) },
        cordis_package_wasm::CompileOptions { manifest: Some(signed_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::DigestMismatch { .. })
  ));
  assert_eq!(loader.ledger_len(), ledger_before + 1);

  // 4. Untrusted key fails with UntrustedKey and records wasm.rejected.
  let untrusted_loader = WasmPluginLoader::with_defaults().unwrap();
  assert!(matches!(
    untrusted_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: signed_manifest.name.clone(), bytes: (wasm_bytes) },
        cordis_package_wasm::CompileOptions { manifest: Some(signed_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
      )
      .await
      .map(|o| o.unwrap()),
    Err(WasmHostError::UntrustedKey { .. })
  ));
  assert_eq!(untrusted_loader.ledger_len(), 1);
  assert!(untrusted_loader.verify_ledger().is_ok());
}

#[tokio::test]
async fn lazy_module_root_cache_shares_across_clones_does_not_cache_missing_root_and_blocks_escapes() {
  let base = crate::common::TempDir::new("lazy-module-root");
  let missing_root = base.join("delayed-root");
  let other_root = base.join("other-root");
  let outside_dir = base.join("outside");
  std::fs::create_dir_all(&other_root).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();

  let wasm_bytes = minimal_component_bytes(77);
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_module_root(&missing_root);
  let cloned_loader = loader.clone();

  // 1. Missing root fails with CapabilityDenied and MUST NOT cache the error.
  let plugin_path = missing_root.join("ok.wasm");
  assert!(matches!(
    loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&plugin_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
    Err(WasmHostError::CapabilityDenied(_))
  ));
  assert!(matches!(
    cloned_loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&plugin_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
    Err(WasmHostError::CapabilityDenied(_))
  ));

  // 2. Creating the root directory later allows retry to succeed.
  std::fs::create_dir_all(&missing_root).unwrap();
  std::fs::write(&plugin_path, &wasm_bytes).unwrap();

  loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&plugin_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  cloned_loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&plugin_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();

  // 3. Calling with_module_root rebinds the new loader without mutating the original.
  let rebound_loader = loader.clone().with_module_root(&other_root);
  assert_eq!(loader.module_root(), Some(missing_root.as_path()));
  assert_eq!(rebound_loader.module_root(), Some(other_root.as_path()));

  let other_plugin = other_root.join("other.wasm");
  std::fs::write(&other_plugin, &wasm_bytes).unwrap();
  rebound_loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&other_plugin)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();

  // 4. Symlink escape outside module_root is STILL rejected.
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;

    let outside_wasm = outside_dir.join("escape.wasm");
    std::fs::write(&outside_wasm, &wasm_bytes).unwrap();
    let escape_link = missing_root.join("escape.wasm");
    symlink(&outside_wasm, &escape_link).unwrap();

    assert!(matches!(
      loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&escape_link)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
      Err(WasmHostError::CapabilityDenied(_))
    ));
    assert!(matches!(
      cloned_loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&escape_link)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()),
      Err(WasmHostError::CapabilityDenied(_))
    ));
  }
}

fn permissive_loader(limits: WasmResourceLimits) -> WasmPluginLoader {
  WasmPluginLoader::new(limits).expect("create loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned)
}

#[tokio::test]
async fn pooled_call_uncontended_fast_path_with_and_without_timeout_and_observer() {
  for (timeout, with_observer) in [(Some(Duration::from_secs(30)), false), (None, false), (Some(Duration::from_secs(30)), true), (None, true)] {
    let ctx = Context::new();
    let limits = WasmResourceLimits { max_call_duration: timeout, ..WasmResourceLimits::default() };
    let loader = permissive_loader(limits);
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("fast-path").into(), bytes: (build_static_plugin_wasm(b"fast-path", b"pong")) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::default(), manifest: None, observer: Some(observer.clone()) }).unwrap();
    let fiber = ctx.components().use_component(comp).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().expect("handle recorded");

    // Also test a plugin without any observer attached (Instant::now skipped).
    let no_obs_ctx = Context::new();
    let no_obs_loader = permissive_loader(WasmResourceLimits { max_call_duration: timeout, ..WasmResourceLimits::default() });
    let no_obs_compiled = no_obs_loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("fast-path-no-obs").into(), bytes: (build_static_plugin_wasm(b"no-obs", b"ok")) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let no_obs_comp = no_obs_loader.into_component(no_obs_compiled, cordis_package_wasm::ComponentOptions { inject: Inject::default(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
    let no_obs_fiber = no_obs_ctx.components().use_component(no_obs_comp).unwrap();
    assert_eq!(no_obs_fiber.settle().await, FiberSnapshot::Active);

    for _ in 0..4 {
      let res = handle.call_service_bytes("svc", "ping", b"req").await.unwrap();
      assert_eq!(res, b"pong");
    }

    if with_observer {
      assert_eq!(observer.invocation_count(), 4);
      assert!(observer.total_fuel_consumed() > 0);
      assert!(observer.last_fuel_consumed() > 0);
    }

    no_obs_fiber.dispose().await.unwrap();
    fiber.dispose().await.unwrap();
  }
}

#[tokio::test]
async fn pooled_call_contended_permit_wait_completes_when_first_call_releases() {
  let ctx = Context::new();
  let entered = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let calls = Arc::new(AtomicUsize::new(0));

  let (en, rel, cnt) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&calls));
  let gate = Arc::new(WasmRpcService::new("gate", move |_method, _payload| {
    let n = cnt.fetch_add(1, Ordering::AcqRel);
    let (en, rel) = (Arc::clone(&en), Arc::clone(&rel));
    Box::pin(async move {
      if n == 0 {
        en.notify_one();
        rel.notified().await;
      }
      Ok(Vec::new())
    })
  }));
  let dispose_svc = Arc::new(WasmRpcService::new_sync("disp", |_m, _p| Ok(Vec::new())));
  ctx.provide_named("gate", gate).unwrap();
  ctx.provide_named("disp", dispose_svc).unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 1, max_call_duration: Some(Duration::from_secs(5)), ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits);
  let compiled = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("contended").into(), bytes: (build_gated_loop_plugin_wasm("gate", "disp", 1, b"done")) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["gate", "disp"]), manifest: None, observer: Some(observer.clone()) }).unwrap();
  let fiber = ctx.components().use_component(comp).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle recorded");

  let h1 = handle.clone();
  let first = tokio::spawn(async move { h1.call_service_bytes("svc", "run", b"1").await });
  entered.notified().await;

  let h2 = handle.clone();
  let second = tokio::spawn(async move { h2.call_service_bytes("svc", "run", b"2").await });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  assert!(!second.is_finished(), "second call must wait for the single pool permit");

  release.notify_one();
  assert_eq!(first.await.unwrap().unwrap(), b"done");
  assert_eq!(second.await.unwrap().unwrap(), b"done");
  assert_eq!(calls.load(Ordering::Acquire), 2);
  assert_eq!(observer.invocation_count(), 2);

  fiber.dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn pooled_call_timeout_during_permit_wait_and_shared_deadline_across_acquire_and_exec() {
  let ctx = Context::new();
  let entered_first = Arc::new(Notify::new());
  let entered_second = Arc::new(Notify::new());
  let release_first = Arc::new(Notify::new());
  let release_second = Arc::new(Notify::new());
  let gate_calls = Arc::new(AtomicUsize::new(0));

  let (ef, es, rf, rs, gc) = (Arc::clone(&entered_first), Arc::clone(&entered_second), Arc::clone(&release_first), Arc::clone(&release_second), Arc::clone(&gate_calls));
  let gate = Arc::new(WasmRpcService::new("gate", move |_method, _payload| {
    let idx = gc.fetch_add(1, Ordering::AcqRel);
    let (ef, es, rf, rs) = (Arc::clone(&ef), Arc::clone(&es), Arc::clone(&rf), Arc::clone(&rs));
    Box::pin(async move {
      match idx {
        0 => {
          ef.notify_one();
          rf.notified().await;
        }
        1 => {
          es.notify_one();
          rs.notified().await;
        }
        _ => {}
      }
      Ok(Vec::new())
    })
  }));
  let dispose_svc = Arc::new(WasmRpcService::new_sync("disp", |_m, _p| Ok(Vec::new())));
  ctx.provide_named("gate", gate).unwrap();
  ctx.provide_named("disp", dispose_svc).unwrap();

  let timeout = Duration::from_millis(100);
  let limits = WasmResourceLimits { max_concurrent_instances: 1, max_call_duration: Some(timeout), epoch_tick_interval: None, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits);
  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: ("timeout-shared").into(), bytes: (build_gated_loop_plugin_wasm("gate", "disp", 1, b"ok")) },
      cordis_package_wasm::CompileOptions::default(),
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["gate", "disp"]), manifest: None, observer: Some(observer.clone()) }).unwrap();
  let fiber = ctx.components().use_component(comp).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle recorded");

  // Part A: Timeout while waiting for permit.
  let h1 = handle.clone();
  let holder = tokio::spawn(async move { h1.call_service_bytes("svc", "hold", b"").await });
  entered_first.notified().await;

  let h_wait = handle.clone();
  let waiter = tokio::spawn(async move { h_wait.call_service_bytes("svc", "wait", b"").await });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  tokio::time::advance(Duration::from_millis(101)).await;
  let wait_err = waiter.await.unwrap().expect_err("contended permit wait must time out");
  assert!(matches!(wait_err.trap_kind(), Some(WasmTrapKind::CallTimedOut { timeout: t }) if *t == timeout), "unexpected error: {wait_err:?}");
  // Holder also timed out at 101ms.
  let _ = holder.await.unwrap();

  // Part B: Shared deadline across contended acquire (60ms) + execution (remaining 40ms).
  gate_calls.store(0, Ordering::Release);
  let h_a = handle.clone();
  let call_a = tokio::spawn(async move { h_a.call_service_bytes("svc", "a", b"").await });
  entered_first.notified().await;

  let h_b = handle.clone();
  let call_b = tokio::spawn(async move { h_b.call_service_bytes("svc", "b", b"").await });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }

  // Consume 60ms of call_b's 100ms budget waiting for the permit, then release call_a.
  tokio::time::advance(Duration::from_millis(60)).await;
  release_first.notify_one();
  assert_eq!(call_a.await.unwrap().unwrap(), b"ok");

  // call_b now acquires the permit and enters the second gate with ~40ms left.
  entered_second.notified().await;
  assert!(!call_b.is_finished(), "call_b must still be within its remaining 40ms budget");

  // Advancing 45ms (total 105ms > 100ms, but only 45ms of execution) must time out call_b,
  // proving the deadline was shared across acquire and execution rather than reset.
  let invocations_before = observer.invocation_count();
  tokio::time::advance(Duration::from_millis(45)).await;
  let b_err = call_b.await.unwrap().expect_err("call_b must time out on shared deadline");
  assert!(matches!(b_err.trap_kind(), Some(WasmTrapKind::CallTimedOut { timeout: t }) if *t == timeout), "unexpected error: {b_err:?}");
  assert_eq!(observer.invocation_count(), invocations_before + 1, "observer must record timed-out invocation");

  release_second.notify_waiters();
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn pooled_call_disposal_cancels_contended_permit_wait_and_inflight_call() {
  let ctx = Context::new();
  let entered = Arc::new(Notify::new());
  let gate_released = Arc::new(AtomicBool::new(false));
  let never = Arc::new(Notify::new());

  let (en, gr, nv) = (Arc::clone(&entered), Arc::clone(&gate_released), Arc::clone(&never));
  let gate = Arc::new(WasmRpcService::new("gate", move |_method, _payload| {
    let (en, gr, nv) = (Arc::clone(&en), Arc::clone(&gr), Arc::clone(&nv));
    Box::pin(async move {
      en.notify_one();
      if !gr.load(Ordering::Acquire) {
        nv.notified().await;
      }
      Ok(Vec::new())
    })
  }));
  let dispose_svc = Arc::new(WasmRpcService::new_sync("disp", |_m, _p| Ok(Vec::new())));
  ctx.provide_named("gate", gate).unwrap();
  ctx.provide_named("disp", dispose_svc).unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 1, max_call_duration: None, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits);
  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: ("dispose-cancel").into(), bytes: (build_gated_loop_plugin_wasm("gate", "disp", 1, b"ok")) },
      cordis_package_wasm::CompileOptions::default(),
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["gate", "disp"]), manifest: None, observer: Some(observer.clone()) }).unwrap();
  let fiber = ctx.components().use_component(comp).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle recorded");

  let h1 = handle.clone();
  let inflight = tokio::spawn(async move { h1.call_service_bytes("svc", "inflight", b"").await });
  entered.notified().await;

  let h2 = handle.clone();
  let waiting = tokio::spawn(async move { h2.call_service_bytes("svc", "waiting", b"").await });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  assert!(!inflight.is_finished());
  assert!(!waiting.is_finished());

  fiber.dispose().await.unwrap();

  let inflight_err = inflight.await.unwrap().expect_err("in-flight call must fail on dispose");
  assert!(inflight_err.to_string().contains("disposed"), "unexpected inflight error: {inflight_err}");

  let waiting_err = waiting.await.unwrap().expect_err("permit-waiting call must fail on dispose");
  assert!(waiting_err.to_string().contains("disposed"), "unexpected waiting error: {waiting_err}");

  let post_dispose_err = handle.call_service_bytes("svc", "after", b"").await.expect_err("post-dispose call must fail");
  assert!(post_dispose_err.to_string().contains("disposed"), "unexpected post-dispose error: {post_dispose_err}");

  gate_released.store(true, Ordering::Release);
  never.notify_waiters();
}

#[tokio::test]
async fn pooled_call_nested_and_reentrant_fiber_stack_tracks_inline_and_spilled_depths() {
  // Part A: max_concurrent_instances = 1 rejects depth 1 -> 2 and cleans up on error.
  {
    let ctx = Context::new();
    let observer = WasmPluginObserver::new();
    let obs_for_svc = observer.clone();
    let reenter = Arc::new(WasmRpcService::new("reenter", move |_method, payload| {
      let obs = obs_for_svc.clone();
      Box::pin(async move {
        let remaining = payload.first().copied().unwrap_or(0);
        if remaining == 0 {
          return Ok(vec![0]);
        }
        let handle = obs.latest_handle().expect("handle available");
        let next = handle.call_service("reenter", "step", vec![remaining - 1]).await.map_err(|e| e.to_string())?;
        Ok(vec![next[0] + 1])
      })
    }));
    ctx.provide_named("reenter", reenter).unwrap();

    let limits = WasmResourceLimits { max_concurrent_instances: 1, ..WasmResourceLimits::default() };
    let loader = permissive_loader(limits);
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("reenter-1").into(), bytes: (build_service_dispatch_plugin_wasm("reenter")) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["reenter"]), manifest: None, observer: Some(observer.clone()) }).unwrap();
    let fiber = ctx.components().use_component(comp).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().expect("handle recorded");

    // Depth 1 succeeds (remaining = 0 does not re-enter).
    assert_eq!(handle.call_service("reenter", "step", vec![0]).await.unwrap(), vec![0]);

    // Depth 2 hits re-entrancy cycle detection.
    let err = handle.call_service("reenter", "step", vec![1]).await.expect_err("depth 2 must trigger cycle detection");
    assert!(matches!(err, WasmHostError::Plugin { .. }) && err.to_string().contains("re-entrant call cycle detected"), "unexpected error: {err:?}");

    // Stack must be unwound cleanly after error so subsequent calls succeed.
    assert_eq!(handle.call_service("reenter", "step", vec![0]).await.unwrap(), vec![0]);
    fiber.dispose().await.unwrap();
  }

  // Part B: max_concurrent_instances = 10 exercises both inline (<= 8) and spilled (> 8) fiber stack frames.
  {
    let ctx = Context::new();
    let observer = WasmPluginObserver::new();
    let obs_for_svc = observer.clone();
    let reenter = Arc::new(WasmRpcService::new("reenter_deep", move |_method, payload| {
      let obs = obs_for_svc.clone();
      Box::pin(async move {
        let remaining = payload.first().copied().unwrap_or(0);
        if remaining == 0 {
          return Ok(vec![0]);
        }
        let handle = obs.latest_handle().expect("handle available");
        let next = handle.call_service("reenter_deep", "step", vec![remaining - 1]).await.map_err(|e| e.to_string())?;
        Ok(vec![next[0] + 1])
      })
    }));
    ctx.provide_named("reenter_deep", reenter).unwrap();

    let limits = WasmResourceLimits { max_concurrent_instances: 10, ..WasmResourceLimits::default() };
    let loader = permissive_loader(limits);
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("reenter-deep").into(), bytes: (build_service_dispatch_plugin_wasm("reenter_deep")) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["reenter_deep"]), manifest: None, observer: Some(observer.clone()) }).unwrap();
    let fiber = ctx.components().use_component(comp).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().expect("handle recorded");

    // 9 nested re-entries = 10 active frames total (spills beyond inline capacity 8) -> succeeds.
    assert_eq!(handle.call_service("reenter_deep", "step", vec![9]).await.unwrap(), vec![9]);

    // 10 nested re-entries = 11th call sees active_depth 10 >= 10 -> rejected.
    let err = handle.call_service("reenter_deep", "step", vec![10]).await.expect_err("depth 11 must trigger cycle detection");
    assert!(err.to_string().contains("re-entrant call cycle detected"), "unexpected error: {err:?}");

    // Subsequent call after spilled unwind succeeds cleanly.
    assert_eq!(handle.call_service("reenter_deep", "step", vec![0]).await.unwrap(), vec![0]);
    fiber.dispose().await.unwrap();
  }
}

use crate::common::build_plugin;

fn collect_files_recursively(root: &Path) -> Vec<PathBuf> {
  let mut files = Vec::new();
  let mut stack = vec![root.to_path_buf()];
  while let Some(dir) = stack.pop() {
    let Ok(entries) = std::fs::read_dir(&dir) else {
      continue;
    };
    for entry in entries.flatten() {
      let path = entry.path();
      if path.is_dir() {
        stack.push(path);
      } else if path.is_file() {
        files.push(path);
      }
    }
  }
  files
}

type CapturedLogs = Arc<Mutex<Vec<(String, WasmLogLevel, String)>>>;

fn capture_sink() -> (WasmLogSink, CapturedLogs) {
  let entries = Arc::new(Mutex::new(Vec::new()));
  let entries_clone = Arc::clone(&entries);
  let sink: WasmLogSink = Arc::new(move |plugin: &str, level: WasmLogLevel, msg: &str| {
    entries_clone.lock().unwrap().push((plugin.to_owned(), level, msg.to_owned()));
  });
  (sink, entries)
}

#[tokio::test]
async fn cold_start_disk_cache_reuse_async() {
  let cache_dir = TempDir::new("cold-start");
  let wasm_v1 = build_plugin(1);
  let wasm_v2 = build_plugin(2);

  // 1. First loader populates the disk cache.
  let loader1 = WasmPluginLoader::with_defaults().unwrap().with_disk_cache_dir(cache_dir.path()).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  assert!(loader1.is_disk_cache_active());
  assert!(loader1.disk_cache_dir().is_some());

  let compiled1 =
    loader1.compile(cordis_package_wasm::WasmSource::Bytes { name: ("cached-v1").into(), bytes: (wasm_v1.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert_eq!(loader1.cached_component_count(), 1);
  assert!(loader1.disk_cache_misses() >= 1, "expected initial cold compile to miss disk cache");

  let cached_files = collect_files_recursively(cache_dir.path());
  assert!(!cached_files.is_empty(), "expected Wasmtime disk cache to persist compiled artifact files under {}", cache_dir.path().display());
  drop(compiled1);
  drop(loader1);

  // 2. Second cold loader (empty in-memory LRU) reloads from disk cache AND populates v2.
  let loader2 = WasmPluginLoader::with_defaults().unwrap().with_disk_cache_dir(cache_dir.path()).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  assert_eq!(loader2.cached_component_count(), 0);

  let compiled2_v1 =
    loader2.compile(cordis_package_wasm::WasmSource::Bytes { name: ("cached-v1").into(), bytes: (wasm_v1) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert_eq!(compiled2_v1.name(), "cached-v1");
  assert!(loader2.disk_cache_hits() >= 1, "expected second cold loader compile to hit disk cache");
  assert_eq!(loader2.disk_cache_misses(), 0, "expected zero disk cache misses on identical component reload");

  let compiled2_v2 =
    loader2.compile(cordis_package_wasm::WasmSource::Bytes { name: ("cached-v2").into(), bytes: (wasm_v2.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert_eq!(compiled2_v2.name(), "cached-v2");
  assert!(loader2.disk_cache_misses() >= 1);
  drop(compiled2_v1);
  drop(compiled2_v2);
  drop(loader2);

  // 3. Third cold loader hits disk cache for v2.
  let loader3 = WasmPluginLoader::with_defaults().unwrap().with_disk_cache_dir(cache_dir.path()).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled3_v2 =
    loader3.compile(cordis_package_wasm::WasmSource::Bytes { name: ("cached-v2").into(), bytes: (wasm_v2) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert_eq!(compiled3_v2.name(), "cached-v2");
  assert!(loader3.disk_cache_hits() >= 1);
  assert_eq!(loader3.disk_cache_misses(), 0);
}

#[tokio::test]
async fn limits_change_and_corrupted_cache_files_recover_safely() {
  let cache_dir = TempDir::new("limits-and-corrupt");
  let wasm_bytes = build_plugin(7);

  let loader1 = WasmPluginLoader::new(WasmResourceLimits {
    enable_pooling_allocator: true,
    max_wasm_stack_bytes: 512 * 1024,
    disk_cache: Some(WasmDiskCacheConfig::with_directory(cache_dir.path()).cleanup_interval(Duration::from_secs(1800)).files_total_size_soft_limit(64 * 1024 * 1024)),
    ..WasmResourceLimits::default()
  })
  .unwrap()
  .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let _ = loader1
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("limits-plugin").into(), bytes: (wasm_bytes.clone()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  assert!(!collect_files_recursively(cache_dir.path()).is_empty());
  drop(loader1);

  let loader2 = WasmPluginLoader::new(WasmResourceLimits {
    enable_pooling_allocator: false,
    max_wasm_stack_bytes: 1024 * 1024,
    disk_cache: Some(WasmDiskCacheConfig::with_directory(cache_dir.path())),
    ..WasmResourceLimits::default()
  })
  .unwrap()
  .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let compiled2 = loader2
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("limits-plugin").into(), bytes: (wasm_bytes.clone()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  assert_eq!(compiled2.name(), "limits-plugin");
  drop(compiled2);
  drop(loader2);

  let files_to_corrupt = collect_files_recursively(cache_dir.path());
  assert!(!files_to_corrupt.is_empty());
  for file in &files_to_corrupt {
    std::fs::write(file, b"CORRUPTED_WASMTIME_DISK_CACHE_PAYLOAD_INVALID").unwrap();
  }

  let loader3 = WasmPluginLoader::with_defaults().unwrap().with_disk_cache_dir(cache_dir.path()).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled3 =
    loader3.compile(cordis_package_wasm::WasmSource::Bytes { name: ("limits-plugin").into(), bytes: (wasm_bytes) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert_eq!(compiled3.name(), "limits-plugin");
}

#[tokio::test]
async fn graceful_fallback_on_invalid_cache_path_logs_warning() {
  let dir = TempDir::new("fallback");
  let invalid_cache_path = dir.path().join("not-a-directory");
  std::fs::write(&invalid_cache_path, b"blocking-file").unwrap();

  let wasm_bytes = build_plugin(11);

  let (sink, entries) = capture_sink();
  let limits_fallback = WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&invalid_cache_path).fallback_to_memory(true)), ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits_fallback).unwrap().with_log_sink(sink).with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  assert!(!loader.is_disk_cache_active(), "disk cache should be inactive after fallback");

  {
    let logs = entries.lock().unwrap();
    assert!(
      logs.iter().any(|(name, level, msg)| name == "wasm.disk_cache" && *level == WasmLogLevel::Warn && msg.contains("memory-only")),
      "expected deferred disk cache fallback warning, got: {logs:?}"
    );
  }

  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("fallback-plugin").into(), bytes: (wasm_bytes) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  assert_eq!(compiled.name(), "fallback-plugin");
  assert_eq!(loader.cached_component_count(), 1);

  let limits_strict = WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&invalid_cache_path).fallback_to_memory(false)), ..WasmResourceLimits::default() };
  let err = WasmPluginLoader::new(limits_strict).err().unwrap();
  assert!(matches!(err, WasmHostError::Wasmtime(_)), "expected WasmHostError::Wasmtime when fallback_to_memory is false, got: {err:?}");
}

#[tokio::test]
async fn strict_trust_policy_rejects_unsigned_and_tampered_before_disk_cache() {
  let cache_dir = TempDir::new("strict-trust");
  let wasm_bytes = build_plugin(42);
  let mut tampered_bytes = wasm_bytes.clone();
  let last_idx = tampered_bytes.len() - 1;
  tampered_bytes[last_idx] ^= 0xFF;

  let keypair = MlDsa65Keypair::generate().unwrap();
  let mut trust_store = TrustStore::new();
  trust_store.insert(keypair.public_key().clone()).unwrap();

  let envelope = sign_wasm_artifact(keypair.secret_key(), &wasm_bytes, Some("strict-cached".to_owned()), None).unwrap();

  let loader1 = WasmPluginLoader::with_defaults().unwrap().with_trust_store(trust_store.clone()).with_disk_cache_dir(cache_dir.path()).unwrap();
  assert_eq!(loader1.trust_policy(), WasmTrustPolicy::Strict);
  assert!(loader1.is_disk_cache_active());

  let err = loader1
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("strict-cached").into(), bytes: (wasm_bytes.clone()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .err()
    .unwrap();
  assert!(matches!(err, WasmHostError::UnsignedPluginRejected { .. }));
  assert_eq!(loader1.disk_cache_hits(), 0);
  assert_eq!(loader1.disk_cache_misses(), 0);
  assert!(collect_files_recursively(cache_dir.path()).is_empty(), "unsigned component must never touch Wasmtime disk cache");

  let err = loader1
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: ("strict-cached").into(), bytes: (tampered_bytes) },
      cordis_package_wasm::CompileOptions { envelope: Some((envelope.clone()).clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .err()
    .unwrap();
  assert!(matches!(err, WasmHostError::DigestMismatch { .. }));
  assert_eq!(loader1.disk_cache_hits(), 0);
  assert_eq!(loader1.disk_cache_misses(), 0);
  assert!(collect_files_recursively(cache_dir.path()).is_empty(), "tampered component must never touch Wasmtime disk cache");

  let compiled1 = loader1
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: ("strict-cached").into(), bytes: (wasm_bytes.clone()) },
      cordis_package_wasm::CompileOptions { envelope: Some((envelope.clone()).clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  assert_eq!(compiled1.name(), "strict-cached");
  assert!(loader1.disk_cache_misses() >= 1);
  assert!(!collect_files_recursively(cache_dir.path()).is_empty());
  drop(compiled1);
  drop(loader1);

  let loader2 = WasmPluginLoader::with_defaults().unwrap().with_trust_store(trust_store).with_disk_cache_dir(cache_dir.path()).unwrap();
  let compiled2 = loader2
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: ("strict-cached").into(), bytes: (wasm_bytes) },
      cordis_package_wasm::CompileOptions { envelope: Some((envelope).clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();
  assert_eq!(compiled2.name(), "strict-cached");
  assert!(loader2.disk_cache_hits() >= 1);
  assert_eq!(loader2.disk_cache_misses(), 0);
}

#[test]
fn disk_cache_config_defaults_disable_and_clamping() {
  let default_cfg = WasmDiskCacheConfig::default();
  assert!(default_cfg.enabled);
  assert!(default_cfg.directory.is_none());
  assert_eq!(default_cfg.cleanup_interval, Some(DEFAULT_DISK_CACHE_CLEANUP_INTERVAL));
  assert_eq!(default_cfg.files_total_size_soft_limit, Some(DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT));
  assert!(default_cfg.fallback_to_memory);

  let disabled_loader = WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::disabled()), ..WasmResourceLimits::default() }).unwrap();
  assert!(!disabled_loader.is_disk_cache_active());

  let cache_dir = TempDir::new("toggle");
  let enabled_loader = WasmPluginLoader::with_defaults().unwrap().with_disk_cache_dir(cache_dir.path()).unwrap();
  assert!(enabled_loader.is_disk_cache_active());

  let toggled_off = enabled_loader.without_disk_cache().unwrap();
  assert!(!toggled_off.is_disk_cache_active());
  assert!(toggled_off.disk_cache_config().is_none());

  let host_limits = WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(cache_dir.path())), ..WasmResourceLimits::default() };
  let manifest_limits = WasmResourceLimits { disk_cache: None, ..WasmResourceLimits::default() };
  let clamped = manifest_limits.clamp_to(&host_limits);
  assert_eq!(clamped.disk_cache, host_limits.disk_cache);
}

#[cfg(unix)]
#[test]
fn missing_cache_directory_is_created_with_0700_permissions() {
  use std::os::unix::fs::MetadataExt;

  let parent = TempDir::new("create-0700");
  let cache_dir = parent.path().join("nested").join("cache-dir");
  assert!(!cache_dir.exists());

  let loader = WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&cache_dir).fallback_to_memory(false)), ..WasmResourceLimits::default() }).unwrap();

  assert!(loader.is_disk_cache_active());
  let meta = std::fs::symlink_metadata(&cache_dir).unwrap();
  assert!(meta.is_dir());
  assert_eq!(meta.mode() & 0o777, 0o700, "expected missing disk cache directory to be created with mode 0700");
  assert!(collect_files_recursively(&cache_dir).is_empty(), "writability probe file must be removed after validation");
}

#[cfg(unix)]
#[test]
fn symlink_cache_directory_is_rejected() {
  use std::os::unix::fs::{PermissionsExt, symlink};

  let parent = TempDir::new("symlink");
  let target_dir = parent.path().join("real-target");
  std::fs::create_dir(&target_dir).unwrap();
  std::fs::set_permissions(&target_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

  let symlink_dir = parent.path().join("cache-link");
  symlink(&target_dir, &symlink_dir).unwrap();

  let (sink, entries) = capture_sink();
  let loader = WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&symlink_dir).fallback_to_memory(true)), ..WasmResourceLimits::default() })
    .unwrap()
    .with_log_sink(sink);
  assert!(!loader.is_disk_cache_active(), "symlink cache directory must not activate disk cache");
  assert!(entries.lock().unwrap().iter().any(|(name, level, _)| name == "wasm.disk_cache" && *level == WasmLogLevel::Warn));

  let err = WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&symlink_dir).fallback_to_memory(false)), ..WasmResourceLimits::default() }).err().unwrap();
  assert!(matches!(err, WasmHostError::Wasmtime(_)));

  let dangling_target = parent.path().join("nonexistent-target");
  let dangling_link = parent.path().join("dangling-link");
  symlink(&dangling_target, &dangling_link).unwrap();
  let err =
    WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&dangling_link).fallback_to_memory(false)), ..WasmResourceLimits::default() }).err().unwrap();
  assert!(matches!(err, WasmHostError::Wasmtime(_)));
  assert!(!dangling_target.exists(), "dangling symlink target must never be created");
}

#[cfg(unix)]
#[test]
fn group_and_world_writable_cache_directories_are_rejected() {
  use std::os::unix::fs::PermissionsExt;

  let parent = TempDir::new("permissive-mode");

  for (label, mode) in [("world-writable", 0o777), ("group-writable", 0o770)] {
    let dir = parent.path().join(label);
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();

    let (sink, entries) = capture_sink();
    let loader =
      WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&dir).fallback_to_memory(true)), ..WasmResourceLimits::default() }).unwrap().with_log_sink(sink);
    assert!(!loader.is_disk_cache_active(), "{label} ({mode:04o}) cache directory must not activate disk cache");
    assert!(entries.lock().unwrap().iter().any(|(name, level, _)| name == "wasm.disk_cache" && *level == WasmLogLevel::Warn));

    let err = WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&dir).fallback_to_memory(false)), ..WasmResourceLimits::default() }).err().unwrap();
    assert!(matches!(err, WasmHostError::Wasmtime(_)));
  }
}

#[cfg(unix)]
#[tokio::test]
async fn read_only_cache_directory_triggers_fallback_warning_and_strict_error() {
  let parent = TempDir::new("readonly");
  let blocking_file = parent.path().join("blocking-file");
  std::fs::write(&blocking_file, b"not-a-directory").unwrap();
  // A cache path nested beneath a regular file fails directory creation/probing even when running as UID 0.
  let unwritable_dir = blocking_file.join("cache-dir");

  let wasm_bytes = build_plugin(99);

  let (sink, entries) = capture_sink();
  let loader = WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&unwritable_dir).fallback_to_memory(true)), ..WasmResourceLimits::default() })
    .unwrap()
    .with_log_sink(sink)
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  assert!(!loader.is_disk_cache_active());
  assert!(entries.lock().unwrap().iter().any(|(name, level, _)| name == "wasm.disk_cache" && *level == WasmLogLevel::Warn));

  let compiled = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("readonly-fallback-plugin").into(), bytes: (wasm_bytes) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  assert_eq!(compiled.name(), "readonly-fallback-plugin");
  assert_eq!(loader.cached_component_count(), 1);

  let err =
    WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&unwritable_dir).fallback_to_memory(false)), ..WasmResourceLimits::default() }).err().unwrap();
  assert!(matches!(err, WasmHostError::Wasmtime(_)));
}

#[cfg(unix)]
#[test]
fn parent_directory_symlink_cache_path_succeeds() {
  use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

  let parent = TempDir::new("parent-symlink");
  let real_parent = parent.path().join("real-parent");
  std::fs::create_dir(&real_parent).unwrap();
  std::fs::set_permissions(&real_parent, std::fs::Permissions::from_mode(0o700)).unwrap();

  let sym_parent = parent.path().join("sym-parent");
  symlink(&real_parent, &sym_parent).unwrap();

  let nested_through_symlink = sym_parent.join("nested").join("cache-sub");
  let loader = WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&nested_through_symlink).fallback_to_memory(false)), ..WasmResourceLimits::default() })
    .expect("disk cache under symlinked parent ancestor must succeed");
  assert!(loader.is_disk_cache_active());
  let meta = std::fs::symlink_metadata(real_parent.join("nested").join("cache-sub")).unwrap();
  assert!(meta.is_dir());
  assert_eq!(meta.mode() & 0o777, 0o700);
}

#[tokio::test]
async fn compile_bytes_async_and_compile_file_async_cache_and_validate_inputs() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  assert_eq!(loader.cached_component_count(), 0);

  // 1. Valid bytes compile asynchronously and populate the content-addressed cache.
  let wasm_a = common::build_static_plugin_wasm(&[1, 2, 3], &[4, 5, 6]);
  let compiled_a1 = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("plugin-a-1").into(), bytes: (wasm_a.clone()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("valid component bytes must compile");
  assert_eq!(compiled_a1.name(), "plugin-a-1");
  assert_eq!(loader.cached_component_count(), 1);

  // Re-compiling identical bytes (under a different name or from disk) hits the cache.
  let compiled_a2 = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("plugin-a-2").into(), bytes: (wasm_a.clone()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("cached component bytes must succeed");
  assert_eq!(compiled_a2.name(), "plugin-a-2");
  assert_eq!(loader.cached_component_count(), 1);

  let tmp_dir = common::TempDir::new("async-cache");
  let wasm_path = tmp_dir.join("cached_plugin.wasm");
  std::fs::write(&wasm_path, &wasm_a).unwrap();

  let compiled_file = loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("compile_file_async must hit cache for identical bytes");
  assert_eq!(compiled_file.name(), "cached_plugin");
  assert_eq!(loader.cached_component_count(), 1);

  // Distinct bytes add a second cache entry.
  let wasm_b = common::build_static_plugin_wasm(&[9, 8, 7], &[6, 5, 4]);
  let compiled_b = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("plugin-b").into(), bytes: (wasm_b) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("distinct valid bytes must compile");
  assert_eq!(compiled_b.name(), "plugin-b");
  assert_eq!(loader.cached_component_count(), 2);

  // 2. Malformed bytes return a contextualized Wasmtime error without polluting the cache.
  let bad_err = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("malformed").into(), bytes: (b"\0asm\x0d\x00\x01\x00invalid".to_vec()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("malformed bytes must fail compilation");
  assert!(bad_err.is_wasmtime(), "expected Wasmtime-backed error, got: {bad_err:?}");
  assert_eq!(bad_err.plugin_name(), Some("malformed"));
  assert_eq!(bad_err.stage(), Some(cordis_package_wasm::WasmLifecycleStage::Compile));
  assert!(std::error::Error::source(&bad_err).is_some(), "expected Error::source to be Some");
  assert_eq!(loader.cached_component_count(), 2);

  // 3. Pre-compile checks on compile_file_async reject native addons, non-.wasm, and bad magic.
  let native_err = loader
    .compile(cordis_package_wasm::WasmSource::File(tmp_dir.join("bad.so")), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("native addon must be rejected");
  assert!(matches!(native_err, WasmHostError::NativeAddonForbidden { .. }));

  let bad_ext_path = tmp_dir.join("not_wasm.bin");
  std::fs::write(&bad_ext_path, b"\0asm").unwrap();
  let bad_ext_err = loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&bad_ext_path)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("non-.wasm extension must be rejected");
  assert!(matches!(bad_ext_err, WasmHostError::InvalidArtifact { .. }));

  let bad_magic_path = tmp_dir.join("bad_magic.wasm");
  std::fs::write(&bad_magic_path, b"not-a-wasm-binary").unwrap();
  let bad_magic_err = loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&bad_magic_path)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .err()
    .expect("missing \\0asm magic header must be rejected");
  assert!(matches!(bad_magic_err, WasmHostError::InvalidArtifact { .. }));
}

#[tokio::test(flavor = "current_thread")]
async fn compile_file_async_offloads_jit_without_stalling_current_thread_timer() {
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::time::Duration;

  let tmp_dir = common::TempDir::new("jit-offload");

  let heavy_wasm = common::build_heavy_compile_plugin_wasm(400);
  let wasm_path = tmp_dir.join("heavy_component.wasm");
  std::fs::write(&wasm_path, &heavy_wasm).unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let done = Arc::new(AtomicBool::new(false));
  let ticks = Arc::new(AtomicUsize::new(0));

  let done_for_timer = Arc::clone(&done);
  let ticks_for_timer = Arc::clone(&ticks);
  let timer_task = tokio::spawn(async move {
    let mut interval = tokio::time::interval(Duration::from_millis(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval.tick().await;
    while !done_for_timer.load(Ordering::Acquire) {
      interval.tick().await;
      ticks_for_timer.fetch_add(1, Ordering::Relaxed);
    }
  });

  tokio::task::yield_now().await;

  let compiled = loader
    .compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("heavy component must compile via spawn_blocking");
  assert_eq!(compiled.name(), "heavy_component");

  done.store(true, Ordering::Release);
  timer_task.await.unwrap();

  let observed_ticks = ticks.load(Ordering::Relaxed);
  assert!(observed_ticks >= 3, "expected 1ms current_thread timer to keep ticking during compile_file_async, observed only {observed_ticks} ticks");
}

#[tokio::test]
async fn loader_metrics_snapshot_reports_cache_compile_ledger_and_allocator_metrics() {
  // 1. Disk cache disabled + pooling allocator enabled (default).
  let loader_mem = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let initial = loader_mem.metrics_snapshot();
  assert_eq!(initial.cached_component_count, 0);
  assert_eq!(initial.compile_count, 0);
  assert_eq!(initial.in_flight_compiles, 0);
  assert_eq!(initial.disk_cache_hits, 0);
  assert_eq!(initial.disk_cache_misses, 0);
  assert_eq!(initial.ledger_len, 0);
  assert!(initial.allocator.is_some());

  let wasm = minimal_component_bytes(91);
  let _ =
    loader_mem.compile(cordis_package_wasm::WasmSource::Bytes { name: ("snap-mem").into(), bytes: (wasm.clone()) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let after_mem = loader_mem.metrics_snapshot();
  assert_eq!(after_mem.cached_component_count, 1);
  assert_eq!(after_mem.compile_count, 1);
  assert_eq!(after_mem.in_flight_compiles, 0);
  assert_eq!(after_mem.disk_cache_hits, 0);
  assert_eq!(after_mem.disk_cache_misses, 0);
  assert!(after_mem.allocator.is_some());

  // 2. Pooling allocator disabled -> allocator is None.
  let no_pool_limits = WasmResourceLimits { enable_pooling_allocator: false, ..WasmResourceLimits::default() };
  let loader_no_pool = WasmPluginLoader::new(no_pool_limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  assert!(loader_no_pool.metrics_snapshot().allocator.is_none());

  // 3. Disk cache enabled -> disk_cache_misses / disk_cache_hits tracked in snapshot.
  let cache_dir = TempDir::new("loader-snap-disk-cache");
  let loader_disk_1 = WasmPluginLoader::with_defaults().unwrap().with_disk_cache_dir(cache_dir.path()).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let _ = loader_disk_1
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("snap-disk-1").into(), bytes: (wasm.clone()) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let snap_miss = loader_disk_1.metrics_snapshot();
  assert_eq!(snap_miss.compile_count, 1);
  assert!(snap_miss.disk_cache_misses >= 1);

  let loader_disk_2 = WasmPluginLoader::with_defaults().unwrap().with_disk_cache_dir(cache_dir.path()).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let _ =
    loader_disk_2.compile(cordis_package_wasm::WasmSource::Bytes { name: ("snap-disk-2").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let snap_hit = loader_disk_2.metrics_snapshot();
  assert_eq!(snap_hit.compile_count, 1);
  assert!(snap_hit.disk_cache_hits >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_prewarms_n_instances_concurrently_and_serves_warm_burst_without_cold_fallback() {
  use cordis_core::FiberOptions;
  use tokio::sync::Barrier;

  const PREWARM: usize = 3;
  const MAX_CONC: usize = 4;

  let ctx = Context::new();
  let apply_count = Arc::new(AtomicUsize::new(0));
  let apply_barrier = Arc::new(Barrier::new(PREWARM - 1));
  let work_barrier = Arc::new(Mutex::new(Arc::new(Barrier::new(PREWARM))));

  let ac = Arc::clone(&apply_count);
  let ab = Arc::clone(&apply_barrier);
  ctx
    .provide_named(
      "apply-probe",
      Arc::new(WasmRpcService::new("apply-probe", move |_method, _payload| {
        let ac = Arc::clone(&ac);
        let ab = Arc::clone(&ab);
        Box::pin(async move {
          let n = ac.fetch_add(1, Ordering::SeqCst) + 1;
          if n > 1 && n <= PREWARM {
            // Secondary prewarm instances (2..=PREWARM) must reach this barrier concurrently after primary completes.
            tokio::time::timeout(Duration::from_secs(5), ab.wait()).await.expect("concurrent secondary prewarm barrier timed out");
          }
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();

  let wb = Arc::clone(&work_barrier);
  ctx
    .provide_named(
      "work-gate",
      Arc::new(WasmRpcService::new("work-gate", move |_method, payload| {
        let barrier = Arc::clone(&wb.lock().unwrap());
        Box::pin(async move {
          tokio::time::timeout(Duration::from_secs(5), barrier.wait()).await.expect("concurrent work barrier timed out");
          Ok(payload)
        })
      })),
    )
    .unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: MAX_CONC, prewarm_instances: PREWARM, min_idle_instances: 2, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = common::build_prewarm_and_fault_probe_plugin_wasm("apply-probe", "work-gate");
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("prewarm-burst").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp =
    loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["apply-probe", "work-gate"]), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let fiber = ctx.components().use_component_with(comp, Arc::new(()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  // Startup warmed exactly PREWARM instances concurrently.
  assert_eq!(apply_count.load(Ordering::SeqCst), PREWARM);
  let handle = observer.latest_handle().expect("handle");
  let initial_metrics = handle.pool_metrics();
  assert_eq!(initial_metrics.max_instances, MAX_CONC);
  assert_eq!(initial_metrics.idle_instances, PREWARM);
  assert_eq!(initial_metrics.active_instances, 0);

  // Concurrent calls up to PREWARM execute simultaneously on warm slots with ZERO cold fallback.
  let mut tasks = tokio::task::JoinSet::new();
  for idx in 0..PREWARM {
    let h = handle.clone();
    tasks.spawn(async move { h.call_service("svc", "echo", vec![idx as u8]).await });
  }
  while let Some(res) = tasks.join_next().await {
    assert!(res.unwrap().is_ok());
  }
  assert_eq!(apply_count.load(Ordering::SeqCst), PREWARM, "warm burst must not trigger cold instantiate_and_apply");
  assert_eq!(handle.pool_metrics().idle_instances, PREWARM);

  // Burst exceeding PREWARM (up to MAX_CONC) still succeeds via inline instantiate_and_apply fallback.
  *work_barrier.lock().unwrap() = Arc::new(Barrier::new(MAX_CONC));
  let mut burst_tasks = tokio::task::JoinSet::new();
  for idx in 0..MAX_CONC {
    let h = handle.clone();
    burst_tasks.spawn(async move { h.call_service("svc", "echo", vec![idx as u8]).await });
  }
  while let Some(res) = burst_tasks.join_next().await {
    assert!(res.unwrap().is_ok());
  }
  assert_eq!(apply_count.load(Ordering::SeqCst), MAX_CONC, "burst above prewarm floor must use inline fallback");
  assert_eq!(handle.pool_metrics().idle_instances, MAX_CONC);

  fiber.dispose().await.unwrap();
  assert_eq!(loader.metrics_snapshot().allocator.unwrap().component_instances, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trap_and_timeout_recovery_replenish_idle_slots_asynchronously_without_exceeding_max_instances() {
  use cordis_core::FiberOptions;

  const MAX_CONC: usize = 3;
  const MIN_IDLE: usize = 2;

  let ctx = Context::new();
  let apply_count = Arc::new(AtomicUsize::new(0));
  let apply_notify = Arc::new(Notify::new());
  let ac = Arc::clone(&apply_count);
  let an = Arc::clone(&apply_notify);
  ctx
    .provide_named(
      "apply-probe",
      Arc::new(WasmRpcService::new("apply-probe", move |_method, _payload| {
        let ac = Arc::clone(&ac);
        let an = Arc::clone(&an);
        Box::pin(async move {
          ac.fetch_add(1, Ordering::SeqCst);
          an.notify_waiters();
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();

  ctx
    .provide_named(
      "work-gate",
      Arc::new(WasmRpcService::new("work-gate", move |_method, payload| {
        Box::pin(async move {
          if payload.first() == Some(&b'S') {
            std::future::pending::<()>().await;
          }
          Ok(payload)
        })
      })),
    )
    .unwrap();

  let limits = WasmResourceLimits {
    max_concurrent_instances: MAX_CONC,
    prewarm_instances: MIN_IDLE,
    min_idle_instances: MIN_IDLE,
    max_call_duration: Some(Duration::from_millis(120)),
    ..WasmResourceLimits::default()
  };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = common::build_prewarm_and_fault_probe_plugin_wasm("apply-probe", "work-gate");
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("replenish-probe").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp =
    loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["apply-probe", "work-gate"]), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let fiber = ctx.components().use_component_with(comp, Arc::new(()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");
  assert_eq!(apply_count.load(Ordering::SeqCst), MIN_IDLE);
  assert_eq!(handle.pool_metrics().idle_instances, MIN_IDLE);

  let wait_for_idle = |expected_applies: usize| {
    let handle = handle.clone();
    let apply_count = Arc::clone(&apply_count);
    let apply_notify = Arc::clone(&apply_notify);
    async move {
      common::wait_until(&apply_notify, Duration::from_secs(5), "timed out waiting for async pool replenishment apply", || apply_count.load(Ordering::SeqCst) >= expected_applies).await;
      tokio::time::timeout(Duration::from_secs(5), async {
        loop {
          let metrics = handle.pool_metrics();
          if metrics.idle_instances == MIN_IDLE && metrics.active_instances == 0 {
            break;
          }
          tokio::task::yield_now().await;
        }
      })
      .await
      .expect("timed out waiting for async pool replenishment");
    }
  };

  // 1. Trigger a guest trap (`unreachable`) and verify async replenishment restores MIN_IDLE.
  let trap_err = handle.call_service("svc", "trap", b"T".to_vec()).await.unwrap_err();
  assert!(matches!(trap_err.trap_kind(), Some(WasmTrapKind::Unreachable)));
  wait_for_idle(MIN_IDLE + 1).await;
  assert_eq!(apply_count.load(Ordering::SeqCst), MIN_IDLE + 1);
  assert_eq!(handle.pool_metrics().idle_instances, MIN_IDLE);
  assert_eq!(handle.pool_metrics().available_permits, MAX_CONC);
  assert!(loader.metrics_snapshot().allocator.unwrap().component_instances <= MAX_CONC as u64);

  // 2. Trigger a wall-clock call timeout and verify async replenishment restores MIN_IDLE again.
  let timeout_err = handle.call_service("svc", "slow", b"S".to_vec()).await.unwrap_err();
  assert!(matches!(timeout_err.trap_kind(), Some(WasmTrapKind::CallTimedOut { .. })));
  wait_for_idle(MIN_IDLE + 2).await;
  assert_eq!(apply_count.load(Ordering::SeqCst), MIN_IDLE + 2);
  assert_eq!(handle.pool_metrics().idle_instances, MIN_IDLE);
  assert_eq!(handle.pool_metrics().available_permits, MAX_CONC);
  assert!(loader.metrics_snapshot().allocator.unwrap().component_instances <= MAX_CONC as u64);

  // 3. Subsequent calls hit the replenished warm instances without any additional apply().
  assert_eq!(handle.call_service("svc", "ok", b"ping".to_vec()).await.unwrap(), b"ping");
  assert_eq!(apply_count.load(Ordering::SeqCst), MIN_IDLE + 2);

  fiber.dispose().await.unwrap();
  assert_eq!(loader.metrics_snapshot().allocator.unwrap().component_instances, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plugin_disposal_cancels_in_flight_replenishment_without_leaking_instances() {
  use cordis_core::FiberOptions;

  let ctx = Context::new();
  let apply_count = Arc::new(AtomicUsize::new(0));
  let replenish_started = Arc::new(Notify::new());
  let ac = Arc::clone(&apply_count);
  let rs = Arc::clone(&replenish_started);
  ctx
    .provide_named(
      "apply-gate",
      Arc::new(WasmRpcService::new("apply-gate", move |_method, _payload| {
        let ac = Arc::clone(&ac);
        let rs = Arc::clone(&rs);
        Box::pin(async move {
          let n = ac.fetch_add(1, Ordering::SeqCst) + 1;
          if n > 2 {
            rs.notify_one();
            std::future::pending::<()>().await;
          }
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();
  ctx.provide_named("work-gate", Arc::new(WasmRpcService::new_sync("work-gate", |_m, p| Ok(p)))).unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 2, prewarm_instances: 2, min_idle_instances: 2, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = common::build_prewarm_and_fault_probe_plugin_wasm("apply-gate", "work-gate");
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("dispose-replenish").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp =
    loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["apply-gate", "work-gate"]), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let fiber = ctx.components().use_component_with(comp, Arc::new(()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");
  assert_eq!(handle.pool_metrics().idle_instances, 2);

  // Trigger a trap so background replenishment starts and parks inside `apply-gate`.
  let err = handle.call_service("svc", "trap", b"T".to_vec()).await.unwrap_err();
  assert!(matches!(err.trap_kind(), Some(WasmTrapKind::Unreachable)));
  tokio::time::timeout(Duration::from_secs(5), replenish_started.notified()).await.expect("replenishment task did not start");
  assert_eq!(handle.pool_metrics().active_instances, 1);
  assert_eq!(handle.pool_metrics().idle_instances, 1);

  // Disposing the plugin must immediately cancel the blocked replenishment task and leak zero instances.
  tokio::time::timeout(Duration::from_secs(5), fiber.dispose()).await.expect("plugin disposal hung on in-flight replenishment").unwrap();
  assert_eq!(handle.health(), WasmPluginHealth::Disposed);
  assert_eq!(handle.pool_metrics().idle_instances, 0);
  assert_eq!(loader.metrics_snapshot().allocator.unwrap().component_instances, 0);
}
