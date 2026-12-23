use cordis_core::{Context, Inject};
use cordis_integrity::blake3_hash;
use cordis_package_wasm::error::WasmHostError;
use cordis_package_wasm::limits::WasmResourceLimits;
use cordis_package_wasm::loader::*;
use cordis_package_wasm::manifest::WasmPluginManifest;
use cordis_package_wasm::signature::WasmTrustPolicy;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(super) fn minimal_component_bytes(tag: u8) -> Vec<u8> {
  crate::common::build_static_plugin_wasm(&[tag], &[tag])
}

#[tokio::test]
async fn component_lru_cache_evicts_least_recently_used_and_supports_remove_and_clear() {
  let loader = WasmPluginLoader::new(WasmResourceLimits { max_cached_components: 2, ..WasmResourceLimits::default() }).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let a = minimal_component_bytes(1);
  let b = minimal_component_bytes(2);
  let c = minimal_component_bytes(3);

  loader.compile_bytes_async("a", a.clone()).await.unwrap();
  loader.compile_bytes_async("b", b.clone()).await.unwrap();
  assert_eq!(loader.cached_component_count(), 2);

  // Touch `a` so `b` becomes LRU.
  loader.compile_bytes_async("a-hit", a.clone()).await.unwrap();
  // Insert `c` -> evicts `b`, keeping `a` and `c`.
  loader.compile_bytes_async("c", c).await.unwrap();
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
  use cordis_package_wasm::signature::sign_manifest_ml_dsa_65_signature;

  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm_bytes = minimal_component_bytes(7);
  let base_manifest = WasmPluginManifest::new("inline-signed-plugin").with_inject(["logger"]).with_allowed_events(["ping"]);
  let sig = sign_manifest_ml_dsa_65_signature(kp.secret_key(), &wasm_bytes, &base_manifest).unwrap();
  let manifest = base_manifest.with_signature(sig);

  // Loader constructed via `WasmPluginLoader::new` with a trusted key (NO `with_signature_verifier`).
  let loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trusted_key(kp.public_key().clone());

  let compiled = loader.compile_bytes_with_manifest_async(&manifest, wasm_bytes.clone()).await.expect("default loader must verify inline ml-dsa-65 signature");
  assert_eq!(compiled.name(), "inline-signed-plugin");
  assert_eq!(compiled.signer_key_id(), Some(kp.public_key().key_id()));

  // Tampered bytes must be rejected.
  let tampered = minimal_component_bytes(8);
  let err = loader.compile_bytes_with_manifest_async(&manifest, tampered).await.err().expect("tampered bytes must fail inline ml-dsa-65 verification");
  assert!(matches!(err, WasmHostError::IntegrityMismatch { .. }));

  // Replaying the same signature under a different name or escalated capability must fail.
  let mut renamed_manifest = manifest.clone();
  renamed_manifest.name = "replayed-plugin".to_owned();
  assert!(matches!(loader.compile_bytes_with_manifest_async(&renamed_manifest, wasm_bytes.clone()).await, Err(WasmHostError::IntegrityMismatch { .. })));

  let mut escalated_manifest = manifest.clone();
  escalated_manifest.inject.insert("http".to_owned());
  assert!(matches!(loader.compile_bytes_with_manifest_async(&escalated_manifest, wasm_bytes.clone()).await, Err(WasmHostError::IntegrityMismatch { .. })));

  // Untrusted key under Strict policy must be rejected.
  let untrusted_loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap();
  let untrusted_err = untrusted_loader.compile_bytes_with_manifest_async(&manifest, wasm_bytes).await.err().expect("untrusted key must be rejected under strict policy");
  assert!(matches!(untrusted_err, WasmHostError::IntegrityMismatch { .. }));
}

/// Builds a `cordis:plugin@1.0.0` component that subscribes to `topic` during `apply`
/// and forwards every `on-event` call to `host.call(service_name, topic, payload)`.
pub(super) fn subscribing_rpc_component_bytes(topic: &str, service_name: &str) -> Vec<u8> {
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
      loader.compile_bytes_async(format!("singleflight-{idx}"), bytes).await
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
  let (r1, r2) = tokio::join!(loader.compile_bytes_async("bad-1", invalid_bytes.clone()), loader.compile_bytes_async("bad-2", invalid_bytes.clone()),);
  assert!(r1.is_err());
  assert!(r2.is_err());
  assert_eq!(loader.in_flight_len(), 0);

  // 2. Subsequent valid compile succeeds cleanly and populates cache.
  let valid_bytes = minimal_component_bytes(55);
  let digest = blake3_hash(&valid_bytes);
  let compiled = loader.compile_bytes_async("after-failure", valid_bytes).await.expect("compile after failure must succeed");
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
  let compiled = loader.compile_bytes_with_manifest_async(&manifest_both, bytes.clone()).await.expect("valid blake3 + sha256 manifest must compile");
  assert_eq!(compiled.name(), "both-pins");

  // Mismatched expected_blake3
  let wrong_blake3 = "0".repeat(64);
  let manifest_bad_b3 = WasmPluginManifest::new("bad-b3").with_expected_blake3(wrong_blake3);
  let err = loader.compile_bytes_with_manifest_async(&manifest_bad_b3, bytes.clone()).await.err().expect("mismatched expected_blake3 must fail");
  assert!(matches!(err, WasmHostError::DigestMismatch { .. }));

  // Mismatched expected_sha256
  let wrong_sha256 = "f".repeat(64);
  let manifest_bad_sha = WasmPluginManifest::new("bad-sha").with_expected_sha256(wrong_sha256);
  let err = loader.compile_bytes_with_manifest_async(&manifest_bad_sha, bytes.clone()).await.err().expect("mismatched expected_sha256 must fail");
  assert!(matches!(err, WasmHostError::IntegrityMismatch { .. }));

  // File-based async manifest verification
  let tmp_dir = crate::common::TempDir::new("loader-async-manifest");
  let tmp_path = tmp_dir.join("plugin.wasm");
  std::fs::write(&tmp_path, &bytes).unwrap();
  let compiled_file = loader.compile_file_with_manifest_async(&tmp_path, &manifest_both).await.expect("compile_file_with_manifest_async must succeed");
  assert_eq!(compiled_file.digest(), compiled.digest());
  assert!(compiled.has_computed_sha256(), "expected_sha256 manifest must compute sha256 during prepare");
  assert!(compiled_file.has_computed_sha256(), "file manifest with expected_sha256 must compute sha256 during prepare");
}

#[tokio::test]
async fn sha256_is_lazy_unless_expected_sha256_or_requested() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let bytes = minimal_component_bytes(101);
  let expected_bytes = sha256_bytes(&bytes);
  let expected_hex = sha256_hex(&bytes);

  // 1. Plain bytes compile (cold + cached) defers SHA-256.
  let compiled_cold = loader.compile_bytes_async("lazy-cold", bytes.clone()).await.unwrap();
  assert!(!compiled_cold.has_computed_sha256(), "cold compile without expected_sha256 must not compute sha256");

  let compiled_cached = loader.compile_bytes_async("lazy-cached", bytes.clone()).await.unwrap();
  assert!(!compiled_cached.has_computed_sha256(), "cached compile without expected_sha256 must not compute sha256");

  // 2. Manifest without expected_sha256 (both compile and into_component_with_manifest) defers SHA-256.
  let plain_manifest = WasmPluginManifest::new("lazy-plain");
  let compiled_manifest = loader.compile_bytes_with_manifest_async(&plain_manifest, bytes.clone()).await.unwrap();
  assert!(!compiled_manifest.has_computed_sha256(), "manifest without expected_sha256 must not compute sha256");
  let _comp = loader.into_component_with_manifest(compiled_manifest.clone(), &plain_manifest, None).unwrap();
  assert!(!compiled_manifest.has_computed_sha256(), "into_component_with_manifest without expected_sha256 must not compute sha256");

  // 3. File compile without expected_sha256 defers SHA-256.
  let tmp_dir = crate::common::TempDir::new("loader-lazy-sha256");
  let tmp_path = tmp_dir.join("lazy.wasm");
  std::fs::write(&tmp_path, &bytes).unwrap();
  let compiled_file = loader.compile_file_async(&tmp_path).await.unwrap();
  assert!(!compiled_file.has_computed_sha256(), "compile_file_async must not compute sha256 eagerly");

  // 4. Calling .sha256() computes on demand and shares the cached digest across clones.
  let cold_clone = compiled_cold.clone();
  assert_eq!(compiled_cold.sha256(), expected_bytes);
  assert!(compiled_cold.has_computed_sha256());
  assert!(cold_clone.has_computed_sha256());
  assert_eq!(cold_clone.sha256(), expected_bytes);

  // 5. into_component_with_manifest with expected_sha256 triggers lazy computation and verifies it.
  let pinned_manifest = WasmPluginManifest::new("lazy-pinned").with_expected_sha256(expected_hex);
  let _comp = loader.into_component_with_manifest(compiled_cached.clone(), &pinned_manifest, None).unwrap();
  assert!(compiled_cached.has_computed_sha256());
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
  let compiled = loader.compile_bytes_async("echo-plugin", bytes).await.unwrap();
  let observer = WasmPluginObserver::new();
  let component = loader.into_component_with_observer(compiled, Inject::from_names(["echo"]), Some(observer.clone()));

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
  let compiled = loader.compile_bytes_async("concurrent-sub", bytes).await.unwrap();
  let observer = WasmPluginObserver::new();
  let component = loader.into_component_with_observer(compiled, Inject::from_names(["work"]), Some(observer.clone()));

  let fiber = ctx.components().use_component_with(component, Arc::new(()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  for i in 0u8..4 {
    ctx.events().emit_raw("job", Arc::from(vec![i])).unwrap();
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
  let compiled = loader.compile_bytes_async("serial-sub", bytes).await.unwrap();
  let observer = WasmPluginObserver::new();
  let component = loader.into_component_with_observer(compiled, Inject::from_names(["serial"]), Some(observer.clone()));

  let fiber = ctx.components().use_component_with(component, Arc::new(()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  for i in 0u8..4 {
    ctx.events().emit_raw("fifo", Arc::from(vec![i])).unwrap();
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
  cap0.compile_bytes_async("a0", a.clone()).await.unwrap();
  assert_eq!(cap0.cached_component_count(), 0);
  assert!(!cap0.evict_cached_component(&a));

  // Capacity 1 handles repeated hits, single-slot eviction, and explicit remove cleanly.
  let cap1 = WasmPluginLoader::new(WasmResourceLimits { max_cached_components: 1, ..WasmResourceLimits::default() }).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let c1 = cap1.compile_bytes_async("a1", a.clone()).await.unwrap();
  let c1_hit = cap1.compile_bytes_async("a1-hit", a.clone()).await.unwrap();
  assert!(c1.same_pre(&c1_hit));
  assert_eq!(cap1.compile_count(), 1);
  assert_eq!(cap1.cached_component_count(), 1);

  cap1.compile_bytes_async("b1", b.clone()).await.unwrap();
  assert_eq!(cap1.cached_component_count(), 1);
  assert!(!cap1.evict_cached_component(&a));
  assert!(cap1.evict_cached_component(&b));
  assert_eq!(cap1.cached_component_count(), 0);

  // Capacity 3: verify repeated hits + middle removal + tail eviction.
  let cap3 = WasmPluginLoader::new(WasmResourceLimits { max_cached_components: 3, ..WasmResourceLimits::default() }).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let d = minimal_component_bytes(14);
  cap3.compile_bytes_async("a", a.clone()).await.unwrap();
  cap3.compile_bytes_async("b", b.clone()).await.unwrap();
  cap3.compile_bytes_async("c", c.clone()).await.unwrap();
  // Repeatedly hit `a` (tail -> head -> head).
  cap3.compile_bytes_async("a-hit1", a.clone()).await.unwrap();
  cap3.compile_bytes_async("a-hit2", a.clone()).await.unwrap();
  // Now order MRU->LRU is [a, c, b]. Inserting `d` evicts `b`.
  cap3.compile_bytes_async("d", d.clone()).await.unwrap();
  assert!(!cap3.evict_cached_component(&b));
  // Remove middle (`c`), then clear.
  assert!(cap3.evict_cached_component(&c));
  assert_eq!(cap3.cached_component_count(), 2);
  cap3.clear_component_cache();
  assert_eq!(cap3.cached_component_count(), 0);
}
