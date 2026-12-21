use super::cache::InFlightCompileGuard;
use super::*;
use crate::error::WasmHostError;
use crate::limits::WasmResourceLimits;
use crate::manifest::WasmPluginManifest;
use crate::signature::WasmTrustPolicy;
use cordis_core::{Context, Inject, blake3_hash};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

fn minimal_component_bytes(tag: u8) -> Vec<u8> {
    let wat = format!(
        r#"
(component
  (core module $m
(memory (export "memory") 1)
(func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))
(func (export "init") (param i32 i32) (result i32)
  (i32.store (i32.const 256) (i32.const 0))
  (i32.store (i32.const 260) (i32.const 0))
  (i32.store (i32.const 264) (i32.const {tag}))
  (i32.const 256)
)
(func (export "on-event") (param i32 i32 i32 i32) (result i32)
  (i32.store (i32.const 256) (i32.const 0))
  (i32.store (i32.const 260) (i32.const 0))
  (i32.store (i32.const 264) (i32.const 0))
  (i32.const 256)
)
(func (export "dispose") (result i32)
  (i32.store (i32.const 256) (i32.const 0))
  (i32.const 256)
)
  )
  (core instance $i (instantiate $m))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "realloc" (core func $realloc))
  (func $init (param "config" (list u8)) (result (result (list u8) (error string)))
(canon lift (core func $i "init") (memory $mem) (realloc $realloc)))
  (func $on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
(canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
  (func $dispose (result (result (error string)))
(canon lift (core func $i "dispose") (memory $mem) (realloc $realloc)))
  (instance $lc
(export "init" (func $init))
(export "on-event" (func $on_event))
(export "dispose" (func $dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lc))
)
"#
    );
    wat::parse_str(&wat).expect("valid minimal component WAT")
}

#[test]
fn component_lru_cache_evicts_least_recently_used_and_supports_remove_and_clear() {
    let loader = WasmPluginLoader::new(WasmResourceLimits {
        max_cached_components: 2,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let a = minimal_component_bytes(1);
    let b = minimal_component_bytes(2);
    let c = minimal_component_bytes(3);

    loader.compile_bytes("a", &a).unwrap();
    loader.compile_bytes("b", &b).unwrap();
    assert_eq!(loader.cached_component_count(), 2);

    // Touch `a` so `b` becomes LRU.
    loader.compile_bytes("a-hit", &a).unwrap();
    // Insert `c` -> evicts `b`, keeping `a` and `c`.
    loader.compile_bytes("c", &c).unwrap();
    assert_eq!(loader.cached_component_count(), 2);

    // `b` was evicted, so explicit eviction of `b` returns false while `a` returns true.
    assert!(!loader.evict_cached_component(&b));
    assert!(loader.evict_cached_component(&a));
    assert_eq!(loader.cached_component_count(), 1);

    loader.clear_component_cache();
    assert_eq!(loader.cached_component_count(), 0);
}

#[test]
fn default_loader_verifies_inline_ml_dsa_65_manifest_signature_without_custom_verifier() {
    use crate::signature::sign_manifest_ml_dsa_65_signature;
    use cordis_core::integrity::MlDsa65Keypair;

    let kp = MlDsa65Keypair::generate().unwrap();
    let wasm_bytes = minimal_component_bytes(7);
    let base_manifest = WasmPluginManifest::new("inline-signed-plugin")
        .with_inject(["logger"])
        .with_allowed_events(["ping"]);
    let sig =
        sign_manifest_ml_dsa_65_signature(kp.secret_key(), &wasm_bytes, &base_manifest).unwrap();
    let manifest = base_manifest.with_signature(sig);

    // Loader constructed via `WasmPluginLoader::new` with a trusted key (NO `with_signature_verifier`).
    let loader = WasmPluginLoader::new(WasmResourceLimits::default())
        .unwrap()
        .with_trusted_key(kp.public_key().clone());

    let compiled = loader
        .compile_bytes_with_manifest(&manifest, &wasm_bytes)
        .expect("default loader must verify inline ml-dsa-65 signature");
    assert_eq!(compiled.name(), "inline-signed-plugin");
    assert_eq!(compiled.signer_key_id(), Some(kp.public_key().key_id()));

    // Tampered bytes must be rejected.
    let tampered = minimal_component_bytes(8);
    let err = loader
        .compile_bytes_with_manifest(&manifest, &tampered)
        .err()
        .expect("tampered bytes must fail inline ml-dsa-65 verification");
    assert!(matches!(err, WasmHostError::IntegrityMismatch { .. }));

    // Replaying the same signature under a different name or escalated capability must fail.
    let mut renamed_manifest = manifest.clone();
    renamed_manifest.name = "replayed-plugin".to_owned();
    assert!(matches!(
        loader.compile_bytes_with_manifest(&renamed_manifest, &wasm_bytes),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));

    let mut escalated_manifest = manifest.clone();
    escalated_manifest.inject.insert("http".to_owned());
    assert!(matches!(
        loader.compile_bytes_with_manifest(&escalated_manifest, &wasm_bytes),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));

    // Untrusted key under Strict policy must be rejected.
    let untrusted_loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap();
    let untrusted_err = untrusted_loader
        .compile_bytes_with_manifest(&manifest, &wasm_bytes)
        .err()
        .expect("untrusted key must be rejected under strict policy");
    assert!(matches!(
        untrusted_err,
        WasmHostError::IntegrityMismatch { .. }
    ));
}

fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "\\{b:02x}");
    }
    out
}

/// Builds a Component Model `.wasm` binary that subscribes to `topic` during `init`
/// and forwards every `on-event` call to `service#call(service_name, event_name, payload)`.
fn subscribing_rpc_component_bytes(topic: &str, service_name: &str) -> Vec<u8> {
    let topic_hex = escape_wat_bytes(topic.as_bytes());
    let topic_len = topic.len();
    let svc_hex = escape_wat_bytes(service_name.as_bytes());
    let svc_len = service_name.len();

    let wat = format!(
        r#"
(component
  (import "cordis:plugin/events@0.1.0" (instance $events
(export "subscribe" (func (param "event-name" string) (result (result u64 (error string)))))
  ))
  (import "cordis:plugin/service@0.1.0" (instance $svc
(export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))

  (core module $mem_mod
(memory (export "memory") 2)
(global $bump (mut i32) (i32.const 4096))
(func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
  (local $ptr i32)
  (local $mask i32)
  (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
  (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
  (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
  (local.get $ptr)
)
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $events "subscribe" (func $ev_sub))
  (core func $core_ev_sub (canon lower (func $ev_sub) (memory $memory) (realloc $realloc)))

  (alias export $svc "call" (func $svc_call))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
(import "env" "memory" (memory 2))
(import "env" "ev_sub" (func $ev_sub (param i32 i32 i32)))
(import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))

(data (i32.const 64) "{topic_hex}")
(data (i32.const 192) "{svc_hex}")

(func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
  (call $ev_sub (i32.const 64) (i32.const {topic_len}) (i32.const 512))
  (i32.store (i32.const 256) (i32.const 0))
  (i32.store (i32.const 260) (i32.const 0))
  (i32.store (i32.const 264) (i32.const 0))
  (i32.const 256)
)

(func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
  (call $svc_call
    (i32.const 192) (i32.const {svc_len})
    (local.get $ev_ptr) (local.get $ev_len)
    (local.get $payload_ptr) (local.get $payload_len)
    (i32.const 256)
  )
  (i32.const 256)
)

(func (export "dispose") (result i32)
  (i32.store (i32.const 256) (i32.const 0))
  (i32.const 256)
)
  )

  (core instance $impl_inst (instantiate $impl_mod
(with "env" (instance
  (export "memory" (memory $memory))
  (export "ev_sub" (func $core_ev_sub))
  (export "svc_call" (func $core_svc_call))
))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
(canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
(canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
(canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
(export "init" (func $lifted_init))
(export "on-event" (func $lifted_on_event))
(export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
    );
    wat::parse_str(&wat).expect("valid subscribing rpc component WAT")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cold_compile_bytes_async_deduplicates_singleflight() {
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let bytes = minimal_component_bytes(42);

    let barrier = Arc::new(tokio::sync::Barrier::new(4));
    let mut tasks = tokio::task::JoinSet::new();
    for idx in 0..4usize {
        let loader = loader.clone();
        let bytes = bytes.clone();
        let barrier = Arc::clone(&barrier);
        tasks.spawn(async move {
            barrier.wait().await;
            loader
                .compile_bytes_async(format!("singleflight-{idx}"), bytes)
                .await
        });
    }

    let mut compiled = Vec::with_capacity(4);
    while let Some(res) = tasks.join_next().await {
        compiled.push(res.expect("task joined").expect("compile ok"));
    }

    assert_eq!(loader.compile_count.load(Ordering::Acquire), 1);
    assert_eq!(loader.cached_component_count(), 1);
    assert!(loader.lock_in_flight().is_empty());
    for item in &compiled[1..] {
        assert!(Arc::ptr_eq(&compiled[0].plugin_pre, &item.plugin_pre));
        assert_eq!(compiled[0].digest(), item.digest());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn singleflight_cleans_up_in_flight_on_failure_and_cancellation() {
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // 1. Failure cleanup: concurrent invalid compiles all error and leave `in_flight` empty.
    let invalid_bytes = b"\0asm\x0d\x00\x01\x00invalid-component".to_vec();
    let (r1, r2) = tokio::join!(
        loader.compile_bytes_async("bad-1", invalid_bytes.clone()),
        loader.compile_bytes_async("bad-2", invalid_bytes.clone()),
    );
    assert!(r1.is_err());
    assert!(r2.is_err());
    assert!(loader.lock_in_flight().is_empty());

    // 2. Cancellation cleanup: drop a leading in-flight guard while a waiter is subscribed;
    //    the waiter observes channel close, retries as leader, and succeeds cleanly.
    let valid_bytes = minimal_component_bytes(55);
    let digest = blake3_hash(&valid_bytes);
    let (tx, _rx) = watch::channel(None);
    loader.lock_in_flight().insert(digest, tx.clone());
    let guard = InFlightCompileGuard {
        map: Arc::clone(&loader.in_flight),
        digest,
        tx,
        active: true,
    };

    let waiter_loader = loader.clone();
    let waiter_bytes = valid_bytes.clone();
    let waiter = tokio::spawn(async move {
        waiter_loader
            .compile_bytes_async("waiter-after-cancel", waiter_bytes)
            .await
    });
    tokio::task::yield_now().await;

    // Simulate leader cancellation by dropping the guard (and its sender).
    drop(guard);

    let compiled = waiter
        .await
        .expect("waiter joined")
        .expect("waiter must retry and compile after leader cancellation");
    assert_eq!(compiled.digest(), digest);
    assert!(loader.lock_in_flight().is_empty());
    assert_eq!(loader.cached_component_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compile_with_manifest_async_verifies_blake3_and_sha256() {
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let bytes = minimal_component_bytes(99);
    let blake3_hex = blake3_hash(&bytes).to_hex();
    let sha256_str = sha256_hex(&bytes);

    // Valid expected_blake3 + expected_sha256
    let manifest_both = WasmPluginManifest::new("both-pins")
        .with_expected_blake3(blake3_hex.clone())
        .with_expected_sha256(sha256_str.clone());
    let compiled = loader
        .compile_bytes_with_manifest_async(&manifest_both, bytes.clone())
        .await
        .expect("valid blake3 + sha256 manifest must compile");
    assert_eq!(compiled.name(), "both-pins");

    // Mismatched expected_blake3
    let wrong_blake3 = "0".repeat(64);
    let manifest_bad_b3 = WasmPluginManifest::new("bad-b3").with_expected_blake3(wrong_blake3);
    let err = loader
        .compile_bytes_with_manifest_async(&manifest_bad_b3, bytes.clone())
        .await
        .err()
        .expect("mismatched expected_blake3 must fail");
    assert!(matches!(err, WasmHostError::DigestMismatch { .. }));

    // Mismatched expected_sha256
    let wrong_sha256 = "f".repeat(64);
    let manifest_bad_sha = WasmPluginManifest::new("bad-sha").with_expected_sha256(wrong_sha256);
    let err = loader
        .compile_bytes_with_manifest_async(&manifest_bad_sha, bytes.clone())
        .await
        .err()
        .expect("mismatched expected_sha256 must fail");
    assert!(matches!(err, WasmHostError::IntegrityMismatch { .. }));

    // File-based async manifest verification
    let tmp_path = std::env::temp_dir().join(format!(
        "cordis-loader-async-manifest-{}.wasm",
        std::process::id()
    ));
    std::fs::write(&tmp_path, &bytes).unwrap();
    let compiled_file = loader
        .compile_file_with_manifest_async(&tmp_path, &manifest_both)
        .await
        .expect("compile_file_with_manifest_async must succeed");
    assert_eq!(compiled_file.digest(), compiled.digest());
    let _ = std::fs::remove_file(&tmp_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn call_event_bytes_invokes_guest_without_cloning_payload() {
    use crate::host::WasmRpcService;
    use cordis_core::{FiberOptions, FiberSnapshot};

    let ctx = Context::new();
    ctx.provide_named(
        "echo",
        Arc::new(WasmRpcService::new("echo", |_method, payload| {
            Box::pin(async move { Ok(payload) })
        })),
    )
    .unwrap();

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["ping"]);
    let bytes = subscribing_rpc_component_bytes("ping", "echo");
    let compiled = loader
        .compile_bytes_async("echo-plugin", bytes)
        .await
        .unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from_names(["echo"]),
        Some(observer.clone()),
    );

    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(()), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    let handle = observer.latest_handle().expect("handle");
    let payload = b"borrowed-payload".to_vec();
    let resp = handle.call_event_bytes("ping", &payload).await.unwrap();
    assert_eq!(resp, payload);

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribed_event_delivery_runs_concurrently_up_to_max_instances() {
    use crate::host::WasmRpcService;
    use cordis_core::{FiberOptions, FiberSnapshot};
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
        ctx.provide_named(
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

    let loader = WasmPluginLoader::new(WasmResourceLimits {
        max_concurrent_instances: 4,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_events(["job"]);
    let bytes = subscribing_rpc_component_bytes("job", "work");
    let compiled = loader
        .compile_bytes_async("concurrent-sub", bytes)
        .await
        .unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from_names(["work"]),
        Some(observer.clone()),
    );

    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(()), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    for i in 0u8..4 {
        ctx.events().emit_raw("job", Arc::from(vec![i])).unwrap();
    }

    tokio::time::timeout(Duration::from_secs(5), done_notify.notified())
        .await
        .expect("all 4 concurrent deliveries must meet at the 4-party barrier");
    assert_eq!(peak.load(Ordering::Acquire), 4);
    assert_eq!(completed.load(Ordering::Acquire), 4);

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribed_event_delivery_is_strictly_serial_when_max_instances_is_one() {
    use crate::host::WasmRpcService;
    use cordis_core::{FiberOptions, FiberSnapshot};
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
        ctx.provide_named(
            "serial",
            Arc::new(WasmRpcService::new("serial", move |_method, payload| {
                let active = Arc::clone(&active);
                let peak = Arc::clone(&peak);
                let order = Arc::clone(&order);
                let done_notify = Arc::clone(&done_notify);
                Box::pin(async move {
                    let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
                    peak.fetch_max(cur, Ordering::AcqRel);
                    tokio::time::sleep(Duration::from_millis(5)).await;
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

    let loader = WasmPluginLoader::new(WasmResourceLimits {
        max_concurrent_instances: 1,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_events(["fifo"]);
    let bytes = subscribing_rpc_component_bytes("fifo", "serial");
    let compiled = loader
        .compile_bytes_async("serial-sub", bytes)
        .await
        .unwrap();
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from_names(["serial"]),
        Some(observer.clone()),
    );

    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(()), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    for i in 0u8..4 {
        ctx.events().emit_raw("fifo", Arc::from(vec![i])).unwrap();
    }

    tokio::time::timeout(Duration::from_secs(5), done_notify.notified())
        .await
        .expect("serial deliveries must finish");
    assert_eq!(peak.load(Ordering::Acquire), 1);
    assert_eq!(*order.lock().unwrap(), vec![0, 1, 2, 3]);

    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribed_event_delivery_reports_errors_and_disposes_cleanly_while_in_flight() {
    use crate::host::WasmRpcService;
    use cordis_core::{FiberOptions, FiberSnapshot};
    use std::sync::atomic::AtomicUsize;

    // Part A: Error observation under concurrent delivery.
    let ctx = Context::new();
    ctx.provide_named(
        "fail_svc",
        Arc::new(WasmRpcService::new("fail_svc", |_method, _payload| {
            Box::pin(async move { Err("simulated delivery failure".to_owned()) })
        })),
    )
    .unwrap();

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

    let loader = WasmPluginLoader::new(WasmResourceLimits {
        max_concurrent_instances: 4,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_events(["err.ev"]);
    let bytes = subscribing_rpc_component_bytes("err.ev", "fail_svc");
    let compiled = loader.compile_bytes_async("err-sub", bytes).await.unwrap();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from_names(["fail_svc"]),
        Some(observer.clone()),
    );

    let fiber = ctx
        .components()
        .use_component_with(component, Arc::new(()), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);

    for i in 0u8..4 {
        ctx.events().emit_raw("err.ev", Arc::from(vec![i])).unwrap();
    }

    tokio::time::timeout(Duration::from_secs(5), err_notify.notified())
        .await
        .expect("all 4 delivery errors must be observed");
    assert_eq!(observer.error_count(), 4);
    fiber.dispose().await.unwrap();
    assert!(observer.drop_tracker().all_dropped());

    // Part B: Clean fiber disposal while 4 concurrent events are blocked in-flight.
    let ctx2 = Context::new();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let all_entered = Arc::new(tokio::sync::Notify::new());
    {
        let in_flight = Arc::clone(&in_flight);
        let all_entered = Arc::clone(&all_entered);
        ctx2.provide_named(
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
    let loader2 = WasmPluginLoader::new(WasmResourceLimits {
        max_concurrent_instances: 4,
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_allowed_events(["hang.ev"]);
    let compiled2 = loader2
        .compile_bytes_async("hang-sub", bytes2)
        .await
        .unwrap();
    let observer2 = WasmPluginObserver::new();
    let component2 = loader2.into_component_with_observer(
        compiled2,
        Inject::from_names(["hang_svc"]),
        Some(observer2.clone()),
    );

    let fiber2 = ctx2
        .components()
        .use_component_with(component2, Arc::new(()), FiberOptions::default())
        .unwrap();
    assert_eq!(fiber2.settle().await, FiberSnapshot::Active);

    for i in 0u8..4 {
        ctx2.events()
            .emit_raw("hang.ev", Arc::from(vec![i]))
            .unwrap();
    }

    tokio::time::timeout(Duration::from_secs(5), all_entered.notified())
        .await
        .expect("all 4 events must be in-flight concurrently");

    tokio::time::timeout(Duration::from_secs(5), fiber2.dispose())
        .await
        .expect("disposal must not hang with in-flight deliveries")
        .unwrap();
    assert!(observer2.drop_tracker().all_dropped());
}

#[tokio::test]
async fn loader_module_root_enforces_canonical_containment_in_sync_and_async_compile() {
    let pid = std::process::id();
    let base = std::env::temp_dir().join(format!("cordis-wasm-module-root-{pid}"));
    let _ = std::fs::remove_dir_all(&base);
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

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_module_root(&root_dir);
    assert_eq!(loader.module_root(), Some(root_dir.as_path()));

    let manifest = WasmPluginManifest::new("confined-plugin");

    // Valid paths (both absolute and relative to module_root) succeed in sync & async methods.
    loader
        .compile_file(&valid_path)
        .expect("sync compile_file inside module_root must succeed");
    loader
        .compile_file("plugins/valid.wasm")
        .expect("sync compile_file with relative path inside module_root must succeed");
    loader
        .compile_file_with_manifest(&valid_path, &manifest)
        .expect("sync compile_file_with_manifest inside module_root must succeed");
    loader
        .compile_file_async(&valid_path)
        .await
        .expect("async compile_file_async inside module_root must succeed");
    loader
        .compile_file_with_manifest_async("plugins/valid.wasm", &manifest)
        .await
        .expect("async compile_file_with_manifest_async inside module_root must succeed");

    // Escaping paths (../ traversal and absolute outside path) fail closed with CapabilityDenied.
    let mut escaping_paths = vec![
        std::path::PathBuf::from("../outside/escape.wasm"),
        outside_path.clone(),
    ];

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
                loader.compile_file(bad_path),
                Err(WasmHostError::CapabilityDenied(_))
            ),
            "sync compile_file must reject {} with CapabilityDenied",
            bad_path.display()
        );
        assert!(
            matches!(
                loader.compile_file_with_manifest(bad_path, &manifest),
                Err(WasmHostError::CapabilityDenied(_))
            ),
            "sync compile_file_with_manifest must reject {} with CapabilityDenied",
            bad_path.display()
        );
        assert!(
            matches!(
                loader.compile_file_async(bad_path).await,
                Err(WasmHostError::CapabilityDenied(_))
            ),
            "async compile_file_async must reject {} with CapabilityDenied",
            bad_path.display()
        );
        assert!(
            matches!(
                loader
                    .compile_file_with_manifest_async(bad_path, &manifest)
                    .await,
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
                    .compile_file_with_manifest_async(&disguised_link, &manifest)
                    .await,
                Err(WasmHostError::NativeAddonForbidden { .. })
            ),
            "symlink inside module_root pointing to .so must be rejected as NativeAddonForbidden"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn loader_module_root_confines_sidecar_sig_and_preserves_missing_signature() {
    use crate::signature::WasmSignatureEnvelope;
    use cordis_core::integrity::MlDsa65Keypair;

    let pid = std::process::id();
    let base = std::env::temp_dir().join(format!("cordis-wasm-sidecar-root-{pid}"));
    let _ = std::fs::remove_dir_all(&base);
    let root_dir = base.join("workspace");
    let outside_dir = base.join("outside");
    std::fs::create_dir_all(&root_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let wasm_bytes = minimal_component_bytes(19);
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trusted_key(kp.public_key().clone())
        .with_module_root(&root_dir);

    // 1. Missing .wasm.sig inside module_root must still return MissingSignature (sync & async).
    let missing_wasm = root_dir.join("missing.wasm");
    std::fs::write(&missing_wasm, &wasm_bytes).unwrap();
    let missing_manifest = WasmPluginManifest::new("missing");
    assert!(matches!(
        loader.compile_file(&missing_wasm),
        Err(WasmHostError::MissingSignature { .. })
    ));
    assert!(matches!(
        loader.compile_file_async(&missing_wasm).await,
        Err(WasmHostError::MissingSignature { .. })
    ));
    assert!(matches!(
        loader.compile_file_with_manifest(&missing_wasm, &missing_manifest),
        Err(WasmHostError::MissingSignature { .. })
    ));
    assert!(matches!(
        loader
            .compile_file_with_manifest_async(&missing_wasm, &missing_manifest)
            .await,
        Err(WasmHostError::MissingSignature { .. })
    ));

    // 2. Valid in-root .wasm.sig succeeds (sync & async).
    let valid_wasm = root_dir.join("valid.wasm");
    let valid_sig = WasmSignatureEnvelope::sidecar_path_for(&valid_wasm);
    std::fs::write(&valid_wasm, &wasm_bytes).unwrap();
    let valid_env =
        WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("valid".to_owned()))
            .unwrap();
    std::fs::write(&valid_sig, valid_env.to_postcard().unwrap()).unwrap();
    loader
        .compile_file(&valid_wasm)
        .expect("in-root signed wasm must succeed sync");
    loader
        .compile_file_async(&valid_wasm)
        .await
        .expect("in-root signed wasm must succeed async");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // 3. Symlinked .wasm.sig escaping module_root -> CapabilityDenied (sync & async).
        let escaped_wasm = root_dir.join("escaped.wasm");
        std::fs::write(&escaped_wasm, &wasm_bytes).unwrap();
        let outside_sig = outside_dir.join("escaped.wasm.sig");
        let escaped_env =
            WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("escaped".to_owned()))
                .unwrap();
        std::fs::write(&outside_sig, escaped_env.to_postcard().unwrap()).unwrap();
        symlink(
            &outside_sig,
            WasmSignatureEnvelope::sidecar_path_for(&escaped_wasm),
        )
        .unwrap();

        let escaped_manifest = WasmPluginManifest::new("escaped");
        assert!(matches!(
            loader.compile_file(&escaped_wasm),
            Err(WasmHostError::CapabilityDenied(_))
        ));
        assert!(matches!(
            loader.compile_file_async(&escaped_wasm).await,
            Err(WasmHostError::CapabilityDenied(_))
        ));
        assert!(matches!(
            loader.compile_file_with_manifest(&escaped_wasm, &escaped_manifest),
            Err(WasmHostError::CapabilityDenied(_))
        ));
        assert!(matches!(
            loader
                .compile_file_with_manifest_async(&escaped_wasm, &escaped_manifest)
                .await,
            Err(WasmHostError::CapabilityDenied(_))
        ));

        // 4. Symlinked .wasm.sig inside module_root pointing to non-.wasm.sig target -> CapabilityDenied.
        let bad_suffix_wasm = root_dir.join("bad-suffix.wasm");
        std::fs::write(&bad_suffix_wasm, &wasm_bytes).unwrap();
        let raw_target = root_dir.join("disguised.txt");
        let bad_suffix_env = WasmSignatureEnvelope::sign(
            kp.secret_key(),
            &wasm_bytes,
            Some("bad-suffix".to_owned()),
        )
        .unwrap();
        std::fs::write(&raw_target, bad_suffix_env.to_postcard().unwrap()).unwrap();
        symlink(
            &raw_target,
            WasmSignatureEnvelope::sidecar_path_for(&bad_suffix_wasm),
        )
        .unwrap();
        assert!(matches!(
            loader.compile_file(&bad_suffix_wasm),
            Err(WasmHostError::CapabilityDenied(_))
        ));
        assert!(matches!(
            loader.compile_file_async(&bad_suffix_wasm).await,
            Err(WasmHostError::CapabilityDenied(_))
        ));

        // 5. Symlinked .wasm.sig pointing to module_root itself -> CapabilityDenied.
        let root_link_wasm = root_dir.join("root-link.wasm");
        std::fs::write(&root_link_wasm, &wasm_bytes).unwrap();
        symlink(
            &root_dir,
            WasmSignatureEnvelope::sidecar_path_for(&root_link_wasm),
        )
        .unwrap();
        assert!(matches!(
            loader.compile_file(&root_link_wasm),
            Err(WasmHostError::CapabilityDenied(_))
        ));
        assert!(matches!(
            loader.compile_file_async(&root_link_wasm).await,
            Err(WasmHostError::CapabilityDenied(_))
        ));

        // 6. Broken symlink .wasm.sig -> CapabilityDenied.
        let broken_link_wasm = root_dir.join("broken-link.wasm");
        std::fs::write(&broken_link_wasm, &wasm_bytes).unwrap();
        symlink(
            outside_dir.join("nonexistent.wasm.sig"),
            WasmSignatureEnvelope::sidecar_path_for(&broken_link_wasm),
        )
        .unwrap();
        assert!(matches!(
            loader.compile_file(&broken_link_wasm),
            Err(WasmHostError::CapabilityDenied(_))
        ));
        assert!(matches!(
            loader.compile_file_async(&broken_link_wasm).await,
            Err(WasmHostError::CapabilityDenied(_))
        ));
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn single_pass_manifest_verification_propagates_signer_key_id_and_rejects_tamper_and_untrusted()
 {
    use crate::signature::sign_manifest_ml_dsa_65_signature;
    use cordis_core::integrity::MlDsa65Keypair;

    let kp = MlDsa65Keypair::generate().unwrap();
    let expected_key_id = kp.public_key().key_id();
    let wasm_bytes = minimal_component_bytes(42);
    let expected_digest = blake3_hash(&wasm_bytes);

    let base_manifest = WasmPluginManifest::new("single-pass-manifest-plugin")
        .with_inject(["logger"])
        .with_allowed_events(["ping"]);
    let sig = sign_manifest_ml_dsa_65_signature(kp.secret_key(), &wasm_bytes, &base_manifest)
        .expect("sign manifest");
    let signed_manifest = base_manifest.with_signature(sig);

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trusted_key(kp.public_key().clone());

    // 1. Sync bytes path propagates digest and signer_key_id without duplicate decode.
    let compiled_sync = loader
        .compile_bytes_with_manifest(&signed_manifest, &wasm_bytes)
        .unwrap();
    assert_eq!(compiled_sync.digest(), expected_digest);
    assert_eq!(compiled_sync.signer_key_id(), Some(expected_key_id));

    // 2. Async bytes path propagates digest and signer_key_id.
    let compiled_async = loader
        .compile_bytes_with_manifest_async(&signed_manifest, wasm_bytes.clone())
        .await
        .unwrap();
    assert_eq!(compiled_async.digest(), expected_digest);
    assert_eq!(compiled_async.signer_key_id(), Some(expected_key_id));

    // 3. Sync & async file paths propagate digest and signer_key_id.
    let dir = std::env::temp_dir().join(format!(
        "cordis-single-pass-manifest-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let wasm_path = dir.join("plugin.wasm");
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let file_loader = loader.clone().with_module_root(&dir);
    let compiled_file_sync = file_loader
        .compile_file_with_manifest(&wasm_path, &signed_manifest)
        .unwrap();
    assert_eq!(compiled_file_sync.digest(), expected_digest);
    assert_eq!(compiled_file_sync.signer_key_id(), Some(expected_key_id));

    let compiled_file_async = file_loader
        .compile_file_with_manifest_if_changed_async(&wasm_path, &signed_manifest, None)
        .await
        .unwrap()
        .expect("must compile when skip_if_digest is None");
    assert_eq!(compiled_file_async.digest(), expected_digest);
    assert_eq!(compiled_file_async.signer_key_id(), Some(expected_key_id));

    // 4. Tampered bytes fail with IntegrityMismatch and record wasm.rejected on ledger.
    let mut tampered_bytes = wasm_bytes.clone();
    tampered_bytes.push(0x00);
    let ledger_before = loader.ledger_len();
    assert!(matches!(
        loader.compile_bytes_with_manifest(&signed_manifest, &tampered_bytes),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));
    assert_eq!(loader.ledger_len(), ledger_before + 1);
    assert!(matches!(
        loader
            .compile_bytes_with_manifest_async(&signed_manifest, tampered_bytes)
            .await,
        Err(WasmHostError::IntegrityMismatch { .. })
    ));
    assert_eq!(loader.ledger_len(), ledger_before + 2);

    // 5. Untrusted key fails with IntegrityMismatch and records wasm.rejected.
    let untrusted_loader = WasmPluginLoader::with_defaults().unwrap();
    assert!(matches!(
        untrusted_loader.compile_bytes_with_manifest(&signed_manifest, &wasm_bytes),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));
    assert_eq!(untrusted_loader.ledger_len(), 1);
    assert!(untrusted_loader.verify_ledger().is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn lazy_module_root_cache_shares_across_clones_does_not_cache_missing_root_and_blocks_escapes()
 {
    let base = std::env::temp_dir().join(format!(
        "cordis-lazy-module-root-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let missing_root = base.join("delayed-root");
    let other_root = base.join("other-root");
    let outside_dir = base.join("outside");
    std::fs::create_dir_all(&other_root).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let wasm_bytes = minimal_component_bytes(77);
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_module_root(&missing_root);
    let cloned_loader = loader.clone();

    // 1. Before any load, cache is empty and clones share the same Arc<OnceLock<PathBuf>>.
    assert!(loader.canonical_module_root.get().is_none());
    assert!(Arc::ptr_eq(
        &loader.canonical_module_root,
        &cloned_loader.canonical_module_root
    ));

    // 2. Missing root fails with CapabilityDenied and MUST NOT cache the error.
    let plugin_path = missing_root.join("ok.wasm");
    assert!(matches!(
        loader.compile_file(&plugin_path),
        Err(WasmHostError::CapabilityDenied(_))
    ));
    assert!(loader.canonical_module_root.get().is_none());
    assert!(matches!(
        cloned_loader.compile_file_async(&plugin_path).await,
        Err(WasmHostError::CapabilityDenied(_))
    ));
    assert!(cloned_loader.canonical_module_root.get().is_none());

    // 3. Creating the root directory later allows retry to succeed and populates the shared cache.
    std::fs::create_dir_all(&missing_root).unwrap();
    std::fs::write(&plugin_path, &wasm_bytes).unwrap();
    let expected_canonical = std::fs::canonicalize(&missing_root).unwrap();

    loader.compile_file(&plugin_path).unwrap();
    assert_eq!(
        loader.canonical_module_root.get(),
        Some(&expected_canonical)
    );
    assert_eq!(
        cloned_loader.canonical_module_root.get(),
        Some(&expected_canonical)
    );

    // Async load reuses the cached canonical root cleanly.
    cloned_loader
        .compile_file_async(&plugin_path)
        .await
        .unwrap();

    // 4. Calling with_module_root resets the cache on the new loader without mutating the original.
    let rebound_loader = loader.clone().with_module_root(&other_root);
    assert!(rebound_loader.canonical_module_root.get().is_none());
    assert!(!Arc::ptr_eq(
        &loader.canonical_module_root,
        &rebound_loader.canonical_module_root
    ));
    assert_eq!(
        loader.canonical_module_root.get(),
        Some(&expected_canonical)
    );

    let other_plugin = other_root.join("other.wasm");
    std::fs::write(&other_plugin, &wasm_bytes).unwrap();
    rebound_loader
        .compile_file_async(&other_plugin)
        .await
        .unwrap();
    assert_eq!(
        rebound_loader.canonical_module_root.get(),
        Some(&std::fs::canonicalize(&other_root).unwrap())
    );

    // 5. Symlink escape outside module_root is STILL rejected even after canonical_module_root is cached.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside_wasm = outside_dir.join("escape.wasm");
        std::fs::write(&outside_wasm, &wasm_bytes).unwrap();
        let escape_link = missing_root.join("escape.wasm");
        symlink(&outside_wasm, &escape_link).unwrap();

        assert!(matches!(
            loader.compile_file(&escape_link),
            Err(WasmHostError::CapabilityDenied(_))
        ));
        assert!(matches!(
            cloned_loader.compile_file_async(&escape_link).await,
            Err(WasmHostError::CapabilityDenied(_))
        ));
    }

    let _ = std::fs::remove_dir_all(&base);
}
