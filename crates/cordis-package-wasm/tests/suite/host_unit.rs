use cordis_core::Context;
use cordis_package_wasm::host::{OutboundHostMatcher, WasmRpcService, Wire, format_capability_denial, format_capability_denial_with_source};
use cordis_package_wasm::limits::WasmResourceLimits;
use cordis_package_wasm::{CapabilitySource, WasmCapabilitySet, WasmHostError, WasmRpcCallerContext};
use std::collections::HashSet;
use std::sync::Arc;
use url::Url;

#[test]
fn outbound_host_matcher_exact_wildcard_port_and_scheme_rules() {
  let matcher = OutboundHostMatcher::compile(["api.example.com", "https://secure.example.org:8443", "*.cdn.example.net", "192.0.2.10:8080"]).expect("valid patterns compile");

  assert!(matcher.is_allowed(&Url::parse("https://api.example.com/v1").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("http://API.EXAMPLE.COM/v1").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://other.example.com/v1").unwrap()));

  assert!(matcher.is_allowed(&Url::parse("https://secure.example.org:8443/data").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("http://secure.example.org:8443/data").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://secure.example.org:9000/data").unwrap()));

  assert!(matcher.is_allowed(&Url::parse("https://img.cdn.example.net/a.png").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("https://a.b.cdn.example.net/a.png").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://cdn.example.net/a.png").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://evil-cdn.example.net/a.png").unwrap()));

  assert!(matcher.is_allowed(&Url::parse("http://192.0.2.10:8080/ping").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("http://192.0.2.10:8081/ping").unwrap()));

  let empty = OutboundHostMatcher::empty();
  assert!(empty.is_empty());
  assert!(!empty.is_allowed(&Url::parse("https://api.example.com").unwrap()));

  assert!(OutboundHostMatcher::compile(["*"]).is_err());
  assert!(OutboundHostMatcher::compile(["*."]).is_err());
  assert!(OutboundHostMatcher::compile(["   "]).is_err());

  assert!(matcher.is_allowed(&Url::parse("https://api.example.com./v1").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("https://API.EXAMPLE.COM./v1").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("https://IMG.CDN.EXAMPLE.NET./a.png").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://localhost/").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://localhost./").unwrap()));
}

#[test]
fn wire_service_registration_lookup_and_unserve_are_o1() {
  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();
  assert_eq!(wire.service_count(), 0);
  assert!(wire.get_service("demo").is_none());

  let svc = Arc::new(WasmRpcService::new_sync("demo", |_m, p| Ok(p)));
  let hijack = Arc::new(WasmRpcService::new_sync("demo", |_m, _p| Ok(b"hijacked".to_vec())));
  wire.try_serve(1, "demo", Arc::clone(&svc)).unwrap();
  assert_eq!(wire.service_count(), 1);
  assert!(wire.get_service("demo").is_some());

  // Second owner cannot overwrite or remove the first owner's service.
  let err = wire.try_serve(2, "demo", hijack).unwrap_err();
  assert!(err.contains("already registered"), "{err}");
  assert!(!wire.unserve_owned(2, "demo"));
  assert_eq!(wire.service_count(), 1);

  assert!(wire.unserve_owned(1, "demo"));
  assert_eq!(wire.service_count(), 0);
  assert!(wire.get_service("demo").is_none());
  assert!(!wire.unserve_owned(1, "demo"));
}

#[test]
fn format_capability_denial_includes_plugin_target_and_manifest_field() {
  let msg = format_capability_denial(Some("demo-plugin"), "outbound host", "evil.example.com", "allowed_outbound_hosts");
  assert!(msg.contains("capability denied"));
  assert!(msg.contains("demo-plugin"));
  assert!(msg.contains("evil.example.com"));
  assert!(msg.contains("allowed_outbound_hosts"));
}

#[test]
fn rpc_caller_context_for_plugin_denies_all_five_bridges_by_default_while_host_allows_all() {
  let url = Url::parse("https://api.example.com/v1").unwrap();

  let host = WasmRpcCallerContext::host();
  assert!(host.check_event_capability("any:event").is_ok());
  assert!(host.check_outbound_host(&url).is_ok());
  assert!(host.is_env_key_allowed("SECRET_KEY"));
  assert!(host.check_env_key("SECRET_KEY").is_ok());
  assert!(host.check_kv_store("sessions").is_ok());
  assert!(host.is_variable_allowed("db_token"));
  assert!(host.check_variable("db_token").is_ok());

  let plugin = WasmRpcCallerContext::for_plugin(42, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_plugin_name("untrusted-plugin");
  assert_eq!(plugin.capability_source(), CapabilitySource::Loader);

  let ev_err = plugin.check_event_capability("any:event").unwrap_err();
  assert!(ev_err.contains("WasmPluginLoader::with_allowed_events") && !ev_err.contains("add to manifest"), "{ev_err}");

  let http_err = plugin.check_outbound_host(&url).unwrap_err();
  assert!(http_err.contains("WasmPluginLoader::with_allowed_outbound_hosts") && !http_err.contains("add to manifest"), "{http_err}");

  assert!(!plugin.is_env_key_allowed("SECRET_KEY"));
  let env_err = plugin.check_env_key("SECRET_KEY").unwrap_err();
  assert!(env_err.contains("WasmPluginLoader::with_allowed_env") && !env_err.contains("add to manifest"), "{env_err}");

  let kv_err = plugin.check_kv_store("sessions").unwrap_err();
  assert!(kv_err.contains("WasmPluginLoader::with_allowed_kv_stores") && !kv_err.contains("add to manifest"), "{kv_err}");

  assert!(!plugin.is_variable_allowed("db_token"));
  let var_err = plugin.check_variable("db_token").unwrap_err();
  assert!(var_err.contains("WasmPluginLoader::with_allowed_variables") && !var_err.contains("add to manifest"), "{var_err}");

  let manifest_plugin = plugin.with_capability_source(CapabilitySource::Manifest);
  let manifest_kv_err = manifest_plugin.check_kv_store("sessions").unwrap_err();
  assert!(manifest_kv_err.contains("add to manifest `allowed_kv_stores`") && !manifest_kv_err.contains("WasmPluginLoader::"), "{manifest_kv_err}");
}

#[test]
fn wasm_capability_set_and_source_aware_denial_hints() {
  let empty = WasmCapabilitySet::deny_all();
  assert!(empty.allowed_events().is_empty());
  assert!(empty.allowed_outbound_hosts().is_empty());
  assert!(empty.allowed_env().is_empty());
  assert!(empty.allowed_kv_stores().is_empty());
  assert!(empty.allowed_variables().is_empty());
  assert!(empty.allowed_provides().is_empty());

  let invalid = WasmCapabilitySet::deny_all().with_allowed_outbound_hosts(["ftp://bad.example"]);
  assert!(matches!(invalid, Err(WasmHostError::InvalidManifest(_))));

  let configured = WasmCapabilitySet::deny_all()
    .with_allowed_events(["evt:one"])
    .with_allowed_outbound_hosts(["https://api.example.com"])
    .unwrap()
    .with_allowed_outbound_hosts(["https://*.cdn.example.com"])
    .unwrap()
    .with_allowed_env(["APP_ENV"])
    .with_allowed_kv_stores(["cache"])
    .with_allowed_variables(["region"])
    .with_allowed_provides(["custom:echo"]);

  assert!(configured.allowed_events().contains("evt:one"));
  assert!(configured.allowed_outbound_hosts().is_allowed(&Url::parse("https://api.example.com/v1").unwrap()));
  assert!(configured.allowed_outbound_hosts().is_allowed(&Url::parse("https://eu.cdn.example.com/asset").unwrap()));
  assert!(!configured.allowed_outbound_hosts().is_allowed(&Url::parse("https://evil.example.com/").unwrap()));
  assert!(configured.allowed_env().contains("APP_ENV"));
  assert!(configured.allowed_kv_stores().contains("cache"));
  assert!(configured.allowed_variables().contains("region"));
  assert!(configured.allowed_provides().contains("custom:echo"));

  let provide_loader_msg = format_capability_denial_with_source(Some("my-plugin"), "provided service", "custom:echo", "allowed_provides", CapabilitySource::Loader);
  assert!(provide_loader_msg.contains("WasmPluginLoader::with_allowed_provides") && !provide_loader_msg.contains("add to manifest"), "{provide_loader_msg}");

  let loader_msg = format_capability_denial_with_source(Some("my-plugin"), "variable", "secret_key", "allowed_variables", CapabilitySource::Loader);
  assert!(loader_msg.contains("WasmPluginLoader::with_allowed_variables") && !loader_msg.contains("add to manifest"), "{loader_msg}");

  let manifest_msg = format_capability_denial_with_source(Some("my-plugin"), "variable", "secret_key", "allowed_variables", CapabilitySource::Manifest);
  assert!(manifest_msg.contains("add to manifest `allowed_variables`") && !manifest_msg.contains("WasmPluginLoader::"), "{manifest_msg}");
}

#[test]
fn wire_service_epoch_bumps_on_mutations_only() {
  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();
  let e0 = wire.service_epoch();

  let svc_a = Arc::new(WasmRpcService::new_sync("svc", |_m, p| Ok(p)));
  let svc_b = Arc::new(WasmRpcService::new_sync("svc", |_m, _p| Ok(b"other".to_vec())));
  wire.try_serve(10, "svc", svc_a).unwrap();
  let e1 = wire.service_epoch();
  assert_eq!(e1, e0 + 1);

  // Colliding registration does not mutate or bump epoch.
  assert!(wire.try_serve(20, "svc", svc_b).is_err());
  assert_eq!(wire.service_epoch(), e1);

  // Wrong owner unserve does not mutate or bump epoch.
  assert!(!wire.unserve_owned(20, "svc"));
  assert_eq!(wire.service_epoch(), e1);

  // Owning unserve mutates and bumps epoch.
  assert!(wire.unserve_owned(10, "svc"));
  let e2 = wire.service_epoch();
  assert_eq!(e2, e1 + 1);

  // Repeating unserve on absent service does not bump epoch.
  assert!(!wire.unserve_owned(10, "svc"));
  assert_eq!(wire.service_epoch(), e2);
}

#[test]
fn wire_publish_delivers_to_wasm_and_raw_listeners_and_skips_when_empty() {
  use cordis_core::EventOptions;
  use cordis_package_wasm::WasmEvent;
  use std::sync::Mutex;

  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();

  // Publishing with zero listeners succeeds and returns 0 without error.
  assert_eq!(wire.publish(&ctx, "empty:topic", b"noop".to_vec(), 0).unwrap(), 0);

  let wasm_seen = Arc::new(Mutex::new(Vec::new()));
  let raw_seen = Arc::new(Mutex::new(Vec::new()));

  let ws = Arc::clone(&wasm_seen);
  let _d1 = ctx
    .events()
    .on::<WasmEvent, _>(
      move |env| {
        ws.lock().unwrap().push((env.event_name.clone(), env.payload.clone(), env.hops));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let rs = Arc::clone(&raw_seen);
  let _d2 = ctx
    .events()
    .on_raw(
      "shared:topic",
      move |payload| {
        rs.lock().unwrap().push(payload.to_vec());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let _ = wire.publish(&ctx, "shared:topic", b"hello-wire".to_vec(), 2).unwrap();
  assert_eq!(*wasm_seen.lock().unwrap(), vec![("shared:topic".to_owned(), b"hello-wire".to_vec(), 2)]);
  assert_eq!(*raw_seen.lock().unwrap(), vec![b"hello-wire".to_vec()]);
}

#[test]
fn wire_publish_with_zero_raw_listeners_and_raw_only_listeners_preserves_exact_delivery() {
  use cordis_core::EventOptions;
  use cordis_package_wasm::WasmEvent;
  use std::sync::Mutex;

  // Case 1: WasmEvent listener present, zero raw listeners on topic (large 64 KiB payload).
  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();
  let wasm_seen = Arc::new(Mutex::new(Vec::new()));
  let ws = Arc::clone(&wasm_seen);
  let wasm_disp = ctx
    .events()
    .on::<WasmEvent, _>(
      move |env| {
        ws.lock().unwrap().push((env.event_name.clone(), env.payload.len(), env.payload[0], env.payload[env.payload.len() - 1], env.hops));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let mut large = vec![0xABu8; 64 * 1024];
  large[0] = 0x11;
  *large.last_mut().unwrap() = 0x99;
  assert_eq!(ctx.events().listener_count("wasm-only:topic"), 0);
  let reached = wire.publish(&ctx, "wasm-only:topic", large.clone(), 3).unwrap();
  assert_eq!(reached, 0);
  assert_eq!(*wasm_seen.lock().unwrap(), vec![("wasm-only:topic".to_owned(), 64 * 1024, 0x11, 0x99, 3)]);
  wasm_disp.dispose_sync().unwrap();

  // Case 2: Raw listener present on topic, zero WasmEvent listeners.
  let raw_seen = Arc::new(Mutex::new(Vec::new()));
  let rs = Arc::clone(&raw_seen);
  let _raw_disp = ctx
    .events()
    .on_raw(
      "raw-only:topic",
      move |payload| {
        rs.lock().unwrap().push(payload.to_vec());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 0);
  assert_eq!(ctx.events().listener_count("raw-only:topic"), 1);
  let reached_raw = wire.publish(&ctx, "raw-only:topic", large.clone(), 1).unwrap();
  assert_eq!(reached_raw, 0);
  assert_eq!(raw_seen.lock().unwrap().len(), 1);
  assert_eq!(raw_seen.lock().unwrap()[0], large);
}

#[test]
fn max_call_duration_clamps_to_tighter_ceiling() {
  use std::time::Duration;

  let ceiling = WasmResourceLimits { max_call_duration: Some(Duration::from_secs(5)), ..WasmResourceLimits::default() };
  let looser = WasmResourceLimits { max_call_duration: Some(Duration::from_secs(30)), ..WasmResourceLimits::default() };
  let tighter = WasmResourceLimits { max_call_duration: Some(Duration::from_secs(2)), ..WasmResourceLimits::default() };
  let unbounded = WasmResourceLimits { max_call_duration: None, ..WasmResourceLimits::default() };

  assert_eq!(looser.clamp_to(&ceiling).max_call_duration, Some(Duration::from_secs(5)));
  assert_eq!(tighter.clamp_to(&ceiling).max_call_duration, Some(Duration::from_secs(2)));
  assert_eq!(unbounded.clamp_to(&ceiling).max_call_duration, Some(Duration::from_secs(5)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wire_concurrent_subscribe_unsubscribe_and_publish_preserves_shared_listener() {
  use crate::common::build_event_pubsub_plugin_wasm;
  use cordis_core::{FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmEvent, WasmPluginLoader, WasmTrustPolicy};
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::Duration;
  use tokio::sync::mpsc;

  const TOPIC_A: &str = "wire:race:a";
  const TOPIC_B: &str = "wire:race:b";
  const RECORDER: &str = "wire_race_recorder";

  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();

  let (tx, mut rx) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
  let recorder = Arc::new(WasmRpcService::new_sync(RECORDER, move |method, payload| {
    let _ = tx.send((method.to_owned(), payload));
    Ok(Vec::new())
  }));
  ctx.provide_named(RECORDER, recorder).unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events([TOPIC_A, TOPIC_B]);
  let compiled_a = loader.compile_bytes_async("wire-race-a", build_event_pubsub_plugin_wasm(TOPIC_A, RECORDER)).await.unwrap();
  let compiled_b = loader.compile_bytes_async("wire-race-b", build_event_pubsub_plugin_wasm(TOPIC_B, RECORDER)).await.unwrap();
  let inject = Inject::from_names([RECORDER]);

  let stop_publisher = Arc::new(AtomicBool::new(false));
  let pub_stop = Arc::clone(&stop_publisher);
  let pub_ctx = ctx.clone();
  let pub_wire = Arc::clone(&wire);
  let publisher = tokio::spawn(async move {
    let mut seq = 0u64;
    while !pub_stop.load(Ordering::Acquire) {
      let topic = if seq.is_multiple_of(2) { TOPIC_A } else { TOPIC_B };
      let _ = pub_wire.publish(&pub_ctx, topic, b"noise".to_vec(), 0);
      seq = seq.wrapping_add(1);
      tokio::task::yield_now().await;
    }
  });

  let comp_init = loader.into_component(compiled_a.clone(), inject.clone());
  let mut active_fiber = ctx.components().use_component(comp_init).unwrap();
  assert_eq!(active_fiber.settle().await, FiberSnapshot::Active);
  let mut active_topic = TOPIC_A;

  for iter in 0..24u32 {
    let (next_compiled, next_topic) = if active_topic == TOPIC_A { (&compiled_b, TOPIC_B) } else { (&compiled_a, TOPIC_A) };
    let next_comp = loader.into_component(next_compiled.clone(), inject.clone());
    let old_fiber = active_fiber;

    let ctx_mount = ctx.clone();
    let dispose_task = tokio::spawn(async move {
      old_fiber.dispose().await.unwrap();
    });
    let mount_task = tokio::spawn(async move {
      let fiber = ctx_mount.components().use_component(next_comp).unwrap();
      assert_eq!(fiber.settle().await, FiberSnapshot::Active);
      fiber
    });

    let (dispose_res, mount_res) = tokio::join!(dispose_task, mount_task);
    dispose_res.unwrap();
    active_fiber = mount_res.unwrap();
    active_topic = next_topic;

    assert_eq!(wire.topic_count(), 1, "iteration {iter}: expected exactly 1 active topic");
    assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 1, "iteration {iter}: shared WasmEvent listener must remain installed while topics is non-empty");

    let marker = format!("probe-{iter}").into_bytes();
    let reached = wire.publish(&ctx, active_topic, marker.clone(), 0).unwrap();
    assert!(reached >= 1, "iteration {iter}: publish dropped event despite active subscriber on {active_topic}");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
      let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
      let (seen_topic, seen_payload) = tokio::time::timeout(remaining, rx.recv()).await.expect("timed out waiting for surviving subscriber delivery").expect("recorder channel open");
      if seen_topic == active_topic && seen_payload == marker {
        break;
      }
    }
  }

  stop_publisher.store(true, Ordering::Release);
  publisher.await.unwrap();

  active_fiber.dispose().await.unwrap();
  assert_eq!(wire.topic_count(), 0);
  assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 0);
}
