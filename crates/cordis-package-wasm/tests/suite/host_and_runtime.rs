use crate::common;
use cordis_core::{Context, EventKey, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_package_wasm::host::{OutboundHostMatcher, WasmRpcService, Wire, format_capability_denial, format_capability_denial_with_source};
use cordis_package_wasm::{
  CapabilitySource, WasmCapabilitySet, WasmHostError, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits, WasmRpcCallerContext, WasmTrustPolicy, decode_postcard,
  encode_postcard,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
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

  // IPv6, scheme-less explicit default ports, and trailing slash normalization
  let extended = OutboundHostMatcher::compile(["[::1]:8080", "[::1]", "port80.example.com:80", "port443.example.com:443", "http://plain.example.com/", "https://tls.example.com/"]).unwrap();
  assert!(extended.is_allowed(&Url::parse("http://[::1]:8080/health").unwrap()));
  assert!(extended.is_allowed(&Url::parse("https://[::1]/health").unwrap()));
  assert!(extended.is_allowed(&Url::parse("http://port80.example.com/").unwrap()));
  assert!(extended.is_allowed(&Url::parse("https://port80.example.com:80/").unwrap()));
  assert!(!extended.is_allowed(&Url::parse("https://port80.example.com/").unwrap()));
  assert!(extended.is_allowed(&Url::parse("https://port443.example.com/").unwrap()));
  assert!(extended.is_allowed(&Url::parse("http://port443.example.com:443/").unwrap()));
  assert!(!extended.is_allowed(&Url::parse("http://port443.example.com/").unwrap()));
  assert!(extended.is_allowed(&Url::parse("http://plain.example.com/a").unwrap()));
  assert!(!extended.is_allowed(&Url::parse("https://plain.example.com/a").unwrap()));
  assert!(extended.is_allowed(&Url::parse("https://tls.example.com/a").unwrap()));
  assert!(!extended.is_allowed(&Url::parse("http://tls.example.com/a").unwrap()));

  // Invalid patterns rejected
  for bad in [
    "user@example.com", "@example.com", "https://user:pass@example.com", "ftp://example.com", "example.com/path", "https://example.com/path", "example.com?q=1", "example.com#frag", "example.com:",
    "[::1", "*.a..b", "*.*.example.com", "a.*.example.com", "https://example.com//", "example.com:99999",
  ] {
    assert!(OutboundHostMatcher::compile([bad]).is_err(), "expected pattern {bad:?} to be rejected");
  }
}

#[test]
fn outbound_host_matcher_ipv6_userinfo_smuggling_ports_wildcards_and_path_rejection() {
  // IPv6 literals, IPv6 explicit ports, and scheme+port wildcards.
  let matcher = OutboundHostMatcher::compile([
    "[::1]", "https://[2001:DB8::1]:8443", "[2001:db8::2]:8080", "https://*.cdn.example.net:8443", "*.alt.example.net:9443", "https://*.tls.example.net", "allowed.com",
    "https://trailing.example.com/",
  ])
  .expect("valid IPv6 and scheme+port wildcard patterns compile");

  // IPv6 literal without scheme/port matches any scheme and port.
  assert!(matcher.is_allowed(&Url::parse("http://[::1]/health").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("https://[::1]:9000/health").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("http://[::2]/health").unwrap()));

  // IPv6 with scheme and explicit port (case-insensitive hex).
  assert!(matcher.is_allowed(&Url::parse("https://[2001:db8::1]:8443/v1").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("https://[2001:DB8::1]:8443/v1").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("http://[2001:db8::1]:8443/v1").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://[2001:db8::1]:443/v1").unwrap()));

  // IPv6 with port only (any scheme, exact port).
  assert!(matcher.is_allowed(&Url::parse("http://[2001:db8::2]:8080/").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("https://[2001:db8::2]:8080/").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("http://[2001:db8::2]:8081/").unwrap()));

  // Scheme + port wildcards.
  assert!(matcher.is_allowed(&Url::parse("https://edge.cdn.example.net:8443/asset").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("https://a.b.cdn.example.net:8443/asset").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("http://edge.cdn.example.net:8443/asset").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://edge.cdn.example.net/asset").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://cdn.example.net:8443/asset").unwrap()));

  assert!(matcher.is_allowed(&Url::parse("http://a.alt.example.net:9443/").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("https://a.alt.example.net:9443/").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://a.alt.example.net/").unwrap()));

  assert!(matcher.is_allowed(&Url::parse("https://eu.tls.example.net/").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("http://eu.tls.example.net/").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://eu.tls.example.net:8443/").unwrap()));

  // Trailing slash in pattern is normalized and allowed.
  assert!(matcher.is_allowed(&Url::parse("https://trailing.example.com/path").unwrap()));

  // URL userinfo smuggling: https://allowed.com@evil.com resolves to host evil.com and MUST be denied.
  assert!(matcher.is_allowed(&Url::parse("https://allowed.com/ok").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://allowed.com@evil.com/steal").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://allowed.com:443@evil.com/steal").unwrap()));

  // Reject userinfo in patterns.
  for smuggled_pat in ["https://allowed.com@evil.com", "user@allowed.com", "user:pass@allowed.com:443"] {
    assert!(OutboundHostMatcher::compile([smuggled_pat]).is_err(), "pattern with userinfo {smuggled_pat:?} must be rejected");
  }

  // Reject malformed IPv6 brackets.
  for bad_ipv6 in ["[::1", "::1]", "[]", "[::1]extra", "[::1]:abc", "[::1]:99999", "[::1]:", "[[::1]]", "foo]bar", "foo[bar"] {
    assert!(OutboundHostMatcher::compile([bad_ipv6]).is_err(), "malformed IPv6 pattern {bad_ipv6:?} must be rejected");
  }

  // Reject malformed ports.
  for bad_port in ["example.com:", "example.com:abc", "example.com:65536", "example.com:-1", "https://example.com:notaport", "*.example.com:99999"] {
    assert!(OutboundHostMatcher::compile([bad_port]).is_err(), "malformed port pattern {bad_port:?} must be rejected");
  }

  // Reject patterns containing paths, queries, or fragments.
  for bad_path in [
    "https://api.example.com/v1", "api.example.com/v1", "https://api.example.com?foo=1", "api.example.com?foo=1", "https://api.example.com#frag", "api.example.com#frag",
    "https://api.example.com/a?b=1#c",
  ] {
    assert!(OutboundHostMatcher::compile([bad_path]).is_err(), "pattern with path/query/fragment {bad_path:?} must be rejected");
  }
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
fn wire_publish_delivers_to_wasm_listeners_and_skips_when_empty() {
  use cordis_core::EventOptions;
  use cordis_package_wasm::WasmEvent;
  use std::sync::Mutex;

  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();

  // Publishing with zero listeners succeeds and returns 0 without error.
  assert_eq!(wire.publish(&ctx, "empty:topic", b"noop".to_vec(), 0).unwrap(), 0);

  let wasm_seen = Arc::new(Mutex::new(Vec::new()));
  let ws = Arc::clone(&wasm_seen);
  let _d1 = ctx
    .events()
    .on::<WasmEvent, _>(
      move |env| {
        ws.lock().unwrap().push((env.event_name.clone(), env.payload.to_vec(), env.hops));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let _ = wire.publish(&ctx, "shared:topic", b"hello-wire".to_vec(), 2).unwrap();
  assert_eq!(*wasm_seen.lock().unwrap(), vec![("shared:topic".to_owned(), b"hello-wire".to_vec(), 2)]);
}

#[test]
fn wire_publish_with_wasm_only_listeners_preserves_exact_delivery() {
  use cordis_core::EventOptions;
  use cordis_package_wasm::WasmEvent;
  use std::sync::Mutex;

  // WasmEvent listener present with large 64 KiB payload.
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
  assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 1);
  let reached = wire.publish(&ctx, "wasm-only:topic", large.clone(), 3).unwrap();
  assert_eq!(reached, 0);
  assert_eq!(*wasm_seen.lock().unwrap(), vec![("wasm-only:topic".to_owned(), 64 * 1024, 0x11, 0x99, 3)]);
  wasm_disp.dispose_sync().unwrap();
  assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 0);
}

#[tokio::test]
async fn wire_publish_direct_local_dispatch_and_unsubscribed_fast_path() {
  use crate::common::build_event_pubsub_plugin_wasm;
  use cordis_core::{FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmEvent, WasmPluginLoader, WasmTrustPolicy};
  use std::time::Duration;
  use tokio::sync::mpsc;

  const TOPIC: &str = "direct:topic";
  const UNSUB_TOPIC: &str = "direct:unsubscribed";

  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();

  let (tx_a, mut rx_a) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
  let (tx_b, mut rx_b) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
  ctx
    .provide_named(
      "rec_direct_a",
      Arc::new(WasmRpcService::new_sync("rec_direct_a", move |m, p| {
        tx_a.send((m.to_owned(), p)).map_err(|e| e.to_string())?;
        Ok(Vec::new())
      })),
    )
    .unwrap();
  ctx
    .provide_named(
      "rec_direct_b",
      Arc::new(WasmRpcService::new_sync("rec_direct_b", move |m, p| {
        tx_b.send((m.to_owned(), p)).map_err(|e| e.to_string())?;
        Ok(Vec::new())
      })),
    )
    .unwrap();

  // Zero subscribers and zero external listeners returns Ok(0).
  assert_eq!(wire.publish(&ctx, UNSUB_TOPIC, vec![0xAA; 64], 0).unwrap(), 0);

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events([TOPIC]);
  let comp_a = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("direct-a").into(), bytes: (build_event_pubsub_plugin_wasm(TOPIC, "rec_direct_a")) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["rec_direct_a"]), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let comp_b = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("direct-b").into(), bytes: (build_event_pubsub_plugin_wasm(TOPIC, "rec_direct_b")) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["rec_direct_b"]), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let fiber_a = ctx.components().use_component(comp_a).unwrap();
  let fiber_b = ctx.components().use_component(comp_b).unwrap();
  assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

  assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 1);
  assert_eq!(wire.topic_count(), 1);
  assert_eq!(ctx.events().listener_count(TOPIC), 0);
  assert_eq!(ctx.events().listener_count(UNSUB_TOPIC), 0);

  // Unsubscribed topic fast path returns Ok(0) even while another WASM topic is subscribed.
  assert_eq!(wire.publish(&ctx, UNSUB_TOPIC, vec![0xBB; 64], 0).unwrap(), 0);

  // Direct WASM-to-WASM delivery across small and multi-KiB payloads with zero external listeners.
  for (i, size) in [64usize, 1024, 4 * 1024, 16 * 1024].into_iter().enumerate() {
    let mut payload = vec![(i as u8).wrapping_add(0x21); size];
    payload[0] = 0x5A;
    *payload.last_mut().unwrap() = 0xA5;
    let reached = wire.publish(&ctx, TOPIC, payload.clone(), 1).unwrap();
    assert_eq!(reached, 2, "expected 2 local subscribers reached for {size} B payload");

    let (topic_a, bytes_a) = tokio::time::timeout(Duration::from_secs(2), rx_a.recv()).await.expect("timed out waiting for sub A").expect("rx_a open");
    let (topic_b, bytes_b) = tokio::time::timeout(Duration::from_secs(2), rx_b.recv()).await.expect("timed out waiting for sub B").expect("rx_b open");
    assert_eq!(topic_a, TOPIC);
    assert_eq!(topic_b, TOPIC);
    assert_eq!(bytes_a, payload);
    assert_eq!(bytes_b, payload);
  }

  tokio::task::yield_now().await;
  assert!(rx_a.try_recv().is_err(), "expected no duplicate deliveries for sub A");
  assert!(rx_b.try_recv().is_err(), "expected no duplicate deliveries for sub B");

  fiber_a.dispose().await.unwrap();
  fiber_b.dispose().await.unwrap();
  assert_eq!(wire.topic_count(), 0);
  assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 0);
}

#[tokio::test]
async fn wire_publish_external_typed_listeners_deliver_once_without_wasm_duplicates() {
  use crate::common::build_event_pubsub_plugin_wasm;
  use cordis_core::{EventOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmEvent, WasmEventEnvelope, WasmPluginLoader, WasmTrustPolicy};
  use std::time::Duration;
  use tokio::sync::mpsc;

  const TOPIC: &str = "hybrid:topic";

  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();

  let (wasm_tx, mut wasm_rx) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
  ctx
    .provide_named(
      "rec_hybrid",
      Arc::new(WasmRpcService::new_sync("rec_hybrid", move |m, p| {
        wasm_tx.send((m.to_owned(), p)).map_err(|e| e.to_string())?;
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events([TOPIC]);
  let comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("hybrid-sub").into(), bytes: (build_event_pubsub_plugin_wasm(TOPIC, "rec_hybrid")) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["rec_hybrid"]), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let fiber = ctx.components().use_component(comp).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  // Case A: Local WASM subscriber + external WasmEvent listener only.
  let ext_wasm_seen = Arc::new(Mutex::new(Vec::new()));
  let ew = Arc::clone(&ext_wasm_seen);
  let ext_wasm_disp = ctx
    .events()
    .on::<WasmEvent, _>(
      move |env| {
        ew.lock().unwrap().push((env.event_name.clone(), env.payload.to_vec(), env.hops));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 2);
  assert_eq!(wire.topic_count(), 1);

  assert_eq!(wire.publish(&ctx, TOPIC, b"case-a".to_vec(), 2).unwrap(), 1);
  let (t, b) = tokio::time::timeout(Duration::from_secs(2), wasm_rx.recv()).await.expect("case-a wasm delivery").unwrap();
  assert_eq!((t.as_str(), b.as_slice()), (TOPIC, b"case-a".as_slice()));
  assert_eq!(*ext_wasm_seen.lock().unwrap(), vec![(TOPIC.to_owned(), b"case-a".to_vec(), 2)]);
  tokio::task::yield_now().await;
  assert!(wasm_rx.try_recv().is_err(), "case-a: WASM subscriber must not receive duplicate delivery");
  ext_wasm_disp.dispose_sync().unwrap();

  // Case B: Local WASM subscriber + multiple external WasmEvent listeners sharing one Arc<[u8]>.
  ext_wasm_seen.lock().unwrap().clear();
  let ext_wasm_seen_2 = Arc::new(Mutex::new(Vec::new()));
  let ext_wasm_arcs_1: Arc<Mutex<Vec<Arc<[u8]>>>> = Arc::new(Mutex::new(Vec::new()));
  let ext_wasm_arcs_2: Arc<Mutex<Vec<Arc<[u8]>>>> = Arc::new(Mutex::new(Vec::new()));
  let ew1 = Arc::clone(&ext_wasm_seen);
  let ewp1 = Arc::clone(&ext_wasm_arcs_1);
  let ext_wasm_disp1 = ctx
    .events()
    .on::<WasmEvent, _>(
      move |env| {
        ewp1.lock().unwrap().push(Arc::clone(&env.payload));
        ew1.lock().unwrap().push((env.event_name.clone(), env.payload.to_vec(), env.hops));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let ew2 = Arc::clone(&ext_wasm_seen_2);
  let ewp2 = Arc::clone(&ext_wasm_arcs_2);
  let ext_wasm_disp2 = ctx
    .events()
    .on::<WasmEvent, _>(
      move |env| {
        ewp2.lock().unwrap().push(Arc::clone(&env.payload));
        ew2.lock().unwrap().push((env.event_name.clone(), env.payload.to_vec(), env.hops));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 3);

  assert_eq!(wire.publish(&ctx, TOPIC, b"case-b".to_vec(), 4).unwrap(), 1);
  let (t, b) = tokio::time::timeout(Duration::from_secs(2), wasm_rx.recv()).await.expect("case-b wasm delivery").unwrap();
  assert_eq!((t.as_str(), b.as_slice()), (TOPIC, b"case-b".as_slice()));
  assert_eq!(*ext_wasm_seen.lock().unwrap(), vec![(TOPIC.to_owned(), b"case-b".to_vec(), 4)]);
  assert_eq!(*ext_wasm_seen_2.lock().unwrap(), vec![(TOPIC.to_owned(), b"case-b".to_vec(), 4)]);
  {
    let arcs_1 = ext_wasm_arcs_1.lock().unwrap();
    let arcs_2 = ext_wasm_arcs_2.lock().unwrap();
    assert_eq!(arcs_1.len(), 1);
    assert_eq!(arcs_2.len(), 1);
    assert!(Arc::ptr_eq(&arcs_1[0], &arcs_2[0]), "Wire::publish must share one Arc<[u8]> across external WasmEvent listeners");
  }
  tokio::task::yield_now().await;
  assert!(wasm_rx.try_recv().is_err(), "case-b: WASM subscriber must not receive duplicate delivery");

  // Case C: Direct host emit::<WasmEvent> still reaches the WASM subscriber.
  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: TOPIC.to_owned(), payload: Arc::from(b"host-wasm".as_slice()), hops: 0 }).unwrap();
  let (t, b) = tokio::time::timeout(Duration::from_secs(2), wasm_rx.recv()).await.expect("host-wasm delivery").unwrap();
  assert_eq!((t.as_str(), b.as_slice()), (TOPIC, b"host-wasm".as_slice()));

  ext_wasm_disp1.dispose_sync().unwrap();
  ext_wasm_disp2.dispose_sync().unwrap();
  fiber.dispose().await.unwrap();
  assert_eq!(wire.topic_count(), 0);
  assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wire_concurrent_subscribe_unsubscribe_and_publish_with_external_listeners() {
  use crate::common::build_event_pubsub_plugin_wasm;
  use cordis_core::{EventOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmEvent, WasmPluginLoader, WasmTrustPolicy};
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use tokio::sync::mpsc;

  const TOPIC_A: &str = "wire:ext_race:a";
  const TOPIC_B: &str = "wire:ext_race:b";
  const RECORDER: &str = "wire_ext_race_recorder";

  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();

  let (tx, _rx) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
  ctx
    .provide_named(
      RECORDER,
      Arc::new(WasmRpcService::new_sync(RECORDER, move |method, payload| {
        let _ = tx.send((method.to_owned(), payload));
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let ext_wasm_hits = Arc::new(AtomicUsize::new(0));
  let ewh = Arc::clone(&ext_wasm_hits);
  let ext_wasm_disp = ctx
    .events()
    .on::<WasmEvent, _>(
      move |_| {
        ewh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events([TOPIC_A, TOPIC_B]);
  let compiled_a = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("wire-ext-a").into(), bytes: (build_event_pubsub_plugin_wasm(TOPIC_A, RECORDER)) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let compiled_b = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("wire-ext-b").into(), bytes: (build_event_pubsub_plugin_wasm(TOPIC_B, RECORDER)) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let inject = Inject::from_names([RECORDER]);

  let stop = Arc::new(AtomicBool::new(false));
  let stop_pub = Arc::clone(&stop);
  let pub_ctx = ctx.clone();
  let pub_wire = Arc::clone(&wire);
  let published_total = Arc::new(AtomicUsize::new(0));
  let pt = Arc::clone(&published_total);
  let publisher = tokio::spawn(async move {
    let mut seq = 0usize;
    while !stop_pub.load(Ordering::Acquire) {
      let is_a = seq.is_multiple_of(2);
      let topic = if is_a { TOPIC_A } else { TOPIC_B };
      pub_wire.publish(&pub_ctx, topic, b"tick".to_vec(), 0).unwrap();
      pt.fetch_add(1, Ordering::Relaxed);
      seq = seq.wrapping_add(1);
      tokio::task::yield_now().await;
    }
  });

  let mut active_fiber = ctx
    .components()
    .use_component(loader.into_component(compiled_a.clone(), cordis_package_wasm::ComponentOptions { inject: inject.clone(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap())
    .unwrap();
  assert_eq!(active_fiber.settle().await, FiberSnapshot::Active);
  let mut active_topic = TOPIC_A;

  for _ in 0..16u32 {
    let (next_compiled, next_topic) = if active_topic == TOPIC_A { (&compiled_b, TOPIC_B) } else { (&compiled_a, TOPIC_A) };
    let next_comp = loader.into_component(next_compiled.clone(), cordis_package_wasm::ComponentOptions { inject: inject.clone(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
    let old_fiber = active_fiber;
    let ctx_mount = ctx.clone();

    let (dispose_res, mount_res) = tokio::join!(
      tokio::spawn(async move { old_fiber.dispose().await.unwrap() }),
      tokio::spawn(async move {
        let f = ctx_mount.components().use_component(next_comp).unwrap();
        assert_eq!(f.settle().await, FiberSnapshot::Active);
        f
      })
    );
    dispose_res.unwrap();
    active_fiber = mount_res.unwrap();
    active_topic = next_topic;
    assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 2);
  }

  stop.store(true, Ordering::Release);
  publisher.await.unwrap();

  active_fiber.dispose().await.unwrap();
  assert_eq!(wire.topic_count(), 0);
  assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 1);
  assert_eq!(ext_wasm_hits.load(Ordering::Relaxed), published_total.load(Ordering::Relaxed), "external WasmEvent listener must never drop notifications during concurrent subscribe/unsubscribe");

  ext_wasm_disp.dispose_sync().unwrap();
  assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 0);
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
  let compiled_a = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("wire-race-a").into(), bytes: (build_event_pubsub_plugin_wasm(TOPIC_A, RECORDER)) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let compiled_b = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("wire-race-b").into(), bytes: (build_event_pubsub_plugin_wasm(TOPIC_B, RECORDER)) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let inject = Inject::from_names([RECORDER]);

  let stop_publisher = Arc::new(AtomicBool::new(false));
  let (pause_tx, mut pause_rx) = tokio::sync::watch::channel(false);
  let (paused_tx, mut paused_rx) = tokio::sync::watch::channel(false);
  let pub_stop = Arc::clone(&stop_publisher);
  let pub_ctx = ctx.clone();
  let pub_wire = Arc::clone(&wire);
  let publisher = tokio::spawn(async move {
    let mut seq = 0u64;
    while !pub_stop.load(Ordering::Acquire) {
      if *pause_rx.borrow() {
        let _ = paused_tx.send(true);
        let _ = pause_rx.wait_for(|&paused| !paused).await;
        let _ = paused_tx.send(false);
        continue;
      }
      let topic = if seq.is_multiple_of(2) { TOPIC_A } else { TOPIC_B };
      let _ = pub_wire.publish(&pub_ctx, topic, b"noise".to_vec(), 0);
      seq = seq.wrapping_add(1);
      tokio::task::yield_now().await;
    }
  });

  let comp_init = loader.into_component(compiled_a.clone(), cordis_package_wasm::ComponentOptions { inject: inject.clone(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
  let mut active_fiber = ctx.components().use_component(comp_init).unwrap();
  assert_eq!(active_fiber.settle().await, FiberSnapshot::Active);
  let mut active_topic = TOPIC_A;

  for iter in 0..24u32 {
    let (next_compiled, next_topic) = if active_topic == TOPIC_A { (&compiled_b, TOPIC_B) } else { (&compiled_a, TOPIC_A) };
    let next_comp = loader.into_component(next_compiled.clone(), cordis_package_wasm::ComponentOptions { inject: inject.clone(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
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

    let _ = pause_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), paused_rx.wait_for(|&paused| paused)).await.expect("background publisher must pause").unwrap();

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

    let _ = pause_tx.send(false);
    tokio::time::timeout(Duration::from_secs(2), paused_rx.wait_for(|&paused| !paused)).await.expect("background publisher must resume").unwrap();
  }

  stop_publisher.store(true, Ordering::Release);
  let _ = pause_tx.send(false);
  publisher.await.unwrap();

  active_fiber.dispose().await.unwrap();
  assert_eq!(wire.topic_count(), 0);
  assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 0);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginConfig {
  greeting: String,
  repeat: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EchoResponse {
  reply: String,
  count: u32,
}

#[tokio::test]
async fn loads_wasm_plugin_passes_postcard_config_calls_host_service_and_returns_typed_binary() {
  let ctx = Context::new();
  let seen: Arc<Mutex<Vec<EchoResponse>>> = Arc::new(Mutex::new(Vec::new()));
  let seen_clone = Arc::clone(&seen);

  // Register a capability-scoped host service speaking pure postcard binary.
  let echo_svc = Arc::new(WasmRpcService::new_sync("echo", move |method, payload| {
    assert_eq!(method, "greet");
    let cfg: PluginConfig = decode_postcard(&payload).map_err(|e| e.to_string())?;
    let response = EchoResponse { reply: format!("hello {}", cfg.greeting), count: cfg.repeat * 2 };
    seen_clone.lock().unwrap().push(response.clone());
    encode_postcard(&response).map_err(|e| e.to_string())
  }));
  ctx.provide_named("echo", echo_svc).unwrap();

  // Write a real .wasm component artifact to disk and load it via WasmPluginLoader::compile_file_async.
  let init_payload = encode_postcard(&PluginConfig { greeting: "cordis-rust".to_owned(), repeat: 21 }).unwrap();
  let call_response = encode_postcard(&EchoResponse { reply: "hello cordis-rust".to_owned(), count: 42 }).unwrap();
  let wasm_bytes = common::build_service_calling_plugin_wasm_with_payload("echo", "greet", &init_payload, Some(&call_response));
  let tmp_dir = common::TempDir::new("integration");
  let wasm_path = tmp_dir.join("echo_plugin.wasm");
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled = loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let component = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from(["echo"]), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let cfg = WasmPluginConfig::from_value(&PluginConfig { greeting: "cordis-rust".to_owned(), repeat: 21 }).unwrap();

  let fiber = ctx.components().use_component_with(component, Arc::new(cfg), FiberOptions::default()).unwrap();
  let snapshot = fiber.settle().await;
  assert_eq!(snapshot, FiberSnapshot::Active);
  assert_eq!(fiber.state(), FiberState::Active);

  assert_eq!(*seen.lock().unwrap(), vec![EchoResponse { reply: "hello cordis-rust".to_owned(), count: 42 }]);
  let handle = observer.latest_handle().expect("plugin handle recorded");
  let decoded: EchoResponse = handle.call_service_typed("echo", "greet", &()).await.unwrap();
  assert_eq!(decoded, EchoResponse { reply: "hello cordis-rust".to_owned(), count: 42 });

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn enforces_inject_capability_scoping_for_host_services() {
  let ctx = Context::new();
  let secret_svc = Arc::new(WasmRpcService::new_sync("secret", |_method, _payload| encode_postcard(&"top-secret").map_err(|e| e.to_string())));
  ctx.provide_named("secret", secret_svc).unwrap();

  // Plugin attempts to call "secret" without declaring "secret" in Inject.
  let wasm_bytes = common::build_service_calling_plugin_wasm("secret", "steal", None);
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("unauthorized").into(), bytes: (wasm_bytes) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let component = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();

  let fiber = ctx.components().use_component_with(component, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();

  let snapshot = fiber.settle().await;
  assert_eq!(fiber.state(), FiberState::Failed);
  let reason = match snapshot {
    FiberSnapshot::Failed { reason } => reason,
    other => panic!("expected Failed snapshot, got {other:?}"),
  };
  assert!(reason.contains("capability denied"), "expected capability denied error, got: {reason}");
}

#[tokio::test]
async fn rejects_native_addon_artifacts() {
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  for ext in ["node", "so", "dylib", "dll"] {
    let path = std::path::PathBuf::from(format!("/tmp/forbidden_plugin.{ext}"));
    let err =
      loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).err().expect("expected error");
    assert!(matches!(err, WasmHostError::NativeAddonForbidden { .. }), "expected NativeAddonForbidden for .{ext}, got: {err:?}");
  }
}

#[tokio::test]
async fn delivers_subscribed_wasm_events_round_trip_and_cleans_up_on_dispose() {
  use cordis_package_wasm::{WasmEvent, WasmEventEnvelope};
  use std::time::Duration;

  let ctx = Context::new();
  let (delivered_tx, mut delivered_rx) = tokio::sync::mpsc::unbounded_channel::<(String, Vec<u8>)>();

  let recorder_svc = Arc::new(WasmRpcService::new_sync("recorder", move |method, payload| {
    delivered_tx.send((method.to_owned(), payload)).map_err(|err| err.to_string())?;
    Ok(Vec::new())
  }));
  ctx.provide_named("recorder", recorder_svc).unwrap();

  let wasm = common::build_event_pubsub_plugin_wasm("topic:alpha", "recorder");
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["topic:alpha"]);
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("event-pubsub").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let component = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from(["recorder"]), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let fiber = ctx.components().use_component_with(component, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let handle = observer.latest_handle().expect("plugin handle recorded");

  // 1. Non-matching topic must NOT be delivered.
  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:other".to_owned(), payload: Arc::from(encode_postcard(&"ignored").unwrap()), hops: 0 }).unwrap();

  // 2. Matching host-emitted event is delivered asynchronously to guest `guest.on-event`.
  let host_payload = encode_postcard(&EchoResponse { reply: "from-host".to_owned(), count: 1 }).unwrap();
  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:alpha".to_owned(), payload: Arc::from(host_payload), hops: 0 }).unwrap();

  let (ev_name, ev_bytes) = tokio::time::timeout(Duration::from_secs(2), delivered_rx.recv()).await.expect("timed out waiting for host-emitted event").expect("recorder channel open");
  assert_eq!(ev_name, "topic:alpha");
  let decoded: EchoResponse = decode_postcard(&ev_bytes).unwrap();
  assert_eq!(decoded, EchoResponse { reply: "from-host".to_owned(), count: 1 });

  // 3. Guest self-emit via `host.emit` must not deadlock the Store lock and must round-trip.
  let self_payload = encode_postcard(&EchoResponse { reply: "from-guest".to_owned(), count: 2 }).unwrap();
  handle.call_event_bytes("!emit", &self_payload).await.unwrap();

  let (ev_name, ev_bytes) = tokio::time::timeout(Duration::from_secs(2), delivered_rx.recv()).await.expect("timed out waiting for guest self-emitted event").expect("recorder channel open");
  assert_eq!(ev_name, "topic:alpha");
  let decoded: EchoResponse = decode_postcard(&ev_bytes).unwrap();
  assert_eq!(decoded, EchoResponse { reply: "from-guest".to_owned(), count: 2 });

  // 4. Clean disposal unsubscribes and stops further delivery for `topic:alpha`.
  fiber.dispose().await.unwrap();
  ctx
    .events()
    .emit::<WasmEvent>(&WasmEventEnvelope {
      event_name: "topic:alpha".to_owned(),
      payload: Arc::from(encode_postcard(&EchoResponse { reply: "after-dispose".to_owned(), count: 3 }).unwrap()),
      hops: 0,
    })
    .unwrap();

  tokio::task::yield_now().await;
  let post_dispose = delivered_rx.try_recv();
  assert!(post_dispose.is_err(), "expected no delivery after dispose, got: {post_dispose:?}");
}

#[tokio::test]
async fn event_router_uses_single_shared_listener_and_handle_clone_shares_arc_name() {
  use cordis_core::EventKey;
  use cordis_package_wasm::{WasmEvent, WasmEventEnvelope};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  let ctx = Context::new();
  let hits_a = Arc::new(AtomicUsize::new(0));
  let hits_b = Arc::new(AtomicUsize::new(0));

  let hits_a_clone = Arc::clone(&hits_a);
  let hits_a_notify = Arc::new(tokio::sync::Notify::new());
  let hits_a_notify_cb = Arc::clone(&hits_a_notify);
  ctx
    .provide_named(
      "rec_a",
      Arc::new(WasmRpcService::new_sync("rec_a", move |_, _| {
        hits_a_clone.fetch_add(1, Ordering::SeqCst);
        hits_a_notify_cb.notify_waiters();
        Ok(Vec::new())
      })),
    )
    .unwrap();
  let hits_b_clone = Arc::clone(&hits_b);
  ctx
    .provide_named(
      "rec_b",
      Arc::new(WasmRpcService::new_sync("rec_b", move |_, _| {
        hits_b_clone.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["topic:a", "topic:b"]);

  let wasm_a = common::build_event_pubsub_plugin_wasm("topic:a", "rec_a");
  let wasm_b = common::build_event_pubsub_plugin_wasm("topic:b", "rec_b");
  let fiber_a = ctx
    .components()
    .use_component_with(
      loader
        .into_component(
          loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("sub-a").into(), bytes: (wasm_a) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
          cordis_package_wasm::ComponentOptions { inject: Inject::from(["rec_a"]), ..cordis_package_wasm::ComponentOptions::default() },
        )
        .unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  let fiber_b = ctx
    .components()
    .use_component_with(
      loader
        .into_component(
          loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("sub-b").into(), bytes: (wasm_b) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
          cordis_package_wasm::ComponentOptions { inject: Inject::from(["rec_b"]), ..cordis_package_wasm::ComponentOptions::default() },
        )
        .unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

  // Only ONE shared "wasm:event" listener is attached on the root context across all plugins.
  assert_eq!(ctx.events().listener_count(WasmEvent::NAME), 1);

  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "topic:a".to_owned(), payload: Arc::from([1u8, 2, 3]), hops: 0 }).unwrap();

  common::wait_until(&hits_a_notify, Duration::from_secs(2), "timed out waiting for topic:a delivery", || hits_a.load(Ordering::SeqCst) >= 1).await;
  assert_eq!(hits_a.load(Ordering::SeqCst), 1);
  assert_eq!(hits_b.load(Ordering::SeqCst), 0);

  fiber_a.dispose().await.unwrap();
  fiber_b.dispose().await.unwrap();
  assert_eq!(ctx.events().listener_count(WasmEvent::NAME), 0, "all router listeners must be cleaned up after subscriber fibers dispose");

  // Verify WasmPluginHandle::clone shares the Arc<str> plugin_name in O(1).
  let static_wasm = common::build_static_plugin_wasm(&[], b"ok");
  let observer = WasmPluginObserver::new();
  let static_fiber = ctx
    .components()
    .use_component_with(
      loader
        .into_component(
          loader
            .compile(cordis_package_wasm::WasmSource::Bytes { name: ("shared-name").into(), bytes: (static_wasm) }, cordis_package_wasm::CompileOptions::default())
            .await
            .map(|o| o.unwrap())
            .unwrap(),
          cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(observer.clone()) },
        )
        .unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(static_fiber.settle().await, FiberSnapshot::Active);

  let handle1 = observer.latest_handle().unwrap();
  let handle2 = handle1.clone();
  assert_eq!(handle1.name().as_ptr(), handle2.name().as_ptr(), "WasmPluginHandle::clone must share Arc<str> plugin_name without copying");

  static_fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_instance_pool_runs_concurrent_calls_in_parallel() {
  use std::sync::atomic::{AtomicUsize, Ordering};
  use tokio::sync::Barrier;

  let ctx = Context::new();
  let concurrency = 8usize;
  let barrier = Arc::new(Barrier::new(concurrency));
  let completed = Arc::new(AtomicUsize::new(0));

  let barrier_for_svc = Arc::clone(&barrier);
  let completed_for_svc = Arc::clone(&completed);
  ctx
    .provide_named(
      "parallel_rpc",
      Arc::new(WasmRpcService::new("parallel_rpc", move |_method, payload| {
        let barrier = Arc::clone(&barrier_for_svc);
        let completed = Arc::clone(&completed_for_svc);
        Box::pin(async move {
          barrier.wait().await;
          completed.fetch_add(1, Ordering::SeqCst);
          Ok(payload)
        })
      })),
    )
    .unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: concurrency, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = common::build_event_forwarding_plugin_wasm("parallel_rpc");
  let observer = WasmPluginObserver::new();
  let comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("parallel-stateless").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from(["parallel_rpc"]), manifest: None, observer: Some(observer.clone()) },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let handle = observer.latest_handle().unwrap();
  let mut tasks = Vec::with_capacity(concurrency * 2);
  for i in 0..(concurrency * 2) {
    let h = handle.clone();
    tasks.push(tokio::spawn(async move {
      let payload = vec![i as u8; 4];
      let resp = h.call_service("parallel_rpc", "req", payload.clone()).await.unwrap();
      assert_eq!(resp, payload);
    }));
  }
  for task in tasks {
    tokio::time::timeout(std::time::Duration::from_secs(5), task).await.expect("parallel pooled calls must not serialize or deadlock").unwrap();
  }
  assert_eq!(completed.load(Ordering::SeqCst), concurrency * 2);

  fiber.dispose().await.unwrap();
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NativeBridgeMsg {
  text: String,
  seq: u32,
}

struct NativeToWasmTopic;
impl cordis_core::EventKey for NativeToWasmTopic {
  const NAME: &'static str = "bridge:to-wasm";
  type Mode = cordis_core::SyncMode;
  type Payload = NativeBridgeMsg;
  type Output = ();
}

struct WasmToNativeTopic;
impl cordis_core::EventKey for WasmToNativeTopic {
  const NAME: &'static str = "bridge:to-native";
  type Mode = cordis_core::SyncMode;
  type Payload = NativeBridgeMsg;
  type Output = ();
}

#[tokio::test]
async fn bidirectional_native_and_wasm_events_bridge_via_wasm_event() {
  use cordis_core::EventOptions;
  use cordis_package_wasm::{WasmEvent, WasmEventEnvelope, WasmPluginManifest};
  use std::sync::Mutex;
  use std::time::Duration;

  let ctx = Context::new();

  // 1. Native -> WASM: typed `WasmEvent` emit delivers to WASM subscriber.
  let wasm_received = Arc::new(Mutex::new(Vec::<NativeBridgeMsg>::new()));
  let wasm_received_for_svc = Arc::clone(&wasm_received);
  let wasm_received_notify = Arc::new(tokio::sync::Notify::new());
  let wasm_received_notify_cb = Arc::clone(&wasm_received_notify);
  ctx
    .provide_named(
      "recorder",
      Arc::new(WasmRpcService::new_sync("recorder", move |_method, payload| {
        let decoded: NativeBridgeMsg = decode_postcard(&payload).map_err(|e| e.to_string())?;
        wasm_received_for_svc.lock().unwrap().push(decoded);
        wasm_received_notify_cb.notify_waiters();
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let loader =
    WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_inject(["recorder"]).with_allowed_events(["bridge:to-wasm", "bridge:to-native"]);

  let sub_manifest = WasmPluginManifest::new("wasm-typed-sub").with_inject(["recorder"]).with_allowed_events(["bridge:to-wasm"]);
  let sub_wasm = common::build_event_pubsub_plugin_wasm("bridge:to-wasm", "recorder");
  let sub_comp = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: sub_manifest.name.clone(), bytes: (sub_wasm) },
          cordis_package_wasm::CompileOptions { manifest: Some(sub_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(sub_manifest.clone()), observer: None },
    )
    .unwrap();
  let sub_fiber = ctx.components().use_component_with(sub_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(sub_fiber.settle().await, FiberSnapshot::Active);

  let outbound = NativeBridgeMsg { text: "hello-wasm".to_owned(), seq: 1 };
  ctx
    .events()
    .emit::<WasmEvent>(&WasmEventEnvelope { event_name: NativeToWasmTopic::NAME.to_owned(), payload: Arc::from(encode_postcard(&outbound).unwrap()), hops: 0 })
    .expect("typed native WasmEvent emit");

  common::wait_until(&wasm_received_notify, Duration::from_secs(2), "timed out waiting for native-to-wasm event", || !wasm_received.lock().unwrap().is_empty()).await;
  assert_eq!(*wasm_received.lock().unwrap(), vec![outbound]);

  // 2. WASM -> Native: WASM `host.emit("bridge:to-native", postcard_bytes)` delivers via `WasmEvent`.
  let native_received = Arc::new(Mutex::new(Vec::<NativeBridgeMsg>::new()));
  let native_received_cb = Arc::clone(&native_received);
  let _native_disp = ctx
    .events()
    .on::<WasmEvent, _>(
      move |env| {
        if env.event_name == WasmToNativeTopic::NAME {
          let msg: NativeBridgeMsg = decode_postcard(&env.payload).map_err(|e| cordis_core::CoreError::custom(e.to_string()))?;
          native_received_cb.lock().unwrap().push(msg);
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let inbound = NativeBridgeMsg { text: "hello-native".to_owned(), seq: 2 };
  let emit_manifest = WasmPluginManifest::new("wasm-typed-emitter").with_allowed_events(["bridge:to-native"]);
  let emit_wasm = common::build_event_emit_plugin_wasm_with_payload("bridge:to-native", &encode_postcard(&inbound).unwrap());
  let emit_comp = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: emit_manifest.name.clone(), bytes: (emit_wasm.clone()) },
          cordis_package_wasm::CompileOptions { manifest: Some(emit_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(emit_manifest.clone()), observer: None },
    )
    .unwrap();
  let emit_fiber = ctx.components().use_component_with(emit_comp, Arc::new(WasmPluginConfig::from_value(&inbound).unwrap()), FiberOptions::default()).unwrap();
  assert_eq!(emit_fiber.settle().await, FiberSnapshot::Active);
  assert_eq!(*native_received.lock().unwrap(), vec![inbound]);

  // 3. Unauthorized WASM emitter is blocked by capability check and never reaches native listener.
  let denied_manifest = WasmPluginManifest::new("wasm-denied-emitter");
  let denied_comp = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: denied_manifest.name.clone(), bytes: (emit_wasm) },
          cordis_package_wasm::CompileOptions { manifest: Some(denied_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(denied_manifest.clone()), observer: None },
    )
    .unwrap();
  let denied_fiber =
    ctx.components().use_component_with(denied_comp, Arc::new(WasmPluginConfig::from_value(&NativeBridgeMsg { text: "blocked".to_owned(), seq: 99 }).unwrap()), FiberOptions::default()).unwrap();
  assert_eq!(denied_fiber.settle().await, FiberSnapshot::Active);
  assert_eq!(native_received.lock().unwrap().len(), 1);

  let _ = denied_fiber.dispose().await;
  let _ = sub_fiber.dispose().await;
  let _ = emit_fiber.dispose().await;
}

/// Builds a `cordis:plugin@1.0.0` component whose:
/// - `apply`: calls `pool_probe::init`, stores the returned 8-byte little-endian instance ID at
///   linear memory offset 1024.
/// - `on-call(service, method, payload)`: if `method` starts with `b'w'` ("work"), calls
///   `pool_probe::work` passing the 8-byte instance ID, then returns `Ok(id_bytes)`; otherwise
///   returns `Ok(id_bytes)` directly from linear memory without calling any host RPC.
/// - `dispose`: calls `pool_probe::dispose` passing the 8-byte instance ID from offset 1024;
///   traps (`unreachable`) if `pool_probe::dispose` returns `Err`.
fn build_pool_probe_plugin_wasm() -> Vec<u8> {
  let lifts = common::GUEST_LIFTS_AND_EXPORT_WAT;
  let wat = format!(
    r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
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

  (alias export $host "call" (func $host_call))
  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "pool_probe")
    (data (i32.const 128) "init")
    (data (i32.const 144) "work")
    (data (i32.const 160) "dispose")

    (func (export "apply") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (local $res_ptr i32)
      (call $host_call
        (i32.const 64) (i32.const 10)
        (i32.const 128) (i32.const 4)
        (local.get $cfg_ptr) (local.get $cfg_len)
        (i32.const 256)
      )
      (if (i32.eqz (i32.load (i32.const 256)))
        (then
          (local.set $res_ptr (i32.load (i32.const 260)))
          (i64.store (i32.const 1024) (i64.load (local.get $res_ptr)))
        )
      )
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param i32 i32) (param $method_ptr i32) (param $method_len i32) (param i32 i32) (result i32)
      (if (i32.and (i32.gt_u (local.get $method_len) (i32.const 0))
                   (i32.eq (i32.load8_u (local.get $method_ptr)) (i32.const 0x77)))
        (then
          (call $host_call
            (i32.const 64) (i32.const 10)
            (i32.const 144) (i32.const 4)
            (i32.const 1024) (i32.const 8)
            (i32.const 256)
          )
        )
      )
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 1024))
      (i32.store (i32.const 264) (i32.const 8))
      (i32.const 256)
    )

    (func (export "dispose")
      (call $host_call
        (i32.const 64) (i32.const 10)
        (i32.const 160) (i32.const 7)
        (i32.const 1024) (i32.const 8)
        (i32.const 256)
      )
      (if (i32.load (i32.const 256))
        (then (unreachable))
      )
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "host_call" (func $core_host_call))
    ))
  ))

  {lifts}
)
"#
  );
  wat::parse_str(&wat).expect("build_pool_probe_plugin_wasm WAT")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lifo_instance_pool_reuses_warm_instance_and_disposes_concurrently_via_join_all() {
  use std::collections::HashSet;
  use std::sync::Mutex;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::time::Duration;
  use tokio::sync::Barrier;

  let ctx = Context::new();
  let pool_size = 4usize;
  let next_id = Arc::new(AtomicU64::new(1));
  let work_barrier = Arc::new(Barrier::new(pool_size));
  let dispose_barrier = Arc::new(Barrier::new(pool_size));
  let disposed_ids = Arc::new(Mutex::new(Vec::<u64>::new()));

  let next_id_svc = Arc::clone(&next_id);
  let work_barrier_svc = Arc::clone(&work_barrier);
  let dispose_barrier_svc = Arc::clone(&dispose_barrier);
  let disposed_ids_svc = Arc::clone(&disposed_ids);

  ctx
    .provide_named(
      "pool_probe",
      Arc::new(WasmRpcService::new("pool_probe", move |method, payload| {
        let next_id = Arc::clone(&next_id_svc);
        let work_barrier = Arc::clone(&work_barrier_svc);
        let dispose_barrier = Arc::clone(&dispose_barrier_svc);
        let disposed_ids = Arc::clone(&disposed_ids_svc);
        let method = method.to_owned();
        Box::pin(async move {
          match method.as_str() {
            "init" => {
              let id = next_id.fetch_add(1, Ordering::SeqCst);
              Ok(id.to_le_bytes().to_vec())
            }
            "work" => {
              work_barrier.wait().await;
              Ok(payload)
            }
            "dispose" => {
              let id = u64::from_le_bytes(payload.as_slice().try_into().unwrap());
              dispose_barrier.wait().await;
              tokio::task::yield_now().await;
              disposed_ids.lock().unwrap().push(id);
              Ok(Vec::new())
            }
            other => Err(format!("unexpected method {other}")),
          }
        })
      })),
    )
    .unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: pool_size, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = build_pool_probe_plugin_wasm();
  let observer = WasmPluginObserver::new();
  let comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("lifo-pool-probe").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from(["pool_probe"]), manifest: None, observer: Some(observer.clone()) },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let handle = observer.latest_handle().unwrap();

  // 1. Warm all 4 pooled instances concurrently via the 4-way barrier.
  let mut warmup_tasks = Vec::with_capacity(pool_size);
  for _ in 0..pool_size {
    let h = handle.clone();
    warmup_tasks.push(tokio::spawn(async move {
      let bytes = h.call_service("pool_probe", "work", Vec::new()).await.unwrap();
      u64::from_le_bytes(bytes.as_slice().try_into().unwrap())
    }));
  }
  let mut warmed_ids = HashSet::new();
  for task in warmup_tasks {
    let id = tokio::time::timeout(Duration::from_secs(5), task).await.expect("warmup must not deadlock").unwrap();
    warmed_ids.insert(id);
  }
  assert_eq!(warmed_ids.len(), pool_size);

  // 2. Under LIFO stack reuse, sequential calls MUST repeatedly reuse the single hottest instance.
  let mut sequential_ids = Vec::with_capacity(12);
  for _ in 0..12 {
    let bytes = handle.call_service("pool_probe", "id", Vec::new()).await.unwrap();
    let id = u64::from_le_bytes(bytes.as_slice().try_into().unwrap());
    sequential_ids.push(id);
  }
  let hot_id = sequential_ids[0];
  assert!(sequential_ids.iter().all(|&id| id == hot_id), "expected LIFO stack to reuse single warm instance {hot_id}, got rotation: {sequential_ids:?}");

  // 3. Concurrent join_all disposal must complete all 4 disposals concurrently without deadlocking
  //    (the 4-way dispose_barrier deterministically requires all 4 disposals to run concurrently).
  tokio::time::timeout(Duration::from_secs(5), fiber.dispose()).await.expect("concurrent join_all disposal must not deadlock").unwrap();

  let disposed_set: HashSet<u64> = disposed_ids.lock().unwrap().iter().copied().collect();
  assert_eq!(disposed_set, warmed_ids);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_join_all_disposal_runs_all_instances_on_error() {
  use std::collections::HashSet;
  use std::sync::Mutex;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::time::Duration;
  use tokio::sync::Barrier;

  let ctx = Context::new();
  let pool_size = 4usize;
  let next_id = Arc::new(AtomicU64::new(1));
  let work_barrier = Arc::new(Barrier::new(pool_size));
  let dispose_barrier = Arc::new(Barrier::new(pool_size));
  let disposed_ids = Arc::new(Mutex::new(Vec::<u64>::new()));

  let next_id_svc = Arc::clone(&next_id);
  let work_barrier_svc = Arc::clone(&work_barrier);
  let dispose_barrier_svc = Arc::clone(&dispose_barrier);
  let disposed_ids_svc = Arc::clone(&disposed_ids);

  ctx
    .provide_named(
      "pool_probe",
      Arc::new(WasmRpcService::new("pool_probe", move |method, payload| {
        let next_id = Arc::clone(&next_id_svc);
        let work_barrier = Arc::clone(&work_barrier_svc);
        let dispose_barrier = Arc::clone(&dispose_barrier_svc);
        let disposed_ids = Arc::clone(&disposed_ids_svc);
        let method = method.to_owned();
        Box::pin(async move {
          match method.as_str() {
            "init" => {
              let id = next_id.fetch_add(1, Ordering::SeqCst);
              Ok(id.to_le_bytes().to_vec())
            }
            "work" => {
              work_barrier.wait().await;
              Ok(payload)
            }
            "dispose" => {
              let id = u64::from_le_bytes(payload.as_slice().try_into().unwrap());
              dispose_barrier.wait().await;
              disposed_ids.lock().unwrap().push(id);
              if id == 2 { Err("boom-dispose-instance-2".to_owned()) } else { Ok(Vec::new()) }
            }
            other => Err(format!("unexpected method {other}")),
          }
        })
      })),
    )
    .unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: pool_size, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = build_pool_probe_plugin_wasm();
  let observer = WasmPluginObserver::new();
  let comp = loader
    .into_component(
      loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: ("lifo-pool-dispose-err").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from(["pool_probe"]), manifest: None, observer: Some(observer.clone()) },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let handle = observer.latest_handle().unwrap();
  let mut warmup_tasks = Vec::with_capacity(pool_size);
  for _ in 0..pool_size {
    let h = handle.clone();
    warmup_tasks.push(tokio::spawn(async move {
      let bytes = h.call_service("pool_probe", "work", Vec::new()).await.unwrap();
      u64::from_le_bytes(bytes.as_slice().try_into().unwrap())
    }));
  }
  let mut warmed_ids = HashSet::new();
  for task in warmup_tasks {
    let id = tokio::time::timeout(Duration::from_secs(5), task).await.expect("warmup must not deadlock").unwrap();
    warmed_ids.insert(id);
  }
  assert_eq!(warmed_ids.len(), pool_size);

  let ledger_before = loader.ledger_len();
  let dispose_errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let dispose_errors_cb = Arc::clone(&dispose_errors);
  let _err_listener = ctx
    .components()
    .events()
    .on::<cordis_core::ErrorEvent, _>(
      move |report| {
        dispose_errors_cb.lock().unwrap().push(report.error.to_string());
        Ok(())
      },
      cordis_core::EventOptions::default(),
    )
    .unwrap();

  tokio::time::timeout(Duration::from_secs(5), fiber.dispose()).await.expect("concurrent disposal with error must not deadlock").unwrap();
  let recorded_errors = dispose_errors.lock().unwrap();
  assert!(recorded_errors.iter().any(|msg| msg.contains("unreachable") || msg.contains("dispose")), "expected ErrorEvent to receive failing dispose error, got: {recorded_errors:?}");

  // All 4 instances still ran dispose.
  let disposed_set: HashSet<u64> = disposed_ids.lock().unwrap().iter().copied().collect();
  assert_eq!(disposed_set, warmed_ids);

  // Integrity ledger still recorded wasm.unload and remains verifiable.
  assert_eq!(loader.ledger_len(), ledger_before + 1);
  assert!(loader.verify_ledger().is_ok());
}

#[tokio::test]
async fn pooled_event_delivery_reports_task_join_panics_via_observer_and_error_event() {
  use cordis_core::{ErrorEvent, EventOptions};
  use cordis_package_wasm::{WasmEvent, WasmPluginManifest};
  use std::sync::Mutex;
  use std::time::Duration;

  let ctx = Context::new();
  ctx
    .provide_named(
      "panicking_rpc",
      Arc::new(WasmRpcService::new_sync("panicking_rpc", move |_method, _payload| -> Result<Vec<u8>, String> {
        panic!("simulated pooled delivery host panic");
      })),
    )
    .unwrap();

  let reported_context_errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let reported_context_errors_cb = Arc::clone(&reported_context_errors);
  let _err_disp = ctx
    .components()
    .events()
    .on::<ErrorEvent, _>(
      move |report| {
        reported_context_errors_cb.lock().unwrap().push(report.error.to_string());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 2, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_inject(["panicking_rpc"]).with_allowed_events(["pool:panic"]);

  let manifest = WasmPluginManifest::new("pooled-panic-plugin").with_inject(["panicking_rpc"]).with_allowed_events(["pool:panic"]);
  let wasm = common::build_event_pubsub_plugin_wasm("pool:panic", "panicking_rpc");
  let compiled = loader
    .compile(
      cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (wasm) },
      cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
    )
    .await
    .map(|o| o.unwrap())
    .unwrap();

  let observer_errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let observer_errors_cb = Arc::clone(&observer_errors);
  let observer_notify = Arc::new(tokio::sync::Notify::new());
  let observer_notify_cb = Arc::clone(&observer_notify);
  let observer = WasmPluginObserver::new().with_on_error(move |err| {
    observer_errors_cb.lock().unwrap().push(err.to_string());
    observer_notify_cb.notify_waiters();
  });

  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: Some(observer.clone()) }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  ctx.events().emit::<WasmEvent>(&cordis_package_wasm::WasmEventEnvelope { event_name: "pool:panic".to_owned(), payload: Arc::from(b"trigger".as_slice()), hops: 0 }).unwrap();

  common::wait_until(&observer_notify, Duration::from_secs(3), "timed out waiting for pooled panic error notification", || observer.error_count() > 0).await;

  assert!(observer.error_count() >= 1, "pooled delivery JoinError panic must increment observer.error_count()");
  {
    let obs_msgs = observer_errors.lock().unwrap();
    assert!(obs_msgs.iter().any(|m| m.contains("task join error") && m.contains("pooled-panic-plugin")), "expected TaskJoin error in observer on_error, got: {obs_msgs:?}");
  }
  {
    let ctx_msgs = reported_context_errors.lock().unwrap();
    assert!(ctx_msgs.iter().any(|m| m.contains("task join error") && m.contains("pooled-panic-plugin")), "expected TaskJoin error in ErrorEvent, got: {ctx_msgs:?}");
  }

  fiber.dispose().await.unwrap();
}

#[test]
fn wasm_event_envelope_postcard_wire_matches_legacy_vec_bytes() {
  use cordis_package_wasm::WasmEventEnvelope;

  #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
  struct LegacyEnvelope {
    event_name: String,
    payload: Vec<u8>,
    hops: u8,
  }

  let env = WasmEventEnvelope { event_name: "wire:topic".to_owned(), payload: Arc::from(b"binary-payload".as_slice()), hops: 3 };
  let legacy = LegacyEnvelope { event_name: "wire:topic".to_owned(), payload: b"binary-payload".to_vec(), hops: 3 };

  let env_bytes = cordis_package_wasm::encode_postcard(&env).unwrap();
  let legacy_bytes = cordis_package_wasm::encode_postcard(&legacy).unwrap();
  assert_eq!(env_bytes, legacy_bytes, "Arc<[u8]> WasmEventEnvelope must match legacy Vec<u8> postcard bytes");

  let decoded: WasmEventEnvelope = cordis_package_wasm::decode_postcard(&legacy_bytes).unwrap();
  assert_eq!(decoded, env);
}

#[test]
fn resource_limits_rejects_zero_epoch_tick_interval() {
  use std::time::Duration;

  let limits = WasmResourceLimits { epoch_tick_interval: Some(Duration::ZERO), ..WasmResourceLimits::default() };
  let err = limits.validate().unwrap_err();
  assert!(err.to_string().contains("epoch_tick_interval"), "expected epoch_tick_interval validation error, got: {err}");

  let loader_err = WasmPluginLoader::new(limits).err().expect("loader must reject zero epoch_tick_interval");
  assert!(loader_err.to_string().contains("epoch_tick_interval"), "expected loader rejection for zero epoch_tick_interval, got: {loader_err}");
}

#[test]
fn host_and_wire_config_schema_share_exact_wire_representation() {
  use cordis_package_wasm::wire::config::{ConfigFieldSchema, ConfigFieldType, ConfigSchema, WireConfigValue};
  use cordis_package_wasm::{WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema};
  use cordis_spec::ConfigValue;

  let mut wire_schema = ConfigSchema::new().with_strict(true);
  wire_schema.fields.insert("token".into(), ConfigFieldSchema::required(ConfigFieldType::String).with_secret(true));
  wire_schema.fields.insert("retries".into(), ConfigFieldSchema::optional(ConfigFieldType::Int).with_default(WireConfigValue::Int(5)));

  let mut host_schema = WasmConfigSchema::new().with_strict(true);
  host_schema.fields.insert("token".into(), WasmConfigFieldSchema::required(WasmConfigFieldType::String).with_secret(true));
  host_schema.fields.insert("retries".into(), WasmConfigFieldSchema::optional(WasmConfigFieldType::Int).with_default(ConfigValue::Int(5)));

  let wire_bytes = cordis_package_wasm::encode_postcard(&wire_schema).unwrap();
  let host_bytes = cordis_package_wasm::encode_postcard(&host_schema).unwrap();
  assert_eq!(wire_bytes, host_bytes);

  let decoded_host: WasmConfigSchema = cordis_package_wasm::decode_postcard(&wire_bytes).unwrap();
  assert_eq!(decoded_host, host_schema);
}

#[tokio::test]
async fn host_emit_rejects_oversized_payload_from_guest_with_error_and_warn_log() {
  use cordis_package_wasm::WasmLogLevel;
  use std::sync::Mutex;

  // Component whose apply() calls host.emit("allowed:topic", 16 bytes) and returns host.emit's
  // error string (tag=1, ptr, len at retptr 256) directly as apply()'s result<_, string>.
  let wat = r#"(component
    (import "cordis:plugin/host@1.0.0" (instance $host
      (export "emit" (func (param "topic" string) (param "payload" (list u8)) (result (result u32 (error string)))))
    ))
    (core module $mem_mod
      (memory (export "memory") 1)
      (global $bump (mut i32) (i32.const 4096))
      (func (export "realloc") (param $old i32) (param $old_sz i32) (param $align i32) (param $new_sz i32) (result i32)
        (local $p i32)
        (local.set $p (global.get $bump))
        (global.set $bump (i32.add (local.get $p) (local.get $new_sz)))
        (local.get $p))
    )
    (core instance $mem_inst (instantiate $mem_mod))
    (alias core export $mem_inst "memory" (core memory $memory))
    (alias core export $mem_inst "realloc" (core func $realloc))
    (alias export $host "emit" (func $host_emit))
    (core func $core_host_emit (canon lower (func $host_emit) (memory $memory) (realloc $realloc)))
    (core module $impl_mod
      (import "env" "memory" (memory 1))
      (import "env" "host_emit" (func $host_emit (param i32 i32 i32 i32 i32)))
      (data (i32.const 512) "ev:ok")
      (data (i32.const 600) "0123456789abcdef")
      (func (export "apply") (param i32 i32) (result i32)
        (call $host_emit (i32.const 512) (i32.const 5) (i32.const 600) (i32.const 16) (i32.const 256))
        (i32.const 256))
      (func (export "on_event") (param i32 i32 i32 i32) (result i32) (i32.const 0))
      (func (export "on_call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      (func (export "dispose"))
    )
    (core instance $impl_inst (instantiate $impl_mod
      (with "env" (instance
        (export "memory" (memory $memory))
        (export "host_emit" (func $core_host_emit))
      ))
    ))
    (func $f_apply (param "config" (list u8)) (result (result (error string)))
      (canon lift (core func $impl_inst "apply") (memory $memory) (realloc $realloc)))
    (func $f_on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string)))
      (canon lift (core func $impl_inst "on_event") (memory $memory) (realloc $realloc)))
    (func $f_on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
      (canon lift (core func $impl_inst "on_call") (memory $memory) (realloc $realloc)))
    (func $f_dispose (canon lift (core func $impl_inst "dispose")))
    (instance $guest_inst
      (export "apply" (func $f_apply))
      (export "on-event" (func $f_on_event))
      (export "on-call" (func $f_on_call))
      (export "dispose" (func $f_dispose))
    )
    (export "cordis:plugin/guest@1.0.0" (instance $guest_inst))
  )"#;
  let wasm = wat::parse_str(wat).expect("oversized-emit WAT must parse");

  let ctx = Context::new();
  let logs = Arc::new(Mutex::new(Vec::<(WasmLogLevel, String)>::new()));
  let logs_cb = Arc::clone(&logs);
  let limits = WasmResourceLimits { max_payload_bytes: 8, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["ev:ok"]).with_log_sink(Arc::new(move |_plugin, level, msg| {
    logs_cb.lock().unwrap().push((level, msg.to_owned()));
  }));

  let comp = loader
    .into_component(
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("oversized-emit").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() },
    )
    .unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let reason = match fiber.settle().await {
    FiberSnapshot::Failed { reason } => reason,
    other => panic!("expected Failed fiber snapshot, got: {other:?}"),
  };

  assert!(reason.contains("16") && reason.contains("8") && reason.contains("payload"), "expected oversized payload error propagated from host.emit, got: {reason}");
  assert!(
    logs.lock().unwrap().iter().any(|(lvl, msg)| *lvl == WasmLogLevel::Warn && msg.contains("payload")),
    "expected Warn log sink entry for oversized emit payload, got: {:?}",
    logs.lock().unwrap()
  );
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn observer_snapshot_reset_and_handle_health_transitions() {
  use cordis_package_wasm::{WasmPluginHealth, WasmPluginMetricsSnapshot};

  let observer = WasmPluginObserver::new();
  let empty = observer.snapshot();
  assert_eq!(empty, WasmPluginMetricsSnapshot::default());
  assert_eq!(empty.avg_latency_us, 0);

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = common::build_static_plugin_wasm(&[], b"ok");
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("metrics-health").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let ctx = Context::new();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let handle = observer.latest_handle().expect("observer must capture live handle");
  assert_eq!(handle.health(), WasmPluginHealth::Healthy);
  let idle_pool = handle.pool_metrics();
  assert_eq!(idle_pool.max_instances, 1);
  assert_eq!(idle_pool.available_permits, 1);
  assert_eq!(idle_pool.active_instances, 0);
  assert_eq!(idle_pool.idle_instances, 1);

  assert_eq!(handle.call_service("svc", "ping", Vec::new()).await.unwrap(), b"ok");
  assert_eq!(handle.call_service("svc", "ping", Vec::new()).await.unwrap(), b"ok");

  let snap = observer.snapshot();
  assert_eq!(snap.invocation_count, 2);
  assert!(snap.total_fuel_consumed >= snap.last_fuel_consumed && snap.last_fuel_consumed > 0);
  assert_eq!(snap.avg_latency_us, snap.total_latency_us / 2);
  let encoded = encode_postcard(&snap).unwrap();
  assert_eq!(decode_postcard::<WasmPluginMetricsSnapshot>(&encoded).unwrap(), snap);

  observer.reset_metrics();
  assert_eq!(observer.snapshot(), WasmPluginMetricsSnapshot::default());
  assert!(observer.latest_handle().is_some());

  // Register a LIFO disposer probe on the fiber: fiber.dispose() triggers the abort signal first
  // (transitioning health to Aborted), then runs disposers in LIFO order before the plugin's async
  // disposer transitions health to Disposed permanently.
  let observed_before_plugin_disposer = Arc::new(Mutex::new(None));
  let observed_slot = Arc::clone(&observed_before_plugin_disposer);
  let probe_handle = handle.clone();
  let _probe = fiber
    .effect(
      move || {
        Ok(cordis_core::EffectOutput::sync(move || {
          *observed_slot.lock().unwrap() = Some(probe_handle.health());
          Ok(())
        }))
      },
      Some("health-transition-probe"),
    )
    .unwrap();

  fiber.dispose().await.unwrap();
  assert_eq!(*observed_before_plugin_disposer.lock().unwrap(), Some(WasmPluginHealth::Aborted));
  assert_eq!(handle.health(), WasmPluginHealth::Disposed);
}

#[tokio::test]
async fn handle_pool_metrics_reports_active_and_idle_instances_during_live_call() {
  use tokio::sync::Notify;

  let entered = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let entered_cb = Arc::clone(&entered);
  let release_cb = Arc::clone(&release);

  let ctx = Context::new();
  let gate_svc = Arc::new(WasmRpcService::new("gate", move |_method, _payload| {
    let entered = Arc::clone(&entered_cb);
    let release = Arc::clone(&release_cb);
    Box::pin(async move {
      entered.notify_one();
      release.notified().await;
      Ok(Vec::new())
    })
  }));
  let dispose_svc = Arc::new(WasmRpcService::new_sync("dispose-sink", |_m, _p| Ok(Vec::new())));
  let _g1 = ctx.provide_named("gate", gate_svc).unwrap();
  let _g2 = ctx.provide_named("dispose-sink", dispose_svc).unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 2, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = common::build_gated_loop_plugin_wasm("gate", "dispose-sink", 1, b"done");
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("pool-metrics").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["gate", "dispose-sink"]), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().unwrap();

  let h_call = handle.clone();
  let task = tokio::spawn(async move { h_call.call_service("svc", "work", Vec::new()).await });
  entered.notified().await;

  let live_pool = handle.pool_metrics();
  assert_eq!(live_pool.max_instances, 2);
  assert_eq!(live_pool.active_instances, 1);
  assert_eq!(live_pool.available_permits, 1);
  assert_eq!(live_pool.idle_instances, 0);

  release.notify_one();
  assert_eq!(task.await.unwrap().unwrap(), b"done");

  let after_pool = handle.pool_metrics();
  assert_eq!(after_pool.max_instances, 2);
  assert_eq!(after_pool.active_instances, 0);
  assert_eq!(after_pool.available_permits, 2);
  assert_eq!(after_pool.idle_instances, 1);

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn host_call_cap_and_fuel_charging_enforce_budgets_and_reset_across_pooled_calls() {
  use cordis_package_wasm::{WasmLogLevel, WasmResourceProfile};

  // Verify profile defaults and clamp_to semantics (including None unlimited).
  let min_l = WasmResourceLimits::from_profile(WasmResourceProfile::Minimal);
  let std_l = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
  let poly_l = WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot);
  assert!(min_l.max_host_calls.unwrap() < std_l.max_host_calls.unwrap());
  assert!(std_l.max_host_calls.unwrap() < poly_l.max_host_calls.unwrap());
  assert!(min_l.host_call_fuel_cost.unwrap() > 0);
  let clamped = poly_l.clamp_to(&min_l);
  assert_eq!(clamped.max_host_calls, min_l.max_host_calls);
  let weaker_cost = WasmResourceLimits { max_host_calls: None, host_call_fuel_cost: Some(1), ..WasmResourceLimits::default() };
  let clamped_weaker = weaker_cost.clamp_to(&min_l);
  assert_eq!(clamped_weaker.max_host_calls, min_l.max_host_calls);
  assert_eq!(clamped_weaker.host_call_fuel_cost, min_l.host_call_fuel_cost);
  let unlimited = WasmResourceLimits { max_host_calls: None, host_call_fuel_cost: None, ..WasmResourceLimits::default() };
  assert_eq!(unlimited.clamp_to(&unlimited).max_host_calls, None);
  assert_eq!(unlimited.clamp_to(&unlimited).host_call_fuel_cost, None);

  // Component whose on-call dispatches by method name first byte:
  // 'l' => calls host.log 5 times (returns Ok([]))
  // 'e' => calls host.emit 3 times, returning the 3rd emit's result
  // 'c' => calls host.call("echo", "ping", []) 3 times, returning the 3rd call's result
  let wat = r#"(component
    (import "cordis:plugin/host@1.0.0" (instance $host
      (type $level' (enum "trace" "debug" "info" "warn" "error"))
      (export "level" (type $level (eq $level')))
      (export "log" (func (param "level" $level) (param "message" string)))
      (export "emit" (func (param "topic" string) (param "payload" (list u8)) (result (result u32 (error string)))))
      (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
    ))
    (core module $mem_mod
      (memory (export "memory") 1)
      (global $bump (mut i32) (i32.const 4096))
      (func (export "realloc") (param $old i32) (param $old_sz i32) (param $align i32) (param $new_sz i32) (result i32)
        (local $p i32)
        (local.set $p (global.get $bump))
        (global.set $bump (i32.add (local.get $p) (local.get $new_sz)))
        (local.get $p))
    )
    (core instance $mem_inst (instantiate $mem_mod))
    (alias core export $mem_inst "memory" (core memory $memory))
    (alias core export $mem_inst "realloc" (core func $realloc))
    (alias export $host "log" (func $host_log))
    (alias export $host "emit" (func $host_emit))
    (alias export $host "call" (func $host_call))
    (core func $core_host_log (canon lower (func $host_log) (memory $memory) (realloc $realloc)))
    (core func $core_host_emit (canon lower (func $host_emit) (memory $memory) (realloc $realloc)))
    (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))
    (core module $impl_mod
      (import "env" "memory" (memory 1))
      (import "env" "host_log" (func $host_log (param i32 i32 i32)))
      (import "env" "host_emit" (func $host_emit (param i32 i32 i32 i32 i32)))
      (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))
      (data (i32.const 512) "msg")
      (data (i32.const 520) "ev:cap")
      (data (i32.const 536) "echo")
      (data (i32.const 544) "ping")
      (func (export "apply") (param i32 i32) (result i32)
        (i32.store (i32.const 256) (i32.const 0))
        (i32.const 256))
      (func (export "on_event") (param i32 i32 i32 i32) (result i32)
        (i32.store (i32.const 256) (i32.const 0))
        (i32.const 256))
      (func (export "on_call") (param $svc_ptr i32) (param $svc_len i32) (param $meth_ptr i32) (param $meth_len i32) (param $p_ptr i32) (param $p_len i32) (result i32)
        (local $tag i32)
        (local $i i32)
        (local.set $tag (i32.load8_u (local.get $meth_ptr)))
        (if (i32.eq (local.get $tag) (i32.const 108)) ;; 'l'
          (then
            (local.set $i (i32.const 0))
            (loop $l_loop
              (call $host_log (i32.const 2) (i32.const 512) (i32.const 3))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $l_loop (i32.lt_u (local.get $i) (i32.const 5))))
            (i32.store (i32.const 256) (i32.const 0))
            (i32.store (i32.const 260) (i32.const 0))
            (i32.store (i32.const 264) (i32.const 0))
            (return (i32.const 256))))
        (if (i32.eq (local.get $tag) (i32.const 101)) ;; 'e'
          (then
            (local.set $i (i32.const 0))
            (loop $e_loop
              (call $host_emit (i32.const 520) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 256))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $e_loop (i32.lt_u (local.get $i) (i32.const 3))))
            (if (i32.eq (i32.load8_u (i32.const 256)) (i32.const 0))
              (then
                (i32.store (i32.const 260) (i32.const 0))
                (i32.store (i32.const 264) (i32.const 0))))
            (return (i32.const 256))))
        (local.set $i (i32.const 0))
        (loop $c_loop
          (call $host_call (i32.const 536) (i32.const 4) (i32.const 544) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $c_loop (i32.lt_u (local.get $i) (i32.const 3))))
        (i32.const 256))
      (func (export "dispose"))
    )
    (core instance $impl_inst (instantiate $impl_mod
      (with "env" (instance
        (export "memory" (memory $memory))
        (export "host_log" (func $core_host_log))
        (export "host_emit" (func $core_host_emit))
        (export "host_call" (func $core_host_call))
      ))
    ))
    (func $f_apply (param "config" (list u8)) (result (result (error string)))
      (canon lift (core func $impl_inst "apply") (memory $memory) (realloc $realloc)))
    (func $f_on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string)))
      (canon lift (core func $impl_inst "on_event") (memory $memory) (realloc $realloc)))
    (func $f_on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
      (canon lift (core func $impl_inst "on_call") (memory $memory) (realloc $realloc)))
    (func $f_dispose (canon lift (core func $impl_inst "dispose")))
    (instance $guest_inst
      (export "apply" (func $f_apply))
      (export "on-event" (func $f_on_event))
      (export "on-call" (func $f_on_call))
      (export "dispose" (func $f_dispose))
    )
    (export "cordis:plugin/guest@1.0.0" (instance $guest_inst))
  )"#;
  let wasm = wat::parse_str(wat).expect("host-call-cap WAT must parse");

  let ctx = Context::new();
  let rpc_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
  let rpc_calls_cb = Arc::clone(&rpc_calls);
  let _svc = ctx
    .provide_named(
      "echo",
      Arc::new(WasmRpcService::new_sync("echo", move |_m, p| {
        rpc_calls_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(p)
      })),
    )
    .unwrap();

  let logs = Arc::new(Mutex::new(Vec::<(WasmLogLevel, String)>::new()));
  let logs_cb = Arc::clone(&logs);
  let limits = WasmResourceLimits { max_host_calls: Some(2), host_call_fuel_cost: Some(50_000), ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["ev:cap"]).with_log_sink(Arc::new(move |_plugin, lvl, msg| {
    logs_cb.lock().unwrap().push((lvl, msg.to_owned()));
  }));

  let observer = WasmPluginObserver::new();
  let compiled = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("host-cap").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["echo"]), manifest: None, observer: Some(observer.clone()) }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().unwrap();

  // 1. Repeated log: 5 attempts with cap=2 -> only 2 logs emitted, no panic, fuel reflects 2 * 50_000 host fuel.
  handle.call_service("svc", "log5", Vec::new()).await.unwrap();
  let info_logs: Vec<_> = logs.lock().unwrap().iter().filter(|(l, _)| *l == WasmLogLevel::Info).cloned().collect();
  assert_eq!(info_logs.len(), 2, "expected cap=2 to suppress logs 3..5, got {info_logs:?}");
  assert!(observer.last_fuel_consumed() >= 100_000, "expected host fuel >= 100_000, got {}", observer.last_fuel_consumed());

  // 2. Pooled call resets budget: calling log5 again emits 2 more Info logs (4 total).
  handle.call_service("svc", "log5", Vec::new()).await.unwrap();
  let info_logs_after: Vec<_> = logs.lock().unwrap().iter().filter(|(l, _)| *l == WasmLogLevel::Info).cloned().collect();
  assert_eq!(info_logs_after.len(), 4);

  // 3. Repeated emit: 3 attempts with cap=2 -> 3rd emit rejected with host call limit error.
  let emit_err = handle.call_service("svc", "emit3", Vec::new()).await.unwrap_err().to_string();
  assert!(emit_err.contains("host call limit exceeded") && emit_err.contains("emit"), "unexpected emit error: {emit_err}");

  // 4. Repeated call: 3 attempts with cap=2 -> only 2 host RPC calls executed, 3rd rejected.
  let call_err = handle.call_service("svc", "call3", Vec::new()).await.unwrap_err().to_string();
  assert!(call_err.contains("host call limit exceeded") && call_err.contains("call"), "unexpected call error: {call_err}");
  assert_eq!(rpc_calls.load(std::sync::atomic::Ordering::SeqCst), 2);

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn host_call_fuel_enforces_unified_store_budget_and_timeout_accounting() {
  use cordis_package_wasm::WasmTrapKind;
  use std::time::Duration;

  // Component guest supporting three methods in `on-call`:
  // - "burn" ('b'): burns ~60_000 instruction fuel (7_500 iters * 8 instrs), then invokes `host.log` 3 times.
  // - "once" ('o'): invokes `host.log` once (used to test host_call_fuel_cost > remaining store fuel).
  // - "slow" ('s'): burns ~8_000 instruction fuel, then invokes `host.call("slow", "hang", b"")`.
  let wat = r#"(component
    (import "cordis:plugin/host@1.0.0" (instance $host
      (type $level' (enum "trace" "debug" "info" "warn" "error"))
      (export "level" (type $level (eq $level')))
      (export "log" (func (param "level" $level) (param "message" string)))
      (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
    ))
    (core module $mem_mod
      (memory (export "memory") 1)
      (global $bump (mut i32) (i32.const 1024))
      (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
        (local $p i32)
        (local.set $p (global.get $bump))
        (global.set $bump (i32.add (local.get $p) (local.get 3)))
        (local.get $p))
    )
    (core instance $mem_inst (instantiate $mem_mod))
    (alias core export $mem_inst "memory" (core memory $memory))
    (alias core export $mem_inst "cabi_realloc" (core func $realloc))
    (alias export $host "log" (func $host_log))
    (alias export $host "call" (func $host_call))
    (core func $core_host_log (canon lower (func $host_log) (memory $memory) (realloc $realloc)))
    (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))
    (core module $impl_mod
      (import "env" "memory" (memory 1))
      (import "env" "host_log" (func $host_log (param i32 i32 i32)))
      (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))
      (data (i32.const 512) "msg")
      (data (i32.const 520) "slow")
      (data (i32.const 528) "hang")
      (func (export "apply") (param i32 i32) (result i32)
        (i32.store (i32.const 256) (i32.const 0))
        (i32.const 256))
      (func (export "on_event") (param i32 i32 i32 i32) (result i32)
        (i32.store (i32.const 256) (i32.const 0))
        (i32.const 256))
      (func (export "on_call") (param $svc_ptr i32) (param $svc_len i32) (param $meth_ptr i32) (param $meth_len i32) (param $p_ptr i32) (param $p_len i32) (result i32)
        (local $tag i32)
        (local $i i32)
        (local.set $tag (i32.load8_u (local.get $meth_ptr)))
        (if (i32.eq (local.get $tag) (i32.const 98)) ;; 'b' -> burn ~60k instrs + 3 host logs
          (then
            (local.set $i (i32.const 0))
            (loop $burn
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $burn (i32.lt_u (local.get $i) (i32.const 7500))))
            (local.set $i (i32.const 0))
            (loop $logs
              (call $host_log (i32.const 2) (i32.const 512) (i32.const 3))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $logs (i32.lt_u (local.get $i) (i32.const 3))))
            (i32.store (i32.const 256) (i32.const 0))
            (i32.store (i32.const 260) (i32.const 0))
            (i32.store (i32.const 264) (i32.const 0))
            (return (i32.const 256))))
        (if (i32.eq (local.get $tag) (i32.const 111)) ;; 'o' -> single host log
          (then
            (call $host_log (i32.const 2) (i32.const 512) (i32.const 3))
            (i32.store (i32.const 256) (i32.const 0))
            (i32.store (i32.const 260) (i32.const 0))
            (i32.store (i32.const 264) (i32.const 0))
            (return (i32.const 256))))
        ;; 's' -> burn ~8k instrs + call slow RPC
        (local.set $i (i32.const 0))
        (loop $burn_slow
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $burn_slow (i32.lt_u (local.get $i) (i32.const 1000))))
        (call $host_call (i32.const 520) (i32.const 4) (i32.const 528) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256))
        (i32.const 256))
      (func (export "dispose"))
    )
    (core instance $impl_inst (instantiate $impl_mod
      (with "env" (instance
        (export "memory" (memory $memory))
        (export "host_log" (func $core_host_log))
        (export "host_call" (func $core_host_call))
      ))
    ))
    (func $f_apply (param "config" (list u8)) (result (result (error string)))
      (canon lift (core func $impl_inst "apply") (memory $memory) (realloc $realloc)))
    (func $f_on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string)))
      (canon lift (core func $impl_inst "on_event") (memory $memory) (realloc $realloc)))
    (func $f_on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
      (canon lift (core func $impl_inst "on_call") (memory $memory) (realloc $realloc)))
    (func $f_dispose (canon lift (core func $impl_inst "dispose")))
    (instance $guest_inst
      (export "apply" (func $f_apply))
      (export "on-event" (func $f_on_event))
      (export "on-call" (func $f_on_call))
      (export "dispose" (func $f_dispose))
    )
    (export "cordis:plugin/guest@1.0.0" (instance $guest_inst))
  )"#;
  let wasm = wat::parse_str(wat).expect("unified-fuel WAT must parse");

  // 1. Unified budget (~60% instruction fuel + ~60% host-call fuel = ~120% > 100%): must trap OutOfFuel.
  {
    let ctx = Context::new();
    let log_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let log_count_cb = Arc::clone(&log_count);
    let limits = WasmResourceLimits { initial_fuel: Some(100_000), host_call_fuel_cost: Some(20_000), epoch_deadline: None, epoch_tick_interval: None, ..WasmResourceLimits::default() };
    let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(Arc::new(move |_p, _l, _m| {
      log_count_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }));
    let observer = WasmPluginObserver::new();
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("unified-fuel").into(), bytes: (wasm.clone()) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::default(), manifest: None, observer: Some(observer.clone()) }).unwrap();
    let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().unwrap();

    let err = handle.call_service("svc", "burn", Vec::new()).await.expect_err("60% instr + 60% host fuel must trap OutOfFuel");
    assert_eq!(err.trap_kind(), Some(&WasmTrapKind::OutOfFuel { budget: Some(100_000) }), "expected OutOfFuel(100_000), got: {err}");
    assert!(log_count.load(std::sync::atomic::Ordering::SeqCst) < 3, "trapping host call must not execute");
    assert_eq!(observer.last_fuel_consumed(), 100_000, "exhausted budget must be recorded without double-accounting");

    fiber.dispose().await.unwrap();
  }

  // 2. Host-call cost exceeding remaining store fuel must trap OutOfFuel without underflow.
  {
    let ctx = Context::new();
    let log_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let log_count_cb = Arc::clone(&log_count);
    let limits = WasmResourceLimits { initial_fuel: Some(100_000), host_call_fuel_cost: Some(250_000), epoch_deadline: None, epoch_tick_interval: None, ..WasmResourceLimits::default() };
    let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(Arc::new(move |_p, _l, _m| {
      log_count_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }));
    let observer = WasmPluginObserver::new();
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("host-fuel-underflow").into(), bytes: (wasm.clone()) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::default(), manifest: None, observer: Some(observer.clone()) }).unwrap();
    let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().unwrap();

    let err = handle.call_service("svc", "once", Vec::new()).await.expect_err("host_call_fuel_cost > remaining fuel must trap OutOfFuel");
    assert_eq!(err.trap_kind(), Some(&WasmTrapKind::OutOfFuel { budget: Some(100_000) }), "expected OutOfFuel(100_000), got: {err}");
    assert_eq!(log_count.load(std::sync::atomic::Ordering::SeqCst), 0, "host call must not run when fuel is insufficient");
    assert_eq!(observer.last_fuel_consumed(), 100_000);

    fiber.dispose().await.unwrap();
  }

  // 3. Disabled fuel metering (`initial_fuel: None`): same workload succeeds and still reports consumed fuel.
  {
    let ctx = Context::new();
    let log_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let log_count_cb = Arc::clone(&log_count);
    let limits = WasmResourceLimits { initial_fuel: None, host_call_fuel_cost: Some(20_000), epoch_deadline: None, epoch_tick_interval: None, ..WasmResourceLimits::default() };
    let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_log_sink(Arc::new(move |_p, _l, _m| {
      log_count_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }));
    let observer = WasmPluginObserver::new();
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("unbounded-fuel").into(), bytes: (wasm.clone()) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::default(), manifest: None, observer: Some(observer.clone()) }).unwrap();
    let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().unwrap();

    handle.call_service("svc", "burn", Vec::new()).await.expect("unbounded fuel invocation must succeed");
    assert_eq!(log_count.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert!(observer.last_fuel_consumed() >= 110_000, "expected combined instr + host fuel >= 110_000, got {}", observer.last_fuel_consumed());

    fiber.dispose().await.unwrap();
  }

  // 4. Timeout path records actual consumed store fuel (instructions + host call) instead of 0.
  {
    let ctx = Context::new();
    let _svc = ctx
      .provide_named(
        "slow",
        Arc::new(WasmRpcService::new("slow", |_m, _p| {
          Box::pin(async move {
            std::future::pending::<()>().await;
            Ok(Vec::new())
          })
        })),
      )
      .unwrap();
    let limits = WasmResourceLimits {
      initial_fuel: Some(1_000_000),
      host_call_fuel_cost: Some(20_000),
      max_call_duration: Some(Duration::from_millis(80)),
      epoch_deadline: None,
      epoch_tick_interval: None,
      ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let observer = WasmPluginObserver::new();
    let compiled =
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("timeout-fuel").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
    let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["slow"]), manifest: None, observer: Some(observer.clone()) }).unwrap();
    let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    let handle = observer.latest_handle().unwrap();

    let err = handle.call_service("svc", "slow", Vec::new()).await.expect_err("slow RPC must time out");
    assert!(matches!(err.trap_kind(), Some(WasmTrapKind::CallTimedOut { .. })), "expected CallTimedOut, got: {err}");
    assert!(observer.last_fuel_consumed() >= 25_000, "timeout must record actual consumed store fuel (>= 25_000), got {}", observer.last_fuel_consumed());

    fiber.dispose().await.unwrap();
  }
}

#[tokio::test]
async fn wire_publish_recursive_preserves_inner_and_outer_dispatch_counts() {
  use crate::common::build_event_pubsub_plugin_wasm;
  use cordis_core::{EventOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmEvent, WasmPluginLoader, WasmTrustPolicy};
  use std::sync::Mutex;
  use std::time::Duration;
  use tokio::sync::mpsc;

  const OUTER_TOPIC: &str = "rec:outer";
  const INNER_TOPIC: &str = "rec:inner";

  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();

  let (tx_o1, mut rx_o1) = mpsc::unbounded_channel::<Vec<u8>>();
  let (tx_o2, mut rx_o2) = mpsc::unbounded_channel::<Vec<u8>>();
  let (tx_in, mut rx_in) = mpsc::unbounded_channel::<Vec<u8>>();
  for (name, tx) in [("rec_o1", tx_o1), ("rec_o2", tx_o2), ("rec_in", tx_in)] {
    ctx
      .provide_named(
        name,
        Arc::new(WasmRpcService::new_sync(name, move |_m, p| {
          tx.send(p).map_err(|e| e.to_string())?;
          Ok(Vec::new())
        })),
      )
      .unwrap();
  }

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events([OUTER_TOPIC, INNER_TOPIC]);
  let f_o1 = ctx
    .components()
    .use_component(
      loader
        .into_component(
          loader
            .compile(cordis_package_wasm::WasmSource::Bytes { name: ("rec-o1").into(), bytes: (build_event_pubsub_plugin_wasm(OUTER_TOPIC, "rec_o1")) }, cordis_package_wasm::CompileOptions::default())
            .await
            .map(|o| o.unwrap())
            .unwrap(),
          cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["rec_o1"]), ..cordis_package_wasm::ComponentOptions::default() },
        )
        .unwrap(),
    )
    .unwrap();
  let f_o2 = ctx
    .components()
    .use_component(
      loader
        .into_component(
          loader
            .compile(cordis_package_wasm::WasmSource::Bytes { name: ("rec-o2").into(), bytes: (build_event_pubsub_plugin_wasm(OUTER_TOPIC, "rec_o2")) }, cordis_package_wasm::CompileOptions::default())
            .await
            .map(|o| o.unwrap())
            .unwrap(),
          cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["rec_o2"]), ..cordis_package_wasm::ComponentOptions::default() },
        )
        .unwrap(),
    )
    .unwrap();
  let f_in = ctx
    .components()
    .use_component(
      loader
        .into_component(
          loader
            .compile(cordis_package_wasm::WasmSource::Bytes { name: ("rec-in").into(), bytes: (build_event_pubsub_plugin_wasm(INNER_TOPIC, "rec_in")) }, cordis_package_wasm::CompileOptions::default())
            .await
            .map(|o| o.unwrap())
            .unwrap(),
          cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["rec_in"]), ..cordis_package_wasm::ComponentOptions::default() },
        )
        .unwrap(),
    )
    .unwrap();
  assert_eq!(f_o1.settle().await, FiberSnapshot::Active);
  assert_eq!(f_o2.settle().await, FiberSnapshot::Active);
  assert_eq!(f_in.settle().await, FiberSnapshot::Active);

  let inner_count = Arc::new(Mutex::new(None::<u32>));
  let inner_count_cb = Arc::clone(&inner_count);
  let wire_cb = Arc::clone(&wire);
  let ctx_cb = ctx.clone();
  let _ext = ctx
    .events()
    .on::<WasmEvent, _>(
      move |env| {
        if env.event_name == OUTER_TOPIC {
          let inner = wire_cb.publish(&ctx_cb, INNER_TOPIC, b"inner-payload".to_vec(), env.hops + 1).expect("recursive publish");
          *inner_count_cb.lock().unwrap() = Some(inner);
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let outer_reached = wire.publish(&ctx, OUTER_TOPIC, b"outer-payload".to_vec(), 0).unwrap();
  assert_eq!(outer_reached, 2, "outer publish must report 2 local subscribers");
  assert_eq!(*inner_count.lock().unwrap(), Some(1), "inner recursive publish must report 1 local subscriber");

  assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx_o1.recv()).await.unwrap().unwrap(), b"outer-payload");
  assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx_o2.recv()).await.unwrap().unwrap(), b"outer-payload");
  assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx_in.recv()).await.unwrap().unwrap(), b"inner-payload");

  f_o1.dispose().await.unwrap();
  f_o2.dispose().await.unwrap();
  f_in.dispose().await.unwrap();
}

#[tokio::test]
async fn blocking_start_function_times_out_instantiate_and_apply() {
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmTrustPolicy};
  use std::time::{Duration, Instant};

  // Component whose core module has a `(start $spin)` infinite loop during instantiation.
  let wat = r#"(component
    (core module $m
      (memory (export "memory") 1)
      (func $spin (loop $l (br $l)))
      (start $spin)
      (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 1024))
      (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
      (func (export "on_event") (param i32 i32 i32 i32) (result i32) (i32.const 0))
      (func (export "on_call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      (func (export "dispose"))
    )
    (core instance $i (instantiate $m))
    (alias core export $i "memory" (core memory $mem))
    (alias core export $i "realloc" (core func $realloc))
    (func $f_apply (param "config" (list u8)) (result (result (error string)))
      (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
    (func $f_on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string)))
      (canon lift (core func $i "on_event") (memory $mem) (realloc $realloc)))
    (func $f_on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
      (canon lift (core func $i "on_call") (memory $mem) (realloc $realloc)))
    (func $f_dispose (canon lift (core func $i "dispose")))
    (instance $guest
      (export "apply" (func $f_apply))
      (export "on-event" (func $f_on_event))
      (export "on-call" (func $f_on_call))
      (export "dispose" (func $f_dispose))
    )
    (export "cordis:plugin/guest@1.0.0" (instance $guest))
  )"#;
  let wasm = wat::parse_str(wat).expect("parse blocking-start WAT");

  let timeout = Duration::from_millis(80);
  let limits = WasmResourceLimits {
    init_fuel: None,
    initial_fuel: None,
    epoch_deadline: None,
    epoch_tick_interval: Some(Duration::from_millis(5)),
    max_call_duration: Some(timeout),
    ..WasmResourceLimits::default()
  };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("blocking-start").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();

  let ctx = Context::new();
  let started = Instant::now();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let snap = fiber.settle().await;
  let elapsed = started.elapsed();

  let err_msg = match snap {
    FiberSnapshot::Failed { reason } => reason,
    other => panic!("expected Failed snapshot on blocking start, got {other:?}"),
  };
  assert!(err_msg.contains("instantiate") && err_msg.contains("wall-clock call timeout exceeded"), "expected instantiate CallTimedOut error, got: {err_msg}");
  assert!(elapsed < Duration::from_secs(2), "blocking start must time out promptly near {timeout:?}, took {elapsed:?}");
}

#[tokio::test]
async fn sticky_aborted_after_drain_timeout_rejects_subsequent_calls() {
  use crate::common::build_service_dispatch_plugin_wasm;
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmTrustPolicy};
  use std::time::Duration;
  use tokio::sync::Notify;

  let ctx = Context::new();
  let entered = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let entered_cb = Arc::clone(&entered);
  let release_cb = Arc::clone(&release);

  ctx
    .provide_named(
      "blocker",
      Arc::new(WasmRpcService::new("blocker", move |_m, _p| {
        let entered = Arc::clone(&entered_cb);
        let release = Arc::clone(&release_cb);
        Box::pin(async move {
          let wait = release.notified();
          tokio::pin!(wait);
          wait.as_mut().enable();
          entered.notify_one();
          wait.await;
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();

  let limits =
    WasmResourceLimits { max_concurrent_instances: 1, max_call_duration: Some(Duration::from_millis(60)), epoch_tick_interval: Some(Duration::from_millis(5)), ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let observer = WasmPluginObserver::new();
  let compiled = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("sticky-abort").into(), bytes: (build_service_dispatch_plugin_wasm("blocker")) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["blocker"]), manifest: None, observer: Some(observer.clone()) }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle recorded");

  // Hold the single permit in an in-flight call while disposal drains with a 60ms timeout.
  let call_handle = handle.clone();
  let in_flight = tokio::spawn(async move { call_handle.call_service("blocker", "hold", Vec::new()).await });
  tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.expect("call entered host RPC");

  // Dispose while the permit is held; drain times out and leaves aborted = true.
  let _ = fiber.dispose().await;

  // Subsequent calls must be rejected immediately.
  let post_err = handle.call_service("blocker", "after", Vec::new()).await.expect_err("call after drain-timeout disposal must fail");
  let msg = post_err.to_string();
  assert!(msg.contains("has been aborted") || msg.contains("disposed"), "expected aborted/disposed rejection, got: {msg}");

  release.notify_waiters();
  let _ = in_flight.await;
}

#[tokio::test]
async fn active_plugin_stack_propagates_across_spawned_delivery_and_joinset() {
  use crate::common::build_event_pubsub_plugin_wasm;
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmTrustPolicy};
  use std::sync::Mutex;
  use std::time::Duration;
  use tokio::sync::Notify;

  const TOPIC: &str = "stack:joinset";
  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();
  let observer = WasmPluginObserver::new();
  let obs_for_svc = observer.clone();
  let cycle_err = Arc::new(Mutex::new(None::<String>));
  let cycle_err_cb = Arc::clone(&cycle_err);
  let done = Arc::new(Notify::new());
  let done_cb = Arc::clone(&done);

  // When on-event fires (inside JoinSet::spawn under the tokio::spawn delivery task),
  // the plugin calls `reenter_ev`. That host RPC re-enters the same plugin synchronously
  // until depth exceeds max_concurrent_instances (2), proving ACTIVE_PLUGIN_STACK is active.
  ctx
    .provide_named(
      "reenter_ev",
      Arc::new(WasmRpcService::new("reenter_ev", move |_m, payload| {
        let obs = obs_for_svc.clone();
        let cycle_err = Arc::clone(&cycle_err_cb);
        let done = Arc::clone(&done_cb);
        Box::pin(async move {
          let depth = payload.first().copied().unwrap_or(0);
          let handle = obs.latest_handle().expect("handle recorded");
          if depth < 3 {
            match handle.call_event(TOPIC, vec![depth + 1]).await {
              Ok(()) => {}
              Err(e) => {
                *cycle_err.lock().unwrap() = Some(e.to_string());
                done.notify_one();
              }
            }
          }
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 2, prewarm_instances: 2, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events([TOPIC]);
  let compiled = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("stack-joinset").into(), bytes: (build_event_pubsub_plugin_wasm(TOPIC, "reenter_ev")) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["reenter_ev"]), manifest: None, observer: Some(observer.clone()) }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  assert_eq!(wire.publish(&ctx, TOPIC, vec![0], 0).unwrap(), 1);
  tokio::time::timeout(Duration::from_secs(2), done.notified()).await.expect("timed out waiting for re-entrant cycle detection");

  let err = cycle_err.lock().unwrap().clone().expect("expected cycle error");
  assert!(err.contains("re-entrant call cycle detected"), "expected re-entrant call cycle detection across JoinSet::spawn, got: {err}");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn instantiate_and_apply_hands_remaining_budget_to_call_apply_and_handles_zero_remaining() {
  use crate::common::build_prewarm_and_fault_probe_plugin_wasm;
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmTrustPolicy};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  // 1. Remaining timeout handoff into `call_apply`: instantiation succeeds quickly and hands
  // the remaining `max_call_duration` budget to `call_apply`, which times out in `apply`.
  {
    let ctx = Context::new();
    let apply_entered = Arc::new(AtomicUsize::new(0));
    let entered_cb = Arc::clone(&apply_entered);
    ctx
      .provide_named(
        "apply-hang",
        Arc::new(WasmRpcService::new("apply-hang", move |_m, _p| {
          let entered = Arc::clone(&entered_cb);
          Box::pin(async move {
            entered.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
            Ok(Vec::new())
          })
        })),
      )
      .unwrap();
    ctx.provide_named("work-noop", Arc::new(WasmRpcService::new_sync("work-noop", |_m, p| Ok(p)))).unwrap();

    let limits =
      WasmResourceLimits { init_fuel: None, initial_fuel: None, epoch_deadline: None, epoch_tick_interval: None, max_call_duration: Some(Duration::from_millis(80)), ..WasmResourceLimits::default() };
    let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let wasm = build_prewarm_and_fault_probe_plugin_wasm("apply-hang", "work-noop");
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("apply-handoff-timeout").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let comp =
      loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["apply-hang", "work-noop"]), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
    let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    let err_msg = match fiber.settle().await {
      FiberSnapshot::Failed { reason } => reason,
      other => panic!("expected Failed snapshot on call_apply timeout, got {other:?}"),
    };
    assert!(err_msg.contains("apply") && err_msg.contains("wall-clock call timeout exceeded"), "expected apply CallTimedOut error, got: {err_msg}");
    assert_eq!(apply_entered.load(Ordering::SeqCst), 1, "call_apply must have been entered with remaining budget");
  }

  // 2. `remaining.is_zero()` branch: finite `(start $burn)` finishes after the 1ns total budget
  // without epoch interruption, so `instantiate_and_apply` aborts before invoking `call_apply`.
  {
    let wat = r#"(component
      (import "cordis:plugin/host@1.0.0" (instance $host
        (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
      ))
      (core module $m
        (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))
        (memory (export "memory") 1)
        (data (i32.const 16) "apply-never")
        (data (i32.const 48) "init")
        (func $burn
          (local $i i32)
          (loop $l
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $l (i32.lt_u (local.get $i) (i32.const 200000)))
          )
        )
        (start $burn)
        (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 1024))
        (func (export "apply") (param i32 i32) (result i32)
          (call $host_call (i32.const 16) (i32.const 11) (i32.const 48) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.const 256)
        )
        (func (export "on_event") (param i32 i32 i32 i32) (result i32) (i32.const 0))
        (func (export "on_call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
      )
      (core module $mem_mod
        (memory (export "memory") 1)
        (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 1024))
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "realloc" (core func $realloc))
      (alias export $host "call" (func $host_call))
      (core func $core_host_call (canon lower (func $host_call) (memory $mem) (realloc $realloc)))
      (core instance $env (export "host_call" (func $core_host_call)))
      (core instance $i (instantiate $m (with "env" (instance $env))))
      (alias core export $i "memory" (core memory $imem))
      (alias core export $i "realloc" (core func $irealloc))
      (func $f_apply (param "config" (list u8)) (result (result (error string)))
        (canon lift (core func $i "apply") (memory $imem) (realloc $irealloc)))
      (func $f_on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string)))
        (canon lift (core func $i "on_event") (memory $imem) (realloc $irealloc)))
      (func $f_on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
        (canon lift (core func $i "on_call") (memory $imem) (realloc $irealloc)))
      (func $f_dispose (canon lift (core func $i "dispose")))
      (instance $guest
        (export "apply" (func $f_apply))
        (export "on-event" (func $f_on_event))
        (export "on-call" (func $f_on_call))
        (export "dispose" (func $f_dispose))
      )
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
    )"#;
    let wasm = wat::parse_str(wat).expect("parse finite-start WAT");

    let ctx = Context::new();
    let apply_called = Arc::new(AtomicUsize::new(0));
    let called_cb = Arc::clone(&apply_called);
    ctx
      .provide_named(
        "apply-never",
        Arc::new(WasmRpcService::new_sync("apply-never", move |_m, _p| {
          called_cb.fetch_add(1, Ordering::SeqCst);
          Ok(Vec::new())
        })),
      )
      .unwrap();

    let limits =
      WasmResourceLimits { init_fuel: None, initial_fuel: None, epoch_deadline: None, epoch_tick_interval: None, max_call_duration: Some(Duration::from_nanos(1)), ..WasmResourceLimits::default() };
    let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("zero-remaining-apply").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["apply-never"]), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
    let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    let err_msg = match fiber.settle().await {
      FiberSnapshot::Failed { reason } => reason,
      other => panic!("expected Failed snapshot on remaining.is_zero(), got {other:?}"),
    };
    assert!(err_msg.contains("apply") && err_msg.contains("wall-clock call timeout exceeded"), "expected apply CallTimedOut when remaining.is_zero(), got: {err_msg}");
    assert_eq!(apply_called.load(Ordering::SeqCst), 0, "call_apply must not execute when remaining budget is zero");
  }
}

#[tokio::test]
async fn schedule_replenishment_propagates_active_plugin_stack_into_reentrant_apply() {
  use crate::common::{build_prewarm_and_fault_probe_plugin_wasm, build_service_dispatch_plugin_wasm};
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmTrustPolicy};
  use std::sync::Mutex;
  use std::time::Duration;
  use tokio::sync::Notify;

  let ctx = Context::new();
  let obs_a = WasmPluginObserver::new();
  let obs_b = WasmPluginObserver::new();
  let cycle_err = Arc::new(Mutex::new(None::<String>));
  let done = Arc::new(Notify::new());

  // Plugin A calls `trigger-b`, which invokes Plugin B's trap path while Plugin A is on
  // `ACTIVE_PLUGIN_STACK`. Plugin B's trap calls `InstancePool::schedule_replenishment()`,
  // which spawns replenishment `apply()` inheriting `[fiber_A]`. Inside replenishment `apply()`,
  // `apply-reenter` calls back into Plugin A and must hit cycle detection.
  let obs_b_for_trigger = obs_b.clone();
  ctx
    .provide_named(
      "trigger-b",
      Arc::new(WasmRpcService::new("trigger-b", move |_m, _p| {
        let obs_b = obs_b_for_trigger.clone();
        Box::pin(async move {
          let handle_b = obs_b.latest_handle().expect("plugin B handle");
          let _ = handle_b.call_service("svc", "trap", b"T".to_vec()).await;
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();

  let obs_a_for_reenter = obs_a.clone();
  let cycle_err_cb = Arc::clone(&cycle_err);
  let done_cb = Arc::clone(&done);
  ctx
    .provide_named(
      "apply-reenter",
      Arc::new(WasmRpcService::new_with_context("apply-reenter", move |caller, _m, _p| {
        let is_secondary = caller.is_secondary_apply();
        let obs_a = obs_a_for_reenter.clone();
        let cycle_err = Arc::clone(&cycle_err_cb);
        let done = Arc::clone(&done_cb);
        Box::pin(async move {
          if is_secondary {
            let handle_a = obs_a.latest_handle().expect("plugin A handle");
            let res = handle_a.call_service("svc", "ok", Vec::new()).await;
            *cycle_err.lock().unwrap() = Some(match res {
              Ok(_) => "unexpectedly succeeded without cycle detection".to_owned(),
              Err(e) => e.to_string(),
            });
            done.notify_one();
          }
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();
  ctx.provide_named("work-b", Arc::new(WasmRpcService::new_sync("work-b", |_m, p| Ok(p)))).unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 1, prewarm_instances: 1, min_idle_instances: 1, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let comp_a = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: ("replenish-caller-a").into(), bytes: (build_service_dispatch_plugin_wasm("trigger-b")) },
          cordis_package_wasm::CompileOptions::default(),
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["trigger-b"]), manifest: None, observer: Some(obs_a.clone()) },
    )
    .unwrap();
  let comp_b = loader
    .into_component(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: ("replenish-target-b").into(), bytes: (build_prewarm_and_fault_probe_plugin_wasm("apply-reenter", "work-b")) },
          cordis_package_wasm::CompileOptions::default(),
        )
        .await
        .map(|o| o.unwrap())
        .unwrap(),
      cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["apply-reenter", "work-b"]), manifest: None, observer: Some(obs_b.clone()) },
    )
    .unwrap();

  let fiber_a = ctx.components().use_component_with(comp_a, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let fiber_b = ctx.components().use_component_with(comp_b, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

  let handle_a = obs_a.latest_handle().expect("plugin A handle");
  handle_a.call_service("trigger-b", "go", Vec::new()).await.expect("outer call to plugin A succeeds");

  tokio::time::timeout(Duration::from_secs(2), done.notified()).await.expect("timed out waiting for replenishment apply");
  let err = cycle_err.lock().unwrap().clone().expect("expected cycle detection error");
  assert!(err.contains("re-entrant call cycle detected"), "expected ACTIVE_PLUGIN_STACK propagation into schedule_replenishment apply(), got: {err}");

  fiber_b.dispose().await.unwrap();
  fiber_a.dispose().await.unwrap();
}

#[tokio::test]
async fn secondary_apply_flag_is_false_on_primary_and_true_only_during_secondary_and_respawn_apply() {
  use crate::common::build_prewarm_and_fault_probe_plugin_wasm;
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmTrapKind, WasmTrustPolicy};
  use std::sync::Mutex;
  use std::time::Duration;
  use tokio::sync::Notify;

  let ctx = Context::new();
  let apply_flags = Arc::new(Mutex::new(Vec::<bool>::new()));
  let work_flags = Arc::new(Mutex::new(Vec::<bool>::new()));
  let apply_notify = Arc::new(Notify::new());

  let af = Arc::clone(&apply_flags);
  let an = Arc::clone(&apply_notify);
  ctx
    .provide_named(
      "apply-flag-probe",
      Arc::new(WasmRpcService::new_sync_with_context("apply-flag-probe", move |caller, _m, _p| {
        af.lock().unwrap().push(caller.is_secondary_apply());
        an.notify_waiters();
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let wf = Arc::clone(&work_flags);
  ctx
    .provide_named(
      "work-flag-probe",
      Arc::new(WasmRpcService::new_sync_with_context("work-flag-probe", move |caller, _m, p| {
        wf.lock().unwrap().push(caller.is_secondary_apply());
        Ok(p)
      })),
    )
    .unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 2, prewarm_instances: 2, min_idle_instances: 2, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = build_prewarm_and_fault_probe_plugin_wasm("apply-flag-probe", "work-flag-probe");
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("secondary-apply-probe").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader
    .into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["apply-flag-probe", "work-flag-probe"]), manifest: None, observer: Some(observer.clone()) })
    .unwrap();

  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");

  // Concurrent startup prewarm: exactly one primary (false) and one secondary (true).
  {
    let startup_flags = apply_flags.lock().unwrap();
    assert_eq!(startup_flags.len(), 2);
    assert_eq!(startup_flags.iter().filter(|&&f| !f).count(), 1, "expected 1 primary apply, got {startup_flags:?}");
    assert_eq!(startup_flags.iter().filter(|&&f| f).count(), 1, "expected 1 secondary apply, got {startup_flags:?}");
  }

  // Normal on_call must always observe is_secondary_apply() == false.
  assert_eq!(handle.call_service("svc", "ok", b"ping".to_vec()).await.unwrap(), b"ping");
  assert_eq!(*work_flags.lock().unwrap(), vec![false]);

  // Trigger a trap to force replenishment respawn; respawn apply() must observe true.
  let trap_err = handle.call_service("svc", "trap", b"T".to_vec()).await.unwrap_err();
  assert!(matches!(trap_err.trap_kind(), Some(WasmTrapKind::Unreachable)));
  common::wait_until(&apply_notify, Duration::from_secs(2), "timed out waiting for respawn apply", || apply_flags.lock().unwrap().len() >= 3).await;
  tokio::time::timeout(Duration::from_secs(2), async {
    while handle.pool_metrics().idle_instances != 2 {
      tokio::task::yield_now().await;
    }
  })
  .await
  .expect("timed out waiting for respawn apply");

  {
    let all_flags = apply_flags.lock().unwrap();
    assert_eq!(all_flags.len(), 3);
    assert!(all_flags[2], "respawn apply must observe is_secondary_apply() == true, got {all_flags:?}");
  }

  // Post-respawn normal on_call must again observe is_secondary_apply() == false.
  assert_eq!(handle.call_service("svc", "ok", b"pong".to_vec()).await.unwrap(), b"pong");
  assert_eq!(*work_flags.lock().unwrap(), vec![false, false]);

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn prewarm_runs_primary_apply_before_secondary_and_failed_primary_does_not_poison_retry() {
  use crate::common::build_prewarm_and_fault_probe_plugin_wasm;
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmTrustPolicy};
  use std::sync::Mutex;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::time::Duration;

  let ctx = Context::new();
  let primary_finished = Arc::new(AtomicBool::new(false));
  let secondary_saw_unfinished_primary = Arc::new(AtomicBool::new(false));
  let observed_order = Arc::new(Mutex::new(Vec::<bool>::new()));
  let fail_first_primary = Arc::new(AtomicBool::new(true));
  let primary_attempts = Arc::new(AtomicUsize::new(0));
  let (primary_entered_tx, primary_entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (primary_release_tx, primary_release_rx) = tokio::sync::oneshot::channel::<()>();
  let primary_entered_tx = Arc::new(Mutex::new(Some(primary_entered_tx)));
  let primary_release_rx = Arc::new(Mutex::new(Some(primary_release_rx)));

  let pf = Arc::clone(&primary_finished);
  let su = Arc::clone(&secondary_saw_unfinished_primary);
  let oo = Arc::clone(&observed_order);
  let ffp = Arc::clone(&fail_first_primary);
  let pa = Arc::clone(&primary_attempts);
  let pe_tx = Arc::clone(&primary_entered_tx);
  let pr_rx = Arc::clone(&primary_release_rx);
  ctx
    .provide_named(
      "order-probe",
      Arc::new(WasmRpcService::new_with_context("order-probe", move |caller, _m, _p| {
        let is_sec = caller.is_secondary_apply();
        let pf = Arc::clone(&pf);
        let su = Arc::clone(&su);
        let oo = Arc::clone(&oo);
        let ffp = Arc::clone(&ffp);
        let pa = Arc::clone(&pa);
        let pe_tx = Arc::clone(&pe_tx);
        let pr_rx = Arc::clone(&pr_rx);
        Box::pin(async move {
          oo.lock().unwrap().push(is_sec);
          if !is_sec {
            pa.fetch_add(1, Ordering::SeqCst);
            if ffp.swap(false, Ordering::SeqCst) {
              return Err("simulated primary apply failure".to_owned());
            }
            if let Some(tx) = pe_tx.lock().unwrap().take() {
              let _ = tx.send(());
            }
            let rx = pr_rx.lock().unwrap().take();
            if let Some(rx) = rx {
              let _ = rx.await;
            }
            pf.store(true, Ordering::Release);
          } else if !pf.load(Ordering::Acquire) {
            su.store(true, Ordering::Release);
          }
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();
  ctx.provide_named("order-work", Arc::new(WasmRpcService::new_sync("order-work", |_m, p| Ok(p)))).unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 4, prewarm_instances: 4, min_idle_instances: 4, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = build_prewarm_and_fault_probe_plugin_wasm("order-probe", "order-work");
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("order-probe-plugin").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();

  // First attempt: primary fails, must NOT spawn any secondary instances.
  let comp1 = loader
    .into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["order-probe", "order-work"]), ..cordis_package_wasm::ComponentOptions::default() })
    .unwrap();
  let fiber1 = ctx.components().use_component_with(comp1, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_ne!(fiber1.settle().await, FiberSnapshot::Active);
  assert_eq!(*observed_order.lock().unwrap(), vec![false], "failed primary must not spawn secondary instances");
  assert_eq!(primary_attempts.load(Ordering::SeqCst), 1);

  // Second attempt: primary runs first as false, completes before any secondary (true) starts.
  observed_order.lock().unwrap().clear();
  let observer = WasmPluginObserver::new();
  let comp2 =
    loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["order-probe", "order-work"]), manifest: None, observer: Some(observer.clone()) }).unwrap();
  let fiber2 = ctx.components().use_component_with(comp2, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let settle_task = tokio::spawn({
    let f = fiber2.clone();
    async move { f.settle().await }
  });
  tokio::time::timeout(Duration::from_secs(2), primary_entered_rx).await.expect("primary entered gate").unwrap();
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  assert_eq!(*observed_order.lock().unwrap(), vec![false], "secondary instances must not start while primary apply is in flight");
  let _ = primary_release_tx.send(());
  assert_eq!(settle_task.await.unwrap(), FiberSnapshot::Active);

  let flags = observed_order.lock().unwrap().clone();
  assert_eq!(flags, vec![false, true, true, true], "primary must finish before secondary prewarm instances");
  assert!(!secondary_saw_unfinished_primary.load(Ordering::Acquire), "secondary observed primary before completion");
  assert_eq!(primary_attempts.load(Ordering::SeqCst), 2);

  fiber2.dispose().await.unwrap();
}

#[tokio::test]
async fn service_providing_plugin_prewarm_4_succeeds_without_duplicate_service_errors() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, escape_wat_bytes};
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmTrustPolicy};

  let svc_name = "prewarm-shared-svc";
  let svc_hex = escape_wat_bytes(svc_name.as_bytes());
  let svc_len = svc_name.len();
  let wat = format!(
    r#"(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "provide" (func (param "service" string) (result (result (error string)))))
  ))
  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $o i32) (param $os i32) (param $a i32) (param $n i32) (result i32)
      (local $p i32) (local $m i32)
      (local.set $m (i32.sub (local.get $a) (i32.const 1)))
      (local.set $p (i32.and (i32.add (global.get $bump) (local.get $m)) (i32.xor (local.get $m) (i32.const -1))))
      (global.set $bump (i32.add (local.get $p) (local.get $n)))
      (local.get $p)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "provide" (func $host_provide))
  (core func $core_host_provide (canon lower (func $host_provide) (memory $memory) (realloc $realloc)))
  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_provide" (func $host_provide (param i32 i32 i32)))
    (data (i32.const 1024) "{svc_hex}")
    (func (export "apply") (param i32 i32) (result i32)
      (call $host_provide (i32.const 1024) (i32.const {svc_len}) (i32.const 256))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get 4))
      (i32.store (i32.const 264) (local.get 5))
      (i32.const 256)
    )
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $memory)) (export "host_provide" (func $core_host_provide))))
  ))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#
  );
  let wasm = wat::parse_str(&wat).expect("valid provide plugin WAT");

  let ctx = Context::new();
  let limits = WasmResourceLimits { max_concurrent_instances: 4, prewarm_instances: 4, min_idle_instances: 4, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides([svc_name]);
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("prewarm-provider").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let handle = observer.latest_handle().expect("handle");
  assert_eq!(handle.pool_metrics().idle_instances, 4);
  let svc = ctx.get_named::<WasmRpcService>(svc_name).expect("service must be registered");
  assert_eq!(svc.call("echo", b"hello".to_vec()).await.unwrap(), b"hello");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn startup_replenishment_warms_pool_to_min_idle_instances_without_faults() {
  use crate::common::build_prewarm_and_fault_probe_plugin_wasm;
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmTrustPolicy};
  use std::sync::Mutex;
  use std::time::Duration;
  use tokio::sync::Notify;

  let ctx = Context::new();
  let apply_flags = Arc::new(Mutex::new(Vec::<bool>::new()));
  let apply_notify = Arc::new(Notify::new());

  let af = Arc::clone(&apply_flags);
  let an = Arc::clone(&apply_notify);
  ctx
    .provide_named(
      "startup-warm-probe",
      Arc::new(WasmRpcService::new_sync_with_context("startup-warm-probe", move |caller, _m, _p| {
        af.lock().unwrap().push(caller.is_secondary_apply());
        an.notify_waiters();
        Ok(Vec::new())
      })),
    )
    .unwrap();
  ctx.provide_named("startup-warm-work", Arc::new(WasmRpcService::new_sync("startup-warm-work", |_m, p| Ok(p)))).unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 4, prewarm_instances: 1, min_idle_instances: 3, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let wasm = build_prewarm_and_fault_probe_plugin_wasm("startup-warm-probe", "startup-warm-work");
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("startup-warm-plugin").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader
    .into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["startup-warm-probe", "startup-warm-work"]), manifest: None, observer: Some(observer.clone()) })
    .unwrap();

  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");

  common::wait_until(&apply_notify, Duration::from_secs(2), "timed out waiting for startup replenishment to reach min_idle_instances", || apply_flags.lock().unwrap().len() >= 3).await;
  tokio::time::timeout(Duration::from_secs(2), async {
    while handle.pool_metrics().idle_instances < 3 {
      tokio::task::yield_now().await;
    }
  })
  .await
  .expect("timed out waiting for startup replenishment to reach min_idle_instances");

  assert_eq!(handle.pool_metrics().idle_instances, 3);
  let flags = apply_flags.lock().unwrap().clone();
  assert_eq!(flags, vec![false, true, true]);

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn prewarm_4_host_provide_succeeds_across_repeated_runs_and_rejects_second_fiber() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, escape_wat_bytes};
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmTrustPolicy};

  let svc_name = "prewarm-repeat-svc";
  let svc_hex = escape_wat_bytes(svc_name.as_bytes());
  let svc_len = svc_name.len();
  let wat = format!(
    r#"(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "provide" (func (param "service" string) (result (result (error string)))))
  ))
  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $o i32) (param $os i32) (param $a i32) (param $n i32) (result i32)
      (local $p i32) (local $m i32)
      (local.set $m (i32.sub (local.get $a) (i32.const 1)))
      (local.set $p (i32.and (i32.add (global.get $bump) (local.get $m)) (i32.xor (local.get $m) (i32.const -1))))
      (global.set $bump (i32.add (local.get $p) (local.get $n)))
      (local.get $p)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "provide" (func $host_provide))
  (core func $core_host_provide (canon lower (func $host_provide) (memory $memory) (realloc $realloc)))
  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_provide" (func $host_provide (param i32 i32 i32)))
    (data (i32.const 1024) "{svc_hex}")
    (func (export "apply") (param i32 i32) (result i32)
      (call $host_provide (i32.const 1024) (i32.const {svc_len}) (i32.const 256))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get 4))
      (i32.store (i32.const 264) (local.get 5))
      (i32.const 256)
    )
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $memory)) (export "host_provide" (func $core_host_provide))))
  ))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#
  );
  let wasm = wat::parse_str(&wat).expect("valid provide plugin WAT");

  let limits = WasmResourceLimits { max_concurrent_instances: 4, prewarm_instances: 4, min_idle_instances: 4, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides([svc_name]);
  let compiled = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("prewarm-repeat-provider").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .unwrap();

  for run in 0..5 {
    let ctx = Context::new();
    let observer = WasmPluginObserver::new();
    let comp = loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Inject::empty(), manifest: None, observer: Some(observer.clone()) }).unwrap();
    let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active, "run {run} must activate cleanly");
    let handle = observer.latest_handle().expect("handle");
    assert_eq!(handle.pool_metrics().idle_instances, 4);

    let svc = ctx.get_named::<WasmRpcService>(svc_name).expect("service must be registered");
    assert_eq!(svc.call("echo", b"ping".to_vec()).await.unwrap(), b"ping");

    if run == 0 {
      // A second fiber trying to provide the same service name must fail.
      let second_comp = loader.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
      let second_fiber = ctx.components().use_component_with(second_comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
      assert_ne!(second_fiber.settle().await, FiberSnapshot::Active, "second fiber providing the same service must fail");
    }

    fiber.dispose().await.unwrap();
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_drain_disposal_runs_idle_dispose_while_hung_call_stays_aborted() {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, escape_wat_bytes};
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginHealth, WasmPluginLoader, WasmPluginObserver, WasmTrustPolicy};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  let gate_svc = "partial-drain-gate";
  let tracker_svc = "partial-drain-dispose";
  let wat = format!(
    r#"(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))
  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $o i32) (param $os i32) (param $a i32) (param $n i32) (result i32)
      (local $p i32) (local $m i32)
      (local.set $m (i32.sub (local.get $a) (i32.const 1)))
      (local.set $p (i32.and (i32.add (global.get $bump) (local.get $m)) (i32.xor (local.get $m) (i32.const -1))))
      (global.set $bump (i32.add (local.get $p) (local.get $n)))
      (local.get $p)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "call" (func $host_call))
  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))
  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))
    (data (i32.const 64) "{gate_hex}")
    (data (i32.const 128) "{tracker_hex}")
    (data (i32.const 192) "block")
    (data (i32.const 208) "start")
    (data (i32.const 224) "finish")
    (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (call $host_call (i32.const 64) (i32.const {gate_len}) (i32.const 192) (i32.const 5) (i32.const 0) (i32.const 0) (i32.const 256))
      (i32.const 256)
    )
    (func (export "dispose")
      (local $i i32)
      (call $host_call (i32.const 128) (i32.const {tracker_len}) (i32.const 208) (i32.const 5) (i32.const 0) (i32.const 0) (i32.const 320))
      (local.set $i (i32.const 128))
      (loop $spin
        (local.set $i (i32.sub (local.get $i) (i32.const 1)))
        (br_if $spin (i32.gt_u (local.get $i) (i32.const 0)))
      )
      (call $host_call (i32.const 128) (i32.const {tracker_len}) (i32.const 224) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 320))
    )
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $memory)) (export "host_call" (func $core_host_call))))
  ))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#,
    gate_hex = escape_wat_bytes(gate_svc.as_bytes()),
    tracker_hex = escape_wat_bytes(tracker_svc.as_bytes()),
    gate_len = gate_svc.len(),
    tracker_len = tracker_svc.len(),
  );
  let wasm = wat::parse_str(&wat).expect("valid partial-drain WAT");

  let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
  let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
  let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
  let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
  let dispose_finished = Arc::new(AtomicUsize::new(0));

  let limits = WasmResourceLimits {
    max_concurrent_instances: 3,
    prewarm_instances: 3,
    min_idle_instances: 3,
    epoch_tick_interval: Some(Duration::from_millis(5)),
    epoch_deadline: Some(100),
    max_call_duration: Some(Duration::from_millis(80)),
    ..WasmResourceLimits::default()
  };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let loader_cb = loader.clone();

  let ctx = Context::new();
  ctx
    .provide_named(
      gate_svc,
      Arc::new(WasmRpcService::new_sync(gate_svc, move |_m, _p| {
        if let Some(tx) = entered_tx.lock().unwrap().take() {
          let _ = tx.send(());
        }
        let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
        Ok(Vec::new())
      })),
    )
    .unwrap();
  let df = Arc::clone(&dispose_finished);
  ctx
    .provide_named(
      tracker_svc,
      Arc::new(WasmRpcService::new(tracker_svc, move |method, _p| {
        let df = Arc::clone(&df);
        let loader_cb = loader_cb.clone();
        let is_start = method == "start";
        let is_finish = method == "finish";
        Box::pin(async move {
          if is_start {
            // Deterministically fire multiple epoch ticks while pool.factory.aborted is true.
            for _ in 0..4 {
              loader_cb.increment_epoch();
              tokio::task::yield_now().await;
            }
          } else if is_finish {
            df.fetch_add(1, Ordering::AcqRel);
          }
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();

  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("partial-drain-plugin").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names([gate_svc, tracker_svc]), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("handle");

  let h_call = handle.clone();
  let hung_task = tokio::spawn(async move { h_call.call_service("svc", "hang", Vec::new()).await });
  entered_rx.recv_timeout(Duration::from_secs(2)).expect("hung call entered sync gate");
  assert_eq!(handle.pool_metrics().active_instances, 1);
  assert_eq!(handle.pool_metrics().idle_instances, 2);

  // Drain will time out after 80ms leaving pool.factory.aborted == true, yet both idle instances must cleanly run guest.dispose().
  fiber.dispose().await.unwrap();
  assert_eq!(dispose_finished.load(Ordering::Acquire), 2, "both healthy idle instances must complete guest.dispose() after drain timeout");
  assert_eq!(handle.health(), WasmPluginHealth::Disposed);

  let _ = release_tx.send(());
  let hung_res = hung_task.await.unwrap();
  assert!(hung_res.is_err(), "hung call must fail after disposal/abort");
}

#[tokio::test]
async fn idle_dispose_still_enforces_dispose_fuel_and_epoch_deadline() {
  use crate::common::GUEST_LIFTS_AND_EXPORT_WAT;
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmTrustPolicy};
  use std::time::Duration;

  let wat = format!(
    r#"(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $o i32) (param $os i32) (param $a i32) (param $n i32) (result i32)
      (local $p i32) (local $m i32)
      (local.set $m (i32.sub (local.get $a) (i32.const 1)))
      (local.set $p (i32.and (i32.add (global.get $bump) (local.get $m)) (i32.xor (local.get $m) (i32.const -1))))
      (global.set $bump (i32.add (local.get $p) (local.get $n)))
      (local.get $p)
    )
    (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose") (loop $spin (br $spin)))
  )
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#
  );
  let wasm = wat::parse_str(&wat).expect("valid infinite-dispose WAT");

  // 1. Per-store dispose_fuel still traps cleanly.
  {
    let ctx = Context::new();
    let dispose_errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let dispose_errors_cb = Arc::clone(&dispose_errors);
    let _err_listener = ctx
      .components()
      .events()
      .on::<cordis_core::ErrorEvent, _>(
        move |report| {
          dispose_errors_cb.lock().unwrap().push(report.error.to_string());
          Ok(())
        },
        cordis_core::EventOptions::default(),
      )
      .unwrap();
    let limits = WasmResourceLimits { dispose_fuel: Some(5_000), epoch_deadline: Some(1_000), max_call_duration: Some(Duration::from_secs(2)), ..WasmResourceLimits::default() };
    let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("dispose-fuel-trap").into(), bytes: (wasm.clone()) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
    let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    fiber.dispose().await.unwrap();
    let errs = dispose_errors.lock().unwrap();
    assert!(errs.iter().any(|m| m.contains("out of fuel")), "expected out of fuel trap during dispose, got: {errs:?}");
  }

  // 2. Per-store epoch_deadline still traps cleanly even with ignore_pool_abort enabled.
  {
    let ctx = Context::new();
    let dispose_errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let dispose_errors_cb = Arc::clone(&dispose_errors);
    let _err_listener = ctx
      .components()
      .events()
      .on::<cordis_core::ErrorEvent, _>(
        move |report| {
          dispose_errors_cb.lock().unwrap().push(report.error.to_string());
          Ok(())
        },
        cordis_core::EventOptions::default(),
      )
      .unwrap();
    let limits = WasmResourceLimits {
      dispose_fuel: None,
      epoch_tick_interval: Some(Duration::from_millis(5)),
      epoch_deadline: Some(4),
      max_call_duration: Some(Duration::from_secs(2)),
      ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled =
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("dispose-epoch-trap").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
    let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
    let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    fiber.dispose().await.unwrap();
    let errs = dispose_errors.lock().unwrap();
    assert!(errs.iter().any(|m| m.contains("epoch interrupted")), "expected epoch interrupted trap during dispose, got: {errs:?}");
  }
}

fn build_stateful_affinity_plugin_wasm(gate_service: &str) -> Vec<u8> {
  use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, escape_wat_bytes};
  let wat = format!(
    r#"(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))
  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $o i32) (param $os i32) (param $a i32) (param $n i32) (result i32)
      (local $p i32) (local $m i32)
      (local.set $m (i32.sub (local.get $a) (i32.const 1)))
      (local.set $p (i32.and (i32.add (global.get $bump) (local.get $m)) (i32.xor (local.get $m) (i32.const -1))))
      (global.set $bump (i32.add (local.get $p) (local.get $n)))
      (local.get $p)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "call" (func $host_call))
  (core func $core_host_call (canon lower (func $host_call) (memory $memory) (realloc $realloc)))
  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "host_call" (func $host_call (param i32 i32 i32 i32 i32 i32 i32)))
    (global $state (mut i32) (i32.const 0))
    (global $calls (mut i32) (i32.const 0))
    (data (i32.const 64) "{gate_svc}")
    (data (i32.const 128) "wait")
    (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param $svc_ptr i32) (param $svc_len i32) (param $meth_ptr i32) (param $meth_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (local $m0 i32)
      (if (i32.gt_u (local.get $meth_len) (i32.const 0)) (then
        (local.set $m0 (i32.load8_u (local.get $meth_ptr)))
        ;; 't' (116) = trap immediately
        (if (i32.eq (local.get $m0) (i32.const 116)) (then (unreachable)))
        ;; 'x' (120) = wait on host gate then trap
        (if (i32.eq (local.get $m0) (i32.const 120)) (then
          (call $host_call (i32.const 64) (i32.const {gate_len}) (i32.const 128) (i32.const 4) (local.get $payload_ptr) (local.get $payload_len) (i32.const 320))
          (unreachable)
        ))
        ;; 'h' (104) = wait on host gate then set state
        (if (i32.eq (local.get $m0) (i32.const 104)) (then
          (call $host_call (i32.const 64) (i32.const {gate_len}) (i32.const 128) (i32.const 4) (local.get $payload_ptr) (local.get $payload_len) (i32.const 320))
          (if (i32.gt_u (local.get $payload_len) (i32.const 0)) (then
            (global.set $state (i32.load8_u (local.get $payload_ptr)))
          ))
        ))
        ;; 's' (115) = set state
        (if (i32.eq (local.get $m0) (i32.const 115)) (then
          (if (i32.gt_u (local.get $payload_len) (i32.const 0)) (then
            (global.set $state (i32.load8_u (local.get $payload_ptr)))
          ))
        ))
      ))
      (global.set $calls (i32.add (global.get $calls) (i32.const 1)))
      ;; Postcard-encode (u8, u8) = (state, calls) as 2 bytes at offset 512.
      (i32.store8 (i32.const 512) (global.get $state))
      (i32.store8 (i32.const 513) (global.get $calls))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 512))
      (i32.store (i32.const 264) (i32.const 2))
      (i32.const 256)
    )
    (func (export "dispose"))
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "host_call" (func $core_host_call))
    ))
  ))
  {GUEST_LIFTS_AND_EXPORT_WAT}
)"#,
    gate_svc = escape_wat_bytes(gate_service.as_bytes()),
    gate_len = gate_service.len(),
  );
  wat::parse_str(&wat).expect("valid stateful affinity WAT")
}

#[tokio::test]
async fn pooled_instances_preserve_per_instance_affinity_across_concurrent_calls() {
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmInstanceAffinity, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits, WasmRpcService, WasmTrustPolicy};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;
  use tokio::sync::Notify;

  let ctx = Context::new();
  let gate_svc = "affinity_gate";
  let entered = Arc::new(AtomicUsize::new(0));
  let entered_notify = Arc::new(Notify::new());
  let release_notify = Arc::new(Notify::new());

  let e_cnt = Arc::clone(&entered);
  let e_not = Arc::clone(&entered_notify);
  let r_not = Arc::clone(&release_notify);
  let _gate_disp = ctx
    .provide_named(
      gate_svc,
      Arc::new(WasmRpcService::new(gate_svc, move |_m, _p| {
        let e_cnt = Arc::clone(&e_cnt);
        let e_not = Arc::clone(&e_not);
        let r_not = Arc::clone(&r_not);
        Box::pin(async move {
          let notified = r_not.notified();
          tokio::pin!(notified);
          notified.as_mut().enable();
          e_cnt.fetch_add(1, Ordering::AcqRel);
          e_not.notify_waiters();
          notified.await;
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();

  let wasm = build_stateful_affinity_plugin_wasm(gate_svc);
  let limits = WasmResourceLimits { max_concurrent_instances: 2, prewarm_instances: 2, min_idle_instances: 2, max_call_duration: Some(Duration::from_secs(5)), ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("affinity-pool").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names([gate_svc]), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("plugin handle");
  assert_eq!(handle.pool_metrics().idle_instances, 2);

  // Run two concurrent calls gated at the host service so both pooled instances are checked out simultaneously.
  let h1 = handle.clone();
  let h2 = handle.clone();
  let t1 = tokio::spawn(async move { h1.call_service_typed_with_affinity::<u8, (u8, u8)>("svc", "hold_set", &101u8).await });
  let t2 = tokio::spawn(async move { h2.call_service_typed_with_affinity::<u8, (u8, u8)>("svc", "hold_set", &202u8).await });

  common::wait_until(&entered_notify, Duration::from_secs(2), "both instances must enter gate concurrently", || entered.load(Ordering::Acquire) == 2).await;
  assert_eq!(handle.pool_metrics().active_instances, 2);
  assert_eq!(handle.pool_metrics().idle_instances, 0);
  release_notify.notify_waiters();

  let ((state_a, calls_a), affinity_a): ((u8, u8), WasmInstanceAffinity) = t1.await.unwrap().unwrap();
  let ((state_b, calls_b), affinity_b): ((u8, u8), WasmInstanceAffinity) = t2.await.unwrap().unwrap();
  assert_eq!((state_a, calls_a), (101, 1));
  assert_eq!((state_b, calls_b), (202, 1));
  assert_ne!(affinity_a, affinity_b, "concurrent calls must run on distinct pooled instances");
  assert!(affinity_a.instance_id() > 0 && affinity_b.instance_id() > 0);

  // Interleaved pinned calls (and unpinned calls) must strictly preserve each instance's state.
  assert_eq!(handle.call_service_typed_on_instance::<u8, (u8, u8)>(affinity_a, "svc", "get", &0u8).await.unwrap(), (101, 2));
  assert_eq!(handle.call_service_typed_on_instance::<u8, (u8, u8)>(affinity_b, "svc", "get", &0u8).await.unwrap(), (202, 2));
  assert_eq!(handle.call_service_typed_on_instance::<u8, (u8, u8)>(affinity_a, "svc", "get", &0u8).await.unwrap(), (101, 3));
  assert_eq!(handle.call_service_typed_on_instance::<u8, (u8, u8)>(affinity_b, "svc", "get", &0u8).await.unwrap(), (202, 3));

  // While affinity_a is checked out and busy at the gate, a second pinned call to affinity_a must wait
  // cleanly (not spuriously fail as recycled), AND a pinned call to affinity_b must not be blocked.
  entered.store(0, Ordering::Release);
  let h_hold = handle.clone();
  let hold_a = tokio::spawn(async move { h_hold.call_service_typed_on_instance::<u8, (u8, u8)>(affinity_a, "svc", "hold_set", &111u8).await });
  common::wait_until(&entered_notify, Duration::from_secs(2), "affinity_a must enter gate", || entered.load(Ordering::Acquire) == 1).await;

  let h_wait = handle.clone();
  let wait_a = tokio::spawn(async move { h_wait.call_service_typed_on_instance::<u8, (u8, u8)>(affinity_a, "svc", "get", &0u8).await });
  tokio::task::yield_now().await;

  // affinity_b remains immediately usable while wait_a is waiting for affinity_a!
  assert_eq!(handle.call_service_typed_on_instance::<u8, (u8, u8)>(affinity_b, "svc", "get", &0u8).await.unwrap(), (202, 4));
  assert!(!wait_a.is_finished(), "wait_a must remain parked until affinity_a finishes");

  release_notify.notify_waiters();
  assert_eq!(hold_a.await.unwrap().unwrap(), (111, 4));
  assert_eq!(wait_a.await.unwrap().unwrap(), (111, 5));

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn affinity_fails_cleanly_when_instance_is_recycled_or_disposed() {
  use cordis_core::{FiberOptions, FiberSnapshot, Inject};
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits, WasmRpcService, WasmTrustPolicy};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;
  use tokio::sync::Notify;

  let ctx = Context::new();
  let gate_svc = "affinity_recycle_gate";
  let entered = Arc::new(AtomicUsize::new(0));
  let entered_notify = Arc::new(Notify::new());
  let release_notify = Arc::new(Notify::new());

  let e_cnt = Arc::clone(&entered);
  let e_not = Arc::clone(&entered_notify);
  let r_not = Arc::clone(&release_notify);
  let _gate_disp = ctx
    .provide_named(
      gate_svc,
      Arc::new(WasmRpcService::new(gate_svc, move |_m, _p| {
        let e_cnt = Arc::clone(&e_cnt);
        let e_not = Arc::clone(&e_not);
        let r_not = Arc::clone(&r_not);
        Box::pin(async move {
          let notified = r_not.notified();
          tokio::pin!(notified);
          notified.as_mut().enable();
          e_cnt.fetch_add(1, Ordering::AcqRel);
          e_not.notify_waiters();
          notified.await;
          Ok(Vec::new())
        })
      })),
    )
    .unwrap();

  let wasm = build_stateful_affinity_plugin_wasm(gate_svc);
  let limits = WasmResourceLimits { max_concurrent_instances: 2, prewarm_instances: 2, min_idle_instances: 2, max_call_duration: Some(Duration::from_secs(5)), ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("affinity-recycle").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let observer = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names([gate_svc]), manifest: None, observer: Some(observer.clone()) }).unwrap();

  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = observer.latest_handle().expect("plugin handle");

  // Acquire two distinct affinities concurrently.
  let h1 = handle.clone();
  let h2 = handle.clone();
  let t1 = tokio::spawn(async move { h1.call_service_typed_with_affinity::<u8, (u8, u8)>("svc", "hold_set", &11u8).await });
  let t2 = tokio::spawn(async move { h2.call_service_typed_with_affinity::<u8, (u8, u8)>("svc", "hold_set", &22u8).await });
  common::wait_until(&entered_notify, Duration::from_secs(2), "both instances enter gate", || entered.load(Ordering::Acquire) == 2).await;
  release_notify.notify_waiters();

  let (_, affinity_a) = t1.await.unwrap().unwrap();
  let (_, affinity_b) = t2.await.unwrap().unwrap();
  assert_ne!(affinity_a, affinity_b);

  // 1. Trap affinity_a so it is recycled by the pool.
  let trap_err = handle.call_service_typed_on_instance::<u8, (u8, u8)>(affinity_a, "svc", "trap", &0u8).await.unwrap_err();
  assert!(trap_err.to_string().contains("unreachable"), "expected unreachable trap, got: {trap_err}");

  // Subsequent calls pinned to recycled affinity_a must fail cleanly.
  let stale_err = handle.call_service_typed_on_instance::<u8, (u8, u8)>(affinity_a, "svc", "get", &0u8).await.unwrap_err();
  assert!(stale_err.to_string().contains("no longer available"), "expected recycled/unavailable error, got: {stale_err}");

  // Sibling affinity_b remains completely healthy with its state intact.
  assert_eq!(handle.call_service_typed_on_instance::<u8, (u8, u8)>(affinity_b, "svc", "get", &0u8).await.unwrap(), (22, 2));

  // 2. A concurrent waiter on affinity_b wakes up immediately and fails cleanly if affinity_b traps while busy.
  entered.store(0, Ordering::Release);
  let h_trap = handle.clone();
  let trap_task = tokio::spawn(async move { h_trap.call_service_typed_on_instance::<u8, (u8, u8)>(affinity_b, "svc", "x_hold_trap", &0u8).await });
  common::wait_until(&entered_notify, Duration::from_secs(2), "affinity_b enters hold_trap gate", || entered.load(Ordering::Acquire) == 1).await;

  let h_waiter = handle.clone();
  let waiter_task = tokio::spawn(async move { h_waiter.call_service_typed_on_instance::<u8, (u8, u8)>(affinity_b, "svc", "get", &0u8).await });
  tokio::task::yield_now().await;
  release_notify.notify_waiters();

  assert!(trap_task.await.unwrap().is_err());
  let waiter_err = tokio::time::timeout(Duration::from_secs(1), waiter_task).await.expect("waiter must wake promptly when target instance traps").unwrap().unwrap_err();
  assert!(waiter_err.to_string().contains("no longer available"), "expected recycled/unavailable error for waiter, got: {waiter_err}");

  // A fresh unpinned call acquires a newly instantiated instance with a new monotonic affinity ID.
  let ((fresh_state, fresh_calls), affinity_c) = handle.call_service_typed_with_affinity::<u8, (u8, u8)>("svc", "set", &33u8).await.unwrap();
  assert_eq!((fresh_state, fresh_calls), (33, 1));
  assert_ne!(affinity_c, affinity_a);
  assert_ne!(affinity_c, affinity_b);
  assert!(affinity_c.instance_id() > affinity_a.instance_id().max(affinity_b.instance_id()));

  // 3. Disposing the plugin makes pinned calls fail cleanly with disposed error.
  fiber.dispose().await.unwrap();
  let disp_err = handle.call_service_typed_on_instance::<u8, (u8, u8)>(affinity_c, "svc", "get", &0u8).await.unwrap_err();
  assert!(disp_err.to_string().contains("disposed"), "expected disposed error, got: {disp_err}");
}

#[tokio::test]
async fn sync_host_calls_and_inline_event_delivery_when_concurrency_is_one() {
  use cordis_package_wasm::{WasmEvent, WasmEventEnvelope};
  use std::time::Duration;

  let ctx = Context::new();
  let (delivered_tx, mut delivered_rx) = tokio::sync::mpsc::unbounded_channel::<(String, Vec<u8>)>();

  // Synchronous context-aware host service exercising the Ready fast path.
  ctx
    .provide_named(
      "sync_rec",
      Arc::new(WasmRpcService::new_sync_with_context("sync_rec", move |caller, method, payload| {
        assert_eq!(caller.plugin_name(), Some("inline-evt-plugin"));
        delivered_tx.send((method.to_owned(), payload)).map_err(|e| e.to_string())?;
        Ok(Vec::new())
      })),
    )
    .unwrap();

  let limits = WasmResourceLimits { max_concurrent_instances: 1, max_payload_bytes: 256, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_events(["inline:seq"]);
  let wasm = common::build_event_pubsub_plugin_wasm("inline:seq", "sync_rec");
  let compiled =
    loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("inline-evt-plugin").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names(["sync_rec"]), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();

  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  // Emit 5 sequential events; with max_concurrent_instances == 1 they run inline in strict FIFO order.
  for seq in 0u8..5 {
    ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "inline:seq".to_owned(), payload: Arc::from([seq]), hops: 0 }).unwrap();
  }

  let mut received = Vec::new();
  for _ in 0..5 {
    let (topic, payload) = tokio::time::timeout(Duration::from_secs(2), delivered_rx.recv()).await.expect("timed out waiting for inline event delivery").expect("channel open");
    assert_eq!(topic, "inline:seq");
    received.push(payload);
  }
  assert_eq!(received, vec![vec![0], vec![1], vec![2], vec![3], vec![4]]);

  fiber.dispose().await.unwrap();
}
