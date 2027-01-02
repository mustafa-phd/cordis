#[cfg(any(feature = "bridges", feature = "bridge-ssr"))]
use crate::common::rpc_call;
use crate::common::{
  self, GUEST_LIFTS_AND_EXPORT_WAT, PluginSpec, TempDir, build_event_emit_plugin_wasm_with_payload, build_event_forwarding_plugin_wasm, build_event_pubsub_plugin_wasm, build_gated_loop_plugin_wasm,
  build_prewarm_and_fault_probe_plugin_wasm, build_service_calling_plugin_wasm, build_service_calling_plugin_wasm_with_payload, build_service_dispatch_plugin_wasm, build_static_plugin_wasm,
  compile_bytes, compile_file, compile_plugin, default_loader, escape_wat_bytes, mem_mod_wat, mount_active, opts_manifest, permissive_loader, rpc_dec, rpc_ok, sign_bytes, trusted_loader, wait_until,
  with_inline_sig, write_sidecar_sig,
};
use cordis_core::{Context, ErrorEvent, EventKey, EventOptions, FiberOptions, FiberSnapshot, FiberState, Inject};
#[cfg(feature = "bridges")]
use cordis_fs::{Fs, MemoryFs};
use cordis_integrity::{MlDsa65Keypair, blake3_hash};
#[cfg(feature = "bridge-ssr")]
use cordis_package_wasm::bridges::{SsrBridge, ssr_rpc_service};
#[cfg(feature = "bridges")]
use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
use cordis_package_wasm::error::{WasmHostError, WasmLifecycleStage};
use cordis_package_wasm::host::{OutboundHostMatcher, WasmRpcService, Wire, format_capability_denial, format_capability_denial_with_source};
use cordis_package_wasm::signature::encode_wasm_envelope;
#[cfg(feature = "bridges")]
use cordis_package_wasm::wire::fs::{
  ReadFileRangeRequest, ReadFileRangeResponse, WriteStreamAbortRequest, WriteStreamAbortResponse, WriteStreamChunkRequest, WriteStreamChunkResponse, WriteStreamFinishRequest, WriteStreamOpenRequest,
  WriteStreamOpenResponse,
};
#[cfg(feature = "bridge-ssr")]
use cordis_package_wasm::wire::services::SERVICE_SSR;
#[cfg(feature = "bridge-ssr")]
use cordis_package_wasm::wire::services::ssr::{
  FragmentBody, HeadElement, HtmlNode, RegisterHeadHookRequest, RegisterSlotProviderRequest, RenderFragmentRequest, RenderFragmentResponse, SlotProviderSource,
};
use cordis_package_wasm::{
  CapabilitySource, CompileOptions, ComponentOptions, WasmCapabilitySet, WasmEvent, WasmEventEnvelope, WasmLogLevel, WasmLogSink, WasmManifestLimits, WasmPluginConfig, WasmPluginHandle,
  WasmPluginHealth, WasmPluginLoader, WasmPluginManifest, WasmPluginMetricsSnapshot, WasmPluginObserver, WasmResourceLimits, WasmResourceProfile, WasmRpcCallerContext, WasmTrapKind, WasmWasiPolicy,
  WasmWasiPreopenDir, WasmWasiPreopenMode, decode_postcard, encode_postcard,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Barrier, Notify, mpsc};
use url::Url;
fn minimal_bytes(tag: u8) -> Vec<u8> {
  build_static_plugin_wasm(&[tag], &[tag])
}
type CapturedLogs = Arc<Mutex<Vec<(String, WasmLogLevel, String)>>>;
fn capture_sink() -> (WasmLogSink, CapturedLogs) {
  let entries = Arc::new(Mutex::new(Vec::new()));
  let ec = Arc::clone(&entries);
  (Arc::new(move |p: &str, l: WasmLogLevel, m: &str| ec.lock().unwrap().push((p.to_owned(), l, m.to_owned()))), entries)
}
fn build_pool_probe_plugin_wasm() -> Vec<u8> {
  let defs = r#"(data (i32.const 64) "pool_probe") (data (i32.const 128) "init") (data (i32.const 144) "work") (data (i32.const 160) "dispose")"#;
  let apply = r#"(local $res_ptr i32) (call $host_call (i32.const 64) (i32.const 10) (i32.const 128) (i32.const 4) (local.get $cfg_ptr) (local.get $cfg_len) (i32.const 256)) (if (i32.eqz (i32.load (i32.const 256))) (then (local.set $res_ptr (i32.load (i32.const 260))) (i64.store (i32.const 1024) (i64.load (local.get $res_ptr))))) (i32.const 256)"#;
  let on_call = r#"(if (i32.and (i32.gt_u (local.get $meth_len) (i32.const 0)) (i32.eq (i32.load8_u (local.get $meth_ptr)) (i32.const 0x77))) (then (call $host_call (i32.const 64) (i32.const 10) (i32.const 144) (i32.const 4) (i32.const 1024) (i32.const 8) (i32.const 256)))) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 1024)) (i32.store (i32.const 264) (i32.const 8)) (i32.const 256)"#;
  let dispose = r#"(call $host_call (i32.const 64) (i32.const 10) (i32.const 160) (i32.const 7) (i32.const 1024) (i32.const 8) (i32.const 256)) (if (i32.load (i32.const 256)) (then (unreachable)))"#;
  compile_plugin("pool-probe", PluginSpec { pages: 2, host_call: true, defs, apply, on_call, dispose, ..Default::default() })
}
fn build_echo_provide_plugin_wasm(svc_name: &str) -> Vec<u8> {
  let defs = format!(r#"(data (i32.const 1024) "{}")"#, escape_wat_bytes(svc_name.as_bytes()));
  let apply = format!("(call $host_provide (i32.const 1024) (i32.const {}) (i32.const 256)) (i32.const 256)", svc_name.len());
  let on_call = "(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (local.get $payload_ptr)) (i32.store (i32.const 264) (local.get $payload_len)) (i32.const 256)";
  compile_plugin("echo-provide", PluginSpec { pages: 2, host_provide: true, defs: &defs, apply: &apply, on_call, ..Default::default() })
}
fn build_stateful_affinity_plugin_wasm(gate_service: &str) -> Vec<u8> {
  let defs =
    format!(r#"(global $state (mut i32) (i32.const 0)) (global $calls (mut i32) (i32.const 0)) (data (i32.const 64) "{}") (data (i32.const 128) "wait")"#, escape_wat_bytes(gate_service.as_bytes()));
  let on_call = format!(
    r#"(local $m0 i32) (if (i32.gt_u (local.get $meth_len) (i32.const 0)) (then (local.set $m0 (i32.load8_u (local.get $meth_ptr))) (if (i32.eq (local.get $m0) (i32.const 116)) (then (unreachable))) (if (i32.eq (local.get $m0) (i32.const 120)) (then (call $host_call (i32.const 64) (i32.const {len}) (i32.const 128) (i32.const 4) (local.get $payload_ptr) (local.get $payload_len) (i32.const 320)) (unreachable))) (if (i32.eq (local.get $m0) (i32.const 104)) (then (call $host_call (i32.const 64) (i32.const {len}) (i32.const 128) (i32.const 4) (local.get $payload_ptr) (local.get $payload_len) (i32.const 320)) (if (i32.gt_u (local.get $payload_len) (i32.const 0)) (then (global.set $state (i32.load8_u (local.get $payload_ptr))))))) (if (i32.eq (local.get $m0) (i32.const 115)) (then (if (i32.gt_u (local.get $payload_len) (i32.const 0)) (then (global.set $state (i32.load8_u (local.get $payload_ptr))))))) )) (global.set $calls (i32.add (global.get $calls) (i32.const 1))) (i32.store8 (i32.const 512) (global.get $state)) (i32.store8 (i32.const 513) (global.get $calls)) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 512)) (i32.store (i32.const 264) (i32.const 2)) (i32.const 256)"#,
    len = gate_service.len(),
  );
  compile_plugin("stateful-affinity", PluginSpec { pages: 2, host_call: true, defs: &defs, on_call: &on_call, ..Default::default() })
}
#[test]
fn host_matchers_capabilities_limits_wire_and_config_units() {
  let m = OutboundHostMatcher::compile([
    "api.example.com", "https://secure.example.org:8443", "*.cdn.example.net", "192.0.2.10:8080", "[::1]", "https://[2001:DB8::1]:8443", "[2001:db8::2]:8080", "https://*.s.example.net:8443",
    "*.alt.example.net:9443", "https://*.tls.example.net", "port80.example.com:80", "port443.example.com:443", "http://plain.example.com/", "https://tls.example.com/", "allowed.com",
  ])
  .unwrap();
  for ok in [
    "https://api.example.com/v1", "http://API.EXAMPLE.COM/v1", "https://api.example.com./v1", "https://secure.example.org:8443/d", "https://img.cdn.example.net/a", "https://a.b.cdn.example.net/a",
    "https://IMG.CDN.EXAMPLE.NET./a", "http://192.0.2.10:8080/p", "http://[::1]/h", "https://[::1]:9000/h", "https://[2001:db8::1]:8443/v1", "https://[2001:DB8::1]:8443/v1",
    "http://[2001:db8::2]:8080/", "https://[2001:db8::2]:8080/", "https://edge.s.example.net:8443/a", "http://a.alt.example.net:9443/", "https://eu.tls.example.net/", "http://port80.example.com/",
    "https://port80.example.com:80/", "https://port443.example.com/", "http://port443.example.com:443/", "http://plain.example.com/a", "https://tls.example.com/a", "https://allowed.com/ok",
  ] {
    assert!(m.is_allowed(&Url::parse(ok).unwrap()), "expected allow: {ok}");
  }
  for deny in [
    "https://other.example.com/v1", "http://secure.example.org:8443/d", "https://secure.example.org:9000/d", "https://cdn.example.net/a", "https://evil-cdn.example.net/a", "http://192.0.2.10:8081/p",
    "https://localhost/", "https://localhost./", "http://[::2]/h", "http://[2001:db8::1]:8443/v1", "https://[2001:db8::1]:443/v1", "http://[2001:db8::2]:8081/", "http://edge.s.example.net:8443/a",
    "https://edge.s.example.net/a", "https://s.example.net:8443/a", "https://a.alt.example.net/", "http://eu.tls.example.net/", "https://eu.tls.example.net:8443/", "https://port80.example.com/",
    "http://port443.example.com/", "https://plain.example.com/a", "http://tls.example.com/a", "https://allowed.com@evil.com/steal", "https://allowed.com:443@evil.com/steal",
  ] {
    assert!(!m.is_allowed(&Url::parse(deny).unwrap()), "expected deny: {deny}");
  }
  assert!(OutboundHostMatcher::empty().is_empty() && !OutboundHostMatcher::empty().is_allowed(&Url::parse("https://api.example.com").unwrap()));
  for bad in [
    "*", "*.", "   ", "user@example.com", "@example.com", "https://user:pass@example.com", "https://allowed.com@evil.com", "user:pass@allowed.com:443", "ftp://example.com", "example.com/path",
    "https://example.com/path", "example.com?q=1", "example.com#frag", "https://api.example.com/a?b=1#c", "example.com:", "example.com:abc", "example.com:65536", "example.com:-1",
    "https://example.com:notaport", "*.example.com:99999", "[::1", "::1]", "[]", "[::1]extra", "[::1]:abc", "[::1]:99999", "[::1]:", "[[::1]]", "foo]bar", "foo[bar", "*.a..b", "*.*.example.com",
    "a.*.example.com", "https://example.com//",
  ] {
    assert!(matches!(OutboundHostMatcher::compile([bad]), Err(WasmHostError::InvalidManifest(_))), "expected InvalidManifest for bad pattern: {bad:?}");
  }
  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();
  assert_eq!((wire.service_count(), wire.get_service("demo").is_none()), (0, true));
  let (e0, svc) = (wire.service_epoch(), Arc::new(WasmRpcService::new_sync("demo", |_, p| Ok(p))));
  wire.try_serve(1, "demo", Arc::clone(&svc)).unwrap();
  assert_eq!((wire.service_count(), wire.service_epoch()), (1, e0 + 1));
  assert!(wire.try_serve(2, "demo", Arc::new(WasmRpcService::new_sync("demo", |_, _| Ok(vec![])))).unwrap_err().contains("already registered"));
  assert!(!wire.unserve_owned(2, "demo") && wire.service_epoch() == e0 + 1);
  assert!(wire.unserve_owned(1, "demo") && wire.service_count() == 0 && wire.service_epoch() == e0 + 2);
  assert!(!wire.unserve_owned(1, "demo") && wire.service_epoch() == e0 + 2);
  assert_eq!(wire.publish(&ctx, "empty:topic", b"noop".to_vec(), 0).unwrap(), 0);
  let seen = Arc::new(Mutex::new(Vec::new()));
  let sc = Arc::clone(&seen);
  let disp = ctx
    .on::<WasmEvent, _>(
      move |e| {
        sc.lock().unwrap().push((e.event_name.clone(), e.payload.len(), e.payload[0], *e.payload.last().unwrap(), e.hops));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let mut large = vec![0xABu8; 64 * 1024];
  large[0] = 0x11;
  *large.last_mut().unwrap() = 0x99;
  assert_eq!(wire.publish(&ctx, "wasm-only:topic", large, 3).unwrap(), 0);
  assert_eq!(*seen.lock().unwrap(), vec![("wasm-only:topic".to_owned(), 64 * 1024, 0x11, 0x99, 3)]);
  disp.dispose_sync().unwrap();
  assert_eq!(ctx.listener_count_of::<WasmEvent>(), 0);
  let (url, host) = (Url::parse("https://api.example.com/v1").unwrap(), WasmRpcCallerContext::host());
  assert!(
    host.check_event_capability("e").is_ok() && host.check_outbound_host(&url).is_ok() && host.check_env_key("K").is_ok() && host.check_kv_store("s").is_ok() && host.check_variable("v").is_ok()
  );
  let plugin = WasmRpcCallerContext::for_plugin(42, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_plugin_name("untrusted");
  assert_eq!(plugin.capability_source(), CapabilitySource::Loader);
  for (err, hint) in [
    (plugin.check_event_capability("e").unwrap_err(), "WasmPluginLoader::with_allowed_events"),
    (plugin.check_outbound_host(&url).unwrap_err(), "WasmPluginLoader::with_allowed_outbound_hosts"),
    (plugin.check_env_key("K").unwrap_err(), "WasmPluginLoader::with_allowed_env"),
    (plugin.check_kv_store("s").unwrap_err(), "WasmPluginLoader::with_allowed_kv_stores"),
    (plugin.check_variable("v").unwrap_err(), "WasmPluginLoader::with_allowed_variables"),
  ] {
    assert!(err.contains(hint) && !err.contains("add to manifest"), "{err}");
  }
  assert!(plugin.with_capability_source(CapabilitySource::Manifest).check_kv_store("s").unwrap_err().contains("add to manifest `allowed_kv_stores`"));
  let d_msg = format_capability_denial(Some("demo"), "outbound host", "evil.com", "allowed_outbound_hosts");
  assert!(d_msg.contains("capability denied") && d_msg.contains("demo") && d_msg.contains("evil.com"));
  assert!(format_capability_denial_with_source(Some("p"), "provided service", "s", "allowed_provides", CapabilitySource::Loader).contains("WasmPluginLoader::with_allowed_provides"));
  assert!(format_capability_denial_with_source(Some("p"), "variable", "v", "allowed_variables", CapabilitySource::Manifest).contains("add to manifest `allowed_variables`"));
  assert!(matches!(WasmCapabilitySet::deny_all().with_allowed_outbound_hosts(["ftp://bad"]), Err(WasmHostError::InvalidManifest(_))));
  let caps = WasmCapabilitySet::deny_all()
    .with_allowed_events(["e"])
    .with_allowed_outbound_hosts(["https://api.example.com"])
    .unwrap()
    .with_allowed_outbound_hosts(["https://*.cdn.example.com"])
    .unwrap()
    .with_allowed_env(["E"])
    .with_allowed_kv_stores(["k"])
    .with_allowed_variables(["v"])
    .with_allowed_provides(["p"]);
  assert!(
    caps.allowed_events().contains("e")
      && caps.allowed_env().contains("E")
      && caps.allowed_kv_stores().contains("k")
      && caps.allowed_variables().contains("v")
      && caps.allowed_provides().contains("p")
      && caps.allowed_outbound_hosts().is_allowed(&url)
  );
  let ceil = WasmResourceLimits { max_call_duration: Some(Duration::from_secs(5)), ..Default::default() };
  assert_eq!(WasmResourceLimits { max_call_duration: Some(Duration::from_secs(30)), ..Default::default() }.clamp_to(&ceil).max_call_duration, Some(Duration::from_secs(5)));
  assert_eq!(WasmResourceLimits { max_call_duration: Some(Duration::from_secs(2)), ..Default::default() }.clamp_to(&ceil).max_call_duration, Some(Duration::from_secs(2)));
  assert_eq!(WasmResourceLimits { max_call_duration: None, ..Default::default() }.clamp_to(&ceil).max_call_duration, Some(Duration::from_secs(5)));
  let zero_tick = WasmResourceLimits { epoch_tick_interval: Some(Duration::ZERO), ..Default::default() };
  assert!(zero_tick.validate().unwrap_err().to_string().contains("epoch_tick_interval"));
  assert!(WasmPluginLoader::new(zero_tick).err().unwrap().to_string().contains("epoch_tick_interval"));
  for bad in [
    WasmResourceLimits { max_invocations_per_instance: Some(0), ..Default::default() },
    WasmResourceLimits { max_idle_memory_bytes: Some(0), ..Default::default() },
    WasmResourceLimits { idle_ttl: Some(Duration::ZERO), ..Default::default() },
  ] {
    assert!(matches!(bad.validate(), Err(WasmHostError::InvalidManifest(_))));
  }
  for bad_m in [
    WasmManifestLimits { max_invocations_per_instance: Some(0), ..Default::default() },
    WasmManifestLimits { max_idle_memory_bytes: Some(0), ..Default::default() },
    WasmManifestLimits { idle_ttl_ms: Some(0), ..Default::default() },
  ] {
    assert!(matches!(bad_m.validate(), Err(WasmHostError::InvalidManifest(_))));
  }
  let rhost = WasmResourceLimits { max_invocations_per_instance: Some(10), max_idle_memory_bytes: Some(8 * 1024 * 1024), idle_ttl: Some(Duration::from_secs(30)), ..Default::default() };
  let rloosen = rhost
    .apply_manifest_limits(&WasmManifestLimits { max_invocations_per_instance: Some(100), max_idle_memory_bytes: Some(64 * 1024 * 1024), idle_ttl_ms: Some(120_000), ..Default::default() })
    .unwrap();
  assert_eq!((rloosen.max_invocations_per_instance, rloosen.max_idle_memory_bytes, rloosen.idle_ttl), (Some(10), Some(8 * 1024 * 1024), Some(Duration::from_secs(30))));
  let rtight =
    rhost.apply_manifest_limits(&WasmManifestLimits { max_invocations_per_instance: Some(3), max_idle_memory_bytes: Some(2 * 1024 * 1024), idle_ttl_ms: Some(5_000), ..Default::default() }).unwrap();
  assert_eq!((rtight.max_invocations_per_instance, rtight.max_idle_memory_bytes, rtight.idle_ttl), (Some(3), Some(2 * 1024 * 1024), Some(Duration::from_secs(5))));
  #[derive(Serialize, Deserialize)]
  struct LegacyEnv {
    event_name: String,
    payload: Vec<u8>,
    hops: u8,
  }
  let env = WasmEventEnvelope { event_name: "wire:topic".into(), payload: Arc::from(b"bin".as_slice()), hops: 3 };
  let leg = encode_postcard(&LegacyEnv { event_name: "wire:topic".into(), payload: b"bin".to_vec(), hops: 3 }).unwrap();
  assert_eq!(encode_postcard(&env).unwrap(), leg);
  assert_eq!(decode_postcard::<WasmEventEnvelope>(&leg).unwrap(), env);
  let mut ws: cordis_package_wasm::wire::config::ConfigSchema<cordis_package_wasm::wire::config::WireConfigValue> = cordis_package_wasm::wire::config::ConfigSchema::new().with_strict(true);
  ws.fields.insert("token".into(), cordis_package_wasm::wire::config::ConfigFieldSchema::required(cordis_package_wasm::wire::config::ConfigFieldType::String).with_secret(true));
  let mut hs = cordis_package_wasm::WasmConfigSchema::new().with_strict(true);
  hs.fields.insert("token".into(), cordis_package_wasm::WasmConfigFieldSchema::required(cordis_package_wasm::WasmConfigFieldType::String).with_secret(true));
  assert_eq!(encode_postcard(&ws).unwrap(), encode_postcard(&hs).unwrap());
  assert!(WasmWasiPolicy::default().preopened_dirs.is_empty());
  for bad in [
    WasmWasiPolicy::new().with_read_only_dir("", "/data"),
    WasmWasiPolicy::new().with_read_only_dir("/tmp", ""),
    WasmWasiPolicy::new().with_read_only_dir("/tmp/\0bad", "/data"),
    WasmWasiPolicy::new().with_read_only_dir("/tmp", "/data/\0bad"),
    WasmWasiPolicy::new().with_read_only_dir("/tmp/../etc", "/data"),
    WasmWasiPolicy::new().with_read_only_dir("/tmp", "/data/../etc"),
    WasmWasiPolicy::new().with_read_only_dir("/tmp/a", "/data").with_read_only_dir("/tmp/b", "data/"),
  ] {
    assert!(matches!(bad.validate(), Err(WasmHostError::InvalidManifest(_))));
  }
  let pdir = TempDir::new("wasi-clamp");
  let hstr = pdir.path().to_string_lossy().into_owned();
  let req = WasmWasiPolicy::new().with_read_write_dir(&hstr, "/data").with_read_write_dir(&hstr, "/unapproved");
  let clamp_limits = cordis_package_wasm::WasmWasiClampLimits { max_stdio_line_bytes: 1024, max_stdio_buffer_bytes: 4096, ..Default::default() };
  assert_eq!(
    req.clamp_to(&WasmWasiPolicy::new().with_read_only_dir(&hstr, "/data"), clamp_limits).preopened_dirs,
    vec![WasmWasiPreopenDir { host_path: hstr, guest_path: "/data".into(), mode: WasmWasiPreopenMode::ReadOnly }]
  );
  assert!(req.clamp_to(&WasmWasiPolicy::default(), clamp_limits).preopened_dirs.is_empty());
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wire_direct_hybrid_recursive_and_concurrent_event_routing() {
  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();
  let (tx_a, mut rx_a) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
  let (tx_b, mut rx_b) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
  for (n, tx) in [("ra", tx_a), ("rb", tx_b)] {
    ctx
      .provide_named(
        n,
        Arc::new(WasmRpcService::new_sync(n, move |m, p| {
          tx.send((m.to_owned(), p)).map_err(|e| e.to_string())?;
          Ok(vec![])
        })),
      )
      .unwrap();
  }
  assert_eq!(wire.publish(&ctx, "unsub", vec![0xAA; 16], 0).unwrap(), 0);
  let loader = default_loader().with_allowed_inject(["ra", "rb", "rin"]).with_allowed_events(["t:direct", "t:inner"]);
  let (fa, _, _) = mount_active(&ctx, &loader, "da", build_event_pubsub_plugin_wasm("t:direct", "ra"), Inject::from_names(["ra"]), None, None).await;
  let (fb, _, _) = mount_active(&ctx, &loader, "db", build_event_pubsub_plugin_wasm("t:direct", "rb"), Inject::from_names(["rb"]), None, None).await;
  assert_eq!((ctx.listener_count_of::<WasmEvent>(), wire.topic_count(), wire.publish(&ctx, "unsub", vec![0xBB; 16], 0).unwrap()), (1, 1, 0));
  for size in [64usize, 4 * 1024, 16 * 1024] {
    let mut payload = vec![0x21u8; size];
    payload[0] = 0x5A;
    *payload.last_mut().unwrap() = 0xA5;
    assert_eq!(wire.publish(&ctx, "t:direct", payload.clone(), 1).unwrap(), 2);
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx_a.recv()).await.unwrap().unwrap(), ("t:direct".into(), payload.clone()));
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx_b.recv()).await.unwrap().unwrap(), ("t:direct".into(), payload));
  }
  tokio::task::yield_now().await;
  assert_eq!(rx_a.try_recv().unwrap_err(), mpsc::error::TryRecvError::Empty);
  assert_eq!(rx_b.try_recv().unwrap_err(), mpsc::error::TryRecvError::Empty);
  let (tx_in, mut rx_in) = mpsc::unbounded_channel::<Vec<u8>>();
  ctx
    .provide_named(
      "rin",
      Arc::new(WasmRpcService::new_sync("rin", move |_, p| {
        tx_in.send(p).map_err(|e| e.to_string())?;
        Ok(vec![])
      })),
    )
    .unwrap();
  let (fin, _, _) = mount_active(&ctx, &loader, "din", build_event_pubsub_plugin_wasm("t:inner", "rin"), Inject::from_names(["rin"]), None, None).await;
  let (arcs1, arcs2, inner_cnt) = (Arc::new(Mutex::new(Vec::<Arc<[u8]>>::new())), Arc::new(Mutex::new(Vec::<Arc<[u8]>>::new())), Arc::new(Mutex::new(None::<u32>)));
  let (a1, a2, ic, wc, cc) = (Arc::clone(&arcs1), Arc::clone(&arcs2), Arc::clone(&inner_cnt), Arc::clone(&wire), ctx.clone());
  let d1 = ctx
    .on::<WasmEvent, _>(
      move |e| {
        if e.event_name == "t:direct" {
          a1.lock().unwrap().push(Arc::clone(&e.payload));
          *ic.lock().unwrap() = Some(wc.publish(&cc, "t:inner", b"inner".to_vec(), e.hops + 1).unwrap());
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let d2 = ctx
    .on::<WasmEvent, _>(
      move |e| {
        if e.event_name == "t:direct" {
          a2.lock().unwrap().push(Arc::clone(&e.payload));
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  assert_eq!(wire.publish(&ctx, "t:direct", b"hybrid".to_vec(), 4).unwrap(), 2);
  assert_eq!(*inner_cnt.lock().unwrap(), Some(1));
  assert!(Arc::ptr_eq(&arcs1.lock().unwrap()[0], &arcs2.lock().unwrap()[0]));
  assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx_a.recv()).await.unwrap().unwrap().1, b"hybrid");
  assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx_b.recv()).await.unwrap().unwrap().1, b"hybrid");
  assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx_in.recv()).await.unwrap().unwrap(), b"inner");
  tokio::task::yield_now().await;
  assert_eq!(rx_a.try_recv().unwrap_err(), mpsc::error::TryRecvError::Empty);
  ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "t:inner".into(), payload: Arc::from(b"host".as_slice()), hops: 0 }).unwrap();
  assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx_in.recv()).await.unwrap().unwrap(), b"host");
  d1.dispose_sync().unwrap();
  d2.dispose_sync().unwrap();
  fa.dispose().await.unwrap();
  fb.dispose().await.unwrap();
  fin.dispose().await.unwrap();
  assert_eq!((wire.topic_count(), ctx.listener_count_of::<WasmEvent>()), (0, 0));
  let (rtx, mut rrx) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
  ctx
    .provide_named(
      "rr",
      Arc::new(WasmRpcService::new_sync("rr", move |m, p| {
        let _ = rtx.send((m.to_owned(), p));
        Ok(vec![])
      })),
    )
    .unwrap();
  let ext_hits = Arc::new(AtomicUsize::new(0));
  let eh = Arc::clone(&ext_hits);
  let ext_d = ctx
    .on::<WasmEvent, _>(
      move |_| {
        eh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let rloader = default_loader().with_allowed_inject(["rr"]).with_allowed_events(["r:a", "r:b"]);
  let ca = compile_bytes(&rloader, "ra", build_event_pubsub_plugin_wasm("r:a", "rr"), CompileOptions::default()).await.unwrap();
  let cb = compile_bytes(&rloader, "rb", build_event_pubsub_plugin_wasm("r:b", "rr"), CompileOptions::default()).await.unwrap();
  let inj = Inject::from_names(["rr"]);
  let (stop, pub_total) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
  let (pause_tx, mut pause_rx) = tokio::sync::watch::channel(false);
  let (paused_tx, mut paused_rx) = tokio::sync::watch::channel(false);
  let (st, pt, pc, pw) = (Arc::clone(&stop), Arc::clone(&pub_total), ctx.clone(), Arc::clone(&wire));
  let publisher = tokio::spawn(async move {
    let mut seq = 0usize;
    while !st.load(Ordering::Acquire) {
      if *pause_rx.borrow() {
        let _ = paused_tx.send(true);
        let _ = pause_rx.wait_for(|&p| !p).await;
        let _ = paused_tx.send(false);
        continue;
      }
      pw.publish(&pc, if seq.is_multiple_of(2) { "r:a" } else { "r:b" }, b"n".to_vec(), 0).unwrap();
      pt.fetch_add(1, Ordering::Relaxed);
      seq = seq.wrapping_add(1);
      tokio::task::yield_now().await;
    }
  });
  let mut active_f = ctx.use_component(rloader.into_component(ca.clone(), ComponentOptions { inject: inj.clone(), ..Default::default() }).unwrap()).unwrap();
  assert_eq!(active_f.settle().await, FiberSnapshot::Active);
  let mut active_t = "r:a";
  for iter in 0..12u32 {
    let (nc, nt) = if active_t == "r:a" { (&cb, "r:b") } else { (&ca, "r:a") };
    let (comp, old, cm) = (rloader.into_component(nc.clone(), ComponentOptions { inject: inj.clone(), ..Default::default() }).unwrap(), active_f, ctx.clone());
    let (dr, mr) = tokio::join!(
      tokio::spawn(async move { old.dispose().await.unwrap() }),
      tokio::spawn(async move {
        let f = cm.use_component(comp).unwrap();
        assert_eq!(f.settle().await, FiberSnapshot::Active);
        f
      })
    );
    dr.unwrap();
    active_f = mr.unwrap();
    active_t = nt;
    let _ = pause_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), paused_rx.wait_for(|&p| p)).await.unwrap().unwrap();
    assert_eq!((wire.topic_count(), ctx.listener_count_of::<WasmEvent>()), (1, 2));
    let marker = format!("probe-{iter}").into_bytes();
    assert!(wire.publish(&ctx, active_t, marker.clone(), 0).unwrap() >= 1);
    pub_total.fetch_add(1, Ordering::Relaxed);
    let dl = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
      let (st_t, st_p) = tokio::time::timeout(dl.saturating_duration_since(tokio::time::Instant::now()), rrx.recv()).await.unwrap().unwrap();
      if st_t == active_t && st_p == marker {
        break;
      }
    }
    let _ = pause_tx.send(false);
    tokio::time::timeout(Duration::from_secs(2), paused_rx.wait_for(|&p| !p)).await.unwrap().unwrap();
  }
  stop.store(true, Ordering::Release);
  let _ = pause_tx.send(false);
  publisher.await.unwrap();
  active_f.dispose().await.unwrap();
  assert_eq!(ext_hits.load(Ordering::Relaxed), pub_total.load(Ordering::Relaxed));
  ext_d.dispose_sync().unwrap();
  assert_eq!((wire.topic_count(), ctx.listener_count_of::<WasmEvent>()), (0, 0));
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginCfg {
  greeting: String,
  repeat: u32,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EchoResp {
  reply: String,
  count: u32,
}
#[tokio::test]
async fn plugin_rpc_events_capability_scoping_and_bidirectional_bridge() {
  let (ctx, seen) = (Context::new(), Arc::new(Mutex::new(Vec::<EchoResp>::new())));
  let sc = Arc::clone(&seen);
  ctx
    .provide_named(
      "echo",
      Arc::new(WasmRpcService::new_sync("echo", move |m, p| {
        assert_eq!(m, "greet");
        let cfg: PluginCfg = rpc_dec(&p)?;
        let r = EchoResp { reply: format!("hello {}", cfg.greeting), count: cfg.repeat * 2 };
        sc.lock().unwrap().push(r.clone());
        rpc_ok(&r)
      })),
    )
    .unwrap();
  let (init_p, call_r) = (encode_postcard(&PluginCfg { greeting: "cordis".into(), repeat: 21 }).unwrap(), encode_postcard(&EchoResp { reply: "hello cordis".into(), count: 42 }).unwrap());
  let tmp = TempDir::new("rpc-int");
  let wpath = tmp.join("echo.wasm");
  std::fs::write(&wpath, build_service_calling_plugin_wasm_with_payload("echo", "greet", &init_p, Some(&call_r))).unwrap();
  let loader = default_loader().with_allowed_inject(["echo"]);
  let compiled = compile_file(&loader, &wpath, CompileOptions::default()).await.unwrap();
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, ComponentOptions { inject: Inject::from(["echo"]), manifest: None, observer: Some(obs.clone()) }).unwrap();
  let fiber = ctx.use_component_with(comp, Arc::new(WasmPluginConfig::from_value(&PluginCfg { greeting: "cordis".into(), repeat: 21 }).unwrap()), FiberOptions::default()).unwrap();
  assert_eq!((fiber.settle().await, fiber.state()), (FiberSnapshot::Active, FiberState::Active));
  assert_eq!(*seen.lock().unwrap(), vec![EchoResp { reply: "hello cordis".into(), count: 42 }]);
  let handle = obs.latest_handle().unwrap();
  assert_eq!(handle.call_service_typed::<(), EchoResp>("echo", "greet", &()).await.unwrap(), EchoResp { reply: "hello cordis".into(), count: 42 });
  assert_eq!(handle.name().as_ptr(), handle.clone().name().as_ptr());
  fiber.dispose().await.unwrap();
  ctx.provide_named("secret", Arc::new(WasmRpcService::new_sync("secret", |_, _| Ok(vec![])))).unwrap();
  let unauth = compile_bytes(&loader, "unauth", build_service_calling_plugin_wasm("secret", "steal", None), CompileOptions::default()).await.unwrap();
  let uf = ctx.use_component_with(loader.into_component(unauth, ComponentOptions::default()).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(uf.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
  for ext in ["node", "so", "dylib", "dll"] {
    assert!(matches!(compile_file(&loader, format!("/tmp/forbidden.{ext}"), CompileOptions::default()).await.err().unwrap(), WasmHostError::NativeAddonForbidden { .. }));
  }
  let (tx, mut rx) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
  ctx
    .provide_named(
      "rec",
      Arc::new(WasmRpcService::new_sync_with_context("rec", move |caller, m, p| {
        assert!(caller.plugin_name().is_some());
        tx.send((m.to_owned(), p)).map_err(|e| e.to_string())?;
        Ok(vec![])
      })),
    )
    .unwrap();
  let ev_l =
    permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(1), max_payload_bytes: 512, ..Default::default() }).with_allowed_inject(["rec"]).with_allowed_events(["t:alpha", "t:beta"]);
  let (f1, h1, _) = mount_active(&ctx, &ev_l, "sub1", build_event_pubsub_plugin_wasm("t:alpha", "rec"), Inject::from(["rec"]), None, None).await;
  let (f2, _, _) = mount_active(&ctx, &ev_l, "sub2", build_event_pubsub_plugin_wasm("t:beta", "rec"), Inject::from(["rec"]), None, None).await;
  assert_eq!(ctx.listener_count(WasmEvent::NAME), 1);
  ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "t:other".into(), payload: Arc::from(b"x".as_slice()), hops: 0 }).unwrap();
  for seq in 0u8..4 {
    ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "t:alpha".into(), payload: Arc::from([seq]), hops: 0 }).unwrap();
  }
  let mut got = Vec::new();
  for _ in 0..4 {
    let (t, p) = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
    assert_eq!(t, "t:alpha");
    got.push(p);
  }
  assert_eq!(got, vec![vec![0], vec![1], vec![2], vec![3]]);
  h1.call_event_bytes("!emit", b"self").await.unwrap();
  assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap(), ("t:alpha".into(), b"self".to_vec()));
  h1.call_event_bytes("t:alpha", b"direct").await.unwrap();
  assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap(), ("t:alpha".into(), b"direct".to_vec()));
  f1.dispose().await.unwrap();
  f2.dispose().await.unwrap();
  assert_eq!(ctx.listener_count(WasmEvent::NAME), 0);
  let native_seen = Arc::new(Mutex::new(Vec::<EchoResp>::new()));
  let ns = Arc::clone(&native_seen);
  let _nd = ctx
    .on::<WasmEvent, _>(
      move |e| {
        if e.event_name == "b:to-native" {
          ns.lock().unwrap().push(decode_postcard(&e.payload).unwrap());
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let (bl, msg) = (default_loader().with_allowed_inject(["rec"]).with_allowed_events(["b:to-native"]), EchoResp { reply: "hi".into(), count: 7 });
  let ew = build_event_emit_plugin_wasm_with_payload("b:to-native", &encode_postcard(&msg).unwrap());
  let (fe, _, _) = mount_active(&ctx, &bl, "em-ok", ew.clone(), Inject::default(), Some(WasmPluginManifest::new("em-ok").with_allowed_events(["b:to-native"])), None).await;
  assert_eq!(*native_seen.lock().unwrap(), vec![msg]);
  let (fd, _, _) = mount_active(&ctx, &bl, "em-deny", ew, Inject::default(), Some(WasmPluginManifest::new("em-deny")), None).await;
  assert_eq!(native_seen.lock().unwrap().len(), 1);
  fe.dispose().await.unwrap();
  fd.dispose().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribed_event_delivery_concurrency_serialization_errors_and_panics() {
  let ctx = Context::new();
  let (active, peak, done_cnt) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let barrier = Arc::new(Barrier::new(4));
  let (a, p, d, b) = (Arc::clone(&active), Arc::clone(&peak), Arc::clone(&done_cnt), Arc::clone(&barrier));
  ctx
    .provide_named(
      "work",
      Arc::new(WasmRpcService::new("work", move |_, pl| {
        let (a, p, d, b) = (Arc::clone(&a), Arc::clone(&p), Arc::clone(&d), Arc::clone(&b));
        Box::pin(async move {
          let c = a.fetch_add(1, Ordering::AcqRel) + 1;
          p.fetch_max(c, Ordering::AcqRel);
          tokio::time::timeout(Duration::from_secs(5), b.wait()).await.expect("all 4 pooled instances must execute concurrently");
          a.fetch_sub(1, Ordering::AcqRel);
          d.fetch_add(1, Ordering::AcqRel);
          Ok(pl)
        })
      })),
    )
    .unwrap();
  let l4 = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(4), ..Default::default() })
    .with_allowed_inject(["work", "fail_svc", "hang_svc"])
    .with_allowed_events(["job", "err.ev", "hang.ev"]);
  let (f_par, h_par, _) = mount_active(&ctx, &l4, "par-sub", build_event_pubsub_plugin_wasm("job", "work"), Inject::from_names(["work"]), None, None).await;
  let par_tasks: Vec<_> = (0u8..4)
    .map(|i| {
      let h = h_par.clone();
      tokio::spawn(async move { h.call_event_bytes("job", &[i]).await })
    })
    .collect();
  for t in par_tasks {
    tokio::time::timeout(Duration::from_secs(5), t).await.expect("parallel dispatch task must not hang").unwrap().unwrap();
  }
  assert_eq!((peak.load(Ordering::Acquire), done_cnt.load(Ordering::Acquire)), (4, 4));
  f_par.dispose().await.unwrap();
  let (s_act, s_peak, s_ord, s_done) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(Vec::new())), Arc::new(Notify::new()));
  let (sa, sp, so, sd) = (Arc::clone(&s_act), Arc::clone(&s_peak), Arc::clone(&s_ord), Arc::clone(&s_done));
  ctx
    .provide_named(
      "serial",
      Arc::new(WasmRpcService::new("serial", move |_, pl| {
        let (sa, sp, so, sd) = (Arc::clone(&sa), Arc::clone(&sp), Arc::clone(&so), Arc::clone(&sd));
        Box::pin(async move {
          let c = sa.fetch_add(1, Ordering::AcqRel) + 1;
          sp.fetch_max(c, Ordering::AcqRel);
          tokio::task::yield_now().await;
          let len = {
            let mut g = so.lock().unwrap();
            g.push(pl[0]);
            g.len()
          };
          sa.fetch_sub(1, Ordering::AcqRel);
          if len == 4 {
            sd.notify_one();
          }
          Ok(pl)
        })
      })),
    )
    .unwrap();
  let l1 = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(1), ..Default::default() }).with_allowed_inject(["serial"]).with_allowed_events(["fifo"]);
  let (f_ser, _, _) = mount_active(&ctx, &l1, "ser-sub", build_event_pubsub_plugin_wasm("fifo", "serial"), Inject::from_names(["serial"]), None, None).await;
  for i in 0u8..4 {
    ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "fifo".into(), payload: Arc::from([i]), hops: 0 }).unwrap();
  }
  tokio::time::timeout(Duration::from_secs(5), s_done.notified()).await.unwrap();
  assert_eq!((s_peak.load(Ordering::Acquire), s_ord.lock().unwrap().clone()), (1, vec![0, 1, 2, 3]));
  f_ser.dispose().await.unwrap();
  ctx.provide_named("fail_svc", Arc::new(WasmRpcService::new("fail_svc", |_, _| Box::pin(async { Err("boom".into()) })))).unwrap();
  let (err_n, err_c) = (Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)));
  let (en, ec) = (Arc::clone(&err_n), Arc::clone(&err_c));
  let err_obs = WasmPluginObserver::new().with_on_error(move |_| {
    if ec.fetch_add(1, Ordering::AcqRel) + 1 == 4 {
      en.notify_one();
    }
  });
  let c_err = compile_bytes(&l4, "err-sub", build_event_pubsub_plugin_wasm("err.ev", "fail_svc"), CompileOptions::default()).await.unwrap();
  let f_err = ctx
    .use_component_with(
      l4.into_component(c_err, ComponentOptions { inject: Inject::from_names(["fail_svc"]), manifest: None, observer: Some(err_obs.clone()) }).unwrap(),
      Arc::new(()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(f_err.settle().await, FiberSnapshot::Active);
  for i in 0u8..4 {
    ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "err.ev".into(), payload: Arc::from([i]), hops: 0 }).unwrap();
  }
  tokio::time::timeout(Duration::from_secs(5), err_n.notified()).await.unwrap();
  assert_eq!(err_obs.error_count(), 4);
  f_err.dispose().await.unwrap();
  let (inf, all_in) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
  let (ic, ai) = (Arc::clone(&inf), Arc::clone(&all_in));
  ctx
    .provide_named(
      "hang_svc",
      Arc::new(WasmRpcService::new("hang_svc", move |_, _| {
        let (ic, ai) = (Arc::clone(&ic), Arc::clone(&ai));
        Box::pin(async move {
          if ic.fetch_add(1, Ordering::AcqRel) + 1 == 1 {
            ai.notify_one();
          }
          std::future::pending().await
        })
      })),
    )
    .unwrap();
  let (f_hang, _, _) = mount_active(&ctx, &l4, "hang-sub", build_event_pubsub_plugin_wasm("hang.ev", "hang_svc"), Inject::from_names(["hang_svc"]), None, None).await;
  for i in 0u8..4 {
    ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "hang.ev".into(), payload: Arc::from([i]), hops: 0 }).unwrap();
  }
  tokio::time::timeout(Duration::from_secs(5), all_in.notified()).await.unwrap();
  tokio::time::timeout(Duration::from_secs(5), f_hang.dispose()).await.unwrap().unwrap();
  let pctx = Context::new();
  pctx.provide_named("panic_rpc", Arc::new(WasmRpcService::new_sync("panic_rpc", |_, _| -> Result<Vec<u8>, String> { panic!("host panic") }))).unwrap();
  let (ctx_errs, obs_errs, pn) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())), Arc::new(Notify::new()));
  let (ce, pnc_e) = (Arc::clone(&ctx_errs), Arc::clone(&pn));
  let _ed = pctx
    .on::<ErrorEvent, _>(
      move |r| {
        ce.lock().unwrap().push(r.error.to_string());
        pnc_e.notify_waiters();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let (oe, pnc) = (Arc::clone(&obs_errs), Arc::clone(&pn));
  let pobs = WasmPluginObserver::new().with_on_error(move |e| {
    oe.lock().unwrap().push(e.to_string());
    pnc.notify_waiters();
  });
  let pl = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(2), ..Default::default() }).with_allowed_inject(["panic_rpc"]).with_allowed_events(["p:ev"]);
  let pm = WasmPluginManifest::new("panic-p").with_inject(["panic_rpc"]).with_allowed_events(["p:ev"]);
  let pc = compile_bytes(&pl, "panic-p", build_event_pubsub_plugin_wasm("p:ev", "panic_rpc"), opts_manifest(pm.clone())).await.unwrap();
  let pf = pctx
    .use_component_with(
      pl.into_component(pc, ComponentOptions { manifest: Some(pm), observer: Some(pobs.clone()), ..Default::default() }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(pf.settle().await, FiberSnapshot::Active);
  pctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: "p:ev".into(), payload: Arc::from(b"x".as_slice()), hops: 0 }).unwrap();
  wait_until(&pn, Duration::from_secs(3), "panic err", || pobs.error_count() > 0 && !ctx_errs.lock().unwrap().is_empty()).await;
  assert!(obs_errs.lock().unwrap().iter().any(|m| m.contains("task join error") && m.contains("panic-p")));
  assert!(ctx_errs.lock().unwrap().iter().any(|m| m.contains("task join error") && m.contains("panic-p")));
  pf.dispose().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pool_parallelism_lifo_reuse_concurrent_disposal_and_metrics() {
  let (ctx, done8) = (Context::new(), Arc::new(AtomicUsize::new(0)));
  let d8 = Arc::clone(&done8);
  ctx
    .provide_named(
      "par8",
      Arc::new(WasmRpcService::new("par8", move |_, p| {
        let d8 = Arc::clone(&d8);
        Box::pin(async move {
          d8.fetch_add(1, Ordering::SeqCst);
          Ok(p)
        })
      })),
    )
    .unwrap();
  let l8 = permissive_loader(WasmResourceLimits::default()).with_allowed_inject(["par8"]);
  let (f8, h8, _) = mount_active(&ctx, &l8, "par8", build_event_forwarding_plugin_wasm("par8"), Inject::from(["par8"]), None, None).await;
  let tasks: Vec<_> = (0..16u8)
    .map(|i| {
      let h = h8.clone();
      tokio::spawn(async move {
        assert_eq!(h.call_service("par8", "r", vec![i; 4]).await.unwrap(), vec![i; 4]);
      })
    })
    .collect();
  for t in tasks {
    tokio::time::timeout(Duration::from_secs(5), t).await.unwrap().unwrap();
  }
  assert_eq!(done8.load(Ordering::SeqCst), 16);
  f8.dispose().await.unwrap();
  for fail_dispose in [false, true] {
    let pctx = Context::new();
    let (next_id, disp_ids) = (Arc::new(AtomicU64::new(1)), Arc::new(Mutex::new(Vec::<u64>::new())));
    let (ni, di) = (Arc::clone(&next_id), Arc::clone(&disp_ids));
    pctx
      .provide_named(
        "pool_probe",
        Arc::new(WasmRpcService::new("pool_probe", move |m, p| {
          let (ni, di, m) = (Arc::clone(&ni), Arc::clone(&di), m.to_owned());
          Box::pin(async move {
            match m.as_str() {
              "init" => Ok(ni.fetch_add(1, Ordering::SeqCst).to_le_bytes().to_vec()),
              "work" => Ok(p),
              "dispose" => {
                let id = u64::from_le_bytes(p.as_slice().try_into().unwrap());
                di.lock().unwrap().push(id);
                if fail_dispose { Err("boom".into()) } else { Ok(vec![]) }
              }
              o => Err(o.to_owned()),
            }
          })
        })),
      )
      .unwrap();
    let pl = permissive_loader(WasmResourceLimits::default()).with_allowed_inject(["pool_probe"]);
    let (fp, hp, _) = mount_active(&pctx, &pl, "lifo", build_pool_probe_plugin_wasm(), Inject::from(["pool_probe"]), None, None).await;
    let wtasks: Vec<_> = (0..4)
      .map(|_| {
        let h = hp.clone();
        tokio::spawn(async move { u64::from_le_bytes(h.call_service("pool_probe", "work", vec![]).await.unwrap().try_into().unwrap()) })
      })
      .collect();
    let mut warmed = HashSet::new();
    for t in wtasks {
      warmed.insert(tokio::time::timeout(Duration::from_secs(5), t).await.unwrap().unwrap());
    }
    assert_eq!(warmed.len(), 1);
    if !fail_dispose {
      let seq: Vec<u64> = {
        let mut v = Vec::new();
        for _ in 0..8 {
          v.push(u64::from_le_bytes(hp.call_service("pool_probe", "id", vec![]).await.unwrap().try_into().unwrap()));
        }
        v
      };
      assert!(seq.iter().all(|&id| id == seq[0]), "single store must reuse same instance: {seq:?}");
    }
    let errs = Arc::new(Mutex::new(Vec::<String>::new()));
    let ec = Arc::clone(&errs);
    let _el = pctx
      .on::<ErrorEvent, _>(
        move |r| {
          ec.lock().unwrap().push(r.error.to_string());
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();
    let l_before = pl.ledger_len();
    tokio::time::timeout(Duration::from_secs(5), fp.dispose()).await.unwrap().unwrap();
    assert_eq!(disp_ids.lock().unwrap().iter().copied().collect::<HashSet<_>>(), warmed);
    if fail_dispose {
      assert!(errs.lock().unwrap().iter().any(|m| m.contains("unreachable") || m.contains("dispose")));
      assert_eq!(pl.ledger_len(), l_before + 1);
      assert!(pl.verify_ledger().is_ok());
    }
  }
  let (ent, rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (en, rn) = (Arc::clone(&ent), Arc::clone(&rel));
  ctx
    .provide_named(
      "pm_gate",
      Arc::new(WasmRpcService::new("pm_gate", move |_, _| {
        let (e, r) = (Arc::clone(&en), Arc::clone(&rn));
        Box::pin(async move {
          e.notify_one();
          tokio::time::timeout(Duration::from_secs(5), r.notified()).await.expect("release pm_gate");
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  ctx.provide_named("pm_disp", Arc::new(WasmRpcService::new_sync("pm_disp", |_, _| Ok(vec![])))).unwrap();
  let l2 = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(2), ..Default::default() }).with_allowed_inject(["pm_gate", "pm_disp"]);
  let (fm, hm, om) = mount_active(&ctx, &l2, "pm", build_gated_loop_plugin_wasm("pm_gate", "pm_disp", 1, b"done"), Inject::from_names(["pm_gate", "pm_disp"]), None, None).await;
  assert_eq!((hm.health(), om.snapshot()), (WasmPluginHealth::Healthy, WasmPluginMetricsSnapshot::default()));
  let hc = hm.clone();
  let live = tokio::spawn(async move { hc.call_service("svc", "w", vec![]).await });
  tokio::time::timeout(Duration::from_secs(5), ent.notified()).await.expect("pm_gate entered");
  rel.notify_one();
  assert_eq!(live.await.unwrap().unwrap(), b"done");
  let snap = om.snapshot();
  assert!(snap.invocation_count == 1 && snap.total_fuel_consumed > 0 && decode_postcard::<WasmPluginMetricsSnapshot>(&encode_postcard(&snap).unwrap()).unwrap() == snap);
  om.reset_metrics();
  assert_eq!(om.snapshot(), WasmPluginMetricsSnapshot::default());
  fm.dispose().await.unwrap();
  assert_eq!(hm.health(), WasmPluginHealth::Disposed);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fuel_host_call_caps_emit_limits_timeouts_and_dispose_deadlines() {
  let (min_l, std_l, poly_l) =
    (WasmResourceLimits::from_profile(WasmResourceProfile::Minimal), WasmResourceLimits::from_profile(WasmResourceProfile::Standard), WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot));
  assert!(min_l.max_host_calls.unwrap() < std_l.max_host_calls.unwrap() && std_l.max_host_calls.unwrap() < poly_l.max_host_calls.unwrap() && min_l.host_call_fuel_cost.unwrap() > 0);
  assert_eq!(poly_l.clamp_to(&min_l).max_host_calls, min_l.max_host_calls);
  let unl = WasmResourceLimits { max_host_calls: None, host_call_fuel_cost: None, ..Default::default() };
  assert_eq!((unl.clamp_to(&unl).max_host_calls, unl.clamp_to(&unl).host_call_fuel_cost), (None, None));
  let ctx = Context::new();
  let (sink, logs) = capture_sink();
  let emit_w = compile_plugin(
    "big-emit",
    PluginSpec {
      host_emit: true,
      defs: r#"(data (i32.const 512) "ev:ok") (data (i32.const 600) "0123456789abcdef")"#,
      apply: "(call $host_emit (i32.const 512) (i32.const 5) (i32.const 600) (i32.const 16) (i32.const 256)) (i32.const 256)",
      ..Default::default()
    },
  );
  let el = permissive_loader(WasmResourceLimits { max_payload_bytes: 8, ..Default::default() }).with_allowed_events(["ev:ok"]).with_log_sink(sink);
  let ec = compile_bytes(&el, "big-emit", emit_w, CompileOptions::default()).await.unwrap();
  let ef = ctx.use_component_with(el.into_component(ec, ComponentOptions::default()).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(ef.settle().await, FiberSnapshot::Failed { reason } if reason.contains("16") && reason.contains("8") && reason.contains("payload")));
  assert!(logs.lock().unwrap().iter().any(|(_, l, m)| *l == WasmLogLevel::Warn && m.contains("payload")));
  ef.dispose().await.unwrap();
  let rpc_cnt = Arc::new(AtomicUsize::new(0));
  let rc = Arc::clone(&rpc_cnt);
  ctx
    .provide_named(
      "echo",
      Arc::new(WasmRpcService::new_sync("echo", move |_, p| {
        rc.fetch_add(1, Ordering::SeqCst);
        Ok(p)
      })),
    )
    .unwrap();
  let cap_w = compile_plugin(
    "cap",
    PluginSpec {
      host_log: true,
      host_emit: true,
      host_call: true,
      defs: r#"(data (i32.const 512) "msg") (data (i32.const 520) "ev:cap") (data (i32.const 536) "echo") (data (i32.const 544) "ping")"#,
      on_call: r#"(local $t i32) (local $i i32) (local.set $t (i32.load8_u (local.get $meth_ptr))) (if (i32.eq (local.get $t) (i32.const 108)) (then (loop $l (call $host_log (i32.const 2) (i32.const 512) (i32.const 3)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l (i32.lt_u (local.get $i) (i32.const 5)))) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (return (i32.const 256)))) (if (i32.eq (local.get $t) (i32.const 101)) (then (loop $e (call $host_emit (i32.const 520) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 256)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $e (i32.lt_u (local.get $i) (i32.const 3)))) (return (i32.const 256)))) (loop $c (call $host_call (i32.const 536) (i32.const 4) (i32.const 544) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $c (i32.lt_u (local.get $i) (i32.const 3)))) (i32.const 256)"#,
      ..Default::default()
    },
  );
  let (csink, clogs) = capture_sink();
  let cl = permissive_loader(WasmResourceLimits { max_host_calls: Some(2), host_call_fuel_cost: Some(50_000), ..Default::default() })
    .with_allowed_inject(["echo"])
    .with_allowed_events(["ev:cap"])
    .with_log_sink(csink);
  let (fc, hc, oc) = mount_active(&ctx, &cl, "cap", cap_w, Inject::from_names(["echo"]), None, None).await;
  hc.call_service("s", "log5", vec![]).await.unwrap();
  assert_eq!(clogs.lock().unwrap().iter().filter(|(_, l, _)| *l == WasmLogLevel::Info).count(), 2);
  assert!(oc.last_fuel_consumed() >= 100_000);
  hc.call_service("s", "log5", vec![]).await.unwrap();
  assert_eq!(clogs.lock().unwrap().iter().filter(|(_, l, _)| *l == WasmLogLevel::Info).count(), 4);
  assert!(hc.call_service("s", "emit3", vec![]).await.unwrap_err().to_string().contains("host call limit exceeded"));
  assert!(hc.call_service("s", "call3", vec![]).await.unwrap_err().to_string().contains("host call limit exceeded"));
  assert_eq!(rpc_cnt.load(Ordering::SeqCst), 2);
  fc.dispose().await.unwrap();
  let fuel_w = compile_plugin(
    "ufuel",
    PluginSpec {
      bump_start: 1024,
      host_log: true,
      host_call: true,
      defs: r#"(data (i32.const 512) "msg") (data (i32.const 520) "slow") (data (i32.const 528) "hang")"#,
      on_call: r#"(local $t i32) (local $i i32) (local.set $t (i32.load8_u (local.get $meth_ptr))) (if (i32.eq (local.get $t) (i32.const 98)) (then (loop $b (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $b (i32.lt_u (local.get $i) (i32.const 7500)))) (local.set $i (i32.const 0)) (loop $lg (call $host_log (i32.const 2) (i32.const 512) (i32.const 3)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $lg (i32.lt_u (local.get $i) (i32.const 3)))) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (return (i32.const 256)))) (if (i32.eq (local.get $t) (i32.const 111)) (then (call $host_log (i32.const 2) (i32.const 512) (i32.const 3)) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (return (i32.const 256)))) (loop $bs (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $bs (i32.lt_u (local.get $i) (i32.const 1000)))) (call $host_call (i32.const 520) (i32.const 4) (i32.const 528) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256)) (i32.const 256)"#,
      ..Default::default()
    },
  );
  for (init_f, host_c, meth, expect_trap) in [(Some(100_000), Some(20_000), "burn", true), (Some(100_000), Some(250_000), "once", true), (None, Some(20_000), "burn", false)] {
    let lc = Arc::new(AtomicUsize::new(0));
    let lcc = Arc::clone(&lc);
    let fl = permissive_loader(WasmResourceLimits { initial_fuel: init_f, host_call_fuel_cost: host_c, epoch_deadline: None, epoch_tick_interval: None, ..Default::default() }).with_log_sink(
      Arc::new(move |_, _, _| {
        lcc.fetch_add(1, Ordering::SeqCst);
      }),
    );
    let (ff, hf, of) = mount_active(&ctx, &fl, "uf", fuel_w.clone(), Inject::default(), None, None).await;
    let res = hf.call_service("s", meth, vec![]).await;
    if expect_trap {
      assert_eq!(res.unwrap_err().trap_kind(), Some(&WasmTrapKind::OutOfFuel { budget: Some(100_000) }));
      assert_eq!(of.last_fuel_consumed(), 100_000);
    } else {
      res.unwrap();
      assert_eq!(lc.load(Ordering::SeqCst), 3);
      assert!(of.last_fuel_consumed() >= 110_000);
    }
    ff.dispose().await.unwrap();
  }
  let slow_entered = Arc::new(Notify::new());
  let se = Arc::clone(&slow_entered);
  ctx
    .provide_named(
      "slow",
      Arc::new(WasmRpcService::new("slow", move |_, _| {
        let se = Arc::clone(&se);
        Box::pin(async move {
          se.notify_one();
          std::future::pending::<()>().await;
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  let tl = permissive_loader(WasmResourceLimits {
    initial_fuel: Some(1_000_000),
    host_call_fuel_cost: Some(20_000),
    max_call_duration: Some(Duration::from_millis(150)),
    epoch_deadline: None,
    epoch_tick_interval: None,
    ..Default::default()
  })
  .with_allowed_inject(["slow"]);
  let (ft, ht, ot) = mount_active(&ctx, &tl, "tf", fuel_w, Inject::from_names(["slow"]), None, None).await;
  let (call_res, entered_res) =
    tokio::join!(tokio::time::timeout(Duration::from_secs(10), ht.call_service("s", "slow", vec![])), tokio::time::timeout(Duration::from_secs(10), slow_entered.notified()),);
  entered_res.expect("slow host service was never entered before timeout");
  let call_err = call_res.expect("call_service did not time out within 10s").unwrap_err();
  assert!(matches!(call_err.trap_kind(), Some(WasmTrapKind::CallTimedOut { .. })), "expected CallTimedOut, got: {call_err:?}");
  assert!(ot.last_fuel_consumed() >= 25_000);
  ft.dispose().await.unwrap();
  let spin_start = compile_plugin("spin-start", PluginSpec { defs: "(func $s (loop $l (br $l))) (start $s)", ..Default::default() });
  let sl = permissive_loader(WasmResourceLimits {
    init_fuel: None,
    initial_fuel: None,
    epoch_deadline: None,
    epoch_tick_interval: Some(Duration::from_millis(5)),
    max_call_duration: Some(Duration::from_millis(150)),
    ..Default::default()
  });
  let sc = compile_bytes(&sl, "spin-start", spin_start, CompileOptions::default()).await.unwrap();
  let sf = ctx.use_component_with(sl.into_component(sc, ComponentOptions::default()).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  let settle_snap = tokio::time::timeout(Duration::from_secs(10), sf.settle()).await.expect("spin-start settle timed out");
  assert!(matches!(settle_snap, FiberSnapshot::Failed { reason } if reason.contains("instantiate") && reason.contains("wall-clock call timeout exceeded")));
  let app_ent = Arc::new(AtomicUsize::new(0));
  let aec = Arc::clone(&app_ent);
  ctx
    .provide_named(
      "app_hang",
      Arc::new(WasmRpcService::new("app_hang", move |_, _| {
        let a = Arc::clone(&aec);
        Box::pin(async move {
          a.fetch_add(1, Ordering::SeqCst);
          std::future::pending::<()>().await;
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  ctx.provide_named("wnoop", Arc::new(WasmRpcService::new_sync("wnoop", |_, p| Ok(p)))).unwrap();
  let hl = permissive_loader(WasmResourceLimits {
    init_fuel: None,
    initial_fuel: None,
    epoch_deadline: None,
    epoch_tick_interval: None,
    max_call_duration: Some(Duration::from_millis(80)),
    ..Default::default()
  })
  .with_allowed_inject(["app_hang", "wnoop"]);
  let hc2 = compile_bytes(&hl, "ah", build_prewarm_and_fault_probe_plugin_wasm("app_hang", "wnoop"), CompileOptions::default()).await.unwrap();
  let hf2 = ctx
    .use_component_with(
      hl.into_component(hc2, ComponentOptions { inject: Inject::from_names(["app_hang", "wnoop"]), ..Default::default() }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert!(matches!(hf2.settle().await, FiberSnapshot::Failed { reason } if reason.contains("apply") && reason.contains("wall-clock call timeout exceeded")));
  assert_eq!(app_ent.load(Ordering::SeqCst), 1);
  let burn_start = compile_plugin(
    "burn-start",
    PluginSpec {
      host_call: true,
      defs: r#"(data (i32.const 16) "app_never") (data (i32.const 48) "init") (func $b (local $i i32) (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l (i32.lt_u (local.get $i) (i32.const 200000))))) (start $b)"#,
      apply: "(call $host_call (i32.const 16) (i32.const 9) (i32.const 48) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)",
      ..Default::default()
    },
  );
  let never_c = Arc::new(AtomicUsize::new(0));
  let nc = Arc::clone(&never_c);
  ctx
    .provide_named(
      "app_never",
      Arc::new(WasmRpcService::new_sync("app_never", move |_, _| {
        nc.fetch_add(1, Ordering::SeqCst);
        Ok(vec![])
      })),
    )
    .unwrap();
  let zl = permissive_loader(WasmResourceLimits {
    init_fuel: None,
    initial_fuel: None,
    epoch_deadline: None,
    epoch_tick_interval: None,
    max_call_duration: Some(Duration::from_nanos(1)),
    ..Default::default()
  });
  let zc = compile_bytes(&zl, "zr", burn_start, CompileOptions::default()).await.unwrap();
  let zf = ctx
    .use_component_with(
      zl.into_component(zc, ComponentOptions { inject: Inject::from_names(["app_never"]), ..Default::default() }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert!(matches!(zf.settle().await, FiberSnapshot::Failed { reason } if (reason.contains("apply") || reason.contains("instantiate")) && reason.contains("wall-clock call timeout exceeded")));
  assert_eq!(never_c.load(Ordering::SeqCst), 0);
  let (etx, erx) = std::sync::mpsc::sync_channel::<()>(1);
  let (rtx, rrx) = std::sync::mpsc::sync_channel::<()>(1);
  let (etx_m, rrx_m, dfin) = (Arc::new(Mutex::new(Some(etx))), Arc::new(Mutex::new(rrx)), Arc::new(AtomicUsize::new(0)));
  let pd_l = permissive_loader(WasmResourceLimits {
    max_concurrent_instances: Some(3),
    epoch_tick_interval: Some(Duration::from_millis(5)),
    epoch_deadline: Some(100),
    max_call_duration: Some(Duration::from_millis(80)),
    ..Default::default()
  })
  .with_allowed_inject(["pd_gate", "pd_disp"]);
  let (pd_cb, dfc) = (pd_l.clone(), Arc::clone(&dfin));
  ctx
    .provide_named(
      "pd_gate",
      Arc::new(WasmRpcService::new_sync("pd_gate", move |_, _| {
        if let Some(tx) = etx_m.lock().unwrap().take() {
          let _ = tx.send(());
        }
        rrx_m.lock().unwrap().recv_timeout(Duration::from_secs(5)).expect("release pd_gate");
        Ok(vec![])
      })),
    )
    .unwrap();
  ctx
    .provide_named(
      "pd_disp",
      Arc::new(WasmRpcService::new("pd_disp", move |m, _| {
        let (df, lb, is_s, is_f) = (Arc::clone(&dfc), pd_cb.clone(), m == "start", m == "finish");
        Box::pin(async move {
          if is_s {
            for _ in 0..4 {
              lb.increment_epoch();
              tokio::task::yield_now().await;
            }
          } else if is_f {
            df.fetch_add(1, Ordering::AcqRel);
          }
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  let pd_w = compile_plugin(
    "pd",
    PluginSpec {
      pages: 2,
      host_call: true,
      defs: r#"(data (i32.const 64) "pd_gate") (data (i32.const 128) "pd_disp") (data (i32.const 192) "block") (data (i32.const 208) "start") (data (i32.const 224) "finish")"#,
      on_call: "(call $host_call (i32.const 64) (i32.const 7) (i32.const 192) (i32.const 5) (i32.const 0) (i32.const 0) (i32.const 256)) (i32.const 256)",
      dispose: "(local $i i32) (call $host_call (i32.const 128) (i32.const 7) (i32.const 208) (i32.const 5) (i32.const 0) (i32.const 0) (i32.const 320)) (local.set $i (i32.const 128)) (loop $s (local.set $i (i32.sub (local.get $i) (i32.const 1))) (br_if $s (i32.gt_u (local.get $i) (i32.const 0)))) (call $host_call (i32.const 128) (i32.const 7) (i32.const 224) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 320))",
      ..Default::default()
    },
  );
  let (fpd, hpd, _) = mount_active(&ctx, &pd_l, "pd", pd_w, Inject::from_names(["pd_gate", "pd_disp"]), None, None).await;
  let hpdc = hpd.clone();
  let hung = tokio::spawn(async move { hpdc.call_service("s", "hang", vec![]).await });
  erx.recv_timeout(Duration::from_secs(2)).unwrap();
  fpd.dispose().await.unwrap();
  assert_eq!((dfin.load(Ordering::Acquire), hpd.health()), (0, WasmPluginHealth::Disposed));
  assert!(hpd.call_service("s", "after", vec![]).await.unwrap_err().to_string().contains("disposed"));
  let _ = rtx.send(());
  let hung_err = hung.await.unwrap().unwrap_err();
  assert!(matches!(hung_err, WasmHostError::Plugin { .. }) || hung_err.to_string().contains("disposed"), "unexpected hung error: {hung_err}");
  let inf_d = compile_plugin("inf-disp", PluginSpec { dispose: "(loop $s (br $s))", ..Default::default() });
  for (lim, expect) in [
    (WasmResourceLimits { dispose_fuel: Some(5_000), epoch_deadline: Some(1_000), max_call_duration: Some(Duration::from_secs(2)), ..Default::default() }, "out of fuel"),
    (
      WasmResourceLimits { dispose_fuel: None, epoch_tick_interval: Some(Duration::from_millis(5)), epoch_deadline: Some(4), max_call_duration: Some(Duration::from_secs(2)), ..Default::default() },
      "epoch interrupted",
    ),
  ] {
    let (dctx, errs) = (Context::new(), Arc::new(Mutex::new(Vec::<String>::new())));
    let ec = Arc::clone(&errs);
    let _el = dctx
      .on::<ErrorEvent, _>(
        move |r| {
          ec.lock().unwrap().push(r.error.to_string());
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();
    let dl = permissive_loader(lim);
    let (fd, _, _) = mount_active(&dctx, &dl, "id", inf_d.clone(), Inject::empty(), None, None).await;
    fd.dispose().await.unwrap();
    assert!(errs.lock().unwrap().iter().any(|m| m.contains(expect)), "expected {expect}, got {:?}", errs.lock().unwrap());
  }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prewarm_secondary_apply_replenishment_and_reentrancy_stack() {
  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();
  let (obs_j, j_err, j_done) = (WasmPluginObserver::new(), Arc::new(Mutex::new(None::<String>)), Arc::new(Notify::new()));
  let (oj, je, jd) = (obs_j.clone(), Arc::clone(&j_err), Arc::clone(&j_done));
  ctx
    .provide_named(
      "re_ev",
      Arc::new(WasmRpcService::new("re_ev", move |_, p| {
        let (oj, je, jd) = (oj.clone(), Arc::clone(&je), Arc::clone(&jd));
        Box::pin(async move {
          let d = p.first().copied().unwrap_or(0);
          if d < 3
            && let Err(e) = oj.latest_handle().unwrap().call_event("s:js", vec![d + 1]).await
          {
            *je.lock().unwrap() = Some(e.to_string());
            jd.notify_one();
          }
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  let lj = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(2), ..Default::default() }).with_allowed_inject(["re_ev"]).with_allowed_events(["s:js"]);
  let cj = compile_bytes(&lj, "sjs", build_event_pubsub_plugin_wasm("s:js", "re_ev"), CompileOptions::default()).await.unwrap();
  let fj = ctx
    .use_component_with(
      lj.into_component(cj, ComponentOptions { inject: Inject::from_names(["re_ev"]), manifest: None, observer: Some(obs_j.clone()) }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(fj.settle().await, FiberSnapshot::Active);
  assert_eq!(wire.publish(&ctx, "s:js", vec![0], 0).unwrap(), 1);
  tokio::time::timeout(Duration::from_secs(2), j_done.notified()).await.unwrap();
  assert!(j_err.lock().unwrap().as_ref().unwrap().contains("re-entrant call cycle detected"));
  fj.dispose().await.unwrap();
  let (applies, fail_once) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(true)));
  let (ac, fo) = (Arc::clone(&applies), Arc::clone(&fail_once));
  ctx
    .provide_named(
      "ord_p",
      Arc::new(WasmRpcService::new_sync("ord_p", move |_, _| {
        ac.fetch_add(1, Ordering::SeqCst);
        if fo.swap(false, Ordering::SeqCst) {
          return Err("primary fail".into());
        }
        Ok(vec![])
      })),
    )
    .unwrap();
  ctx.provide_named("ord_w", Arc::new(WasmRpcService::new_sync("ord_w", |_, p| Ok(p)))).unwrap();
  let lo = permissive_loader(WasmResourceLimits::default()).with_allowed_inject(["ord_p", "ord_w"]);
  let co = compile_bytes(&lo, "ord", build_prewarm_and_fault_probe_plugin_wasm("ord_p", "ord_w"), CompileOptions::default()).await.unwrap();
  let f_fail = ctx
    .use_component_with(
      lo.into_component(co.clone(), ComponentOptions { inject: Inject::from_names(["ord_p", "ord_w"]), ..Default::default() }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_ne!(f_fail.settle().await, FiberSnapshot::Active);
  assert_eq!(applies.load(Ordering::SeqCst), 1);
  applies.store(0, Ordering::SeqCst);
  let oo = WasmPluginObserver::new();
  let f_ok = ctx
    .use_component_with(
      lo.into_component(co, ComponentOptions { inject: Inject::from_names(["ord_p", "ord_w"]), manifest: None, observer: Some(oo.clone()) }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(f_ok.settle().await, FiberSnapshot::Active);
  let ho = oo.latest_handle().unwrap();
  assert_eq!(applies.load(Ordering::SeqCst), 1);
  assert_eq!(ho.call_service("s", "ok", b"hi".to_vec()).await.unwrap(), b"hi");
  assert!(matches!(ho.call_service("s", "trap", b"T".to_vec()).await.unwrap_err().trap_kind(), Some(WasmTrapKind::Unreachable)));
  assert_eq!(ho.call_service("s", "ok", b"after".to_vec()).await.unwrap(), b"after");
  assert_eq!(applies.load(Ordering::SeqCst), 2);
  f_ok.dispose().await.unwrap();
  let lp = permissive_loader(WasmResourceLimits::default()).with_allowed_provides(["pw_svc"]);
  let cp = compile_bytes(&lp, "pw", build_echo_provide_plugin_wasm("pw_svc"), CompileOptions::default()).await.unwrap();
  for run in 0..3 {
    let (pctx, po) = (Context::new(), WasmPluginObserver::new());
    let fp = pctx
      .use_component_with(lp.into_component(cp.clone(), ComponentOptions { observer: Some(po.clone()), ..Default::default() }).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default())
      .unwrap();
    assert_eq!(fp.settle().await, FiberSnapshot::Active);
    assert_eq!(pctx.get_named::<WasmRpcService>("pw_svc").unwrap().call("e", b"ok".to_vec()).await.unwrap(), b"ok");
    if run == 0 {
      let fp2 = pctx.use_component_with(lp.into_component(cp.clone(), ComponentOptions::default()).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
      assert_ne!(fp2.settle().await, FiberSnapshot::Active);
    }
    fp.dispose().await.unwrap();
  }
  ctx.provide_named("bw_app", Arc::new(WasmRpcService::new_sync("bw_app", |_, _| Ok(vec![])))).unwrap();
  ctx
    .provide_named(
      "bw_work",
      Arc::new(WasmRpcService::new("bw_work", |_, p| {
        Box::pin(async move {
          if p.first() == Some(&b'S') {
            std::future::pending::<()>().await;
          }
          Ok(p)
        })
      })),
    )
    .unwrap();
  let lb = permissive_loader(WasmResourceLimits { max_call_duration: Some(Duration::from_millis(120)), ..Default::default() }).with_allowed_inject(["bw_app", "bw_work"]);
  let (fbw, hbw, _) = mount_active(&ctx, &lb, "bw", build_prewarm_and_fault_probe_plugin_wasm("bw_app", "bw_work"), Inject::from_names(["bw_app", "bw_work"]), None, None).await;
  assert!(matches!(hbw.call_service("s", "slow", b"S".to_vec()).await.unwrap_err().trap_kind(), Some(WasmTrapKind::CallTimedOut { .. })));
  fbw.dispose().await.unwrap();
  assert_eq!(hbw.health(), WasmPluginHealth::Disposed);
}
#[tokio::test]
async fn pooled_calls_contention_disposal_reentrancy_and_affinity() {
  let ctx = Context::new();
  for timeout in [Some(Duration::from_secs(30)), None] {
    let l = permissive_loader(WasmResourceLimits { max_call_duration: timeout, ..Default::default() });
    let (f, h, o) = mount_active(&ctx, &l, "fp", build_static_plugin_wasm(b"fp", b"pong"), Inject::default(), None, None).await;
    for _ in 0..3 {
      assert_eq!(h.call_service_bytes("s", "p", b"r").await.unwrap(), b"pong");
    }
    assert_eq!(o.invocation_count(), 3);
    let mid_health = Arc::new(Mutex::new(None));
    let (mh, hp) = (Arc::clone(&mid_health), h.clone());
    let _ef = f
      .effect(
        move || {
          Ok(cordis_core::EffectOutput::sync(move || {
            *mh.lock().unwrap() = Some(hp.health());
            Ok(())
          }))
        },
        Some("probe"),
      )
      .unwrap();
    f.dispose().await.unwrap();
    assert_eq!((*mid_health.lock().unwrap(), h.health()), (Some(WasmPluginHealth::Aborted), WasmPluginHealth::Disposed));
  }
  let (ent, rel, cnt) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)));
  let (en, rn, cc) = (Arc::clone(&ent), Arc::clone(&rel), Arc::clone(&cnt));
  ctx
    .provide_named(
      "cg",
      Arc::new(WasmRpcService::new("cg", move |_, _| {
        let (n, e, r) = (cc.fetch_add(1, Ordering::AcqRel), Arc::clone(&en), Arc::clone(&rn));
        Box::pin(async move {
          if n == 0 || n >= 2 {
            e.notify_one();
            tokio::time::timeout(Duration::from_secs(5), r.notified()).await.expect("release cg gate");
          }
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  ctx.provide_named("cd", Arc::new(WasmRpcService::new_sync("cd", |_, _| Ok(vec![])))).unwrap();
  let l1 = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(1), max_call_duration: None, ..Default::default() }).with_allowed_inject(["cg", "cd"]);
  let (f1, h1, o1) = mount_active(&ctx, &l1, "cont", build_gated_loop_plugin_wasm("cg", "cd", 1, b"done"), Inject::from_names(["cg", "cd"]), None, None).await;
  let (ha, hb) = (h1.clone(), h1.clone());
  let t1 = tokio::spawn(async move { ha.call_service_bytes("s", "r", b"1").await });
  tokio::time::timeout(Duration::from_secs(5), ent.notified()).await.expect("contended holder entered");
  let mut t2 = Box::pin(async move { hb.call_service_bytes("s", "r", b"2").await });
  assert!(common::poll_once(&mut t2).await.is_none(), "contended call must wait on permit");
  rel.notify_one();
  let (r1, r2) = tokio::join!(t1, t2);
  assert_eq!((r1.unwrap().unwrap(), r2.unwrap(), o1.invocation_count()), (b"done".to_vec(), b"done".to_vec(), 2));
  let (hc, hd) = (h1.clone(), h1.clone());
  let inf = tokio::spawn(async move { hc.call_service_bytes("s", "i", b"").await });
  tokio::time::timeout(Duration::from_secs(5), ent.notified()).await.expect("in-flight holder entered");
  let mut wait = Box::pin(async move { hd.call_service_bytes("s", "w", b"").await });
  assert!(common::poll_once(&mut wait).await.is_none(), "contended waiter must park on permit before dispose");
  f1.dispose().await.unwrap();
  assert!(inf.await.unwrap().unwrap_err().to_string().contains("disposed"));
  assert!(wait.await.unwrap_err().to_string().contains("disposed"));
  assert!(h1.call_service_bytes("s", "a", b"").await.unwrap_err().to_string().contains("disposed"));
  rel.notify_waiters();
  {
    let (svc_n, ok_d, fail_d) = ("re1", 0u8, 1u8);
    let obs = WasmPluginObserver::new();
    let (oc, sn) = (obs.clone(), svc_n.to_owned());
    ctx
      .provide_named(
        svc_n,
        Arc::new(WasmRpcService::new(svc_n, move |_, p| {
          let (o, s) = (oc.clone(), sn.clone());
          Box::pin(async move {
            let rem = p.first().copied().unwrap_or(0);
            if rem == 0 {
              return Ok(vec![0]);
            }
            let next = o.latest_handle().unwrap().call_service(&s, "step", vec![rem - 1]).await.map_err(|e| e.to_string())?;
            Ok(vec![next[0] + 1])
          })
        })),
      )
      .unwrap();
    let lr = permissive_loader(WasmResourceLimits::default()).with_allowed_inject([svc_n]);
    let cr = compile_bytes(&lr, svc_n, build_service_dispatch_plugin_wasm(svc_n), CompileOptions::default()).await.unwrap();
    let fr = ctx
      .use_component_with(lr.into_component(cr, ComponentOptions { inject: Inject::from_names([svc_n]), manifest: None, observer: Some(obs.clone()) }).unwrap(), Arc::new(()), FiberOptions::default())
      .unwrap();
    assert_eq!(fr.settle().await, FiberSnapshot::Active);
    let hr = obs.latest_handle().unwrap();
    assert_eq!(hr.call_service(svc_n, "step", vec![ok_d]).await.unwrap(), vec![ok_d]);
    assert!(hr.call_service(svc_n, "step", vec![fail_d]).await.unwrap_err().to_string().contains("re-entrant call cycle detected"));
    assert_eq!(hr.call_service(svc_n, "step", vec![0]).await.unwrap(), vec![0]);
    fr.dispose().await.unwrap();
  }
  ctx.provide_named("af_g", Arc::new(WasmRpcService::new_sync("af_g", |_, _| Ok(vec![])))).unwrap();
  let li = permissive_loader(WasmResourceLimits { max_invocations_per_instance: Some(2), ..Default::default() }).with_allowed_inject(["af_g"]);
  let (fi, hi, _) = mount_active(&ctx, &li, "rinv", build_stateful_affinity_plugin_wasm("af_g"), Inject::from_names(["af_g"]), None, None).await;
  assert_eq!(hi.call_service_typed::<u8, (u8, u8)>("s", "set", &77u8).await.unwrap(), (77, 1));
  assert_eq!(hi.call_service_typed::<u8, (u8, u8)>("s", "get", &0u8).await.unwrap(), (77, 2));
  assert_eq!(hi.call_service_typed::<u8, (u8, u8)>("s", "get", &0u8).await.unwrap(), (0, 1));
  fi.dispose().await.unwrap();
  let mem_grow_wasm = compile_plugin(
    "rmem",
    PluginSpec {
      pages: 1,
      on_call: "(i32.store (i32.const 300) (memory.size)) (drop (memory.grow (i32.const 4))) (i32.store (i32.const 304) (memory.size)) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 300)) (i32.store (i32.const 264) (i32.const 8)) (i32.const 256)",
      ..Default::default()
    },
  );
  let parse_pages = |b: Vec<u8>| -> (u32, u32) { (u32::from_le_bytes(b[0..4].try_into().unwrap()), u32::from_le_bytes(b[4..8].try_into().unwrap())) };
  let lm = permissive_loader(WasmResourceLimits { max_idle_memory_bytes: Some(128 * 1024), ..Default::default() });
  let (fm, hm, _) = mount_active(&ctx, &lm, "rmem", mem_grow_wasm.clone(), Inject::default(), None, None).await;
  assert_eq!(parse_pages(hm.call_service_bytes("s", "g", b"").await.unwrap()), (1, 5));
  assert_eq!(parse_pages(hm.call_service_bytes("s", "g", b"").await.unwrap()), (1, 5));
  fm.dispose().await.unwrap();
  let lm_norec = permissive_loader(WasmResourceLimits { max_idle_memory_bytes: None, ..Default::default() });
  let (fm2, hm2, _) = mount_active(&ctx, &lm_norec, "rmem-norec", mem_grow_wasm, Inject::default(), None, None).await;
  assert_eq!(parse_pages(hm2.call_service_bytes("s", "g", b"").await.unwrap()), (1, 5));
  assert_eq!(parse_pages(hm2.call_service_bytes("s", "g", b"").await.unwrap()), (5, 9));
  fm2.dispose().await.unwrap();
}
#[tokio::test(start_paused = true)]
async fn paused_time_pool_deadlines_and_idle_ttl_eviction() {
  let ctx = Context::new();
  let (ef, es, rf, rs, gc) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)));
  let (ef2, es2, rf2, rs2, gc2) = (Arc::clone(&ef), Arc::clone(&es), Arc::clone(&rf), Arc::clone(&rs), Arc::clone(&gc));
  ctx
    .provide_named(
      "tg",
      Arc::new(WasmRpcService::new("tg", move |_, _| {
        let idx = gc2.fetch_add(1, Ordering::AcqRel);
        let (ef, es, rf, rs) = (Arc::clone(&ef2), Arc::clone(&es2), Arc::clone(&rf2), Arc::clone(&rs2));
        Box::pin(async move {
          if idx == 0 {
            ef.notify_one();
            tokio::time::timeout(Duration::from_secs(5), rf.notified()).await.expect("release first tg holder");
          } else if idx == 1 {
            let w = rs.notified();
            tokio::pin!(w);
            w.as_mut().enable();
            es.notify_one();
            tokio::time::timeout(Duration::from_secs(5), w).await.expect("release second tg holder");
          }
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  ctx.provide_named("td", Arc::new(WasmRpcService::new_sync("td", |_, _| Ok(vec![])))).unwrap();
  let timeout = Duration::from_millis(100);
  let l =
    permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(1), max_call_duration: Some(timeout), epoch_tick_interval: None, ..Default::default() }).with_allowed_inject(["tg", "td"]);
  let (f, h, obs) = mount_active(&ctx, &l, "ts", build_gated_loop_plugin_wasm("tg", "td", 1, b"ok"), Inject::from_names(["tg", "td"]), None, None).await;
  let (h1, h2) = (h.clone(), h.clone());
  let holder = tokio::spawn(async move { h1.call_service_bytes("s", "h", b"").await });
  tokio::time::timeout(Duration::from_secs(5), ef.notified()).await.expect("holder entered tg");
  let mut waiter = Box::pin(async move { h2.call_service_bytes("s", "w", b"").await });
  assert!(common::poll_once(&mut waiter).await.is_none(), "waiter must arm permit timeout before clock advance");
  tokio::time::advance(Duration::from_millis(101)).await;
  assert!(matches!(waiter.await.unwrap_err().trap_kind(), Some(WasmTrapKind::CallTimedOut { timeout: t }) if *t == timeout));
  let _ = holder.await.unwrap();
  gc.store(0, Ordering::Release);
  let (ha, hb) = (h.clone(), h.clone());
  let ca = tokio::spawn(async move { ha.call_service_bytes("s", "a", b"").await });
  tokio::time::timeout(Duration::from_secs(5), ef.notified()).await.expect("first call entered tg");
  let mut cb_fut = Box::pin(async move { hb.call_service_bytes("s", "b", b"").await });
  assert!(common::poll_once(&mut cb_fut).await.is_none(), "second call must arm shared deadline before clock advance");
  tokio::time::advance(Duration::from_millis(60)).await;
  rf.notify_one();
  assert_eq!(ca.await.unwrap().unwrap(), b"ok");
  let cb = tokio::spawn(cb_fut);
  tokio::time::timeout(Duration::from_secs(5), es.notified()).await.expect("second call entered tg");
  assert!(!cb.is_finished());
  let inv_before = obs.invocation_count();
  tokio::time::advance(Duration::from_millis(45)).await;
  assert!(matches!(cb.await.unwrap().unwrap_err().trap_kind(), Some(WasmTrapKind::CallTimedOut { timeout: t }) if *t == timeout));
  assert_eq!(obs.invocation_count(), inv_before + 1);
  rs.notify_one();
  f.dispose().await.unwrap();
  ctx.provide_named("ttl_g", Arc::new(WasmRpcService::new_sync("ttl_g", |_, _| Ok(vec![])))).unwrap();
  let lt = permissive_loader(WasmResourceLimits { idle_ttl: Some(Duration::from_secs(10)), ..Default::default() }).with_allowed_inject(["ttl_g"]);
  let (ft, ht, _) = mount_active(&ctx, &lt, "ttl", build_stateful_affinity_plugin_wasm("ttl_g"), Inject::from_names(["ttl_g"]), None, None).await;
  assert_eq!(ht.call_service_typed::<u8, (u8, u8)>("s", "set", &55u8).await.unwrap(), (55, 1));
  tokio::time::advance(Duration::from_secs(5)).await;
  assert_eq!(ht.call_service_typed::<u8, (u8, u8)>("s", "get", &0u8).await.unwrap(), (55, 2));
  tokio::time::advance(Duration::from_secs(11)).await;
  assert_eq!(ht.call_service_typed::<u8, (u8, u8)>("s", "get", &0u8).await.unwrap(), (0, 1));
  ft.dispose().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loader_cache_singleflight_signatures_confinement_and_metrics() {
  let (a, b, c, d) = (minimal_bytes(1), minimal_bytes(2), minimal_bytes(3), minimal_bytes(4));
  let cap0 = permissive_loader(WasmResourceLimits { max_cached_components: 0, ..Default::default() });
  compile_bytes(&cap0, "a0", a.clone(), CompileOptions::default()).await.unwrap();
  assert!((cap0.cached_component_count(), cap0.evict_cached_component(&a)) == (0, false));
  let cap1 = permissive_loader(WasmResourceLimits { max_cached_components: 1, ..Default::default() });
  let c1 = compile_bytes(&cap1, "a1", a.clone(), CompileOptions::default()).await.unwrap();
  let c1_hit = compile_bytes(&cap1, "a1-h", a.clone(), CompileOptions::default()).await.unwrap();
  assert_eq!((c1.digest(), cap1.cached_component_count()), (c1_hit.digest(), 1));
  compile_bytes(&cap1, "b1", b.clone(), CompileOptions::default()).await.unwrap();
  assert!(!cap1.evict_cached_component(&a) && cap1.evict_cached_component(&b) && cap1.cached_component_count() == 0);
  let cap2 = permissive_loader(WasmResourceLimits { max_cached_components: 2, ..Default::default() });
  compile_bytes(&cap2, "a", a.clone(), CompileOptions::default()).await.unwrap();
  compile_bytes(&cap2, "b", b.clone(), CompileOptions::default()).await.unwrap();
  compile_bytes(&cap2, "a-hit", a.clone(), CompileOptions::default()).await.unwrap();
  compile_bytes(&cap2, "c", c.clone(), CompileOptions::default()).await.unwrap();
  assert!(!cap2.evict_cached_component(&b) && cap2.evict_cached_component(&a) && cap2.cached_component_count() == 1);
  cap2.clear_component_cache();
  assert_eq!(cap2.cached_component_count(), 0);
  let cap3 = permissive_loader(WasmResourceLimits { max_cached_components: 3, ..Default::default() });
  for (n, bs) in [("a", &a), ("b", &b), ("c", &c), ("a1", &a), ("a2", &a), ("d", &d)] {
    compile_bytes(&cap3, n, bs.clone(), CompileOptions::default()).await.unwrap();
  }
  assert!(!cap3.evict_cached_component(&b) && cap3.evict_cached_component(&c) && cap3.cached_component_count() == 2);
  let (sf_l, sf_b, bar) = (default_loader(), minimal_bytes(42), Arc::new(Barrier::new(4)));
  let mut js = tokio::task::JoinSet::new();
  for i in 0..4 {
    let (l, bs, br) = (sf_l.clone(), sf_b.clone(), Arc::clone(&bar));
    js.spawn(async move {
      br.wait().await;
      compile_bytes(&l, &format!("sf-{i}"), bs, CompileOptions::default()).await.unwrap()
    });
  }
  let mut res = Vec::new();
  while let Some(r) = js.join_next().await {
    res.push(r.unwrap());
  }
  assert_eq!(sf_l.cached_component_count(), 1);
  assert!(res[1..].iter().all(|x| res[0].digest() == x.digest()));
  let bad = b"\0asm\x0d\x00\x01\x00invalid".to_vec();
  let (r1, r2) = tokio::join!(compile_bytes(&sf_l, "b1", bad.clone(), CompileOptions::default()), compile_bytes(&sf_l, "b2", bad, CompileOptions::default()));
  for err in [r1.err().expect("r1 err"), r2.err().expect("r2 err")] {
    assert!(matches!(&err, WasmHostError::Plugin { source, .. } if matches!(source.as_ref(), WasmHostError::Wasmtime(_) | WasmHostError::InvalidArtifact { .. })), "unexpected compile error: {err:?}");
  }
  let (kp, wb) = (MlDsa65Keypair::generate().unwrap(), minimal_bytes(77));
  let (dig, base_m) = (blake3_hash(&wb), WasmPluginManifest::new("signed-p").with_inject(["logger"]).with_allowed_events(["ping"]));
  let (signed_m, sig_l) = (with_inline_sig(&kp, &wb, base_m), trusted_loader(&kp));
  let c_sig = compile_bytes(&sig_l, &signed_m.name, wb.clone(), opts_manifest(signed_m.clone())).await.unwrap();
  assert_eq!((c_sig.digest(), c_sig.signer_key_id()), (dig, Some(kp.public_key().key_id())));
  let tmp = TempDir::new("loader-suite");
  let spath = tmp.join("p.wasm");
  std::fs::write(&spath, &wb).unwrap();
  let c_file = compile_file(&sig_l.clone().with_module_root(&tmp), &spath, opts_manifest(signed_m.clone())).await.unwrap();
  assert_eq!((c_file.digest(), c_file.signer_key_id()), (dig, Some(kp.public_key().key_id())));
  assert!(matches!(compile_bytes(&sig_l, &signed_m.name, minimal_bytes(78), opts_manifest(signed_m.clone())).await.err().unwrap(), WasmHostError::DigestMismatch { .. }));
  let mut ren = signed_m.clone();
  ren.name = "other".into();
  assert!(matches!(compile_bytes(&sig_l, &ren.name.clone(), wb.clone(), opts_manifest(ren)).await.err().unwrap(), WasmHostError::PluginNameMismatch { .. } | WasmHostError::IntegrityMismatch { .. }));
  let mut esc = signed_m.clone();
  esc.inject.insert("http".into());
  assert!(matches!(compile_bytes(&sig_l, &esc.name.clone(), wb.clone(), opts_manifest(esc)).await.err().unwrap(), WasmHostError::IntegrityMismatch { .. }));
  let unt = WasmPluginLoader::with_defaults().unwrap();
  assert!(matches!(compile_bytes(&unt, &signed_m.name.clone(), wb.clone(), opts_manifest(signed_m)).await.err().unwrap(), WasmHostError::UntrustedKey { .. }));
  assert_eq!(unt.ledger_len(), 1);
  assert!(unt.verify_ledger().is_ok());
  let b3_m = WasmPluginManifest::new("b3").with_expected_blake3(dig.to_hex());
  let c_b3 = compile_bytes(&sf_l, "b3", wb.clone(), opts_manifest(b3_m.clone())).await.unwrap();
  assert_eq!(c_b3.digest(), dig);
  let _ = sf_l.into_component(c_b3, ComponentOptions { manifest: Some(b3_m), ..Default::default() }).unwrap();
  assert!(matches!(
    compile_bytes(&sf_l, "b3-bad", wb.clone(), opts_manifest(WasmPluginManifest::new("b3-bad").with_expected_blake3("0".repeat(64)))).await.err().unwrap(),
    WasmHostError::DigestMismatch { .. }
  ));
  let core = b"\0asm\x01\x00\x00\x00".to_vec();
  let cpath = tmp.join("core.wasm");
  std::fs::write(&cpath, &core).unwrap();
  assert!(matches!(compile_file(&sf_l, &cpath, CompileOptions::default()).await.err().unwrap(), WasmHostError::UnsupportedCoreModule { path: Some(_) }));
  let cerr = compile_bytes(&sf_l, "core", core.clone(), CompileOptions::default()).await.err().unwrap();
  assert!(cerr.stage() == Some(WasmLifecycleStage::Compile) && cerr.to_string().contains("Component Model"));
  let cenv = sign_bytes(&kp, &core, Some("core"));
  assert!(matches!(compile_bytes(&sig_l, "core", core.clone(), CompileOptions::default()).await.err().unwrap(), WasmHostError::UnsignedPluginRejected { .. }));
  assert!(compile_bytes(&sig_l, "core", core, CompileOptions { envelope: Some(cenv), ..Default::default() }).await.err().unwrap().to_string().contains("Component Model"));
  for (lbl, bs) in [("empty", b"".as_slice()), ("magic", b"\0asm".as_slice()), ("seven", b"\0asm\x01\x00\x00".as_slice()), ("ver", b"\0asm\x99\x00\x00\x00".as_slice())] {
    let p = tmp.join(format!("{lbl}.wasm"));
    std::fs::write(&p, bs).unwrap();
    assert!(matches!(compile_file(&sf_l, &p, CompileOptions::default()).await.err().unwrap(), WasmHostError::InvalidArtifact { .. }));
    assert_eq!(compile_bytes(&sf_l, lbl, bs.to_vec(), CompileOptions::default()).await.err().unwrap().stage(), Some(WasmLifecycleStage::Compile));
  }
  let bad_ext = tmp.join("x.bin");
  std::fs::write(&bad_ext, b"\0asm").unwrap();
  assert!(matches!(compile_file(&sf_l, &bad_ext, CompileOptions::default()).await.err().unwrap(), WasmHostError::InvalidArtifact { .. }));
  let root = tmp.join("ws");
  let (nested, outside) = (root.join("sub"), tmp.join("out"));
  std::fs::create_dir_all(&nested).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  let (in_p, out_p) = (nested.join("ok.wasm"), outside.join("esc.wasm"));
  std::fs::write(&in_p, &wb).unwrap();
  std::fs::write(&out_p, &wb).unwrap();
  let ml = default_loader().with_module_root(&root);
  assert_eq!(ml.module_root(), Some(root.as_path()));
  compile_file(&ml, &in_p, CompileOptions::default()).await.unwrap();
  compile_file(&ml, "sub/ok.wasm", CompileOptions::default()).await.unwrap();
  for bad_p in [PathBuf::from("../out/esc.wasm"), out_p.clone()] {
    assert!(matches!(compile_file(&ml, bad_p, CompileOptions::default()).await.err().unwrap(), WasmHostError::CapabilityDenied(_)));
  }
  let delayed = tmp.join("delayed");
  let dl = default_loader().with_module_root(&delayed);
  let (dl2, dp) = (dl.clone(), delayed.join("d.wasm"));
  assert!(matches!(compile_file(&dl, &dp, CompileOptions::default()).await.err().unwrap(), WasmHostError::CapabilityDenied(_)));
  std::fs::create_dir_all(&delayed).unwrap();
  std::fs::write(&dp, &wb).unwrap();
  compile_file(&dl, &dp, CompileOptions::default()).await.unwrap();
  compile_file(&dl2, &dp, CompileOptions::default()).await.unwrap();
  let (sml, miss_w) = (trusted_loader(&kp).with_module_root(&root), root.join("miss.wasm"));
  std::fs::write(&miss_w, &wb).unwrap();
  assert!(matches!(compile_file(&sml, &miss_w, CompileOptions::default()).await.err().unwrap(), WasmHostError::MissingSignature { .. }));
  let val_w = root.join("val.wasm");
  std::fs::write(&val_w, &wb).unwrap();
  write_sidecar_sig(&val_w, &sign_bytes(&kp, &wb, Some("val")));
  compile_file(&sml, &val_w, CompileOptions::default()).await.unwrap();
  #[cfg(unix)]
  {
    let esc_l = root.join("esc-l.wasm");
    symlink(&out_p, &esc_l).unwrap();
    assert!(matches!(compile_file(&ml, &esc_l, CompileOptions::default()).await.err().unwrap(), WasmHostError::CapabilityDenied(_)));
    let fake_so = root.join("fake.so");
    std::fs::write(&fake_so, b"\0asm").unwrap();
    let disg = root.join("disg.wasm");
    symlink(&fake_so, &disg).unwrap();
    assert!(matches!(compile_file(&ml, &disg, CompileOptions::default()).await.err().unwrap(), WasmHostError::NativeAddonForbidden { .. }));
    let es_w = root.join("es.wasm");
    std::fs::write(&es_w, &wb).unwrap();
    let out_s = outside.join("es.wasm.sig");
    std::fs::write(&out_s, encode_wasm_envelope(&sign_bytes(&kp, &wb, Some("es"))).unwrap()).unwrap();
    symlink(&out_s, cordis_package_wasm::wasm_signature_sidecar_path(&es_w)).unwrap();
    assert!(matches!(compile_file(&sml, &es_w, CompileOptions::default()).await.err().unwrap(), WasmHostError::CapabilityDenied(_)));
  }
  let m_l = default_loader();
  assert_eq!(m_l.cached_component_count(), 0);
  compile_bytes(&m_l, "m1", minimal_bytes(91), CompileOptions::default()).await.unwrap();
  assert_eq!(m_l.cached_component_count(), 1);
}
#[tokio::test(flavor = "current_thread")]
async fn epoch_ticker_jit_offload_and_wasi_filesystem_preopen() {
  let tmp = TempDir::new("jit-offload");
  let hpath = tmp.join("heavy.wasm");
  std::fs::write(&hpath, common::build_heavy_compile_plugin_wasm(400)).unwrap();
  let loader = default_loader();
  let mut compile_fut = std::pin::pin!(compile_file(&loader, &hpath, CompileOptions::default()));
  assert!(common::poll_once(&mut compile_fut).await.is_none(), "compile_file must offload to blocking pool and return Pending on first poll");
  let (sib_tx, sib_rx) = tokio::sync::oneshot::channel::<u32>();
  let sibling = tokio::spawn(async move {
    tokio::task::yield_now().await;
    let _ = sib_tx.send(42);
  });
  assert_eq!(sib_rx.await.unwrap(), 42, "sibling task on current_thread must make progress while compilation runs off-thread");
  sibling.await.unwrap();
  assert_eq!(compile_fut.await.unwrap().name(), "heavy");
  let loaders: Vec<_> =
    (0..16).map(|i| WasmPluginLoader::new(WasmResourceLimits { epoch_tick_interval: Some(Duration::from_millis(if i % 2 == 0 { 5 } else { 8 })), ..Default::default() }).unwrap()).collect();
  drop(loaders);
  let _clamped = WasmPluginLoader::new(WasmResourceLimits { epoch_tick_interval: Some(Duration::from_nanos(1)), ..Default::default() }).unwrap();
  let (mem_mod, wasi_fs_imports) = (mem_mod_wat(2, 4096, ""), common::wasi_fs_imports_wat(false));
  let wasi_fs_w = wat::parse_str(format!(
r#"(component {wasi_fs_imports} {mem_mod} (alias export $fp "get-directories" (func $get_dirs)) (alias export $ft "[method]descriptor.open-at" (func $open_at)) (alias export $ft "[method]descriptor.read" (func $read_desc)) (core func $c_get_dirs (canon lower (func $get_dirs) (memory $memory) (realloc $realloc))) (core func $c_open_at (canon lower (func $open_at) (memory $memory) (realloc $realloc))) (core func $c_read (canon lower (func $read_desc) (memory $memory) (realloc $realloc))) (core module $m (import "env" "memory" (memory 2)) (import "env" "get_dirs" (func $get_dirs (param i32))) (import "env" "open_at" (func $open_at (param i32 i32 i32 i32 i32 i32 i32))) (import "env" "read" (func $read (param i32 i64 i64 i32))) (data (i32.const 1024) "no-preopen") (data (i32.const 1040) "open-denied") (data (i32.const 1056) "read-failed") (data (i32.const 1072) "opened-rw") (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32) (local $dir i32) (local $fd i32) (local $is_write i32) (call $get_dirs (i32.const 512)) (if (i32.eqz (i32.load (i32.const 516))) (then (i32.store (i32.const 256) (i32.const 1)) (i32.store (i32.const 260) (i32.const 1024)) (i32.store (i32.const 264) (i32.const 10)) (return (i32.const 256)))) (local.set $dir (i32.load (i32.load (i32.const 512)))) (local.set $is_write (i32.and (i32.gt_u (local.get $ml) (i32.const 0)) (i32.eq (i32.load8_u (local.get $mp)) (i32.const 119)))) (if (local.get $is_write) (then (call $open_at (local.get $dir) (i32.const 0) (local.get $pp) (local.get $pl) (i32.const 1) (i32.const 2) (i32.const 544))) (else (call $open_at (local.get $dir) (i32.const 1) (local.get $pp) (local.get $pl) (i32.const 0) (i32.const 1) (i32.const 544)))) (if (i32.load8_u (i32.const 544)) (then (i32.store (i32.const 256) (i32.const 1)) (i32.store (i32.const 260) (i32.const 1040)) (i32.store (i32.const 264) (i32.const 11)) (return (i32.const 256)))) (if (local.get $is_write) (then (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 1072)) (i32.store (i32.const 264) (i32.const 9)) (return (i32.const 256)))) (local.set $fd (i32.load (i32.const 548))) (call $read (local.get $fd) (i64.const 64) (i64.const 0) (i32.const 576)) (if (i32.load8_u (i32.const 576)) (then (i32.store (i32.const 256) (i32.const 1)) (i32.store (i32.const 260) (i32.const 1056)) (i32.store (i32.const 264) (i32.const 11)) (return (i32.const 256)))) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.load (i32.const 580))) (i32.store (i32.const 264) (i32.load (i32.const 584))) (i32.const 256)) (func (export "dispose"))) (core instance $impl_inst (instantiate $m (with "env" (instance (export "memory" (memory $memory)) (export "get_dirs" (func $c_get_dirs)) (export "open_at" (func $c_open_at)) (export "read" (func $c_read)))))) {GUEST_LIFTS_AND_EXPORT_WAT})"#,
  ))
  .unwrap();
  let preopen_dir = tmp.path().join("preopen");
  std::fs::create_dir(&preopen_dir).unwrap();
  std::fs::write(preopen_dir.join("hello.txt"), b"wasi-readonly-ok").unwrap();
  let outside_secret = tmp.path().join("outside-secret.txt");
  std::fs::write(&outside_secret, b"top-secret-outside").unwrap();
  #[cfg(unix)]
  symlink(&outside_secret, preopen_dir.join("escape-link")).unwrap();
  let (ctx, wl) = (Context::new(), default_loader().with_wasi_policy(WasmWasiPolicy::new().with_read_only_dir(preopen_dir.to_string_lossy().into_owned(), "/data")));
  let (fw, hw, _) = mount_active(&ctx, &wl, "wasi-fs", wasi_fs_w.clone(), Inject::default(), None, None).await;
  assert_eq!(hw.call_service_bytes("fs", "read", b"hello.txt").await.unwrap(), b"wasi-readonly-ok");
  assert!(hw.call_service_bytes("fs", "write", b"evil.txt").await.unwrap_err().to_string().contains("open-denied"));
  assert!(!preopen_dir.join("evil.txt").exists());
  assert!(hw.call_service_bytes("fs", "write", b"hello.txt").await.unwrap_err().to_string().contains("open-denied"));
  assert!(hw.call_service_bytes("fs", "read", b"../outside-secret.txt").await.unwrap_err().to_string().contains("open-denied"));
  #[cfg(unix)]
  assert!(hw.call_service_bytes("fs", "read", b"escape-link").await.unwrap_err().to_string().contains("open-denied"));
  fw.dispose().await.unwrap();
  let bl = default_loader().with_wasi_policy(WasmWasiPolicy::new().with_read_only_dir(tmp.path().join("nope").to_string_lossy().into_owned(), "/data"));
  let bc = compile_bytes(&bl, "wasi-fs-bad", wasi_fs_w, CompileOptions::default()).await.unwrap();
  let bf = ctx.use_component_with(bl.into_component(bc, ComponentOptions::default()).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_ne!(bf.settle().await, FiberSnapshot::Active);
  let _ = bf.dispose().await;
}
#[cfg(feature = "bridges")]
#[tokio::test]
async fn fs_rpc_chunked_write_stream_and_read_file_range_above_one_mib() {
  let fs = Fs::new();
  let _m = fs.mount("mem:///", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all(Url::parse("mem:///sandbox/").unwrap()).await.unwrap();
  let (svc, caller) = (fs_rpc_service(WasmFsScope::new(fs.clone(), Url::parse("mem:///sandbox/").unwrap()).unwrap()), WasmRpcCallerContext::host());
  let expected: Vec<u8> = (0..(4 * 1024 * 1024usize)).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();
  let open: WriteStreamOpenResponse = rpc_call(&svc, &caller, "write_stream_open", &WriteStreamOpenRequest { path: "large.bin".into() }).await.unwrap();
  for chunk in expected.chunks(256 * 1024) {
    let r: WriteStreamChunkResponse = rpc_call(&svc, &caller, "write_stream_chunk", &WriteStreamChunkRequest { stream_id: open.stream_id, chunk: chunk.to_vec() }).await.unwrap();
    assert_eq!(r.written as usize, chunk.len());
  }
  svc.call_with_context(&caller, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: open.stream_id }).unwrap()).await.unwrap();
  let (mut actual, mut offset) = (Vec::with_capacity(expected.len()), 0u64);
  loop {
    let r: ReadFileRangeResponse = rpc_call(&svc, &caller, "read_file_range", &ReadFileRangeRequest { path: "large.bin".into(), offset, length: 256 * 1024 }).await.unwrap();
    offset += r.data.len() as u64;
    actual.extend_from_slice(&r.data);
    if r.eof {
      break;
    }
  }
  assert_eq!(actual, expected);
  let ab: WriteStreamOpenResponse = rpc_call(&svc, &caller, "write_stream_open", &WriteStreamOpenRequest { path: "ab.bin".into() }).await.unwrap();
  let _: WriteStreamChunkResponse = rpc_call(&svc, &caller, "write_stream_chunk", &WriteStreamChunkRequest { stream_id: ab.stream_id, chunk: vec![0xAA; 1024] }).await.unwrap();
  assert!(rpc_call::<_, WriteStreamAbortResponse>(&svc, &caller, "write_stream_abort", &WriteStreamAbortRequest { stream_id: ab.stream_id }).await.unwrap().aborted);
  assert_eq!(fs.stat(Url::parse("mem:///sandbox/ab.bin").unwrap()).await.unwrap_err().code, cordis_fs::FsErrorCode::NotFound);
  assert!(rpc_call::<_, WriteStreamOpenResponse>(&svc, &caller, "write_stream_open", &WriteStreamOpenRequest { path: "../esc".into() }).await.unwrap_err().contains("escapes"));
  assert!(rpc_call::<_, ReadFileRangeResponse>(&svc, &caller, "read_file_range", &ReadFileRangeRequest { path: "../esc".into(), offset: 0, length: 64 }).await.unwrap_err().contains("escapes"));
  assert!(
    rpc_call::<_, ReadFileRangeResponse>(
      &svc,
      &caller,
      "read_file_range",
      &ReadFileRangeRequest { path: "large.bin".into(), offset: 0, length: u32::try_from(caller.max_payload_bytes() + 1).unwrap() }
    )
    .await
    .unwrap_err()
    .contains("exceeds")
  );
  let mut opened = Vec::new();
  for i in 0..16 {
    opened.push(rpc_call::<_, WriteStreamOpenResponse>(&svc, &caller, "write_stream_open", &WriteStreamOpenRequest { path: format!("s{i}.bin") }).await.unwrap().stream_id);
  }
  assert!(rpc_call::<_, WriteStreamOpenResponse>(&svc, &caller, "write_stream_open", &WriteStreamOpenRequest { path: "s16.bin".into() }).await.unwrap_err().contains("limit"));
  assert_eq!(fs.stat(Url::parse("mem:///sandbox/s16.bin").unwrap()).await.unwrap_err().code, cordis_fs::FsErrorCode::NotFound, "quota-rejected write_stream_open must not create target file");
  for id in opened {
    let _ = rpc_call::<_, WriteStreamAbortResponse>(&svc, &caller, "write_stream_abort", &WriteStreamAbortRequest { stream_id: id }).await;
  }
  let limits_one = WasmResourceLimits { max_open_http_streams: 1, ..WasmResourceLimits::default() };
  let plugin_a = WasmRpcCallerContext::for_plugin(101, Arc::new(HashSet::new()), &limits_one).with_fs_root(Some("plugin_a".into()));
  let plugin_b = WasmRpcCallerContext::for_plugin(202, Arc::new(HashSet::new()), &limits_one).with_fs_root(Some("plugin_b".into()));
  fs.mkdir_all(Url::parse("mem:///sandbox/plugin_a/").unwrap()).await.unwrap();
  fs.mkdir_all(Url::parse("mem:///sandbox/plugin_b/").unwrap()).await.unwrap();
  fs.write_file(Url::parse("mem:///sandbox/plugin_a/existing.bin").unwrap(), cordis_fs::WriteSource::Bytes(b"keep-me".to_vec())).await.unwrap();
  let a_open: WriteStreamOpenResponse = rpc_call(&svc, &plugin_a, "write_stream_open", &WriteStreamOpenRequest { path: "owned.bin".into() }).await.unwrap();
  assert!(rpc_call::<_, WriteStreamOpenResponse>(&svc, &plugin_a, "write_stream_open", &WriteStreamOpenRequest { path: "existing.bin".into() }).await.unwrap_err().contains("limit exceeded"));
  assert!(rpc_call::<_, WriteStreamOpenResponse>(&svc, &plugin_a, "write_stream_open", &WriteStreamOpenRequest { path: "blocked.bin".into() }).await.unwrap_err().contains("limit exceeded"));
  assert_eq!(fs.read_bytes(Url::parse("mem:///sandbox/plugin_a/existing.bin").unwrap()).await.unwrap(), b"keep-me");
  assert_eq!(fs.stat(Url::parse("mem:///sandbox/plugin_a/blocked.bin").unwrap()).await.unwrap_err().code, cordis_fs::FsErrorCode::NotFound);
  assert!(
    rpc_call::<_, WriteStreamChunkResponse>(&svc, &plugin_b, "write_stream_chunk", &WriteStreamChunkRequest { stream_id: a_open.stream_id, chunk: b"evil".to_vec() })
      .await
      .unwrap_err()
      .contains("does not belong to caller")
  );
  assert!(svc.call_with_context(&plugin_b, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: a_open.stream_id }).unwrap()).await.unwrap_err().contains("not found"));
  let b_abort: WriteStreamAbortResponse = rpc_call(&svc, &plugin_b, "write_stream_abort", &WriteStreamAbortRequest { stream_id: a_open.stream_id }).await.unwrap();
  assert!(!b_abort.aborted, "cross-plugin abort must not abort another plugin's stream");
  let _: WriteStreamChunkResponse = rpc_call(&svc, &plugin_a, "write_stream_chunk", &WriteStreamChunkRequest { stream_id: a_open.stream_id, chunk: b"ok-from-a".to_vec() }).await.unwrap();
  svc.call_with_context(&plugin_a, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: a_open.stream_id }).unwrap()).await.unwrap();
  assert_eq!(fs.read_bytes(Url::parse("mem:///sandbox/plugin_a/owned.bin").unwrap()).await.unwrap(), b"ok-from-a");
  let limits_small = WasmResourceLimits { max_payload_bytes: 256, max_open_http_streams: 1, ..WasmResourceLimits::default() };
  fs.mkdir_all(Url::parse("mem:///sandbox/plugin_cap/").unwrap()).await.unwrap();
  let plugin_cap = WasmRpcCallerContext::for_plugin(303, Arc::new(HashSet::new()), &limits_small).with_fs_root(Some("plugin_cap".into()));
  let cap_open: WriteStreamOpenResponse = rpc_call(&svc, &plugin_cap, "write_stream_open", &WriteStreamOpenRequest { path: "capped.bin".into() }).await.unwrap();
  let chunk_err =
    rpc_call::<_, WriteStreamChunkResponse>(&svc, &plugin_cap, "write_stream_chunk", &WriteStreamChunkRequest { stream_id: cap_open.stream_id, chunk: vec![0xBB; 257] }).await.unwrap_err();
  assert!(chunk_err.contains("exceeds"), "unexpected per-chunk cap error: {chunk_err}");
  for _ in 0..81 {
    let _: WriteStreamChunkResponse = rpc_call(&svc, &plugin_cap, "write_stream_chunk", &WriteStreamChunkRequest { stream_id: cap_open.stream_id, chunk: vec![0xCC; 200] }).await.unwrap();
  }
  assert!(
    rpc_call::<_, WriteStreamChunkResponse>(&svc, &plugin_cap, "write_stream_chunk", &WriteStreamChunkRequest { stream_id: cap_open.stream_id, chunk: vec![0xCC; 200] })
      .await
      .unwrap_err()
      .contains("cumulative write size")
  );
  assert!(svc.call_with_context(&plugin_cap, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: cap_open.stream_id }).unwrap()).await.unwrap_err().contains("not found"));
  assert_eq!(fs.stat(Url::parse("mem:///sandbox/plugin_cap/capped.bin").unwrap()).await.unwrap_err().code, cordis_fs::FsErrorCode::NotFound);
  fs.mkdir_all(Url::parse("mem:///sandbox/plugin_disp/").unwrap()).await.unwrap();
  let (disp_ctx, captured_ctx) = (Context::new(), Arc::new(Mutex::new(None::<Context>)));
  let cap_slot = Arc::clone(&captured_ctx);
  let fiber = disp_ctx
    .inject(Inject::default(), move |c: Context| {
      *cap_slot.lock().unwrap() = Some(c);
      Ok(cordis_core::EffectOutput::None)
    })
    .unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let fiber_ctx = captured_ctx.lock().unwrap().take().unwrap();
  let plugin_disp = WasmRpcCallerContext::for_plugin(404, Arc::new(HashSet::new()), &limits_small).with_fs_root(Some("plugin_disp".into())).with_context(fiber_ctx);
  let disp_open: WriteStreamOpenResponse = rpc_call(&svc, &plugin_disp, "write_stream_open", &WriteStreamOpenRequest { path: "abandoned.bin".into() }).await.unwrap();
  let _: WriteStreamChunkResponse = rpc_call(&svc, &plugin_disp, "write_stream_chunk", &WriteStreamChunkRequest { stream_id: disp_open.stream_id, chunk: vec![0xDD; 128] }).await.unwrap();
  fiber.dispose().await.unwrap();
  assert!(
    rpc_call::<_, WriteStreamChunkResponse>(&svc, &plugin_disp, "write_stream_chunk", &WriteStreamChunkRequest { stream_id: disp_open.stream_id, chunk: vec![0xEE; 16] })
      .await
      .unwrap_err()
      .contains("not found")
  );
  assert!(svc.call_with_context(&plugin_disp, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: disp_open.stream_id }).unwrap()).await.unwrap_err().contains("not found"));
  assert_eq!(fs.stat(Url::parse("mem:///sandbox/plugin_disp/abandoned.bin").unwrap()).await.unwrap_err().code, cordis_fs::FsErrorCode::NotFound);
  let plugin_disp_fresh = WasmRpcCallerContext::for_plugin(404, Arc::new(HashSet::new()), &limits_small).with_fs_root(Some("plugin_disp".into()));
  let reopened: WriteStreamOpenResponse = rpc_call(&svc, &plugin_disp_fresh, "write_stream_open", &WriteStreamOpenRequest { path: "after_dispose.bin".into() }).await.unwrap();
  let _: WriteStreamAbortResponse = rpc_call(&svc, &plugin_disp_fresh, "write_stream_abort", &WriteStreamAbortRequest { stream_id: reopened.stream_id }).await.unwrap();
}
#[cfg(feature = "bridge-ssr")]
#[tokio::test]
async fn ssr_head_hooks_fan_out_concurrently_in_priority_order_and_overlap_render_fragment() {
  let build_ssr_plugin = |reg_method: &str, reg_bytes: &[u8], gate: &str, resp_bytes: &[u8], label: &str| {
    let defs = format!(
      r#"(data (i32.const 1024) "ssr") (data (i32.const 1040) "{reg_method}") (data (i32.const 1080) "{}") (data (i32.const 1400) "{gate}") (data (i32.const 1420) "go") (data (i32.const 1500) "{}")"#,
      escape_wat_bytes(reg_bytes),
      escape_wat_bytes(resp_bytes)
    );
    let apply = format!(
      r#"(call $host_call (i32.const 1024) (i32.const 3) (i32.const 1040) (i32.const {}) (i32.const 1080) (i32.const {}) (i32.const 512)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)"#,
      reg_method.len(),
      reg_bytes.len()
    );
    let on_call = format!(
      r#"(call $host_call (i32.const 1400) (i32.const {}) (i32.const 1420) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 512)) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 1500)) (i32.store (i32.const 264) (i32.const {})) (i32.const 256)"#,
      gate.len(),
      resp_bytes.len()
    );
    compile_plugin(label, PluginSpec { host_call: true, defs: &defs, apply: &apply, on_call: &on_call, ..Default::default() })
  };
  let (ctx, bridge) = (Context::new(), SsrBridge::new().with_head_hook_concurrency(4));
  ctx.provide_named(SERVICE_SSR, Arc::new(ssr_rpc_service(bridge.clone()))).unwrap();
  let (bar4, calls) = (Arc::new(Barrier::new(4)), Arc::new(AtomicUsize::new(0)));
  let (b4, cc) = (Arc::clone(&bar4), Arc::clone(&calls));
  ctx
    .provide_named(
      "sg4",
      Arc::new(WasmRpcService::new("sg4", move |_, _| {
        let (b, c) = (Arc::clone(&b4), Arc::clone(&cc));
        Box::pin(async move {
          c.fetch_add(1, Ordering::SeqCst);
          b.wait().await;
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  let loader = default_loader().with_capabilities(WasmCapabilitySet::deny_all().with_allowed_inject([SERVICE_SSR, "sg4"]));
  let mut fibers = Vec::new();
  for (prio, name, ev) in [(40, "fourth", "h4"), (10, "first", "h1"), (30, "third", "h3"), (20, "second", "h2")] {
    let reg = encode_postcard(&RegisterHeadHookRequest { priority: prio, event_name: ev.into() }).unwrap();
    let resp = encode_postcard(&vec![HeadElement::Meta { name: "description".into(), content: name.into() }]).unwrap();
    let (f, _, _) = mount_active(
      &ctx,
      &loader,
      name,
      build_ssr_plugin("register_head_hook", &reg, "sg4", &resp, name),
      Inject::from_names([SERVICE_SSR, "sg4"]),
      Some(WasmPluginManifest::new(name).with_inject([SERVICE_SSR, "sg4"])),
      None,
    )
    .await;
    fibers.push(f);
  }
  let els = bridge.collect_head_elements("/docs", "Title").await;
  assert_eq!(calls.load(Ordering::SeqCst), 4);
  let names: Vec<_> = els
    .iter()
    .filter_map(|e| match e {
      HeadElement::Meta { content, .. } => Some(content.as_str()),
      _ => None,
    })
    .collect();
  assert_eq!(names, vec!["first", "second", "third", "fourth"]);
  for f in fibers {
    f.dispose().await.unwrap();
  }
  let (ctx2, ssr_svc) = (Context::new(), Arc::new(ssr_rpc_service(SsrBridge::new())));
  ctx2.provide_named(SERVICE_SSR, Arc::clone(&ssr_svc)).unwrap();
  let bar2 = Arc::new(Barrier::new(2));
  ctx2
    .provide_named(
      "sg2",
      Arc::new(WasmRpcService::new("sg2", move |_, _| {
        let b = Arc::clone(&bar2);
        Box::pin(async move {
          b.wait().await;
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  let l2 = default_loader().with_capabilities(WasmCapabilitySet::deny_all().with_allowed_inject([SERVICE_SSR, "sg2"]));
  let s_reg = encode_postcard(&RegisterSlotProviderRequest { slot_name: "hero".into(), priority: 1, source: SlotProviderSource::Event("se".into()) }).unwrap();
  let h_reg = encode_postcard(&RegisterHeadHookRequest { priority: 1, event_name: "he".into() }).unwrap();
  let (fs, _, _) = mount_active(
    &ctx2,
    &l2,
    "sp",
    build_ssr_plugin("register_slot_provider", &s_reg, "sg2", &encode_postcard(&"rendered-hero").unwrap(), "sp"),
    Inject::from_names([SERVICE_SSR, "sg2"]),
    Some(WasmPluginManifest::new("sp").with_inject([SERVICE_SSR, "sg2"])),
    None,
  )
  .await;
  let (fh, _, _) = mount_active(
    &ctx2,
    &l2,
    "hp",
    build_ssr_plugin("register_head_hook", &h_reg, "sg2", &encode_postcard(&vec![HeadElement::Meta { name: "description".into(), content: "parallel".into() }]).unwrap(), "hp"),
    Inject::from_names([SERVICE_SSR, "sg2"]),
    Some(WasmPluginManifest::new("hp").with_inject([SERVICE_SSR, "sg2"])),
    None,
  )
  .await;
  let frag: RenderFragmentResponse =
    rpc_call(&ssr_svc, &WasmRpcCallerContext::host(), "render_fragment", &RenderFragmentRequest { path: "/p".into(), fragment: "hero".into(), props: vec![] }).await.unwrap();
  assert_eq!((frag.body, frag.head), (FragmentBody::Nodes(vec![HtmlNode::Text("rendered-hero".into())]), vec![HeadElement::Meta { name: "description".into(), content: "parallel".into() }]));
  fs.dispose().await.unwrap();
  fh.dispose().await.unwrap();
}
#[tokio::test]
async fn loader_load_bytes_and_load_file_helpers() {
  let wasm = compile_plugin(
    "dx-echo",
    PluginSpec { on_call: r#"(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (local.get 4)) (i32.store (i32.const 264) (local.get 5)) (i32.const 256)"#, ..Default::default() },
  );
  let (loader, ctx, obs1) = (default_loader(), Context::new(), WasmPluginObserver::new());
  let comp1 = loader.load_bytes("dx-bytes", wasm.clone(), ComponentOptions::new().with_observer(obs1.clone())).await.unwrap();
  let f1 = ctx.use_component_with(comp1, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f1.settle().await, FiberSnapshot::Active);
  let h1 = obs1.latest_handle().unwrap();
  assert_eq!(h1.call_service_bytes("svc", "echo", b"from-bytes").await.unwrap(), b"from-bytes");
  assert_eq!(obs1.invocation_count(), 1);
  assert_eq!(obs1.error_count(), 0);
  let dir = TempDir::new("dx-load-file");
  let wasm_path = dir.path().join("plugin.wasm");
  std::fs::write(&wasm_path, &wasm).unwrap();
  let obs2 = WasmPluginObserver::new();
  let comp2 = loader.load_file(&wasm_path, ComponentOptions::new().with_manifest(WasmPluginManifest::new("dx-file")).with_observer(obs2.clone())).await.unwrap();
  let f2 = ctx.use_component_with(comp2, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f2.settle().await, FiberSnapshot::Active);
  let h2 = obs2.latest_handle().unwrap();
  assert_eq!(h2.call_service_bytes("svc", "echo", b"from-file").await.unwrap(), b"from-file");
  f1.dispose().await.unwrap();
  f2.dispose().await.unwrap();
}
#[cfg(feature = "bridges")]
#[tokio::test]
async fn fs_read_file_range_at_exact_max_payload_bytes_budget() {
  let fs = Fs::new();
  let _m = fs.mount("mem:///", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all(Url::parse("mem:///sandbox/sub/").unwrap()).await.unwrap();
  let expected: Vec<u8> = (0..10_000usize).map(|i| (i % 251) as u8).collect();
  fs.write_file(Url::parse("mem:///sandbox/sub/exact.bin").unwrap(), expected.clone()).await.unwrap();
  let (svc, limits) = (fs_rpc_service(WasmFsScope::new(fs, Url::parse("mem:///sandbox/").unwrap()).unwrap()), WasmResourceLimits { max_payload_bytes: 4096, ..Default::default() });
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_fs_root(Some("sub".into()));
  let mut actual = Vec::new();
  let mut offset = 0u64;
  loop {
    let raw = svc.call_with_context(&caller, "read_file_range", encode_postcard(&ReadFileRangeRequest { path: "exact.bin".into(), offset, length: 4096 }).unwrap()).await.unwrap();
    assert!(raw.len() <= caller.max_payload_bytes());
    let resp: ReadFileRangeResponse = decode_postcard(&raw).unwrap();
    assert!(!resp.data.is_empty() || resp.eof);
    offset += resp.data.len() as u64;
    actual.extend_from_slice(&resp.data);
    if resp.eof {
      break;
    }
  }
  assert_eq!(actual, expected);
  assert!(
    svc.call_with_context(&caller, "read_file_range", encode_postcard(&ReadFileRangeRequest { path: "exact.bin".into(), offset: 0, length: 4097 }).unwrap()).await.unwrap_err().contains("exceeds")
  );
}
#[tokio::test(start_paused = true)]
async fn pool_idle_expiry_recycling_and_eviction_run_guest_dispose() {
  async fn mount_probe(limits: WasmResourceLimits) -> (Context, cordis_core::Fiber, WasmPluginHandle, Arc<Mutex<Vec<u64>>>) {
    let (ctx, next_id, disp_ids) = (Context::new(), Arc::new(AtomicU64::new(1)), Arc::new(Mutex::new(Vec::<u64>::new())));
    let (ni, di) = (Arc::clone(&next_id), Arc::clone(&disp_ids));
    ctx
      .provide_named(
        "pool_probe",
        Arc::new(WasmRpcService::new("pool_probe", move |m, p| {
          let (ni, di, m) = (Arc::clone(&ni), Arc::clone(&di), m.to_owned());
          Box::pin(async move {
            match m.as_str() {
              "init" => Ok(ni.fetch_add(1, Ordering::SeqCst).to_le_bytes().to_vec()),
              "work" => Ok(p),
              "dispose" => {
                let id = u64::from_le_bytes(p.as_slice().try_into().unwrap());
                di.lock().unwrap().push(id);
                Ok(vec![])
              }
              other => Err(other.to_owned()),
            }
          })
        })),
      )
      .unwrap();
    let loader = permissive_loader(limits).with_allowed_inject(["pool_probe"]);
    let (fiber, handle, _) = mount_active(&ctx, &loader, "probe-dispose", build_pool_probe_plugin_wasm(), Inject::from(["pool_probe"]), None, None).await;
    (ctx, fiber, handle, disp_ids)
  }
  {
    let (_ctx, fiber, handle, disp_ids) = mount_probe(WasmResourceLimits { max_concurrent_instances: Some(1), max_invocations_per_instance: Some(1), ..Default::default() }).await;
    handle.call_service_bytes("s", "work", b"a").await.unwrap();
    assert_eq!(*disp_ids.lock().unwrap(), vec![1], "recycled instance #1 must run guest dispose on check-in");
    handle.call_service_bytes("s", "work", b"b").await.unwrap();
    assert_eq!(*disp_ids.lock().unwrap(), vec![1, 2], "recycled instance #2 must run guest dispose on check-in");
    fiber.dispose().await.unwrap();
  }
  {
    let (_ctx, fiber, handle, disp_ids) = mount_probe(WasmResourceLimits { max_concurrent_instances: Some(1), idle_ttl: Some(Duration::from_secs(5)), ..Default::default() }).await;
    handle.call_service_bytes("s", "work", b"a").await.unwrap();
    assert!(disp_ids.lock().unwrap().is_empty(), "idle instance must not be disposed before idle_ttl");
    tokio::time::advance(Duration::from_secs(6)).await;
    handle.call_service_bytes("s", "work", b"b").await.unwrap();
    assert_eq!(*disp_ids.lock().unwrap(), vec![1], "idle-expired instance #1 must run guest dispose when pruned");
    fiber.dispose().await.unwrap();
    assert_eq!(*disp_ids.lock().unwrap(), vec![1, 2], "replacement instance #2 must run guest dispose on fiber disposal");
  }
  {
    let (_ctx, fiber, handle, disp_ids) = mount_probe(WasmResourceLimits { max_concurrent_instances: Some(1), max_idle_memory_bytes: Some(1), ..Default::default() }).await;
    handle.call_service_bytes("s", "work", b"a").await.unwrap();
    assert_eq!(*disp_ids.lock().unwrap(), vec![1], "memory-recycled instance #1 must run guest dispose on check-in");
    fiber.dispose().await.unwrap();
  }
}
#[tokio::test(start_paused = true)]
async fn on_demand_instantiation_enforces_caller_deadline() {
  let (ctx, init_count, work1_entered, work1_release, init2_entered) = (Context::new(), Arc::new(AtomicU64::new(0)), Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()));
  let init2_release = Arc::new(Notify::new());
  let (ic, w1e, w1r, i2e, i2r) = (Arc::clone(&init_count), Arc::clone(&work1_entered), Arc::clone(&work1_release), Arc::clone(&init2_entered), Arc::clone(&init2_release));
  ctx
    .provide_named(
      "pool_probe",
      Arc::new(WasmRpcService::new("pool_probe", move |m, p| {
        let (ic, w1e, w1r, i2e, i2r, m) = (Arc::clone(&ic), Arc::clone(&w1e), Arc::clone(&w1r), Arc::clone(&i2e), Arc::clone(&i2r), m.to_owned());
        Box::pin(async move {
          match m.as_str() {
            "init" => {
              let id = ic.fetch_add(1, Ordering::SeqCst) + 1;
              if id >= 2 {
                i2e.notify_one();
                tokio::time::timeout(Duration::from_secs(5), i2r.notified()).await.expect("release init2 gate");
              }
              Ok(id.to_le_bytes().to_vec())
            }
            "work" => {
              w1e.notify_one();
              tokio::time::timeout(Duration::from_secs(5), w1r.notified()).await.expect("release work1 gate");
              Ok(p)
            }
            "dispose" => Ok(vec![]),
            other => Err(other.to_owned()),
          }
        })
      })),
    )
    .unwrap();
  let limits = WasmResourceLimits { max_concurrent_instances: Some(1), max_invocations_per_instance: Some(1), max_call_duration: Some(Duration::from_millis(500)), ..Default::default() };
  let loader = permissive_loader(limits).with_allowed_inject(["pool_probe"]);
  let (fiber, handle, _) = mount_active(&ctx, &loader, "ondemand-deadline", build_pool_probe_plugin_wasm(), Inject::from(["pool_probe"]), None, None).await;
  let h1 = handle.clone();
  let call1 = tokio::spawn(async move { h1.call_service_bytes("s", "work", b"one").await });
  tokio::time::timeout(Duration::from_secs(5), work1_entered.notified()).await.expect("call1 entered work");
  let h2 = handle.clone();
  let mut call2_fut = Box::pin(async move { h2.call_service_bytes("s", "work", b"two").await });
  assert!(common::poll_once(&mut call2_fut).await.is_none(), "call2 must park on permit before clock advance");
  let call2 = tokio::spawn(call2_fut);
  tokio::time::advance(Duration::from_millis(300)).await;
  work1_release.notify_one();
  assert_eq!(call1.await.unwrap().unwrap(), 1u64.to_le_bytes());
  tokio::time::timeout(Duration::from_secs(5), init2_entered.notified()).await.expect("call2 entered on-demand init");
  tokio::time::advance(Duration::from_millis(250)).await;
  let err = call2.await.unwrap().expect_err("on-demand instantiation must honor caller deadline");
  assert!(matches!(err.trap_kind(), Some(WasmTrapKind::CallTimedOut { .. })), "expected CallTimedOut, got {err:?}");
  init2_release.notify_waiters();
  fiber.dispose().await.unwrap();
}
#[tokio::test(start_paused = true)]
async fn idle_expired_disposal_shares_call_deadline_and_aborts_on_host_dispose() {
  {
    let (ctx, init_count, work_barrier, disp_count) = (Context::new(), Arc::new(AtomicU64::new(0)), Arc::new(Barrier::new(2)), Arc::new(AtomicUsize::new(0)));
    let (disp1_entered, disp1_release, disp2_entered, disp2_release) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (ic, wb, dc, d1e, d1r, d2e, d2r) =
      (Arc::clone(&init_count), Arc::clone(&work_barrier), Arc::clone(&disp_count), Arc::clone(&disp1_entered), Arc::clone(&disp1_release), Arc::clone(&disp2_entered), Arc::clone(&disp2_release));
    ctx
      .provide_named(
        "pool_probe",
        Arc::new(WasmRpcService::new("pool_probe", move |m, p| {
          let (ic, wb, dc, d1e, d1r, d2e, d2r, m) = (Arc::clone(&ic), Arc::clone(&wb), Arc::clone(&dc), Arc::clone(&d1e), Arc::clone(&d1r), Arc::clone(&d2e), Arc::clone(&d2r), m.to_owned());
          Box::pin(async move {
            match m.as_str() {
              "init" => Ok((ic.fetch_add(1, Ordering::SeqCst) + 1).to_le_bytes().to_vec()),
              "work" => {
                wb.wait().await;
                Ok(p)
              }
              "dispose" => {
                let n = dc.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                  d1e.notify_one();
                  tokio::time::timeout(Duration::from_secs(5), d1r.notified()).await.expect("release disp1 gate");
                } else if n == 1 {
                  d2e.notify_one();
                  tokio::time::timeout(Duration::from_secs(5), d2r.notified()).await.expect("release disp2 gate");
                }
                Ok(vec![])
              }
              other => Err(other.to_owned()),
            }
          })
        })),
      )
      .unwrap();
    let limits = WasmResourceLimits { max_concurrent_instances: Some(2), idle_ttl: Some(Duration::from_secs(5)), max_call_duration: Some(Duration::from_millis(500)), ..Default::default() };
    let loader = permissive_loader(limits).with_allowed_inject(["pool_probe"]);
    let (fiber, handle, _) = mount_active(&ctx, &loader, "idle-disp-deadline", build_pool_probe_plugin_wasm(), Inject::from(["pool_probe"]), None, None).await;
    let (h1, h2) = (handle.clone(), handle.clone());
    let (r1, r2) = tokio::join!(h1.call_service_bytes("s", "work", b"1"), h2.call_service_bytes("s", "work", b"2"));
    r1.unwrap();
    r2.unwrap();
    tokio::time::advance(Duration::from_secs(6)).await;
    let h3 = handle.clone();
    let call3 = tokio::spawn(async move { h3.call_service_bytes("s", "work", b"3").await });
    tokio::time::timeout(Duration::from_secs(5), disp1_entered.notified()).await.expect("disp1 entered");
    tokio::time::advance(Duration::from_millis(300)).await;
    disp1_release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), disp2_entered.notified()).await.expect("disp2 entered");
    tokio::time::advance(Duration::from_millis(250)).await;
    let err = call3.await.unwrap().expect_err("multiple idle disposals must share one max_call_duration deadline");
    assert!(matches!(err.trap_kind(), Some(WasmTrapKind::CallTimedOut { .. })), "expected CallTimedOut, got {err:?}");
    disp2_release.notify_waiters();
    fiber.dispose().await.unwrap();
  }
  {
    let (ctx, init_count, disp_entered, disp_release) = (Context::new(), Arc::new(AtomicU64::new(0)), Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (ic, de, dr) = (Arc::clone(&init_count), Arc::clone(&disp_entered), Arc::clone(&disp_release));
    ctx
      .provide_named(
        "pool_probe",
        Arc::new(WasmRpcService::new("pool_probe", move |m, p| {
          let (ic, de, dr, m) = (Arc::clone(&ic), Arc::clone(&de), Arc::clone(&dr), m.to_owned());
          Box::pin(async move {
            match m.as_str() {
              "init" => Ok((ic.fetch_add(1, Ordering::SeqCst) + 1).to_le_bytes().to_vec()),
              "work" => Ok(p),
              "dispose" => {
                de.notify_one();
                tokio::time::timeout(Duration::from_secs(5), dr.notified()).await.expect("release idle dispose gate");
                Ok(vec![])
              }
              other => Err(other.to_owned()),
            }
          })
        })),
      )
      .unwrap();
    let limits = WasmResourceLimits { max_concurrent_instances: Some(1), idle_ttl: Some(Duration::from_secs(5)), max_call_duration: None, ..Default::default() };
    let loader = permissive_loader(limits).with_allowed_inject(["pool_probe"]);
    let (fiber, handle, _) = mount_active(&ctx, &loader, "idle-disp-abort", build_pool_probe_plugin_wasm(), Inject::from(["pool_probe"]), None, None).await;
    handle.call_service_bytes("s", "work", b"1").await.unwrap();
    tokio::time::advance(Duration::from_secs(6)).await;
    let h2 = handle.clone();
    let call2 = tokio::spawn(async move { h2.call_service_bytes("s", "work", b"2").await });
    tokio::time::timeout(Duration::from_secs(5), disp_entered.notified()).await.expect("idle dispose entered");
    let dispose_task = tokio::spawn(async move { fiber.dispose().await });
    let err = call2.await.unwrap().expect_err("host disposal must abort idle disposal loop");
    assert!(err.to_string().contains("disposed"), "expected disposed error, got: {err}");
    disp_release.notify_waiters();
    dispose_task.await.unwrap().unwrap();
  }
}
#[tokio::test(start_paused = true)]
async fn reentrant_call_during_dispose_fails_fast_without_deadlock() {
  let ctx = Context::new();
  let handle_slot: Arc<Mutex<Option<WasmPluginHandle>>> = Arc::new(Mutex::new(None));
  let reentrant_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
  let (hs, re) = (Arc::clone(&handle_slot), Arc::clone(&reentrant_err));
  ctx
    .provide_named(
      "pool_probe",
      Arc::new(WasmRpcService::new("pool_probe", move |m, p| {
        let (hs, re, m) = (Arc::clone(&hs), Arc::clone(&re), m.to_owned());
        Box::pin(async move {
          match m.as_str() {
            "init" => Ok(1u64.to_le_bytes().to_vec()),
            "work" => Ok(p),
            "dispose" => {
              let h = hs.lock().unwrap().clone().expect("handle populated");
              let err = h.call_service_bytes("s", "ping", b"").await.expect_err("re-entrant call during dispose must fail fast").to_string();
              *re.lock().unwrap() = Some(err);
              Ok(vec![])
            }
            other => Err(other.to_owned()),
          }
        })
      })),
    )
    .unwrap();
  let limits = WasmResourceLimits { max_concurrent_instances: Some(1), idle_ttl: Some(Duration::from_secs(5)), max_call_duration: Some(Duration::from_secs(30)), ..Default::default() };
  let loader = permissive_loader(limits).with_allowed_inject(["pool_probe"]);
  let (fiber, handle, _) = mount_active(&ctx, &loader, "dispose-reentrancy", build_pool_probe_plugin_wasm(), Inject::from(["pool_probe"]), None, None).await;
  *handle_slot.lock().unwrap() = Some(handle.clone());
  handle.call_service_bytes("s", "work", b"first").await.unwrap();
  tokio::time::advance(Duration::from_secs(6)).await;
  handle.call_service_bytes("s", "work", b"second").await.unwrap();
  let recorded = reentrant_err.lock().unwrap().clone().expect("dispose hook must have attempted re-entrant call");
  assert!(recorded.contains("re-entrant call cycle detected"), "expected re-entrant cycle error instead of deadlock/timeout, got: {recorded}");
  *handle_slot.lock().unwrap() = Some(handle);
  fiber.dispose().await.unwrap();
}
#[tokio::test(start_paused = true)]
async fn lifo_idle_pool_evicts_expired_cold_instances_while_reusing_hot_instance() {
  let (ctx, inits, disposes) = (Context::new(), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let gate: Arc<Mutex<Option<Arc<Barrier>>>> = Arc::new(Mutex::new(Some(Arc::new(Barrier::new(2)))));
  let (in_c, di_c, g_c) = (Arc::clone(&inits), Arc::clone(&disposes), Arc::clone(&gate));
  ctx
    .provide_named(
      "pool_probe",
      Arc::new(WasmRpcService::new("pool_probe", move |m, p| {
        let (in_c, di_c, g_c, m) = (Arc::clone(&in_c), Arc::clone(&di_c), Arc::clone(&g_c), m.to_owned());
        Box::pin(async move {
          match m.as_str() {
            "init" => {
              let id = (in_c.fetch_add(1, Ordering::SeqCst) + 1) as u64;
              Ok(id.to_le_bytes().to_vec())
            }
            "work" => {
              let barrier = g_c.lock().unwrap().clone();
              if let Some(b) = barrier {
                b.wait().await;
              }
              Ok(p)
            }
            "dispose" => {
              di_c.fetch_add(1, Ordering::SeqCst);
              Ok(vec![])
            }
            other => Err(other.to_owned()),
          }
        })
      })),
    )
    .unwrap();
  let limits = WasmResourceLimits { max_concurrent_instances: Some(2), idle_ttl: Some(Duration::from_secs(5)), max_call_duration: None, ..Default::default() };
  let loader = permissive_loader(limits).with_allowed_inject(["pool_probe"]);
  let (fiber, handle, _) = mount_active(&ctx, &loader, "lifo-idle-evict", build_pool_probe_plugin_wasm(), Inject::from(["pool_probe"]), None, None).await;
  let (r1, r2) = tokio::join!(handle.call_service_bytes("s", "work", b"concurrent"), handle.call_service_bytes("s", "work", b"concurrent"));
  r1.unwrap();
  r2.unwrap();
  *gate.lock().unwrap() = None;
  assert_eq!((inits.load(Ordering::SeqCst), disposes.load(Ordering::SeqCst)), (2, 0));
  tokio::time::advance(Duration::from_secs(3)).await;
  handle.call_service_bytes("s", "work", b"hot").await.unwrap();
  assert_eq!((inits.load(Ordering::SeqCst), disposes.load(Ordering::SeqCst)), (2, 0));
  tokio::time::advance(Duration::from_secs(3)).await;
  handle.call_service_bytes("s", "work", b"hot-again").await.unwrap();
  assert_eq!((inits.load(Ordering::SeqCst), disposes.load(Ordering::SeqCst)), (2, 1));
  fiber.dispose().await.unwrap();
  assert_eq!(disposes.load(Ordering::SeqCst), 2);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inline_checkin_disposal_releases_permit_and_interrupts_on_fiber_dispose() {
  let (ctx, disp_entered) = (Context::new(), Arc::new(Notify::new()));
  let (disp_release_tx, disp_release_rx) = tokio::sync::watch::channel(false);
  let de = Arc::clone(&disp_entered);
  ctx
    .provide_named(
      "chk_disp_gate",
      Arc::new(WasmRpcService::new("chk_disp_gate", move |_, _| {
        let de = Arc::clone(&de);
        let mut rx = disp_release_rx.clone();
        Box::pin(async move {
          de.notify_one();
          tokio::time::timeout(Duration::from_secs(10), rx.wait_for(|&v| v)).await.expect("release chk_disp_gate").expect("disp_release_tx open");
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  let gated_disp_wasm = compile_plugin(
    "chk-disp-gated",
    PluginSpec {
      pages: 2,
      host_call: true,
      defs: r#"(data (i32.const 64) "chk_disp_gate") (data (i32.const 128) "wait") (data (i32.const 160) "ok")"#,
      on_call: "(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 160)) (i32.store (i32.const 264) (i32.const 2)) (i32.const 256)",
      dispose: "(call $host_call (i32.const 64) (i32.const 13) (i32.const 128) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 320))",
      ..Default::default()
    },
  );
  let limits = WasmResourceLimits {
    max_concurrent_instances: Some(1),
    max_invocations_per_instance: Some(1),
    max_call_duration: None,
    dispose_fuel: None,
    epoch_tick_interval: Some(Duration::from_millis(5)),
    epoch_deadline: None,
    ..Default::default()
  };
  let loader = permissive_loader(limits).with_allowed_inject(["chk_disp_gate"]);
  let (fiber, handle, _) = mount_active(&ctx, &loader, "chk-disp-gated", gated_disp_wasm, Inject::from_names(["chk_disp_gate"]), None, None).await;
  let h1 = handle.clone();
  let t1 = tokio::spawn(async move { h1.call_service_bytes("s", "one", b"").await });
  tokio::time::timeout(Duration::from_secs(3), disp_entered.notified()).await.expect("first call must enter checkin dispose");
  let h2 = handle.clone();
  let t2 = tokio::spawn(async move { h2.call_service_bytes("s", "two", b"").await });
  tokio::time::timeout(Duration::from_secs(3), disp_entered.notified()).await.expect("second call must run while first is in checkin dispose");
  let _ = disp_release_tx.send(true);
  assert_eq!(tokio::time::timeout(Duration::from_secs(3), t1).await.unwrap().unwrap().unwrap(), b"ok");
  assert_eq!(tokio::time::timeout(Duration::from_secs(3), t2).await.unwrap().unwrap().unwrap(), b"ok");
  fiber.dispose().await.unwrap();
  let spin_entered = Arc::new(Notify::new());
  let se = Arc::clone(&spin_entered);
  ctx
    .provide_named(
      "chk_spin_ready",
      Arc::new(WasmRpcService::new_sync("chk_spin_ready", move |_, _| {
        se.notify_one();
        Ok(vec![])
      })),
    )
    .unwrap();
  let inf_disp_wasm = compile_plugin(
    "chk-disp-inf",
    PluginSpec {
      pages: 2,
      host_call: true,
      defs: r#"(data (i32.const 64) "chk_spin_ready") (data (i32.const 128) "go") (data (i32.const 160) "ok")"#,
      on_call: "(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 160)) (i32.store (i32.const 264) (i32.const 2)) (i32.const 256)",
      dispose: "(call $host_call (i32.const 64) (i32.const 14) (i32.const 128) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 320)) (loop $spin (br $spin))",
      ..Default::default()
    },
  );
  let inf_loader = permissive_loader(WasmResourceLimits {
    max_concurrent_instances: Some(1),
    max_invocations_per_instance: Some(1),
    max_call_duration: None,
    dispose_fuel: None,
    epoch_tick_interval: Some(Duration::from_millis(5)),
    epoch_deadline: None,
    ..Default::default()
  })
  .with_allowed_inject(["chk_spin_ready"]);
  let (fiber_inf, handle_inf, _) = mount_active(&ctx, &inf_loader, "chk-disp-inf", inf_disp_wasm.clone(), Inject::from_names(["chk_spin_ready"]), None, None).await;
  let h_inf = handle_inf.clone();
  let call_task = tokio::spawn(async move { h_inf.call_service_bytes("s", "spin", b"").await });
  tokio::time::timeout(Duration::from_secs(3), spin_entered.notified()).await.expect("call must enter infinite checkin dispose");
  tokio::time::timeout(Duration::from_secs(3), fiber_inf.dispose()).await.expect("fiber.dispose() must not hang on infinite checkin dispose").unwrap();
  assert_eq!(tokio::time::timeout(Duration::from_secs(3), call_task).await.expect("call must return after checkin dispose abort").unwrap().unwrap(), b"ok");
  let bounded_loader = permissive_loader(WasmResourceLimits {
    max_concurrent_instances: Some(1),
    max_invocations_per_instance: Some(1),
    max_call_duration: Some(Duration::from_millis(80)),
    dispose_fuel: None,
    epoch_tick_interval: Some(Duration::from_millis(5)),
    epoch_deadline: None,
    ..Default::default()
  })
  .with_allowed_inject(["chk_spin_ready"]);
  let (fiber_b, handle_b, _) = mount_active(&ctx, &bounded_loader, "chk-disp-bounded", inf_disp_wasm, Inject::from_names(["chk_spin_ready"]), None, None).await;
  let res = tokio::time::timeout(Duration::from_secs(3), handle_b.call_service_bytes("s", "bounded", b"")).await.expect("bounded checkin dispose must finish within deadline").unwrap();
  assert_eq!(res, b"ok");
  fiber_b.dispose().await.unwrap();
}
#[tokio::test]
async fn wasmtime_disk_compilation_cache_persists_across_loader_restarts() {
  let (cache_dir, wasm) = (TempDir::new("wasmtime-disk-cache"), build_static_plugin_wasm(&[], &[]));
  let limits1 = WasmResourceLimits { enable_compilation_cache: true, compilation_cache_dir: Some(cache_dir.path().to_path_buf()), ..Default::default() };
  let loader1 = permissive_loader(limits1);
  assert_eq!(loader1.compilation_cache_dir(), Some(cache_dir.path()));
  let _compiled1 = compile_bytes(&loader1, "disk-cache-probe", wasm.clone(), CompileOptions::default()).await.expect("first compile");
  assert!(loader1.compilation_cache_misses() >= 1, "first compile should populate the disk cache");
  drop(loader1);
  let limits2 = WasmResourceLimits { enable_compilation_cache: true, compilation_cache_dir: Some(cache_dir.path().to_path_buf()), ..Default::default() };
  let loader2 = permissive_loader(limits2);
  let _compiled2 = compile_bytes(&loader2, "disk-cache-probe", wasm, CompileOptions::default()).await.expect("second compile");
  assert!(loader2.compilation_cache_hits() >= 1, "restarted loader must reuse cached compiled artifact from disk (hits={})", loader2.compilation_cache_hits());
}
#[tokio::test]
async fn strict_trust_rejects_stripped_or_missing_manifest_after_signed_compile() {
  let (kp, wasm) = (MlDsa65Keypair::generate().unwrap(), minimal_bytes(11));
  let signed_manifest = WasmPluginManifest::new("strict-signed-manifest").with_inject(["kv"]).with_wasi(WasmWasiPolicy::new().with_stdout(true));
  let (env, loader) = (cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), &wasm, Some("strict-signed-manifest".into()), Some(&signed_manifest)).unwrap(), trusted_loader(&kp));
  let compiled_detached = compile_bytes(&loader, "strict-signed-manifest", wasm.clone(), CompileOptions::default().with_envelope(env.clone()).with_manifest(signed_manifest.clone()))
    .await
    .expect("compile with valid signed envelope");
  assert!(compiled_detached.verified_manifest_digest().is_some());
  let err_missing = loader.into_component(compiled_detached.clone(), ComponentOptions::default()).err().expect("missing manifest must fail under Strict");
  assert!(matches!(err_missing, WasmHostError::UnsignedPluginRejected { .. }), "expected UnsignedPluginRejected, got {err_missing:?}");
  let stripped = WasmPluginManifest::new("strict-signed-manifest");
  let err_stripped = loader.into_component(compiled_detached.clone(), ComponentOptions::new().with_manifest(stripped.clone())).err().expect("stripped manifest must fail under Strict");
  assert!(matches!(err_stripped, WasmHostError::DigestMismatch { .. } | WasmHostError::UnsignedPluginRejected { .. }), "expected DigestMismatch or UnsignedPluginRejected, got {err_stripped:?}");
  loader.into_component(compiled_detached, ComponentOptions::new().with_manifest(signed_manifest.clone())).expect("original signed manifest must succeed");
  let signed_inline_manifest = with_inline_sig(&kp, &wasm, signed_manifest);
  let compiled_re = compile_bytes(&loader, "strict-signed-manifest", wasm, CompileOptions::default().with_envelope(env).with_manifest(signed_inline_manifest.clone())).await.expect("recompile");
  assert!(matches!(loader.into_component(compiled_re.clone(), ComponentOptions::default()), Err(WasmHostError::UnsignedPluginRejected { .. })));
  assert!(matches!(
    loader.into_component(compiled_re.clone(), ComponentOptions::new().with_manifest(stripped)),
    Err(WasmHostError::DigestMismatch { .. } | WasmHostError::UnsignedPluginRejected { .. })
  ));
  loader.into_component(compiled_re, ComponentOptions::new().with_manifest(signed_inline_manifest)).expect("original signed manifest with inline sig must succeed");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loader_component_cache_zero_cap_lru_order_and_concurrent_invalidation() {
  let (wasm_a, wasm_b, wasm_c) = (minimal_bytes(101), minimal_bytes(102), minimal_bytes(103));
  let loader_zero = permissive_loader(WasmResourceLimits { max_cached_components: 0, ..Default::default() });
  let z1 = compile_bytes(&loader_zero, "z-a", wasm_a.clone(), CompileOptions::default()).await.unwrap();
  assert_eq!(loader_zero.cached_component_count(), 0);
  let z2 = compile_bytes(&loader_zero, "z-a", wasm_a.clone(), CompileOptions::default()).await.unwrap();
  assert_eq!((loader_zero.cached_component_count(), loader_zero.evict_cached_component(&wasm_a)), (0, false), "max_cached_components=0 must not cache");
  assert_eq!(z1.digest(), z2.digest());
  let loader_lru = permissive_loader(WasmResourceLimits { max_cached_components: 2, ..Default::default() });
  let a1 = compile_bytes(&loader_lru, "lru-a", wasm_a.clone(), CompileOptions::default()).await.unwrap();
  let b1 = compile_bytes(&loader_lru, "lru-b", wasm_b.clone(), CompileOptions::default()).await.unwrap();
  assert_eq!(loader_lru.cached_component_count(), 2);
  let a2 = compile_bytes(&loader_lru, "lru-a", wasm_a.clone(), CompileOptions::default()).await.unwrap();
  let a3 = compile_bytes(&loader_lru, "lru-a", wasm_a.clone(), CompileOptions::default()).await.unwrap();
  assert_eq!(loader_lru.cached_component_count(), 2);
  assert_eq!((a1.digest(), a1.digest()), (a2.digest(), a3.digest()));
  let _c1 = compile_bytes(&loader_lru, "lru-c", wasm_c.clone(), CompileOptions::default()).await.unwrap();
  assert_eq!(loader_lru.cached_component_count(), 2);
  assert!(!loader_lru.evict_cached_component(&wasm_b), "B must have been evicted as LRU when C was inserted");
  let a4 = compile_bytes(&loader_lru, "lru-a", wasm_a.clone(), CompileOptions::default()).await.unwrap();
  assert_eq!(a1.digest(), a4.digest());
  assert!(loader_lru.evict_cached_component(&wasm_a), "A must still be cached after C evicted B");
  let b2 = compile_bytes(&loader_lru, "lru-b", wasm_b.clone(), CompileOptions::default()).await.unwrap();
  assert_eq!(b1.digest(), b2.digest());
  assert_eq!(loader_lru.cached_component_count(), 2);
  assert!(loader_lru.evict_cached_component(&wasm_b));
  assert_eq!(loader_lru.cached_component_count(), 1);
  let b3 = compile_bytes(&loader_lru, "lru-b", wasm_b.clone(), CompileOptions::default()).await.unwrap();
  assert_eq!(loader_lru.cached_component_count(), 2);
  assert_eq!(b2.digest(), b3.digest());
  let loader_race = permissive_loader(WasmResourceLimits { max_cached_components: 2, ..Default::default() });
  let mut tasks = Vec::new();
  for i in 0..8usize {
    let (l, wa, wb) = (loader_race.clone(), wasm_a.clone(), wasm_b.clone());
    tasks.push(tokio::spawn(async move {
      for round in 0..8usize {
        let bytes = if (i + round) % 2 == 0 { wa.clone() } else { wb.clone() };
        compile_bytes(&l, "race", bytes, CompileOptions::default()).await.unwrap();
        if round % 3 == 0 {
          l.evict_cached_component(&wa);
        } else if round % 5 == 0 {
          l.clear_component_cache();
        }
      }
    }));
  }
  for t in tasks {
    tokio::time::timeout(Duration::from_secs(15), t).await.expect("concurrent cache stress must not deadlock").unwrap();
  }
  loader_race.clear_component_cache();
  assert_eq!(loader_race.cached_component_count(), 0);
  assert!(!loader_race.evict_cached_component(&wasm_a));
  let _ = compile_bytes(&loader_race, "after-clear", wasm_a.clone(), CompileOptions::default()).await.unwrap();
  assert_eq!(loader_race.cached_component_count(), 1);
  assert!(loader_race.evict_cached_component(&wasm_a), "clear_component_cache must allow repopulation");
}

#[tokio::test]
async fn loader_component_cache_prunes_reverse_index_on_eviction_reinsert_and_invalidation() {
  use crate::common::OK_UNIT_WAT;
  use cordis_package_wasm::WasmComponentDependency;

  let leaf_wasm = wat::parse_str(
    r#"(component
      (core module $m (func (export "base-val") (result i32) (i32.const 20)))
      (core instance $i (instantiate $m))
      (func $base_val (result u32) (canon lift (core func $i "base-val")))
      (instance $exp (export "base-val" (func $base_val)))
      (export "acme:test/base@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse leaf component");

  let composed_root = |addend: u32| {
    let mem = mem_mod_wat(2, 4096, "");
    let wat = format!(
      r#"(component
        (import "acme:test/base@0.1.0" (instance $base
          (export "base-val" (func (result u32)))
        ))
        (alias export $base "base-val" (func $base_val_f))
        (core func $c_base_val (canon lower (func $base_val_f)))
        {mem}
        (core module $guest
          (import "m" "memory" (memory 1))
          (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
          (import "base" "base-val" (func $base_val (result i32)))
          (func $ok_unit (result i32) {OK_UNIT_WAT})
          (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
          (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
          (func (export "dispose"))
          (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
            (i32.store (i32.const 2048) (i32.add (call $base_val) (i32.const {addend})))
            (i32.store8 (i32.const 512) (i32.const 0))
            (i32.store (i32.const 516) (i32.const 2048))
            (i32.store (i32.const 520) (i32.const 4))
            (i32.const 512))
        )
        (core instance $impl_inst (instantiate $guest
          (with "m" (instance $mem_inst))
          (with "base" (instance (export "base-val" (func $c_base_val))))
        ))
        {GUEST_LIFTS_AND_EXPORT_WAT}
      )"#
    );
    wat::parse_str(&wat).expect("parse composed root component")
  };

  let roots: Vec<Vec<u8>> = (1..=6u32).map(composed_root).collect();

  // 1. Compiling more composed components than cache capacity keeps `by_component` strictly bounded.
  let loader = permissive_loader(WasmResourceLimits { max_cached_components: 2, ..Default::default() }).with_dependency(WasmComponentDependency::new("leaf", leaf_wasm.clone()));
  compile_bytes(&loader, "root-1", roots[0].clone(), CompileOptions::default()).await.expect("compile root 1");
  assert_eq!(loader.cached_component_count(), 1);
  assert_eq!(loader.cached_component_reverse_index_counts(), (2, 2));

  for (idx, root) in roots.iter().enumerate().skip(1) {
    compile_bytes(&loader, &format!("root-{}", idx + 1), root.clone(), CompileOptions::default()).await.expect("compile composed root");
    assert_eq!(loader.cached_component_count(), 2);
    assert_eq!(loader.cached_component_reverse_index_counts(), (3, 4), "reverse index must stay bounded at 2 active roots + 1 shared dep bucket after root {}", idx + 1);
  }

  // Evicted entries must already be pruned from both LRU and reverse index.
  for evicted in &roots[..4] {
    assert!(!loader.evict_cached_component(evicted), "LRU-evicted root must not remain in cache or reverse index");
  }
  assert_eq!(loader.cached_component_count(), 2);
  assert_eq!(loader.cached_component_reverse_index_counts(), (3, 4));

  // Evicting one active composed entry removes only its root bucket and its link from the shared dependency bucket.
  assert!(loader.evict_cached_component(&roots[4]));
  assert_eq!(loader.cached_component_count(), 1);
  assert_eq!(loader.cached_component_reverse_index_counts(), (2, 2));

  // Evicting the shared dependency invalidates the remaining active dependent and cleans up all empty buckets.
  assert!(loader.evict_cached_component(&leaf_wasm));
  assert_eq!(loader.cached_component_count(), 0);
  assert_eq!(loader.cached_component_reverse_index_counts(), (0, 0));

  // 2. Re-inserting an existing composite key prunes old reverse links cleanly without disturbing shared entries.
  compile_bytes(&loader, "re-1", roots[0].clone(), CompileOptions::default()).await.expect("compile re-1");
  compile_bytes(&loader, "re-2", roots[1].clone(), CompileOptions::default()).await.expect("compile re-2");
  assert_eq!(loader.cached_component_count(), 2);
  assert_eq!(loader.cached_component_reverse_index_counts(), (3, 4));

  let new_dep = blake3_hash(b"replacement-dep-digest");
  assert!(loader.reinsert_cached_component_for_test(&roots[0], &[blake3_hash(&roots[0]), new_dep, new_dep]));
  assert_eq!(loader.cached_component_count(), 2);
  assert_eq!(loader.cached_component_reverse_index_counts(), (4, 4), "re-insert must deduplicate and prune old leaf link for roots[0] while keeping roots[1]");

  // Evicting `leaf_wasm` must invalidate only `roots[1]`, leaving `roots[0]` intact and deleting empty buckets.
  assert!(loader.evict_cached_component(&leaf_wasm));
  assert_eq!(loader.cached_component_count(), 1);
  assert_eq!(loader.cached_component_reverse_index_counts(), (2, 2));
  assert!(!loader.evict_cached_component(&leaf_wasm));

  // Re-inserting `roots[0]` with only its own root digest must delete the now-empty `new_dep` bucket.
  assert!(loader.reinsert_cached_component_for_test(&roots[0], &[blake3_hash(&roots[0])]));
  assert_eq!(loader.cached_component_count(), 1);
  assert_eq!(loader.cached_component_reverse_index_counts(), (1, 1));
  assert!(!loader.evict_cached_component(b"replacement-dep-digest"));
  assert_eq!(loader.cached_component_count(), 1);

  assert!(loader.evict_cached_component(&roots[0]));
  assert_eq!(loader.cached_component_count(), 0);
  assert_eq!(loader.cached_component_reverse_index_counts(), (0, 0));

  // 3. `evict_by_digest` invalidates multiple active dependents and cleans up their buckets even when unrelated entries remain.
  let multi_loader = permissive_loader(WasmResourceLimits { max_cached_components: 4, ..Default::default() }).with_dependency(WasmComponentDependency::new("leaf", leaf_wasm.clone()));
  compile_bytes(&multi_loader, "m-1", roots[0].clone(), CompileOptions::default()).await.expect("compile m-1");
  compile_bytes(&multi_loader, "m-2", roots[1].clone(), CompileOptions::default()).await.expect("compile m-2");
  compile_bytes(&multi_loader, "m-3", roots[2].clone(), CompileOptions::default()).await.expect("compile m-3");
  let other_dep = blake3_hash(b"other-dep-digest");
  assert!(multi_loader.reinsert_cached_component_for_test(&roots[2], &[blake3_hash(&roots[2]), other_dep]));
  assert_eq!(multi_loader.cached_component_count(), 3);
  assert_eq!(multi_loader.cached_component_reverse_index_counts(), (5, 6));

  // Evicting `leaf_wasm` removes `roots[0]` and `roots[1]` and deletes `leaf`, `roots[0]`, and `roots[1]` buckets while preserving `roots[2]`.
  assert!(multi_loader.evict_cached_component(&leaf_wasm));
  assert_eq!(multi_loader.cached_component_count(), 1);
  assert_eq!(multi_loader.cached_component_reverse_index_counts(), (2, 2));
  assert!(multi_loader.evict_cached_component(b"other-dep-digest"));
  assert_eq!(multi_loader.cached_component_count(), 0);
  assert_eq!(multi_loader.cached_component_reverse_index_counts(), (0, 0));
}

#[tokio::test]
async fn wasi_fuel_reconciliation_prevents_combined_overrun_and_reports_exact_metrics() {
  let ctx = Context::new();
  // Component with 3 modes in on-event topic:
  // 'a' = WASM loop (~40k fuel) THEN wasi:clocks/monotonic-clock.now (60k WASI fuel)
  // 'b' = wasi:clocks/monotonic-clock.now (60k WASI fuel) THEN WASM loop (~40k fuel)
  // 'c' = wasi:clocks/monotonic-clock.now + tiny loop (within 100k budget)
  let mem_mod = mem_mod_wat(1, 4096, "");
  let wat = format!(
    r#"
    (component
      (import "wasi:clocks/monotonic-clock@0.2.0" (instance $clk
        (export "now" (func (result u64)))
      ))
      {mem_mod}
      (alias export $clk "now" (func $now_fn))
      (core func $f_now (canon lower (func $now_fn)))
      (core module $m
        (import "env" "memory" (memory 1))
        (import "c" "now" (func $now (result i64)))
        (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (local $mode i32) (local $i i32)
          (local.set $mode (i32.load8_u (local.get 0)))
          (if (i32.eq (local.get $mode) (i32.const 97)) (then
            (loop $l1 (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l1 (i32.lt_u (local.get $i) (i32.const 12000))))
            (drop (call $now))
            (return (i32.const 0))
          ))
          (if (i32.eq (local.get $mode) (i32.const 98)) (then
            (drop (call $now))
            (loop $l2 (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l2 (i32.lt_u (local.get $i) (i32.const 12000))))
            (return (i32.const 0))
          ))
          (drop (call $now))
          (loop $l3 (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l3 (i32.lt_u (local.get $i) (i32.const 200))))
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $impl_inst (instantiate $m
        (with "env" (instance (export "memory" (memory $memory))))
        (with "c" (instance (export "now" (func $f_now))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )
  "#
  );
  let wasm = wat::parse_str(&wat).expect("parse wasi fuel wat");

  // 1. Both WASM-then-WASI ('a') and WASI-then-WASM ('b') must trap with OutOfFuel at 100_000.
  for mode in ["a", "b"] {
    let loader = permissive_loader(WasmResourceLimits { initial_fuel: Some(100_000), host_call_fuel_cost: Some(60_000), epoch_deadline: None, epoch_tick_interval: None, ..Default::default() });
    let (fiber, handle, obs) = mount_active(&ctx, &loader, "wasi-fuel", wasm.clone(), Inject::default(), None, None).await;
    let err = handle.call_event(mode, vec![]).await.expect_err(&format!("mode {mode} must trap with OutOfFuel"));
    assert_eq!(err.trap_kind(), Some(&WasmTrapKind::OutOfFuel { budget: Some(100_000) }), "mode {mode} unexpected error: {err}");
    assert_eq!(obs.last_fuel_consumed(), 100_000, "mode {mode} reconciled OutOfFuel must report exact 100_000 budget");
    fiber.dispose().await.unwrap();
  }

  // 2. Within-budget call succeeds and reports combined WASM + WASI fuel.
  let ok_loader = permissive_loader(WasmResourceLimits { initial_fuel: Some(100_000), host_call_fuel_cost: Some(25_000), epoch_deadline: None, epoch_tick_interval: None, ..Default::default() });
  let (f_ok, h_ok, o_ok) = mount_active(&ctx, &ok_loader, "wasi-fuel-ok", wasm.clone(), Inject::default(), None, None).await;
  h_ok.call_event("c", vec![]).await.expect("within-budget call must succeed");
  let used = o_ok.last_fuel_consumed();
  assert!(used > 25_000 && used < 100_000, "expected combined WASM+WASI fuel in (25_000, 100_000), got {used}");
  f_ok.dispose().await.unwrap();

  // 3. Unbounded (initial_fuel: None) still reports combined WASM + WASI fuel accurately.
  let unb_loader = permissive_loader(WasmResourceLimits { initial_fuel: None, host_call_fuel_cost: Some(30_000), epoch_deadline: None, epoch_tick_interval: None, ..Default::default() });
  let (f_unb, h_unb, o_unb) = mount_active(&ctx, &unb_loader, "wasi-fuel-unb", wasm, Inject::default(), None, None).await;
  h_unb.call_event("c", vec![]).await.expect("unbounded call must succeed");
  assert!(o_unb.last_fuel_consumed() > 30_000, "unbounded call must include WASI fuel, got {}", o_unb.last_fuel_consumed());
  f_unb.dispose().await.unwrap();
}

#[tokio::test]
async fn wire_rehomes_shared_listener_across_distinct_live_subscribers() {
  use cordis_package_wasm::WasmEventEnvelope;

  let build_two_topic_sub_wasm = |t1: &str, t2: &str, svc: &str| {
    let mut off = 256usize;
    let mut data = String::new();
    let mut add = |s: &str| {
      let ptr = off;
      data.push_str(&format!("(data (i32.const {ptr}) \"{s}\") "));
      off += s.len() + 4;
      (ptr, s.len())
    };
    let (p1, l1) = add(t1);
    let (p2, l2) = add(t2);
    let (ps, ls) = add(svc);
    let (pm, lm) = add("rec");
    let mem_mod = mem_mod_wat(1, 4096, &data);
    let wat = format!(
      r#"(component
        (import "cordis:plugin/host@1.0.0" (instance $host
          (export "subscribe" (func (param "topic" string) (result (result (error string)))))
          (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
        ))
        {mem_mod}
        (alias export $host "subscribe" (func $sub_fn))
        (alias export $host "call" (func $call_fn))
        (core func $c_sub (canon lower (func $sub_fn) (memory $memory) (realloc $realloc)))
        (core func $c_call (canon lower (func $call_fn) (memory $memory) (realloc $realloc)))
        (core module $m
          (import "env" "memory" (memory 1))
          (import "env" "sub" (func $sub (param i32 i32 i32)))
          (import "env" "call" (func $call (param i32 i32 i32 i32 i32 i32 i32)))
          (func (export "apply") (param i32 i32) (result i32)
            (call $sub (i32.const {p1}) (i32.const {l1}) (i32.const 64))
            (call $sub (i32.const {p2}) (i32.const {l2}) (i32.const 64))
            (i32.store (i32.const 0) (i32.const 0)) (i32.const 0))
          (func (export "dispose"))
          (func (export "on-event") (param $tp i32) (param $tl i32) (param $pp i32) (param $pl i32) (result i32)
            (call $call (i32.const {ps}) (i32.const {ls}) (i32.const {pm}) (i32.const {lm}) (local.get $pp) (local.get $pl) (i32.const 128))
            (i32.store (i32.const 0) (i32.const 0)) (i32.const 0))
          (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
            (i32.store (i32.const 0) (i32.const 0)) (i32.store (i32.const 4) (i32.const 0)) (i32.store (i32.const 8) (i32.const 0)) (i32.const 0))
        )
        (core instance $impl_inst (instantiate $m (with "env" (instance (export "memory" (memory $memory)) (export "sub" (func $c_sub)) (export "call" (func $c_call))))))
        {GUEST_LIFTS_AND_EXPORT_WAT}
      )"#
    );
    wat::parse_str(&wat).expect("parse two-topic sub wat")
  };

  let ctx = Context::new();
  let (rec_tx, mut rec_rx) = mpsc::unbounded_channel::<Vec<u8>>();
  let rec_svc = Arc::new(WasmRpcService::new("sink", move |_method, payload| {
    let tx = rec_tx.clone();
    Box::pin(async move {
      let _ = tx.send(payload);
      Ok(Vec::new())
    })
  }));
  ctx.provide_named("sink", Arc::clone(&rec_svc)).unwrap();
  let wire = Wire::for_context(&ctx).unwrap();
  wire.try_serve(0, "sink", rec_svc).unwrap();

  let loader = permissive_loader(WasmResourceLimits::default()).with_allowed_inject(["sink"]).with_allowed_events(["t:shared", "t:a_only", "t:b_only"]);
  let inj = Inject::from_names(["sink"]);
  // Plugin A owns the shared WasmEvent listener and subscribes to two topics ("t:shared" and "t:a_only").
  let (fa, _, _) = mount_active(&ctx, &loader, "owner-a", build_two_topic_sub_wasm("t:shared", "t:a_only", "sink"), inj.clone(), None, None).await;
  // Plugin B subscribes to "t:shared" (same-topic) and "t:b_only" (cross-topic).
  let (fb, _, _) = mount_active(&ctx, &loader, "sub-b", build_two_topic_sub_wasm("t:shared", "t:b_only", "sink"), inj, None, None).await;
  assert_eq!(ctx.listener_count_of::<WasmEvent>(), 1);

  // Dispose multi-topic listener owner A: shared listener must rehome onto live fiber B.
  fa.dispose().await.unwrap();
  assert_eq!(ctx.listener_count_of::<WasmEvent>(), 1, "shared listener must stay active on live subscriber B");

  // External WasmEvent delivery on both same-topic ("t:shared") and cross-topic ("t:b_only") must reach B.
  for (topic, payload) in [("t:shared", b"same-topic".to_vec()), ("t:b_only", b"cross-topic".to_vec())] {
    ctx.emit::<WasmEvent>(&WasmEventEnvelope { event_name: topic.to_owned(), payload: Arc::from(payload.clone()), hops: 0 }).unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), rec_rx.recv()).await.expect("event delivery timeout").expect("channel open");
    assert_eq!(got, payload, "external WasmEvent on {topic} must reach rehomed subscriber B");
  }

  fb.dispose().await.unwrap();
  assert_eq!(ctx.listener_count_of::<WasmEvent>(), 0, "shared listener must drop to 0 after all subscribers dispose");
}

#[tokio::test]
async fn wire_created_from_non_root_anchors_on_first_root_lookup() {
  let root_ctx = Context::new();
  let loader = permissive_loader(WasmResourceLimits::default());
  let ok_wasm = common::build_plugin(1);

  // 1. Mount plugin 1 (non-root child fiber) BEFORE root has ever touched Wire::for_context.
  let (f1, _, _) = mount_active(&root_ctx, &loader, "first-non-root", ok_wasm.clone(), Inject::default(), None, None).await;

  // 2. Register a host RPC service on the root context via Wire::for_context(&root_ctx).
  //    This must anchor the cached Wire onto root_ctx even though the non-root plugin created it first.
  {
    let root_wire = Wire::for_context(&root_ctx).unwrap();
    let svc = WasmRpcService::new("host-svc", |_m, p| Box::pin(async move { Ok(p) }));
    root_wire.try_serve(0, "host-svc", Arc::new(svc)).unwrap();
  }

  // 3. Dispose plugin 1 so no non-root handle holds the Wire anymore.
  f1.dispose().await.unwrap();

  // 4. Mount plugin 2 and verify the same Wire and its host RPC service survived.
  let (f2, _, _) = mount_active(&root_ctx, &loader, "second-plugin", ok_wasm, Inject::default(), None, None).await;
  let wire_after = Wire::for_context(&root_ctx).unwrap();
  let svc = wire_after.get_service("host-svc").expect("host RPC service must survive after first non-root plugin drops");
  let echo = svc.call("ping", b"alive".to_vec()).await.unwrap();
  assert_eq!(echo, b"alive");
  f2.dispose().await.unwrap();
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn fs_rpc_zero_length_read_file_range_rejects_non_files() {
  let fs = Fs::new();
  let _m = fs.mount("mem:///", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all(Url::parse("mem:///sandbox/subdir/").unwrap()).await.unwrap();
  fs.write_file(Url::parse("mem:///sandbox/hello.txt").unwrap(), cordis_fs::WriteSource::Bytes(b"hello".to_vec())).await.unwrap();
  let (svc, caller) = (fs_rpc_service(WasmFsScope::new(fs.clone(), Url::parse("mem:///sandbox/").unwrap()).unwrap()), WasmRpcCallerContext::host());

  // Subdirectory without trailing slash must be rejected.
  let err_no_slash = rpc_call::<_, ReadFileRangeResponse>(&svc, &caller, "read_file_range", &ReadFileRangeRequest { path: "subdir".into(), offset: 0, length: 0 }).await.unwrap_err();
  assert!(err_no_slash.contains("cannot read directory"), "unexpected error: {err_no_slash}");

  // Subdirectory with trailing slash must be rejected.
  let err_slash = rpc_call::<_, ReadFileRangeResponse>(&svc, &caller, "read_file_range", &ReadFileRangeRequest { path: "subdir/".into(), offset: 0, length: 0 }).await.unwrap_err();
  assert!(err_slash.contains("cannot read directory"), "unexpected error: {err_slash}");

  // Regular file at offset 0 (not EOF) and at/past EOF.
  let r0: ReadFileRangeResponse = rpc_call(&svc, &caller, "read_file_range", &ReadFileRangeRequest { path: "hello.txt".into(), offset: 0, length: 0 }).await.unwrap();
  assert!(r0.data.is_empty() && !r0.eof);
  let r_eof: ReadFileRangeResponse = rpc_call(&svc, &caller, "read_file_range", &ReadFileRangeRequest { path: "hello.txt".into(), offset: 5, length: 0 }).await.unwrap();
  assert!(r_eof.data.is_empty() && r_eof.eof);

  // Symlink target on local filesystem must be rejected with escapes error.
  #[cfg(unix)]
  {
    let tmp = TempDir::new("fs-zero-range-symlink");
    let root = tmp.path().join("sandbox");
    std::fs::create_dir_all(root.join("subdir")).unwrap();
    std::fs::write(root.join("target.txt"), b"data").unwrap();
    symlink(root.join("target.txt"), root.join("link.txt")).unwrap();
    let local_fs = Fs::new();
    let root_url = Url::from_directory_path(&root).unwrap();
    let _lm = local_fs.mount(root_url.as_str(), Arc::new(cordis_fs::LocalFs::new())).unwrap();
    let local_svc = fs_rpc_service(WasmFsScope::new(local_fs, root_url).unwrap());

    let local_dir_err = rpc_call::<_, ReadFileRangeResponse>(&local_svc, &caller, "read_file_range", &ReadFileRangeRequest { path: "subdir".into(), offset: 0, length: 0 }).await.unwrap_err();
    assert!(local_dir_err.contains("cannot read directory"), "unexpected local dir error: {local_dir_err}");

    let link_err = rpc_call::<_, ReadFileRangeResponse>(&local_svc, &caller, "read_file_range", &ReadFileRangeRequest { path: "link.txt".into(), offset: 0, length: 0 }).await.unwrap_err();
    assert!(link_err.contains("escapes") || link_err.contains("symlink"), "unexpected symlink error: {link_err}");
  }
}

#[tokio::test(start_paused = true)]
async fn warm_checkout_with_idle_ttl_reuses_before_expiry_and_evicts_after_expiry() {
  let counter_wasm = compile_plugin(
    "ttl-counter",
    PluginSpec {
      defs: "(global $n (mut i32) (i32.const 0))",
      on_call: "(global.set $n (i32.add (global.get $n) (i32.const 1))) (i32.store (i32.const 256) (global.get $n)) (i32.store8 (i32.const 512) (i32.const 0)) (i32.store (i32.const 516) (i32.const 256)) (i32.store (i32.const 520) (i32.const 4)) (i32.const 512)",
      ..Default::default()
    },
  );
  let ctx = Context::new();
  let loader = permissive_loader(WasmResourceLimits { idle_ttl: Some(Duration::from_secs(10)), max_concurrent_instances: Some(1), ..Default::default() });
  let (fiber, handle, _) = mount_active(&ctx, &loader, "ttl-counter", counter_wasm, Inject::default(), None, None).await;

  assert_eq!(handle.call_service("s", "inc", vec![]).await.unwrap(), 1u32.to_le_bytes().to_vec());
  tokio::time::advance(Duration::from_secs(5)).await;
  assert_eq!(handle.call_service("s", "inc", vec![]).await.unwrap(), 2u32.to_le_bytes().to_vec(), "unexpired instance must be reused on warm fast path");
  tokio::time::advance(Duration::from_secs(15)).await;
  assert_eq!(handle.call_service("s", "inc", vec![]).await.unwrap(), 1u32.to_le_bytes().to_vec(), "expired instance must be evicted and replaced");
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn custom_wit_linker_hook_registers_host_interface_and_propagates_errors() {
  use crate::common_wat::OK_UNIT_WAT;
  use cordis_package_wasm::WasmStoreState;
  // 1. Hook error propagates as WasmHostError::Wasmtime.
  let hook_err = WasmPluginLoader::with_defaults().unwrap().with_linker_hook(|_| Err(wasmtime::Error::msg("custom hook failure"))).err().expect("linker hook error must propagate");
  assert!(matches!(hook_err, WasmHostError::Wasmtime(_)), "expected WasmHostError::Wasmtime, got: {hook_err:?}");

  // 2. Register custom WIT interface `acme:custom/math@0.1.0` with `add-with-plugin-len`.
  let loader = permissive_loader(WasmResourceLimits::default())
    .with_linker_hook(|linker| {
      let mut inst = linker.instance("acme:custom/math@0.1.0")?;
      inst.func_wrap("add-with-plugin-len", |store: wasmtime::StoreContextMut<'_, WasmStoreState>, (a, b): (u32, u32)| {
        let name_len = u32::try_from(store.data().plugin_name().len()).unwrap_or(0);
        Ok((a.wrapping_add(b).wrapping_add(name_len),))
      })?;
      Ok(())
    })
    .expect("register custom WIT interface");

  let wat = format!(
    r#"(component
      (import "acme:custom/math@0.1.0" (instance $custom
        (export "add-with-plugin-len" (func (param "a" u32) (param "b" u32) (result u32)))
      ))
      (alias export $custom "add-with-plugin-len" (func $add_fn))
      (core func $c_add (canon lower (func $add_fn)))
      {mem}
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "c" "add" (func $add (param i32 i32) (result i32)))
        (func (export "apply") (param i32 i32) (result i32) {ok})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {ok})
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (i32.store (i32.const 256) (call $add (i32.const 10) (i32.const 25)))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 256))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512)
        )
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "c" (instance (export "add" (func $c_add))))
      ))
      {lifts}
    )"#,
    mem = mem_mod_wat(1, 1024, ""),
    ok = OK_UNIT_WAT,
    lifts = GUEST_LIFTS_AND_EXPORT_WAT,
  );
  let wasm = wat::parse_str(&wat).expect("parse custom WIT component");

  let ctx = Context::new();
  let (fiber, handle, _) = mount_active(&ctx, &loader, "custom-wit", wasm, Inject::default(), None, None).await;
  // 10 + 25 + "custom-wit".len() (10) == 45.
  assert_eq!(handle.call_service("math", "run", vec![]).await.unwrap(), 45u32.to_le_bytes().to_vec());
  fiber.dispose().await.unwrap();
}
