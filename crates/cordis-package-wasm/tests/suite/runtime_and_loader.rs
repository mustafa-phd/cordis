use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cordis_core::{Context, ErrorEvent, EventKey, EventOptions, Fiber, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_integrity::{MlDsa65Keypair, blake3_hash};
use cordis_package_wasm::error::{WasmHostError, WasmLifecycleStage};
use cordis_package_wasm::host::{OutboundHostMatcher, WasmRpcService, Wire, format_capability_denial, format_capability_denial_with_source};
use cordis_package_wasm::limits::{DEFAULT_DISK_CACHE_CLEANUP_INTERVAL, DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT, WasmDiskCacheConfig};
use cordis_package_wasm::signature::{TrustStore, encode_wasm_envelope, sign_wasm_artifact};
use cordis_package_wasm::{
  CapabilitySource, CompileOptions, CompiledWasmPlugin, ComponentOptions, WasmCapabilitySet, WasmEvent, WasmEventEnvelope, WasmInstanceAffinity, WasmLogLevel, WasmLogSink, WasmManifestLimits,
  WasmPluginConfig, WasmPluginHandle, WasmPluginHealth, WasmPluginLoader, WasmPluginManifest, WasmPluginMetricsSnapshot, WasmPluginObserver, WasmResourceLimits, WasmResourceProfile,
  WasmRpcCallerContext, WasmSource, WasmTrapKind, WasmTrustPolicy, WasmWasiPolicy, WasmWasiPreopenDir, WasmWasiPreopenMode, decode_postcard, encode_postcard,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Barrier, Notify, mpsc};
use url::Url;

use crate::common::{
  self, OK_EMPTY_BYTES_WAT, PluginSpec, TempDir, build_event_emit_plugin_wasm_with_payload, build_event_forwarding_plugin_wasm, build_event_pubsub_plugin_wasm, build_gated_loop_plugin_wasm,
  build_plugin, build_prewarm_and_fault_probe_plugin_wasm, build_service_calling_plugin_wasm, build_service_calling_plugin_wasm_with_payload, build_service_dispatch_plugin_wasm,
  build_static_plugin_wasm, compile_plugin, escape_wat_bytes, poll_until, wait_until,
};

// ── Shared helpers ──────────────────────────────────────────────────────────

fn permissive_loader(limits: WasmResourceLimits) -> WasmPluginLoader {
  WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned)
}

fn default_loader() -> WasmPluginLoader {
  WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned)
}

async fn compile_bytes(loader: &WasmPluginLoader, name: &str, bytes: Vec<u8>) -> Result<CompiledWasmPlugin, WasmHostError> {
  loader.compile(WasmSource::Bytes { name: name.to_owned(), bytes }, CompileOptions::default()).await.map(|o| o.unwrap())
}

async fn compile_bytes_opts(loader: &WasmPluginLoader, name: &str, bytes: Vec<u8>, opts: CompileOptions) -> Result<CompiledWasmPlugin, WasmHostError> {
  loader.compile(WasmSource::Bytes { name: name.to_owned(), bytes }, opts).await.map(|o| o.unwrap())
}

async fn compile_file(loader: &WasmPluginLoader, path: impl Into<PathBuf>, opts: CompileOptions) -> Result<CompiledWasmPlugin, WasmHostError> {
  loader.compile(WasmSource::File(path.into()), opts).await.map(|o| o.unwrap())
}

fn opts_manifest(m: WasmPluginManifest) -> CompileOptions {
  CompileOptions { manifest: Some(m), ..CompileOptions::default() }
}

async fn mount_active(ctx: &Context, loader: &WasmPluginLoader, name: &str, wasm: Vec<u8>, inject: Inject, manifest: Option<WasmPluginManifest>) -> (Fiber, WasmPluginHandle, WasmPluginObserver) {
  let compiled = compile_bytes_opts(loader, name, wasm, CompileOptions { manifest: manifest.clone(), ..Default::default() }).await.unwrap();
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, ComponentOptions { inject, manifest, observer: Some(obs.clone()) }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let handle = obs.latest_handle().expect("handle recorded");
  (fiber, handle, obs)
}

fn minimal_bytes(tag: u8) -> Vec<u8> {
  build_static_plugin_wasm(&[tag], &[tag])
}

fn collect_files_recursively(root: &Path) -> Vec<PathBuf> {
  let mut files = Vec::new();
  let mut stack = vec![root.to_path_buf()];
  while let Some(dir) = stack.pop() {
    let Ok(entries) = std::fs::read_dir(&dir) else { continue };
    for entry in entries.flatten() {
      let p = entry.path();
      if p.is_dir() {
        stack.push(p);
      } else if p.is_file() {
        files.push(p);
      }
    }
  }
  files
}

type CapturedLogs = Arc<Mutex<Vec<(String, WasmLogLevel, String)>>>;

fn capture_sink() -> (WasmLogSink, CapturedLogs) {
  let entries = Arc::new(Mutex::new(Vec::new()));
  let ec = Arc::clone(&entries);
  (Arc::new(move |p: &str, l: WasmLogLevel, m: &str| ec.lock().unwrap().push((p.to_owned(), l, m.to_owned()))), entries)
}

fn build_pool_probe_plugin_wasm() -> Vec<u8> {
  let defs = r#"(data (i32.const 64) "pool_probe") (data (i32.const 128) "init") (data (i32.const 144) "work") (data (i32.const 160) "dispose")"#;
  let apply = r#"(local $res_ptr i32)
    (call $host_call (i32.const 64) (i32.const 10) (i32.const 128) (i32.const 4) (local.get $cfg_ptr) (local.get $cfg_len) (i32.const 256))
    (if (i32.eqz (i32.load (i32.const 256))) (then (local.set $res_ptr (i32.load (i32.const 260))) (i64.store (i32.const 1024) (i64.load (local.get $res_ptr)))))
    (i32.const 256)"#;
  let on_call = r#"(if (i32.and (i32.gt_u (local.get $meth_len) (i32.const 0)) (i32.eq (i32.load8_u (local.get $meth_ptr)) (i32.const 0x77)))
    (then (call $host_call (i32.const 64) (i32.const 10) (i32.const 144) (i32.const 4) (i32.const 1024) (i32.const 8) (i32.const 256))))
    (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 1024)) (i32.store (i32.const 264) (i32.const 8)) (i32.const 256)"#;
  let dispose = r#"(call $host_call (i32.const 64) (i32.const 10) (i32.const 160) (i32.const 7) (i32.const 1024) (i32.const 8) (i32.const 256))
    (if (i32.load (i32.const 256)) (then (unreachable)))"#;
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
    r#"(local $m0 i32)
      (if (i32.gt_u (local.get $meth_len) (i32.const 0)) (then
        (local.set $m0 (i32.load8_u (local.get $meth_ptr)))
        (if (i32.eq (local.get $m0) (i32.const 116)) (then (unreachable)))
        (if (i32.eq (local.get $m0) (i32.const 120)) (then (call $host_call (i32.const 64) (i32.const {len}) (i32.const 128) (i32.const 4) (local.get $payload_ptr) (local.get $payload_len) (i32.const 320)) (unreachable)))
        (if (i32.eq (local.get $m0) (i32.const 104)) (then (call $host_call (i32.const 64) (i32.const {len}) (i32.const 128) (i32.const 4) (local.get $payload_ptr) (local.get $payload_len) (i32.const 320))
          (if (i32.gt_u (local.get $payload_len) (i32.const 0)) (then (global.set $state (i32.load8_u (local.get $payload_ptr)))))))
        (if (i32.eq (local.get $m0) (i32.const 115)) (then (if (i32.gt_u (local.get $payload_len) (i32.const 0)) (then (global.set $state (i32.load8_u (local.get $payload_ptr)))))))
      ))
      (global.set $calls (i32.add (global.get $calls) (i32.const 1)))
      (i32.store8 (i32.const 512) (global.get $state)) (i32.store8 (i32.const 513) (global.get $calls))
      (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 512)) (i32.store (i32.const 264) (i32.const 2)) (i32.const 256)"#,
    len = gate_service.len(),
  );
  compile_plugin("stateful-affinity", PluginSpec { pages: 2, host_call: true, defs: &defs, on_call: &on_call, ..Default::default() })
}

// ── 1. Sync unit tests: matchers, caps, wire, limits, recycling, WASI preopen, disk cache config ──

#[test]
fn host_matchers_capabilities_limits_wire_and_config_units() {
  // OutboundHostMatcher: exact, wildcard, scheme, port, IPv6, trailing dot/slash, userinfo smuggling, malformed patterns.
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
    assert!(OutboundHostMatcher::compile([bad]).is_err(), "expected bad pattern rejected: {bad:?}");
  }

  // Wire O(1) service registration, owner-checked unserve, and epoch monotonicity.
  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();
  assert_eq!((wire.service_count(), wire.get_service("demo").is_none()), (0, true));
  let e0 = wire.service_epoch();
  let svc = Arc::new(WasmRpcService::new_sync("demo", |_, p| Ok(p)));
  wire.try_serve(1, "demo", Arc::clone(&svc)).unwrap();
  assert_eq!((wire.service_count(), wire.service_epoch()), (1, e0 + 1));
  assert!(wire.try_serve(2, "demo", Arc::new(WasmRpcService::new_sync("demo", |_, _| Ok(vec![])))).unwrap_err().contains("already registered"));
  assert!(!wire.unserve_owned(2, "demo") && wire.service_epoch() == e0 + 1);
  assert!(wire.unserve_owned(1, "demo") && wire.service_count() == 0 && wire.service_epoch() == e0 + 2);
  assert!(!wire.unserve_owned(1, "demo") && wire.service_epoch() == e0 + 2);

  // Wire publish to WasmEvent listeners (empty skip + 64 KiB payload).
  assert_eq!(wire.publish(&ctx, "empty:topic", b"noop".to_vec(), 0).unwrap(), 0);
  let seen = Arc::new(Mutex::new(Vec::new()));
  let sc = Arc::clone(&seen);
  let disp = ctx
    .events()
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
  assert_eq!(ctx.events().listener_count_of::<WasmEvent>(), 0);

  // Capabilities, caller context defaults, and source-aware denial hints.
  let url = Url::parse("https://api.example.com/v1").unwrap();
  let host = WasmRpcCallerContext::host();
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

  // Limits: max_call_duration clamp, zero epoch_tick_interval, recycling limits & clamping.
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
    assert!(bad.validate().is_err());
  }
  for bad_m in [
    WasmManifestLimits { max_invocations_per_instance: Some(0), ..Default::default() },
    WasmManifestLimits { max_idle_memory_bytes: Some(0), ..Default::default() },
    WasmManifestLimits { idle_ttl_ms: Some(0), ..Default::default() },
  ] {
    assert!(bad_m.validate().is_err());
  }
  let rhost = WasmResourceLimits { max_invocations_per_instance: Some(10), max_idle_memory_bytes: Some(8 * 1024 * 1024), idle_ttl: Some(Duration::from_secs(30)), ..Default::default() };
  let rloosen = rhost
    .apply_manifest_limits(&WasmManifestLimits { max_invocations_per_instance: Some(100), max_idle_memory_bytes: Some(64 * 1024 * 1024), idle_ttl_ms: Some(120_000), ..Default::default() })
    .unwrap();
  assert_eq!((rloosen.max_invocations_per_instance, rloosen.max_idle_memory_bytes, rloosen.idle_ttl), (Some(10), Some(8 * 1024 * 1024), Some(Duration::from_secs(30))));
  let rtight =
    rhost.apply_manifest_limits(&WasmManifestLimits { max_invocations_per_instance: Some(3), max_idle_memory_bytes: Some(2 * 1024 * 1024), idle_ttl_ms: Some(5_000), ..Default::default() }).unwrap();
  assert_eq!((rtight.max_invocations_per_instance, rtight.max_idle_memory_bytes, rtight.idle_ttl), (Some(3), Some(2 * 1024 * 1024), Some(Duration::from_secs(5))));

  // Wire format parity: WasmEventEnvelope & WasmConfigSchema.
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

  // WASI preopen validation & clamping.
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
    assert!(bad.validate().is_err());
  }
  let pdir = TempDir::new("wasi-clamp");
  let hstr = pdir.path().to_string_lossy().into_owned();
  let req = WasmWasiPolicy::new().with_read_write_dir(&hstr, "/data").with_read_write_dir(&hstr, "/unapproved");
  assert_eq!(
    req.clamp_to(&WasmWasiPolicy::new().with_read_only_dir(&hstr, "/data"), false, false, false, false, false, false, 0, 0, 1024, 4096).preopened_dirs,
    vec![WasmWasiPreopenDir { host_path: hstr, guest_path: "/data".into(), mode: WasmWasiPreopenMode::ReadOnly }]
  );
  assert!(req.clamp_to(&WasmWasiPolicy::default(), false, false, false, false, false, false, 0, 0, 1024, 4096).preopened_dirs.is_empty());

  // Disk cache config defaults, toggling, clamping, and Unix directory hardening.
  let dcfg = WasmDiskCacheConfig::default();
  assert!(
    dcfg.enabled
      && dcfg.directory.is_none()
      && dcfg.cleanup_interval == Some(DEFAULT_DISK_CACHE_CLEANUP_INTERVAL)
      && dcfg.files_total_size_soft_limit == Some(DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT)
      && dcfg.fallback_to_memory
  );
  assert!(!WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::disabled()), ..Default::default() }).unwrap().is_disk_cache_active());
  let cdir = TempDir::new("dc-toggle");
  let en = WasmPluginLoader::with_defaults().unwrap().with_disk_cache_dir(cdir.path()).unwrap();
  assert!(en.is_disk_cache_active());
  let off = en.without_disk_cache().unwrap();
  assert!(!off.is_disk_cache_active() && off.disk_cache_config().is_none());
  let hlim = WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(cdir.path())), ..Default::default() };
  assert_eq!(WasmResourceLimits { disk_cache: None, ..Default::default() }.clamp_to(&hlim).disk_cache, hlim.disk_cache);

  #[cfg(unix)]
  {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    let parent = TempDir::new("dc-unix");
    let nested = parent.path().join("nested").join("cache");
    let l0 = WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&nested).fallback_to_memory(false)), ..Default::default() }).unwrap();
    assert!(l0.is_disk_cache_active() && (std::fs::symlink_metadata(&nested).unwrap().mode() & 0o777) == 0o700 && collect_files_recursively(&nested).is_empty());

    let real_t = parent.path().join("real");
    std::fs::create_dir(&real_t).unwrap();
    std::fs::set_permissions(&real_t, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link = parent.path().join("link");
    symlink(&real_t, &link).unwrap();
    let (sink, logs) = capture_sink();
    assert!(
      !WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&link).fallback_to_memory(true)), ..Default::default() })
        .unwrap()
        .with_log_sink(sink)
        .is_disk_cache_active()
    );
    assert!(logs.lock().unwrap().iter().any(|(n, l, _)| n == "wasm.disk_cache" && *l == WasmLogLevel::Warn));
    assert!(matches!(
      WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&link).fallback_to_memory(false)), ..Default::default() }).err().unwrap(),
      WasmHostError::Wasmtime(_)
    ));

    let dangling_t = parent.path().join("missing-t");
    let dangling = parent.path().join("dangling");
    symlink(&dangling_t, &dangling).unwrap();
    assert!(
      WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&dangling).fallback_to_memory(false)), ..Default::default() }).is_err() && !dangling_t.exists()
    );

    for (lbl, mode) in [("world", 0o777), ("group", 0o770)] {
      let d = parent.path().join(lbl);
      std::fs::create_dir(&d).unwrap();
      std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
      assert!(WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&d).fallback_to_memory(false)), ..Default::default() }).is_err());
    }

    let sym_p = parent.path().join("sym-p");
    symlink(&real_t, &sym_p).unwrap();
    let sub = sym_p.join("sub").join("c");
    assert!(WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&sub).fallback_to_memory(false)), ..Default::default() }).unwrap().is_disk_cache_active());
    assert_eq!(std::fs::symlink_metadata(real_t.join("sub").join("c")).unwrap().mode() & 0o777, 0o700);
  }
}

// ── 2. Wire direct, hybrid, recursive, and concurrent event routing ─────────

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
  let loader = default_loader().with_allowed_events(["t:direct", "t:inner"]);
  let (fa, _, _) = mount_active(&ctx, &loader, "da", build_event_pubsub_plugin_wasm("t:direct", "ra"), Inject::from_names(["ra"]), None).await;
  let (fb, _, _) = mount_active(&ctx, &loader, "db", build_event_pubsub_plugin_wasm("t:direct", "rb"), Inject::from_names(["rb"]), None).await;
  assert_eq!((ctx.events().listener_count_of::<WasmEvent>(), wire.topic_count(), wire.publish(&ctx, "unsub", vec![0xBB; 16], 0).unwrap()), (1, 1, 0));

  for size in [64usize, 4 * 1024, 16 * 1024] {
    let mut payload = vec![0x21u8; size];
    payload[0] = 0x5A;
    *payload.last_mut().unwrap() = 0xA5;
    assert_eq!(wire.publish(&ctx, "t:direct", payload.clone(), 1).unwrap(), 2);
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx_a.recv()).await.unwrap().unwrap(), ("t:direct".into(), payload.clone()));
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx_b.recv()).await.unwrap().unwrap(), ("t:direct".into(), payload));
  }
  tokio::task::yield_now().await;
  assert!(rx_a.try_recv().is_err() && rx_b.try_recv().is_err());

  // Hybrid: multiple external WasmEvent listeners share one Arc<[u8]>, zero WASM duplicates, plus recursive inner publish.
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
  let (fin, _, _) = mount_active(&ctx, &loader, "din", build_event_pubsub_plugin_wasm("t:inner", "rin"), Inject::from_names(["rin"]), None).await;
  let (arcs1, arcs2, inner_cnt) = (Arc::new(Mutex::new(Vec::<Arc<[u8]>>::new())), Arc::new(Mutex::new(Vec::<Arc<[u8]>>::new())), Arc::new(Mutex::new(None::<u32>)));
  let (a1, a2, ic, wc, cc) = (Arc::clone(&arcs1), Arc::clone(&arcs2), Arc::clone(&inner_cnt), Arc::clone(&wire), ctx.clone());
  let d1 = ctx
    .events()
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
    .events()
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
  assert!(rx_a.try_recv().is_err());
  // Direct host emit::<WasmEvent> still reaches WASM subscribers.
  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "t:inner".into(), payload: Arc::from(b"host".as_slice()), hops: 0 }).unwrap();
  assert_eq!(tokio::time::timeout(Duration::from_secs(2), rx_in.recv()).await.unwrap().unwrap(), b"host");
  d1.dispose_sync().unwrap();
  d2.dispose_sync().unwrap();
  fa.dispose().await.unwrap();
  fb.dispose().await.unwrap();
  fin.dispose().await.unwrap();
  assert_eq!((wire.topic_count(), ctx.events().listener_count_of::<WasmEvent>()), (0, 0));

  // Concurrent subscribe/unsubscribe/publish race with external listener + surviving subscriber probe.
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
    .events()
    .on::<WasmEvent, _>(
      move |_| {
        eh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let rloader = default_loader().with_allowed_events(["r:a", "r:b"]);
  let ca = compile_bytes(&rloader, "ra", build_event_pubsub_plugin_wasm("r:a", "rr")).await.unwrap();
  let cb = compile_bytes(&rloader, "rb", build_event_pubsub_plugin_wasm("r:b", "rr")).await.unwrap();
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
  let mut active_f = ctx.components().use_component(rloader.into_component(ca.clone(), ComponentOptions { inject: inj.clone(), ..Default::default() }).unwrap()).unwrap();
  assert_eq!(active_f.settle().await, FiberSnapshot::Active);
  let mut active_t = "r:a";
  for iter in 0..12u32 {
    let (nc, nt) = if active_t == "r:a" { (&cb, "r:b") } else { (&ca, "r:a") };
    let comp = rloader.into_component(nc.clone(), ComponentOptions { inject: inj.clone(), ..Default::default() }).unwrap();
    let old = active_f;
    let cm = ctx.clone();
    let (dr, mr) = tokio::join!(
      tokio::spawn(async move { old.dispose().await.unwrap() }),
      tokio::spawn(async move {
        let f = cm.components().use_component(comp).unwrap();
        assert_eq!(f.settle().await, FiberSnapshot::Active);
        f
      })
    );
    dr.unwrap();
    active_f = mr.unwrap();
    active_t = nt;
    let _ = pause_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), paused_rx.wait_for(|&p| p)).await.unwrap().unwrap();
    assert_eq!((wire.topic_count(), ctx.events().listener_count_of::<WasmEvent>()), (1, 2));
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
  assert_eq!((wire.topic_count(), ctx.events().listener_count_of::<WasmEvent>()), (0, 0));
}

// ── 3. Plugin RPC, events, capability scoping, bidirectional bridge, inline FIFO ──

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
  let ctx = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<EchoResp>::new()));
  let sc = Arc::clone(&seen);
  ctx
    .provide_named(
      "echo",
      Arc::new(WasmRpcService::new_sync("echo", move |m, p| {
        assert_eq!(m, "greet");
        let cfg: PluginCfg = decode_postcard(&p).map_err(|e| e.to_string())?;
        let r = EchoResp { reply: format!("hello {}", cfg.greeting), count: cfg.repeat * 2 };
        sc.lock().unwrap().push(r.clone());
        encode_postcard(&r).map_err(|e| e.to_string())
      })),
    )
    .unwrap();

  let init_p = encode_postcard(&PluginCfg { greeting: "cordis".into(), repeat: 21 }).unwrap();
  let call_r = encode_postcard(&EchoResp { reply: "hello cordis".into(), count: 42 }).unwrap();
  let tmp = TempDir::new("rpc-int");
  let wpath = tmp.join("echo.wasm");
  std::fs::write(&wpath, build_service_calling_plugin_wasm_with_payload("echo", "greet", &init_p, Some(&call_r))).unwrap();

  let loader = default_loader();
  let compiled = compile_file(&loader, &wpath, CompileOptions::default()).await.unwrap();
  let obs = WasmPluginObserver::new();
  let comp = loader.into_component(compiled, ComponentOptions { inject: Inject::from(["echo"]), manifest: None, observer: Some(obs.clone()) }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::from_value(&PluginCfg { greeting: "cordis".into(), repeat: 21 }).unwrap()), FiberOptions::default()).unwrap();
  assert_eq!((fiber.settle().await, fiber.state()), (FiberSnapshot::Active, FiberState::Active));
  assert_eq!(*seen.lock().unwrap(), vec![EchoResp { reply: "hello cordis".into(), count: 42 }]);
  let handle = obs.latest_handle().unwrap();
  assert_eq!(handle.call_service_typed::<(), EchoResp>("echo", "greet", &()).await.unwrap(), EchoResp { reply: "hello cordis".into(), count: 42 });
  assert_eq!(handle.name().as_ptr(), handle.clone().name().as_ptr());
  fiber.dispose().await.unwrap();

  // Inject capability denial + native addon rejection.
  ctx.provide_named("secret", Arc::new(WasmRpcService::new_sync("secret", |_, _| Ok(vec![])))).unwrap();
  let unauth = compile_bytes(&loader, "unauth", build_service_calling_plugin_wasm("secret", "steal", None)).await.unwrap();
  let uf = ctx.components().use_component_with(loader.into_component(unauth, ComponentOptions::default()).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(uf.settle().await, FiberSnapshot::Failed { reason } if reason.contains("capability denied")));
  for ext in ["node", "so", "dylib", "dll"] {
    assert!(matches!(compile_file(&loader, format!("/tmp/forbidden.{ext}"), CompileOptions::default()).await.err().unwrap(), WasmHostError::NativeAddonForbidden { .. }));
  }

  // Event pubsub round-trip, self-emit, shared listener cleanup, call_event_bytes, and inline FIFO when concurrency==1.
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
  let ev_l = permissive_loader(WasmResourceLimits { max_concurrent_instances: 1, max_payload_bytes: 512, ..Default::default() }).with_allowed_events(["t:alpha", "t:beta"]);
  let (f1, h1, _) = mount_active(&ctx, &ev_l, "sub1", build_event_pubsub_plugin_wasm("t:alpha", "rec"), Inject::from(["rec"]), None).await;
  let (f2, _, _) = mount_active(&ctx, &ev_l, "sub2", build_event_pubsub_plugin_wasm("t:beta", "rec"), Inject::from(["rec"]), None).await;
  assert_eq!(ctx.events().listener_count(WasmEvent::NAME), 1);

  ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "t:other".into(), payload: Arc::from(b"x".as_slice()), hops: 0 }).unwrap();
  for seq in 0u8..4 {
    ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "t:alpha".into(), payload: Arc::from([seq]), hops: 0 }).unwrap();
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
  assert_eq!(ctx.events().listener_count(WasmEvent::NAME), 0);

  // Bidirectional native <-> WASM bridge + unauthorized emitter blocked.
  let native_seen = Arc::new(Mutex::new(Vec::<EchoResp>::new()));
  let ns = Arc::clone(&native_seen);
  let _nd = ctx
    .events()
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
  let bl = default_loader().with_allowed_inject(["rec"]).with_allowed_events(["b:to-native"]);
  let msg = EchoResp { reply: "hi".into(), count: 7 };
  let ew = build_event_emit_plugin_wasm_with_payload("b:to-native", &encode_postcard(&msg).unwrap());
  let (fe, _, _) = mount_active(&ctx, &bl, "em-ok", ew.clone(), Inject::default(), Some(WasmPluginManifest::new("em-ok").with_allowed_events(["b:to-native"]))).await;
  assert_eq!(*native_seen.lock().unwrap(), vec![msg]);
  let (fd, _, _) = mount_active(&ctx, &bl, "em-deny", ew, Inject::default(), Some(WasmPluginManifest::new("em-deny"))).await;
  assert_eq!(native_seen.lock().unwrap().len(), 1);
  fe.dispose().await.unwrap();
  fd.dispose().await.unwrap();
}

// ── 4. Subscribed event delivery: concurrency, serialization, errors, panics, in-flight dispose ──

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribed_event_delivery_concurrency_serialization_errors_and_panics() {
  // Concurrent up to max_instances=4.
  let ctx = Context::new();
  let (active, peak, done_cnt) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (bar, done_n) = (Arc::new(Barrier::new(4)), Arc::new(Notify::new()));
  let (a, p, d, b, dn) = (Arc::clone(&active), Arc::clone(&peak), Arc::clone(&done_cnt), Arc::clone(&bar), Arc::clone(&done_n));
  ctx
    .provide_named(
      "work",
      Arc::new(WasmRpcService::new("work", move |_, pl| {
        let (a, p, d, b, dn) = (Arc::clone(&a), Arc::clone(&p), Arc::clone(&d), Arc::clone(&b), Arc::clone(&dn));
        Box::pin(async move {
          let c = a.fetch_add(1, Ordering::AcqRel) + 1;
          p.fetch_max(c, Ordering::AcqRel);
          b.wait().await;
          a.fetch_sub(1, Ordering::AcqRel);
          if d.fetch_add(1, Ordering::AcqRel) + 1 == 4 {
            dn.notify_one();
          }
          Ok(pl)
        })
      })),
    )
    .unwrap();
  let l4 = permissive_loader(WasmResourceLimits { max_concurrent_instances: 4, ..Default::default() }).with_allowed_events(["job", "err.ev", "hang.ev"]);
  let (f_par, _, _) = mount_active(&ctx, &l4, "par-sub", build_event_pubsub_plugin_wasm("job", "work"), Inject::from_names(["work"]), None).await;
  for i in 0u8..4 {
    ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "job".into(), payload: Arc::from([i]), hops: 0 }).unwrap();
  }
  tokio::time::timeout(Duration::from_secs(5), done_n.notified()).await.unwrap();
  assert_eq!((peak.load(Ordering::Acquire), done_cnt.load(Ordering::Acquire)), (4, 4));
  f_par.dispose().await.unwrap();

  // Strictly serial when max_instances=1.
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
  let l1 = permissive_loader(WasmResourceLimits { max_concurrent_instances: 1, ..Default::default() }).with_allowed_events(["fifo"]);
  let (f_ser, _, _) = mount_active(&ctx, &l1, "ser-sub", build_event_pubsub_plugin_wasm("fifo", "serial"), Inject::from_names(["serial"]), None).await;
  for i in 0u8..4 {
    ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "fifo".into(), payload: Arc::from([i]), hops: 0 }).unwrap();
  }
  tokio::time::timeout(Duration::from_secs(5), s_done.notified()).await.unwrap();
  assert_eq!((s_peak.load(Ordering::Acquire), s_ord.lock().unwrap().clone()), (1, vec![0, 1, 2, 3]));
  f_ser.dispose().await.unwrap();

  // Error observation + in-flight dispose + JoinError panic reporting.
  ctx.provide_named("fail_svc", Arc::new(WasmRpcService::new("fail_svc", |_, _| Box::pin(async { Err("boom".into()) })))).unwrap();
  let (err_n, err_c) = (Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)));
  let (en, ec) = (Arc::clone(&err_n), Arc::clone(&err_c));
  let err_obs = WasmPluginObserver::new().with_on_error(move |_| {
    if ec.fetch_add(1, Ordering::AcqRel) + 1 == 4 {
      en.notify_one();
    }
  });
  let c_err = compile_bytes(&l4, "err-sub", build_event_pubsub_plugin_wasm("err.ev", "fail_svc")).await.unwrap();
  let f_err = ctx
    .components()
    .use_component_with(
      l4.into_component(c_err, ComponentOptions { inject: Inject::from_names(["fail_svc"]), manifest: None, observer: Some(err_obs.clone()) }).unwrap(),
      Arc::new(()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(f_err.settle().await, FiberSnapshot::Active);
  for i in 0u8..4 {
    ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "err.ev".into(), payload: Arc::from([i]), hops: 0 }).unwrap();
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
          if ic.fetch_add(1, Ordering::AcqRel) + 1 == 4 {
            ai.notify_one();
          }
          std::future::pending().await
        })
      })),
    )
    .unwrap();
  let (f_hang, _, _) = mount_active(&ctx, &l4, "hang-sub", build_event_pubsub_plugin_wasm("hang.ev", "hang_svc"), Inject::from_names(["hang_svc"]), None).await;
  for i in 0u8..4 {
    ctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "hang.ev".into(), payload: Arc::from([i]), hops: 0 }).unwrap();
  }
  tokio::time::timeout(Duration::from_secs(5), all_in.notified()).await.unwrap();
  tokio::time::timeout(Duration::from_secs(5), f_hang.dispose()).await.unwrap().unwrap();

  // Task join panic reported to observer and ErrorEvent.
  let pctx = Context::new();
  pctx.provide_named("panic_rpc", Arc::new(WasmRpcService::new_sync("panic_rpc", |_, _| -> Result<Vec<u8>, String> { panic!("host panic") }))).unwrap();
  let (ctx_errs, obs_errs, pn) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())), Arc::new(Notify::new()));
  let (ce, pnc_e) = (Arc::clone(&ctx_errs), Arc::clone(&pn));
  let _ed = pctx
    .components()
    .events()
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
  let pl = permissive_loader(WasmResourceLimits { max_concurrent_instances: 2, ..Default::default() }).with_allowed_inject(["panic_rpc"]).with_allowed_events(["p:ev"]);
  let pm = WasmPluginManifest::new("panic-p").with_inject(["panic_rpc"]).with_allowed_events(["p:ev"]);
  let pc = compile_bytes_opts(&pl, "panic-p", build_event_pubsub_plugin_wasm("p:ev", "panic_rpc"), opts_manifest(pm.clone())).await.unwrap();
  let pf = pctx
    .components()
    .use_component_with(
      pl.into_component(pc, ComponentOptions { manifest: Some(pm), observer: Some(pobs.clone()), ..Default::default() }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(pf.settle().await, FiberSnapshot::Active);
  pctx.events().emit::<WasmEvent>(&WasmEventEnvelope { event_name: "p:ev".into(), payload: Arc::from(b"x".as_slice()), hops: 0 }).unwrap();
  wait_until(&pn, Duration::from_secs(3), "panic err", || pobs.error_count() > 0 && !ctx_errs.lock().unwrap().is_empty()).await;
  assert!(obs_errs.lock().unwrap().iter().any(|m| m.contains("task join error") && m.contains("panic-p")));
  assert!(ctx_errs.lock().unwrap().iter().any(|m| m.contains("task join error") && m.contains("panic-p")));
  pf.dispose().await.unwrap();
}

// ── 5. Pool parallelism, LIFO reuse, concurrent join_all disposal, observer & pool metrics ──

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pool_parallelism_lifo_reuse_concurrent_disposal_and_metrics() {
  // Parallel bounded pool (8 concurrent calls through 8-way barrier).
  let ctx = Context::new();
  let (bar8, done8) = (Arc::new(Barrier::new(8)), Arc::new(AtomicUsize::new(0)));
  let (b8, d8) = (Arc::clone(&bar8), Arc::clone(&done8));
  ctx
    .provide_named(
      "par8",
      Arc::new(WasmRpcService::new("par8", move |_, p| {
        let (b8, d8) = (Arc::clone(&b8), Arc::clone(&d8));
        Box::pin(async move {
          b8.wait().await;
          d8.fetch_add(1, Ordering::SeqCst);
          Ok(p)
        })
      })),
    )
    .unwrap();
  let l8 = permissive_loader(WasmResourceLimits { max_concurrent_instances: 8, ..Default::default() });
  let (f8, h8, _) = mount_active(&ctx, &l8, "par8", build_event_forwarding_plugin_wasm("par8"), Inject::from(["par8"]), None).await;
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

  // LIFO warm reuse + concurrent join_all disposal (normal & error-on-instance-2).
  for fail_id2 in [false, true] {
    let pctx = Context::new();
    let (next_id, wb, db, disp_ids) = (Arc::new(AtomicU64::new(1)), Arc::new(Barrier::new(4)), Arc::new(Barrier::new(4)), Arc::new(Mutex::new(Vec::<u64>::new())));
    let (ni, wbc, dbc, di) = (Arc::clone(&next_id), Arc::clone(&wb), Arc::clone(&db), Arc::clone(&disp_ids));
    pctx
      .provide_named(
        "pool_probe",
        Arc::new(WasmRpcService::new("pool_probe", move |m, p| {
          let (ni, wbc, dbc, di, m) = (Arc::clone(&ni), Arc::clone(&wbc), Arc::clone(&dbc), Arc::clone(&di), m.to_owned());
          Box::pin(async move {
            match m.as_str() {
              "init" => Ok(ni.fetch_add(1, Ordering::SeqCst).to_le_bytes().to_vec()),
              "work" => {
                wbc.wait().await;
                Ok(p)
              }
              "dispose" => {
                let id = u64::from_le_bytes(p.as_slice().try_into().unwrap());
                dbc.wait().await;
                di.lock().unwrap().push(id);
                if fail_id2 && id == 2 { Err("boom".into()) } else { Ok(vec![]) }
              }
              o => Err(o.to_owned()),
            }
          })
        })),
      )
      .unwrap();
    let pl = permissive_loader(WasmResourceLimits { max_concurrent_instances: 4, ..Default::default() });
    let (fp, hp, _) = mount_active(&pctx, &pl, "lifo", build_pool_probe_plugin_wasm(), Inject::from(["pool_probe"]), None).await;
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
    assert_eq!(warmed.len(), 4);
    if !fail_id2 {
      let seq: Vec<u64> = {
        let mut v = Vec::new();
        for _ in 0..8 {
          v.push(u64::from_le_bytes(hp.call_service("pool_probe", "id", vec![]).await.unwrap().try_into().unwrap()));
        }
        v
      };
      assert!(seq.iter().all(|&id| id == seq[0]), "LIFO must reuse hottest instance: {seq:?}");
    }
    let errs = Arc::new(Mutex::new(Vec::<String>::new()));
    let ec = Arc::clone(&errs);
    let _el = pctx
      .components()
      .events()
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
    if fail_id2 {
      assert!(errs.lock().unwrap().iter().any(|m| m.contains("unreachable") || m.contains("dispose")));
      assert_eq!(pl.ledger_len(), l_before + 1);
      assert!(pl.verify_ledger().is_ok());
    }
  }

  // Observer snapshot, reset, health transitions (Healthy -> Aborted -> Disposed), and live pool metrics.
  let (ent, rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (en, rn) = (Arc::clone(&ent), Arc::clone(&rel));
  ctx
    .provide_named(
      "pm_gate",
      Arc::new(WasmRpcService::new("pm_gate", move |_, _| {
        let (e, r) = (Arc::clone(&en), Arc::clone(&rn));
        Box::pin(async move {
          e.notify_one();
          r.notified().await;
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  ctx.provide_named("pm_disp", Arc::new(WasmRpcService::new_sync("pm_disp", |_, _| Ok(vec![])))).unwrap();
  let l2 = permissive_loader(WasmResourceLimits { max_concurrent_instances: 2, ..Default::default() });
  let (fm, hm, om) = mount_active(&ctx, &l2, "pm", build_gated_loop_plugin_wasm("pm_gate", "pm_disp", 1, b"done"), Inject::from_names(["pm_gate", "pm_disp"]), None).await;
  assert_eq!((hm.health(), om.snapshot()), (WasmPluginHealth::Healthy, WasmPluginMetricsSnapshot::default()));
  let hc = hm.clone();
  let live = tokio::spawn(async move { hc.call_service("svc", "w", vec![]).await });
  ent.notified().await;
  let lm = hm.pool_metrics();
  assert_eq!((lm.max_instances, lm.active_instances, lm.available_permits, lm.idle_instances), (2, 1, 1, 0));
  rel.notify_one();
  assert_eq!(live.await.unwrap().unwrap(), b"done");
  assert_eq!((hm.pool_metrics().active_instances, hm.pool_metrics().idle_instances), (0, 1));
  let snap = om.snapshot();
  assert!(snap.invocation_count == 1 && snap.total_fuel_consumed > 0 && decode_postcard::<WasmPluginMetricsSnapshot>(&encode_postcard(&snap).unwrap()).unwrap() == snap);
  om.reset_metrics();
  assert_eq!(om.snapshot(), WasmPluginMetricsSnapshot::default());
  fm.dispose().await.unwrap();
  assert_eq!(hm.health(), WasmPluginHealth::Disposed);
}

// ── 6. Fuel, host-call caps, emit payload bounds, timeouts, partial drain & dispose deadlines ──

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fuel_host_call_caps_emit_limits_timeouts_and_dispose_deadlines() {
  // Profile defaults & clamp_to.
  let (min_l, std_l, poly_l) =
    (WasmResourceLimits::from_profile(WasmResourceProfile::Minimal), WasmResourceLimits::from_profile(WasmResourceProfile::Standard), WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot));
  assert!(min_l.max_host_calls.unwrap() < std_l.max_host_calls.unwrap() && std_l.max_host_calls.unwrap() < poly_l.max_host_calls.unwrap() && min_l.host_call_fuel_cost.unwrap() > 0);
  assert_eq!(poly_l.clamp_to(&min_l).max_host_calls, min_l.max_host_calls);
  let unl = WasmResourceLimits { max_host_calls: None, host_call_fuel_cost: None, ..Default::default() };
  assert_eq!((unl.clamp_to(&unl).max_host_calls, unl.clamp_to(&unl).host_call_fuel_cost), (None, None));

  // Oversized host.emit payload rejected with error + Warn log.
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
  let ec = compile_bytes(&el, "big-emit", emit_w).await.unwrap();
  let ef = ctx.components().use_component_with(el.into_component(ec, ComponentOptions::default()).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(ef.settle().await, FiberSnapshot::Failed { reason } if reason.contains("16") && reason.contains("8") && reason.contains("payload")));
  assert!(logs.lock().unwrap().iter().any(|(_, l, m)| *l == WasmLogLevel::Warn && m.contains("payload")));
  ef.dispose().await.unwrap();

  // Host-call cap + fuel charging + reset across pooled calls.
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
      on_call: r#"(local $t i32) (local $i i32) (local.set $t (i32.load8_u (local.get $meth_ptr)))
      (if (i32.eq (local.get $t) (i32.const 108)) (then (loop $l (call $host_log (i32.const 2) (i32.const 512) (i32.const 3)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l (i32.lt_u (local.get $i) (i32.const 5)))) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (return (i32.const 256))))
      (if (i32.eq (local.get $t) (i32.const 101)) (then (loop $e (call $host_emit (i32.const 520) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 256)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $e (i32.lt_u (local.get $i) (i32.const 3)))) (return (i32.const 256))))
      (loop $c (call $host_call (i32.const 536) (i32.const 4) (i32.const 544) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $c (i32.lt_u (local.get $i) (i32.const 3)))) (i32.const 256)"#,
      ..Default::default()
    },
  );
  let (csink, clogs) = capture_sink();
  let cl = permissive_loader(WasmResourceLimits { max_host_calls: Some(2), host_call_fuel_cost: Some(50_000), ..Default::default() }).with_allowed_events(["ev:cap"]).with_log_sink(csink);
  let (fc, hc, oc) = mount_active(&ctx, &cl, "cap", cap_w, Inject::from_names(["echo"]), None).await;
  hc.call_service("s", "log5", vec![]).await.unwrap();
  assert_eq!(clogs.lock().unwrap().iter().filter(|(_, l, _)| *l == WasmLogLevel::Info).count(), 2);
  assert!(oc.last_fuel_consumed() >= 100_000);
  hc.call_service("s", "log5", vec![]).await.unwrap();
  assert_eq!(clogs.lock().unwrap().iter().filter(|(_, l, _)| *l == WasmLogLevel::Info).count(), 4);
  assert!(hc.call_service("s", "emit3", vec![]).await.unwrap_err().to_string().contains("host call limit exceeded"));
  assert!(hc.call_service("s", "call3", vec![]).await.unwrap_err().to_string().contains("host call limit exceeded"));
  assert_eq!(rpc_cnt.load(Ordering::SeqCst), 2);
  fc.dispose().await.unwrap();

  // Unified fuel metering (60%+60% -> OutOfFuel, underflow -> OutOfFuel, unbounded -> ok, timeout records consumed fuel).
  let fuel_w = compile_plugin(
    "ufuel",
    PluginSpec {
      bump_start: 1024,
      host_log: true,
      host_call: true,
      defs: r#"(data (i32.const 512) "msg") (data (i32.const 520) "slow") (data (i32.const 528) "hang")"#,
      on_call: r#"(local $t i32) (local $i i32) (local.set $t (i32.load8_u (local.get $meth_ptr)))
      (if (i32.eq (local.get $t) (i32.const 98)) (then
        (loop $b (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $b (i32.lt_u (local.get $i) (i32.const 7500))))
        (local.set $i (i32.const 0)) (loop $lg (call $host_log (i32.const 2) (i32.const 512) (i32.const 3)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $lg (i32.lt_u (local.get $i) (i32.const 3))))
        (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (return (i32.const 256))))
      (if (i32.eq (local.get $t) (i32.const 111)) (then (call $host_log (i32.const 2) (i32.const 512) (i32.const 3)) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (return (i32.const 256))))
      (loop $bs (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $bs (i32.lt_u (local.get $i) (i32.const 1000))))
      (call $host_call (i32.const 520) (i32.const 4) (i32.const 528) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256)) (i32.const 256)"#,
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
    let (ff, hf, of) = mount_active(&ctx, &fl, "uf", fuel_w.clone(), Inject::default(), None).await;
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
  ctx
    .provide_named(
      "slow",
      Arc::new(WasmRpcService::new("slow", |_, _| {
        Box::pin(async {
          std::future::pending::<()>().await;
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  let tl = permissive_loader(WasmResourceLimits {
    initial_fuel: Some(1_000_000),
    host_call_fuel_cost: Some(20_000),
    max_call_duration: Some(Duration::from_millis(80)),
    epoch_deadline: None,
    epoch_tick_interval: None,
    ..Default::default()
  });
  let (ft, ht, ot) = mount_active(&ctx, &tl, "tf", fuel_w, Inject::from_names(["slow"]), None).await;
  assert!(matches!(ht.call_service("s", "slow", vec![]).await.unwrap_err().trap_kind(), Some(WasmTrapKind::CallTimedOut { .. })));
  assert!(ot.last_fuel_consumed() >= 25_000);
  ft.dispose().await.unwrap();

  // Blocking (start) timeout + remaining budget handoff into call_apply + zero-remaining abort.
  let spin_start = wat::parse_str(r#"(component (core module $m (memory (export "memory") 1) (func $s (loop $l (br $l))) (start $s) (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 1024)) (func (export "apply") (param i32 i32) (result i32) (i32.const 0)) (func (export "on_event") (param i32 i32 i32 i32) (result i32) (i32.const 0)) (func (export "on_call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0)) (func (export "dispose"))) (core instance $i (instantiate $m)) (alias core export $i "memory" (core memory $mem)) (alias core export $i "realloc" (core func $r)) (func $a (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $r))) (func $e (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on_event") (memory $mem) (realloc $r))) (func $c (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on_call") (memory $mem) (realloc $r))) (func $d (canon lift (core func $i "dispose"))) (instance $g (export "apply" (func $a)) (export "on-event" (func $e)) (export "on-call" (func $c)) (export "dispose" (func $d))) (export "cordis:plugin/guest@1.0.0" (instance $g)))"#).unwrap();
  let sl = permissive_loader(WasmResourceLimits {
    init_fuel: None,
    initial_fuel: None,
    epoch_deadline: None,
    epoch_tick_interval: Some(Duration::from_millis(5)),
    max_call_duration: Some(Duration::from_millis(80)),
    ..Default::default()
  });
  let sc = compile_bytes(&sl, "spin-start", spin_start).await.unwrap();
  let t0 = Instant::now();
  let sf = ctx.components().use_component_with(sl.into_component(sc, ComponentOptions::default()).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert!(matches!(sf.settle().await, FiberSnapshot::Failed { reason } if reason.contains("instantiate") && reason.contains("wall-clock call timeout exceeded")));
  assert!(t0.elapsed() < Duration::from_secs(2));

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
  });
  let hc2 = compile_bytes(&hl, "ah", build_prewarm_and_fault_probe_plugin_wasm("app_hang", "wnoop")).await.unwrap();
  let hf2 = ctx
    .components()
    .use_component_with(
      hl.into_component(hc2, ComponentOptions { inject: Inject::from_names(["app_hang", "wnoop"]), ..Default::default() }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert!(matches!(hf2.settle().await, FiberSnapshot::Failed { reason } if reason.contains("apply") && reason.contains("wall-clock call timeout exceeded")));
  assert_eq!(app_ent.load(Ordering::SeqCst), 1);

  let burn_start = wat::parse_str(r#"(component (import "cordis:plugin/host@1.0.0" (instance $h (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))))))) (core module $mm (memory (export "memory") 1) (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 1024))) (core instance $mi (instantiate $mm)) (alias core export $mi "memory" (core memory $mem)) (alias core export $mi "realloc" (core func $r)) (alias export $h "call" (func $hc)) (core func $chc (canon lower (func $hc) (memory $mem) (realloc $r))) (core module $m (import "env" "host_call" (func $hc (param i32 i32 i32 i32 i32 i32 i32))) (memory (export "memory") 1) (data (i32.const 16) "app_never") (data (i32.const 48) "init") (func $b (local $i i32) (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l (i32.lt_u (local.get $i) (i32.const 200000))))) (start $b) (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 1024)) (func (export "apply") (param i32 i32) (result i32) (call $hc (i32.const 16) (i32.const 9) (i32.const 48) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 256)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export "on_event") (param i32 i32 i32 i32) (result i32) (i32.const 0)) (func (export "on_call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0)) (func (export "dispose"))) (core instance $env (export "host_call" (func $chc))) (core instance $i (instantiate $m (with "env" (instance $env)))) (alias core export $i "memory" (core memory $im)) (alias core export $i "realloc" (core func $ir)) (func $a (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $im) (realloc $ir))) (func $e (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on_event") (memory $im) (realloc $ir))) (func $c (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on_call") (memory $im) (realloc $ir))) (func $d (canon lift (core func $i "dispose"))) (instance $g (export "apply" (func $a)) (export "on-event" (func $e)) (export "on-call" (func $c)) (export "dispose" (func $d))) (export "cordis:plugin/guest@1.0.0" (instance $g)))"#).unwrap();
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
  let zc = compile_bytes(&zl, "zr", burn_start).await.unwrap();
  let zf = ctx
    .components()
    .use_component_with(
      zl.into_component(zc, ComponentOptions { inject: Inject::from_names(["app_never"]), ..Default::default() }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert!(matches!(zf.settle().await, FiberSnapshot::Failed { reason } if (reason.contains("apply") || reason.contains("instantiate")) && reason.contains("wall-clock call timeout exceeded")));
  assert_eq!(never_c.load(Ordering::SeqCst), 0);

  // Sticky abort after drain timeout + partial drain runs idle dispose while hung call stays aborted.
  let (etx, erx) = std::sync::mpsc::sync_channel::<()>(1);
  let (rtx, rrx) = std::sync::mpsc::sync_channel::<()>(1);
  let (etx_m, rrx_m, dfin) = (Arc::new(Mutex::new(Some(etx))), Arc::new(Mutex::new(rrx)), Arc::new(AtomicUsize::new(0)));
  let pd_l = permissive_loader(WasmResourceLimits {
    max_concurrent_instances: 3,
    prewarm_instances: 3,
    min_idle_instances: 3,
    epoch_tick_interval: Some(Duration::from_millis(5)),
    epoch_deadline: Some(100),
    max_call_duration: Some(Duration::from_millis(80)),
    ..Default::default()
  });
  let pd_cb = pd_l.clone();
  let dfc = Arc::clone(&dfin);
  ctx
    .provide_named(
      "pd_gate",
      Arc::new(WasmRpcService::new_sync("pd_gate", move |_, _| {
        if let Some(tx) = etx_m.lock().unwrap().take() {
          let _ = tx.send(());
        }
        let _ = rrx_m.lock().unwrap().recv_timeout(Duration::from_secs(5));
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
  let (fpd, hpd, _) = mount_active(&ctx, &pd_l, "pd", pd_w, Inject::from_names(["pd_gate", "pd_disp"]), None).await;
  let hpdc = hpd.clone();
  let hung = tokio::spawn(async move { hpdc.call_service("s", "hang", vec![]).await });
  erx.recv_timeout(Duration::from_secs(2)).unwrap();
  fpd.dispose().await.unwrap();
  assert_eq!((dfin.load(Ordering::Acquire), hpd.health()), (2, WasmPluginHealth::Disposed));
  assert!(hpd.call_service("s", "after", vec![]).await.unwrap_err().to_string().contains("disposed"));
  let _ = rtx.send(());
  assert!(hung.await.unwrap().is_err());

  // Idle dispose still enforces dispose_fuel and epoch_deadline.
  let inf_d = compile_plugin("inf-disp", PluginSpec { dispose: "(loop $s (br $s))", ..Default::default() });
  for (lim, expect) in [
    (WasmResourceLimits { dispose_fuel: Some(5_000), epoch_deadline: Some(1_000), max_call_duration: Some(Duration::from_secs(2)), ..Default::default() }, "out of fuel"),
    (
      WasmResourceLimits { dispose_fuel: None, epoch_tick_interval: Some(Duration::from_millis(5)), epoch_deadline: Some(4), max_call_duration: Some(Duration::from_secs(2)), ..Default::default() },
      "epoch interrupted",
    ),
  ] {
    let dctx = Context::new();
    let errs = Arc::new(Mutex::new(Vec::<String>::new()));
    let ec = Arc::clone(&errs);
    let _el = dctx
      .components()
      .events()
      .on::<ErrorEvent, _>(
        move |r| {
          ec.lock().unwrap().push(r.error.to_string());
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();
    let dl = permissive_loader(lim);
    let (fd, _, _) = mount_active(&dctx, &dl, "id", inf_d.clone(), Inject::empty(), None).await;
    fd.dispose().await.unwrap();
    assert!(errs.lock().unwrap().iter().any(|m| m.contains(expect)), "expected {expect}, got {:?}", errs.lock().unwrap());
  }
}

// ── 7. Prewarm, secondary apply, replenishment, and re-entrancy stack propagation ──

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prewarm_secondary_apply_replenishment_and_reentrancy_stack() {
  // ACTIVE_PLUGIN_STACK propagation across spawned delivery + JoinSet AND into schedule_replenishment apply().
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
  let lj = permissive_loader(WasmResourceLimits { max_concurrent_instances: 2, prewarm_instances: 2, ..Default::default() }).with_allowed_events(["s:js"]);
  let cj = compile_bytes(&lj, "sjs", build_event_pubsub_plugin_wasm("s:js", "re_ev")).await.unwrap();
  let fj = ctx
    .components()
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

  let (obs_a, obs_b, r_err, r_done) = (WasmPluginObserver::new(), WasmPluginObserver::new(), Arc::new(Mutex::new(None::<String>)), Arc::new(Notify::new()));
  let obc = obs_b.clone();
  ctx
    .provide_named(
      "trig_b",
      Arc::new(WasmRpcService::new("trig_b", move |_, _| {
        let ob = obc.clone();
        Box::pin(async move {
          let _ = ob.latest_handle().unwrap().call_service("s", "trap", b"T".to_vec()).await;
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  let (oac, rec, rdc) = (obs_a.clone(), Arc::clone(&r_err), Arc::clone(&r_done));
  ctx
    .provide_named(
      "app_re",
      Arc::new(WasmRpcService::new_with_context("app_re", move |c, _, _| {
        let (sec, oa, re, rd) = (c.is_secondary_apply(), oac.clone(), Arc::clone(&rec), Arc::clone(&rdc));
        Box::pin(async move {
          if sec {
            *re.lock().unwrap() = Some(oa.latest_handle().unwrap().call_service("s", "ok", vec![]).await.unwrap_err().to_string());
            rd.notify_one();
          }
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  ctx.provide_named("wb", Arc::new(WasmRpcService::new_sync("wb", |_, p| Ok(p)))).unwrap();
  let lr = permissive_loader(WasmResourceLimits { max_concurrent_instances: 1, prewarm_instances: 1, min_idle_instances: 1, ..Default::default() });
  let ca = compile_bytes(&lr, "ra", build_service_dispatch_plugin_wasm("trig_b")).await.unwrap();
  let cb = compile_bytes(&lr, "rb", build_prewarm_and_fault_probe_plugin_wasm("app_re", "wb")).await.unwrap();
  let fa = ctx
    .components()
    .use_component_with(
      lr.into_component(ca, ComponentOptions { inject: Inject::from_names(["trig_b"]), manifest: None, observer: Some(obs_a.clone()) }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  let fb = ctx
    .components()
    .use_component_with(
      lr.into_component(cb, ComponentOptions { inject: Inject::from_names(["app_re", "wb"]), manifest: None, observer: Some(obs_b.clone()) }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!((fa.settle().await, fb.settle().await), (FiberSnapshot::Active, FiberSnapshot::Active));
  obs_a.latest_handle().unwrap().call_service("trig_b", "go", vec![]).await.unwrap();
  tokio::time::timeout(Duration::from_secs(2), r_done.notified()).await.unwrap();
  assert!(r_err.lock().unwrap().as_ref().unwrap().contains("re-entrant call cycle detected"));
  fb.dispose().await.unwrap();
  fa.dispose().await.unwrap();

  // Primary-before-secondary ordering, failed primary does not poison retry, secondary flag on respawn, & startup min_idle replenishment.
  let (flags, wflags, fnot, fail_once) = (Arc::new(Mutex::new(Vec::<bool>::new())), Arc::new(Mutex::new(Vec::<bool>::new())), Arc::new(Notify::new()), Arc::new(AtomicBool::new(true)));
  let (flc, fn2, fo) = (Arc::clone(&flags), Arc::clone(&fnot), Arc::clone(&fail_once));
  ctx
    .provide_named(
      "ord_p",
      Arc::new(WasmRpcService::new_sync_with_context("ord_p", move |c, _, _| {
        let sec = c.is_secondary_apply();
        flc.lock().unwrap().push(sec);
        fn2.notify_waiters();
        if !sec && fo.swap(false, Ordering::SeqCst) {
          return Err("primary fail".into());
        }
        Ok(vec![])
      })),
    )
    .unwrap();
  let wfc = Arc::clone(&wflags);
  ctx
    .provide_named(
      "ord_w",
      Arc::new(WasmRpcService::new_sync_with_context("ord_w", move |c, _, p| {
        wfc.lock().unwrap().push(c.is_secondary_apply());
        Ok(p)
      })),
    )
    .unwrap();
  let lo = permissive_loader(WasmResourceLimits { max_concurrent_instances: 4, prewarm_instances: 1, min_idle_instances: 3, ..Default::default() });
  let co = compile_bytes(&lo, "ord", build_prewarm_and_fault_probe_plugin_wasm("ord_p", "ord_w")).await.unwrap();
  let f_fail = ctx
    .components()
    .use_component_with(
      lo.into_component(co.clone(), ComponentOptions { inject: Inject::from_names(["ord_p", "ord_w"]), ..Default::default() }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_ne!(f_fail.settle().await, FiberSnapshot::Active);
  assert_eq!(*flags.lock().unwrap(), vec![false]);
  flags.lock().unwrap().clear();
  let oo = WasmPluginObserver::new();
  let f_ok = ctx
    .components()
    .use_component_with(
      lo.into_component(co, ComponentOptions { inject: Inject::from_names(["ord_p", "ord_w"]), manifest: None, observer: Some(oo.clone()) }).unwrap(),
      Arc::new(WasmPluginConfig::empty()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(f_ok.settle().await, FiberSnapshot::Active);
  let ho = oo.latest_handle().unwrap();
  wait_until(&fnot, Duration::from_secs(2), "min_idle", || flags.lock().unwrap().len() >= 3).await;
  tokio::time::timeout(Duration::from_secs(2), async {
    while ho.pool_metrics().idle_instances < 3 {
      tokio::task::yield_now().await;
    }
  })
  .await
  .unwrap();
  assert_eq!(*flags.lock().unwrap(), vec![false, true, true]);
  assert_eq!(ho.call_service("s", "ok", b"hi".to_vec()).await.unwrap(), b"hi");
  assert_eq!(*wflags.lock().unwrap(), vec![false]);
  assert!(matches!(ho.call_service("s", "trap", b"T".to_vec()).await.unwrap_err().trap_kind(), Some(WasmTrapKind::Unreachable)));
  wait_until(&fnot, Duration::from_secs(2), "respawn", || flags.lock().unwrap().len() >= 4).await;
  assert_eq!(*flags.lock().unwrap(), vec![false, true, true, true]);
  f_ok.dispose().await.unwrap();

  // Prewarm 4 service-providing plugin succeeds across repeated runs & rejects second fiber.
  let lp = permissive_loader(WasmResourceLimits { max_concurrent_instances: 4, prewarm_instances: 4, min_idle_instances: 4, ..Default::default() }).with_allowed_provides(["pw_svc"]);
  let cp = compile_bytes(&lp, "pw", build_echo_provide_plugin_wasm("pw_svc")).await.unwrap();
  for run in 0..3 {
    let pctx = Context::new();
    let po = WasmPluginObserver::new();
    let fp = pctx
      .components()
      .use_component_with(lp.into_component(cp.clone(), ComponentOptions { observer: Some(po.clone()), ..Default::default() }).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default())
      .unwrap();
    assert_eq!(fp.settle().await, FiberSnapshot::Active);
    assert_eq!(po.latest_handle().unwrap().pool_metrics().idle_instances, 4);
    assert_eq!(pctx.get_named::<WasmRpcService>("pw_svc").unwrap().call("e", b"ok".to_vec()).await.unwrap(), b"ok");
    if run == 0 {
      let fp2 = pctx.components().use_component_with(lp.into_component(cp.clone(), ComponentOptions::default()).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
      assert_ne!(fp2.settle().await, FiberSnapshot::Active);
    }
    fp.dispose().await.unwrap();
  }

  // Concurrent startup prewarm (3) + warm burst (0 cold) + overflow burst (4) + trap/timeout replenishment + disposal cancels in-flight replenishment.
  let (acnt, anot, wb) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()), Arc::new(Mutex::new(Arc::new(Barrier::new(3)))));
  let (a2, an2, wb2) = (Arc::clone(&acnt), Arc::clone(&anot), Arc::clone(&wb));
  ctx
    .provide_named(
      "bw_app",
      Arc::new(WasmRpcService::new("bw_app", move |_, _| {
        let (a, an) = (Arc::clone(&a2), Arc::clone(&an2));
        Box::pin(async move {
          a.fetch_add(1, Ordering::SeqCst);
          an.notify_waiters();
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  ctx
    .provide_named(
      "bw_work",
      Arc::new(WasmRpcService::new("bw_work", move |_, p| {
        let b = Arc::clone(&wb2.lock().unwrap());
        Box::pin(async move {
          if p.first() == Some(&b'S') {
            std::future::pending::<()>().await;
          }
          if p.first() == Some(&b'B') {
            tokio::time::timeout(Duration::from_secs(5), b.wait()).await.unwrap();
          }
          Ok(p)
        })
      })),
    )
    .unwrap();
  let lb =
    permissive_loader(WasmResourceLimits { max_concurrent_instances: 4, prewarm_instances: 3, min_idle_instances: 2, max_call_duration: Some(Duration::from_millis(120)), ..Default::default() });
  let (fbw, hbw, _) = mount_active(&ctx, &lb, "bw", build_prewarm_and_fault_probe_plugin_wasm("bw_app", "bw_work"), Inject::from_names(["bw_app", "bw_work"]), None).await;
  assert_eq!((acnt.load(Ordering::SeqCst), hbw.pool_metrics().idle_instances), (3, 3));
  let mut js = tokio::task::JoinSet::new();
  for _ in 0..3 {
    let h = hbw.clone();
    js.spawn(async move { h.call_service("s", "e", b"B".to_vec()).await.unwrap() });
  }
  while let Some(r) = js.join_next().await {
    r.unwrap();
  }
  assert_eq!(acnt.load(Ordering::SeqCst), 3);
  *wb.lock().unwrap() = Arc::new(Barrier::new(4));
  for _ in 0..4 {
    let h = hbw.clone();
    js.spawn(async move { h.call_service("s", "e", b"B".to_vec()).await.unwrap() });
  }
  while let Some(r) = js.join_next().await {
    r.unwrap();
  }
  assert_eq!((acnt.load(Ordering::SeqCst), hbw.pool_metrics().idle_instances), (4, 4));
  assert!(matches!(hbw.call_service("s", "slow", b"S".to_vec()).await.unwrap_err().trap_kind(), Some(WasmTrapKind::CallTimedOut { .. })));
  fbw.dispose().await.unwrap();
  assert_eq!(lb.metrics_snapshot().allocator.unwrap().component_instances, 0);

  // Disposal cancels in-flight replenishment without leaking instances.
  let (rcnt, rstart) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
  let (rc2, rs2) = (Arc::clone(&rcnt), Arc::clone(&rstart));
  ctx
    .provide_named(
      "rep_gate",
      Arc::new(WasmRpcService::new("rep_gate", move |_, _| {
        let (c, s) = (Arc::clone(&rc2), Arc::clone(&rs2));
        Box::pin(async move {
          if c.fetch_add(1, Ordering::SeqCst) + 1 > 2 {
            s.notify_one();
            std::future::pending::<()>().await;
          }
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  let lrep = permissive_loader(WasmResourceLimits { max_concurrent_instances: 2, prewarm_instances: 2, min_idle_instances: 2, ..Default::default() });
  let (frep, hrep, _) = mount_active(&ctx, &lrep, "rep", build_prewarm_and_fault_probe_plugin_wasm("rep_gate", "wb"), Inject::from_names(["rep_gate", "wb"]), None).await;
  assert!(matches!(hrep.call_service("s", "trap", b"T".to_vec()).await.unwrap_err().trap_kind(), Some(WasmTrapKind::Unreachable)));
  tokio::time::timeout(Duration::from_secs(5), rstart.notified()).await.unwrap();
  tokio::time::timeout(Duration::from_secs(5), frep.dispose()).await.unwrap().unwrap();
  assert_eq!((hrep.health(), hrep.pool_metrics().idle_instances, lrep.metrics_snapshot().allocator.unwrap().component_instances), (WasmPluginHealth::Disposed, 0, 0));
}

// ── 8. Pooled calls: fast path, contention, disposal, reentrancy, affinity & recycling ──

#[tokio::test]
async fn pooled_calls_contention_disposal_reentrancy_and_affinity() {
  let ctx = Context::new();
  // Fast path with/without timeout and observer.
  for timeout in [Some(Duration::from_secs(30)), None] {
    let l = permissive_loader(WasmResourceLimits { max_call_duration: timeout, ..Default::default() });
    let (f, h, o) = mount_active(&ctx, &l, "fp", build_static_plugin_wasm(b"fp", b"pong"), Inject::default(), None).await;
    for _ in 0..3 {
      assert_eq!(h.call_service_bytes("s", "p", b"r").await.unwrap(), b"pong");
    }
    assert_eq!(o.invocation_count(), 3);
    let mid_health = Arc::new(Mutex::new(None));
    let mh = Arc::clone(&mid_health);
    let hp = h.clone();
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

  // Contended permit wait + disposal cancels contended wait & in-flight call.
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
            r.notified().await;
          }
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  ctx.provide_named("cd", Arc::new(WasmRpcService::new_sync("cd", |_, _| Ok(vec![])))).unwrap();
  let l1 = permissive_loader(WasmResourceLimits { max_concurrent_instances: 1, max_call_duration: None, ..Default::default() });
  let (f1, h1, o1) = mount_active(&ctx, &l1, "cont", build_gated_loop_plugin_wasm("cg", "cd", 1, b"done"), Inject::from_names(["cg", "cd"]), None).await;
  let (ha, hb) = (h1.clone(), h1.clone());
  let t1 = tokio::spawn(async move { ha.call_service_bytes("s", "r", b"1").await });
  ent.notified().await;
  let t2 = tokio::spawn(async move { hb.call_service_bytes("s", "r", b"2").await });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  assert!(!t2.is_finished());
  rel.notify_one();
  assert_eq!((t1.await.unwrap().unwrap(), t2.await.unwrap().unwrap(), o1.invocation_count()), (b"done".to_vec(), b"done".to_vec(), 2));
  // Now dispose while contended.
  let (hc, hd) = (h1.clone(), h1.clone());
  let inf = tokio::spawn(async move { hc.call_service_bytes("s", "i", b"").await });
  ent.notified().await;
  let wait = tokio::spawn(async move { hd.call_service_bytes("s", "w", b"").await });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  f1.dispose().await.unwrap();
  assert!(inf.await.unwrap().unwrap_err().to_string().contains("disposed"));
  assert!(wait.await.unwrap().unwrap_err().to_string().contains("disposed"));
  assert!(h1.call_service_bytes("s", "a", b"").await.unwrap_err().to_string().contains("disposed"));
  rel.notify_waiters();

  // Nested & re-entrant fiber stack (inline <=8 and spilled >8 depths).
  for (max_c, svc_n, ok_d, fail_d) in [(1, "re1", 0u8, 1u8), (10, "re10", 9u8, 10u8)] {
    let obs = WasmPluginObserver::new();
    let oc = obs.clone();
    let sn = svc_n.to_owned();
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
    let lr = permissive_loader(WasmResourceLimits { max_concurrent_instances: max_c, ..Default::default() });
    let cr = compile_bytes(&lr, svc_n, build_service_dispatch_plugin_wasm(svc_n)).await.unwrap();
    let fr = ctx
      .components()
      .use_component_with(lr.into_component(cr, ComponentOptions { inject: Inject::from_names([svc_n]), manifest: None, observer: Some(obs.clone()) }).unwrap(), Arc::new(()), FiberOptions::default())
      .unwrap();
    assert_eq!(fr.settle().await, FiberSnapshot::Active);
    let hr = obs.latest_handle().unwrap();
    assert_eq!(hr.call_service(svc_n, "step", vec![ok_d]).await.unwrap(), vec![ok_d]);
    assert!(hr.call_service(svc_n, "step", vec![fail_d]).await.unwrap_err().to_string().contains("re-entrant call cycle detected"));
    assert_eq!(hr.call_service(svc_n, "step", vec![0]).await.unwrap(), vec![0]);
    fr.dispose().await.unwrap();
  }

  // Per-instance affinity across concurrent calls, waiter wake on trap, and dispose errors.
  let (a_ent, a_en, a_rn) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (ae, aen, arn) = (Arc::clone(&a_ent), Arc::clone(&a_en), Arc::clone(&a_rn));
  ctx
    .provide_named(
      "af_g",
      Arc::new(WasmRpcService::new("af_g", move |_, _| {
        let (e, en, rn) = (Arc::clone(&ae), Arc::clone(&aen), Arc::clone(&arn));
        Box::pin(async move {
          let w = rn.notified();
          tokio::pin!(w);
          w.as_mut().enable();
          e.fetch_add(1, Ordering::AcqRel);
          en.notify_waiters();
          w.await;
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  let la = permissive_loader(WasmResourceLimits { max_concurrent_instances: 2, prewarm_instances: 2, min_idle_instances: 2, max_call_duration: Some(Duration::from_secs(5)), ..Default::default() });
  let (fa, ha, _) = mount_active(&ctx, &la, "aff", build_stateful_affinity_plugin_wasm("af_g"), Inject::from_names(["af_g"]), None).await;
  let (h1, h2) = (ha.clone(), ha.clone());
  let t1 = tokio::spawn(async move { h1.call_service_typed_with_affinity::<u8, (u8, u8)>("s", "hold_set", &101u8).await });
  let t2 = tokio::spawn(async move { h2.call_service_typed_with_affinity::<u8, (u8, u8)>("s", "hold_set", &202u8).await });
  wait_until(&a_en, Duration::from_secs(2), "both aff", || a_ent.load(Ordering::Acquire) == 2).await;
  a_rn.notify_waiters();
  let (s1, aff_a): ((u8, u8), WasmInstanceAffinity) = t1.await.unwrap().unwrap();
  let (s2, aff_b): ((u8, u8), WasmInstanceAffinity) = t2.await.unwrap().unwrap();
  assert_eq!((s1, s2), ((101, 1), (202, 1)));
  assert_ne!(aff_a, aff_b);
  assert_eq!(ha.call_service_typed_on_instance::<u8, (u8, u8)>(aff_a, "s", "get", &0u8).await.unwrap(), (101, 2));
  assert_eq!(ha.call_service_typed_on_instance::<u8, (u8, u8)>(aff_b, "s", "get", &0u8).await.unwrap(), (202, 2));
  // Busy affinity_a parks waiter while affinity_b stays usable.
  a_ent.store(0, Ordering::Release);
  let (hh, hw) = (ha.clone(), ha.clone());
  let hold_a = tokio::spawn(async move { hh.call_service_typed_on_instance::<u8, (u8, u8)>(aff_a, "s", "hold_set", &111u8).await });
  wait_until(&a_en, Duration::from_secs(2), "aff_a", || a_ent.load(Ordering::Acquire) == 1).await;
  let wait_a = tokio::spawn(async move { hw.call_service_typed_on_instance::<u8, (u8, u8)>(aff_a, "s", "get", &0u8).await });
  tokio::task::yield_now().await;
  assert_eq!(ha.call_service_typed_on_instance::<u8, (u8, u8)>(aff_b, "s", "get", &0u8).await.unwrap(), (202, 3));
  assert!(!wait_a.is_finished());
  a_rn.notify_waiters();
  assert_eq!((hold_a.await.unwrap().unwrap(), wait_a.await.unwrap().unwrap()), ((111, 3), (111, 4)));
  // Trap recycles affinity_a; trapping busy affinity_b wakes waiter; fresh call gets higher ID; dispose rejects.
  assert!(ha.call_service_typed_on_instance::<u8, (u8, u8)>(aff_a, "s", "trap", &0u8).await.unwrap_err().to_string().contains("unreachable"));
  assert!(ha.call_service_typed_on_instance::<u8, (u8, u8)>(aff_a, "s", "get", &0u8).await.unwrap_err().to_string().contains("no longer available"));
  a_ent.store(0, Ordering::Release);
  let (ht, hwb) = (ha.clone(), ha.clone());
  let tt = tokio::spawn(async move { ht.call_service_typed_on_instance::<u8, (u8, u8)>(aff_b, "s", "x_hold_trap", &0u8).await });
  wait_until(&a_en, Duration::from_secs(2), "aff_b trap", || a_ent.load(Ordering::Acquire) == 1).await;
  let wb_t = tokio::spawn(async move { hwb.call_service_typed_on_instance::<u8, (u8, u8)>(aff_b, "s", "get", &0u8).await });
  tokio::task::yield_now().await;
  a_rn.notify_waiters();
  assert!(tt.await.unwrap().is_err());
  assert!(tokio::time::timeout(Duration::from_secs(1), wb_t).await.unwrap().unwrap().unwrap_err().to_string().contains("no longer available"));
  let ((fs, fc), aff_c) = ha.call_service_typed_with_affinity::<u8, (u8, u8)>("s", "set", &33u8).await.unwrap();
  assert!((fs, fc) == (33, 1) && aff_c.instance_id() > aff_a.instance_id().max(aff_b.instance_id()));
  fa.dispose().await.unwrap();
  assert!(ha.call_service_typed_on_instance::<u8, (u8, u8)>(aff_c, "s", "get", &0u8).await.unwrap_err().to_string().contains("disposed"));

  // Instance recycling after max_invocations_per_instance and max_idle_memory_bytes.
  let li = permissive_loader(WasmResourceLimits { max_concurrent_instances: 2, max_invocations_per_instance: Some(2), ..Default::default() });
  let (fi, hi, _) = mount_active(&ctx, &li, "rinv", compile_plugin("rinv", PluginSpec::default()), Inject::default(), None).await;
  let (_, a1) = hi.call_service_typed_with_affinity::<(), ()>("s", "m", &()).await.unwrap();
  hi.call_service_typed_on_instance::<(), ()>(a1, "s", "m", &()).await.unwrap();
  assert!(hi.call_service_typed_on_instance::<(), ()>(a1, "s", "m", &()).await.unwrap_err().to_string().contains("recycled or disposed"));
  assert_ne!(hi.call_service_typed_with_affinity::<(), ()>("s", "m", &()).await.unwrap().1, a1);
  fi.dispose().await.unwrap();

  let lm = permissive_loader(WasmResourceLimits { max_concurrent_instances: 2, min_idle_instances: 1, max_idle_memory_bytes: Some(128 * 1024), ..Default::default() });
  let (fm, hm, _) = mount_active(
    &ctx,
    &lm,
    "rmem",
    compile_plugin("rmem", PluginSpec { pages: 1, on_call: &format!("(drop (memory.grow (i32.const 4))) {OK_EMPTY_BYTES_WAT}"), ..Default::default() }),
    Inject::default(),
    None,
  )
  .await;
  let (_, am1) = hm.call_service_typed_with_affinity::<(), ()>("s", "g", &()).await.unwrap();
  assert!(hm.call_service_typed_on_instance::<(), ()>(am1, "s", "g", &()).await.unwrap_err().to_string().contains("recycled or disposed"));
  assert_ne!(hm.call_service_typed_with_affinity::<(), ()>("s", "g", &()).await.unwrap().1, am1);
  fm.dispose().await.unwrap();
}

// ── 9. Paused-time tests: shared acquire+exec deadline & idle_ttl eviction ──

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
            rf.notified().await;
          } else if idx == 1 {
            let w = rs.notified();
            tokio::pin!(w);
            w.as_mut().enable();
            es.notify_one();
            w.await;
          }
          Ok(vec![])
        })
      })),
    )
    .unwrap();
  ctx.provide_named("td", Arc::new(WasmRpcService::new_sync("td", |_, _| Ok(vec![])))).unwrap();

  let timeout = Duration::from_millis(100);
  let l = permissive_loader(WasmResourceLimits { max_concurrent_instances: 1, max_call_duration: Some(timeout), epoch_tick_interval: None, ..Default::default() });
  let (f, h, obs) = mount_active(&ctx, &l, "ts", build_gated_loop_plugin_wasm("tg", "td", 1, b"ok"), Inject::from_names(["tg", "td"]), None).await;
  // Timeout during permit wait.
  let (h1, h2) = (h.clone(), h.clone());
  let holder = tokio::spawn(async move { h1.call_service_bytes("s", "h", b"").await });
  ef.notified().await;
  let waiter = tokio::spawn(async move { h2.call_service_bytes("s", "w", b"").await });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  tokio::time::advance(Duration::from_millis(101)).await;
  assert!(matches!(waiter.await.unwrap().unwrap_err().trap_kind(), Some(WasmTrapKind::CallTimedOut { timeout: t }) if *t == timeout));
  let _ = holder.await.unwrap();

  // Shared deadline across acquire (60ms) + execution (remaining 40ms).
  gc.store(0, Ordering::Release);
  let (ha, hb) = (h.clone(), h.clone());
  let ca = tokio::spawn(async move { ha.call_service_bytes("s", "a", b"").await });
  ef.notified().await;
  let cb = tokio::spawn(async move { hb.call_service_bytes("s", "b", b"").await });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  tokio::time::advance(Duration::from_millis(60)).await;
  rf.notify_one();
  assert_eq!(ca.await.unwrap().unwrap(), b"ok");
  es.notified().await;
  assert!(!cb.is_finished());
  let inv_before = obs.invocation_count();
  tokio::time::advance(Duration::from_millis(45)).await;
  assert!(matches!(cb.await.unwrap().unwrap_err().trap_kind(), Some(WasmTrapKind::CallTimedOut { timeout: t }) if *t == timeout));
  assert_eq!(obs.invocation_count(), inv_before + 1);
  rs.notify_one();
  f.dispose().await.unwrap();

  // idle_ttl evicts expired instances on checkout and affinity.
  let lt = permissive_loader(WasmResourceLimits { max_concurrent_instances: 2, idle_ttl: Some(Duration::from_secs(10)), ..Default::default() });
  let (ft, ht, _) = mount_active(&ctx, &lt, "ttl", compile_plugin("ttl", PluginSpec::default()), Inject::default(), None).await;
  let (_, a1) = ht.call_service_typed_with_affinity::<(), ()>("s", "p", &()).await.unwrap();
  tokio::time::advance(Duration::from_secs(5)).await;
  ht.call_service_typed_on_instance::<(), ()>(a1, "s", "p", &()).await.unwrap();
  tokio::time::advance(Duration::from_secs(11)).await;
  assert!(ht.call_service_typed_on_instance::<(), ()>(a1, "s", "p", &()).await.unwrap_err().to_string().contains("recycled or disposed"));
  let (_, a3) = ht.call_service_typed_with_affinity::<(), ()>("s", "p", &()).await.unwrap();
  assert_ne!(a3, a1);
  tokio::time::advance(Duration::from_secs(11)).await;
  assert_ne!(ht.call_service_typed_with_affinity::<(), ()>("s", "p", &()).await.unwrap().1, a3);
  ft.dispose().await.unwrap();
}

// ── 10. Loader: LRU cache, singleflight, signatures, BLAKE3, core reject, module_root, metrics ──

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loader_cache_singleflight_signatures_confinement_and_metrics() {
  // LRU cache: cap 0, 1, 2, 3, touch/evict/clear.
  let (a, b, c, d) = (minimal_bytes(1), minimal_bytes(2), minimal_bytes(3), minimal_bytes(4));
  let cap0 = permissive_loader(WasmResourceLimits { max_cached_components: 0, ..Default::default() });
  compile_bytes(&cap0, "a0", a.clone()).await.unwrap();
  assert!((cap0.cached_component_count(), cap0.evict_cached_component(&a)) == (0, false));

  let cap1 = permissive_loader(WasmResourceLimits { max_cached_components: 1, ..Default::default() });
  let c1 = compile_bytes(&cap1, "a1", a.clone()).await.unwrap();
  assert!(c1.same_pre(&compile_bytes(&cap1, "a1-h", a.clone()).await.unwrap()) && cap1.compile_count() == 1);
  compile_bytes(&cap1, "b1", b.clone()).await.unwrap();
  assert!(!cap1.evict_cached_component(&a) && cap1.evict_cached_component(&b) && cap1.cached_component_count() == 0);

  let cap2 = permissive_loader(WasmResourceLimits { max_cached_components: 2, ..Default::default() });
  compile_bytes(&cap2, "a", a.clone()).await.unwrap();
  compile_bytes(&cap2, "b", b.clone()).await.unwrap();
  compile_bytes(&cap2, "a-hit", a.clone()).await.unwrap();
  compile_bytes(&cap2, "c", c.clone()).await.unwrap();
  assert!(!cap2.evict_cached_component(&b) && cap2.evict_cached_component(&a) && cap2.cached_component_count() == 1);
  cap2.clear_component_cache();
  assert_eq!(cap2.cached_component_count(), 0);

  let cap3 = permissive_loader(WasmResourceLimits { max_cached_components: 3, ..Default::default() });
  for (n, bs) in [("a", &a), ("b", &b), ("c", &c), ("a1", &a), ("a2", &a), ("d", &d)] {
    compile_bytes(&cap3, n, bs.clone()).await.unwrap();
  }
  assert!(!cap3.evict_cached_component(&b) && cap3.evict_cached_component(&c) && cap3.cached_component_count() == 2);

  // Concurrent singleflight deduplication + failure cleanup.
  let sf_l = default_loader();
  let sf_b = minimal_bytes(42);
  let bar = Arc::new(Barrier::new(4));
  let mut js = tokio::task::JoinSet::new();
  for i in 0..4 {
    let (l, bs, br) = (sf_l.clone(), sf_b.clone(), Arc::clone(&bar));
    js.spawn(async move {
      br.wait().await;
      compile_bytes(&l, &format!("sf-{i}"), bs).await.unwrap()
    });
  }
  let mut res = Vec::new();
  while let Some(r) = js.join_next().await {
    res.push(r.unwrap());
  }
  assert_eq!((sf_l.compile_count(), sf_l.cached_component_count(), sf_l.in_flight_len()), (1, 1, 0));
  assert!(res[1..].iter().all(|x| res[0].same_pre(x) && res[0].digest() == x.digest()));
  let bad = b"\0asm\x0d\x00\x01\x00invalid".to_vec();
  let (r1, r2) = tokio::join!(compile_bytes(&sf_l, "b1", bad.clone()), compile_bytes(&sf_l, "b2", bad));
  assert!(r1.is_err() && r2.is_err() && sf_l.in_flight_len() == 0);

  // Inline ML-DSA-65 manifest verification, tamper/replay/escalation/untrusted rejection, and BLAKE3 pinning.
  let kp = MlDsa65Keypair::generate().unwrap();
  let wb = minimal_bytes(77);
  let dig = blake3_hash(&wb);
  let base_m = WasmPluginManifest::new("signed-p").with_inject(["logger"]).with_allowed_events(["ping"]);
  let signed_m = base_m.clone().with_signature(sign_wasm_artifact(kp.secret_key(), &wb, None, Some(&base_m)).unwrap());
  let sig_l = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone());
  let c_sig = compile_bytes_opts(&sig_l, &signed_m.name, wb.clone(), opts_manifest(signed_m.clone())).await.unwrap();
  assert_eq!((c_sig.digest(), c_sig.signer_key_id()), (dig, Some(kp.public_key().key_id())));
  let tmp = TempDir::new("loader-suite");
  let spath = tmp.join("p.wasm");
  std::fs::write(&spath, &wb).unwrap();
  let c_file = compile_file(&sig_l.clone().with_module_root(&tmp), &spath, opts_manifest(signed_m.clone())).await.unwrap();
  assert_eq!((c_file.digest(), c_file.signer_key_id()), (dig, Some(kp.public_key().key_id())));
  assert!(matches!(compile_bytes_opts(&sig_l, &signed_m.name, minimal_bytes(78), opts_manifest(signed_m.clone())).await.err().unwrap(), WasmHostError::DigestMismatch { .. }));
  let mut ren = signed_m.clone();
  ren.name = "other".into();
  assert!(matches!(
    compile_bytes_opts(&sig_l, &ren.name.clone(), wb.clone(), opts_manifest(ren)).await.err().unwrap(),
    WasmHostError::PluginNameMismatch { .. } | WasmHostError::IntegrityMismatch { .. }
  ));
  let mut esc = signed_m.clone();
  esc.inject.insert("http".into());
  assert!(matches!(compile_bytes_opts(&sig_l, &esc.name.clone(), wb.clone(), opts_manifest(esc)).await.err().unwrap(), WasmHostError::IntegrityMismatch { .. }));
  let unt = WasmPluginLoader::with_defaults().unwrap();
  assert!(matches!(compile_bytes_opts(&unt, &signed_m.name.clone(), wb.clone(), opts_manifest(signed_m)).await.err().unwrap(), WasmHostError::UntrustedKey { .. }));
  assert_eq!(unt.ledger_len(), 1);
  assert!(unt.verify_ledger().is_ok());

  let b3_m = WasmPluginManifest::new("b3").with_expected_blake3(dig.to_hex());
  let c_b3 = compile_bytes_opts(&sf_l, "b3", wb.clone(), opts_manifest(b3_m.clone())).await.unwrap();
  assert_eq!(c_b3.digest(), dig);
  let _ = sf_l.into_component(c_b3, ComponentOptions { manifest: Some(b3_m), ..Default::default() }).unwrap();
  assert!(matches!(
    compile_bytes_opts(&sf_l, "b3-bad", wb.clone(), opts_manifest(WasmPluginManifest::new("b3-bad").with_expected_blake3("0".repeat(64)))).await.err().unwrap(),
    WasmHostError::DigestMismatch { .. }
  ));

  // Core 1.0 module & truncated/unknown header rejection across file, bytes, manifest, and signed entrypoints.
  let core = b"\0asm\x01\x00\x00\x00".to_vec();
  let cpath = tmp.join("core.wasm");
  std::fs::write(&cpath, &core).unwrap();
  assert!(matches!(compile_file(&sf_l, &cpath, CompileOptions::default()).await.err().unwrap(), WasmHostError::UnsupportedCoreModule { path: Some(_) }));
  let cerr = compile_bytes(&sf_l, "core", core.clone()).await.err().unwrap();
  assert!(cerr.stage() == Some(WasmLifecycleStage::Compile) && cerr.to_string().contains("Component Model"));
  let cenv = sign_wasm_artifact(kp.secret_key(), &core, Some("core".into()), None).unwrap();
  assert!(matches!(compile_bytes(&sig_l, "core", core.clone()).await.err().unwrap(), WasmHostError::UnsignedPluginRejected { .. }));
  assert!(compile_bytes_opts(&sig_l, "core", core, CompileOptions { envelope: Some(cenv), ..Default::default() }).await.err().unwrap().to_string().contains("Component Model"));
  for (lbl, bs) in [("empty", b"".as_slice()), ("magic", b"\0asm".as_slice()), ("seven", b"\0asm\x01\x00\x00".as_slice()), ("ver", b"\0asm\x99\x00\x00\x00".as_slice())] {
    let p = tmp.join(format!("{lbl}.wasm"));
    std::fs::write(&p, bs).unwrap();
    assert!(matches!(compile_file(&sf_l, &p, CompileOptions::default()).await.err().unwrap(), WasmHostError::InvalidArtifact { .. }));
    assert_eq!(compile_bytes(&sf_l, lbl, bs.to_vec()).await.err().unwrap().stage(), Some(WasmLifecycleStage::Compile));
  }
  let bad_ext = tmp.join("x.bin");
  std::fs::write(&bad_ext, b"\0asm").unwrap();
  assert!(matches!(compile_file(&sf_l, &bad_ext, CompileOptions::default()).await.err().unwrap(), WasmHostError::InvalidArtifact { .. }));

  // module_root containment, sidecar confinement, and lazy root cache across clones.
  let root = tmp.join("ws");
  let nested = root.join("sub");
  let outside = tmp.join("out");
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
  // Lazy missing root does not cache negative result; creating it later succeeds.
  let delayed = tmp.join("delayed");
  let dl = default_loader().with_module_root(&delayed);
  let dl2 = dl.clone();
  let dp = delayed.join("d.wasm");
  assert!(matches!(compile_file(&dl, &dp, CompileOptions::default()).await.err().unwrap(), WasmHostError::CapabilityDenied(_)));
  std::fs::create_dir_all(&delayed).unwrap();
  std::fs::write(&dp, &wb).unwrap();
  compile_file(&dl, &dp, CompileOptions::default()).await.unwrap();
  compile_file(&dl2, &dp, CompileOptions::default()).await.unwrap();

  // Sidecar .wasm.sig confinement & MissingSignature preservation.
  let sml = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone()).with_module_root(&root);
  let miss_w = root.join("miss.wasm");
  std::fs::write(&miss_w, &wb).unwrap();
  assert!(matches!(compile_file(&sml, &miss_w, CompileOptions::default()).await.err().unwrap(), WasmHostError::MissingSignature { .. }));
  let val_w = root.join("val.wasm");
  std::fs::write(&val_w, &wb).unwrap();
  std::fs::write(cordis_package_wasm::wasm_signature_sidecar_path(&val_w), encode_wasm_envelope(&sign_wasm_artifact(kp.secret_key(), &wb, Some("val".into()), None).unwrap()).unwrap()).unwrap();
  compile_file(&sml, &val_w, CompileOptions::default()).await.unwrap();
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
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
    std::fs::write(&out_s, encode_wasm_envelope(&sign_wasm_artifact(kp.secret_key(), &wb, Some("es".into()), None).unwrap()).unwrap()).unwrap();
    symlink(&out_s, cordis_package_wasm::wasm_signature_sidecar_path(&es_w)).unwrap();
    assert!(matches!(compile_file(&sml, &es_w, CompileOptions::default()).await.err().unwrap(), WasmHostError::CapabilityDenied(_)));
  }

  // Loader metrics snapshot (memory, no-pool, disk cache).
  let m_l = default_loader();
  assert_eq!(m_l.metrics_snapshot().compile_count, 0);
  assert!(m_l.metrics_snapshot().allocator.is_some());
  compile_bytes(&m_l, "m1", minimal_bytes(91)).await.unwrap();
  assert_eq!((m_l.metrics_snapshot().cached_component_count, m_l.metrics_snapshot().compile_count), (1, 1));
  assert!(permissive_loader(WasmResourceLimits { enable_pooling_allocator: false, ..Default::default() }).metrics_snapshot().allocator.is_none());
}

// ── 11. Disk cache: cold-start reuse, limits change, corruption recovery, strict trust & fallback ──

#[tokio::test]
async fn disk_cache_reuse_recovery_trust_and_fallback() {
  let cdir = TempDir::new("dc-reuse");
  let (w1, w2) = (build_plugin(1), build_plugin(2));
  let l1 = default_loader().with_disk_cache_dir(cdir.path()).unwrap();
  assert!(l1.is_disk_cache_active() && l1.disk_cache_dir().is_some());
  compile_bytes(&l1, "v1", w1.clone()).await.unwrap();
  assert!(l1.disk_cache_misses() >= 1 && !collect_files_recursively(cdir.path()).is_empty());
  drop(l1);

  let l2 = default_loader().with_disk_cache_dir(cdir.path()).unwrap();
  compile_bytes(&l2, "v1", w1.clone()).await.unwrap();
  assert!(l2.disk_cache_hits() >= 1 && l2.disk_cache_misses() == 0);
  compile_bytes(&l2, "v2", w2.clone()).await.unwrap();
  assert!(l2.disk_cache_misses() >= 1);
  drop(l2);

  // Limits change + corrupted cache files recover safely.
  let l_alt = permissive_loader(WasmResourceLimits {
    enable_pooling_allocator: false,
    max_wasm_stack_bytes: 1024 * 1024,
    disk_cache: Some(WasmDiskCacheConfig::with_directory(cdir.path())),
    ..Default::default()
  });
  assert_eq!(compile_bytes(&l_alt, "v1", w1.clone()).await.unwrap().name(), "v1");
  drop(l_alt);
  for f in collect_files_recursively(cdir.path()) {
    std::fs::write(f, b"CORRUPTED_CACHE").unwrap();
  }
  let l3 = default_loader().with_disk_cache_dir(cdir.path()).unwrap();
  assert_eq!(compile_bytes(&l3, "v1", w1).await.unwrap().name(), "v1");

  // Graceful fallback on invalid/unwritable cache path logs warning; strict errors.
  let fdir = TempDir::new("dc-fb");
  let blocker = fdir.path().join("file");
  std::fs::write(&blocker, b"x").unwrap();
  for bad_path in [blocker.clone(), blocker.join("nested")] {
    let (sink, logs) = capture_sink();
    let fl = permissive_loader(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&bad_path).fallback_to_memory(true)), ..Default::default() }).with_log_sink(sink);
    assert!(!fl.is_disk_cache_active());
    assert!(logs.lock().unwrap().iter().any(|(n, l, m)| n == "wasm.disk_cache" && *l == WasmLogLevel::Warn && m.contains("memory-only")));
    assert_eq!(compile_bytes(&fl, "fb", w2.clone()).await.unwrap().name(), "fb");
    assert!(matches!(
      WasmPluginLoader::new(WasmResourceLimits { disk_cache: Some(WasmDiskCacheConfig::with_directory(&bad_path).fallback_to_memory(false)), ..Default::default() }).err().unwrap(),
      WasmHostError::Wasmtime(_)
    ));
  }

  // Strict trust rejects unsigned & tampered before touching disk cache, then caches signed.
  let sdir = TempDir::new("dc-strict");
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut ts = TrustStore::new();
  ts.insert(kp.public_key().clone()).unwrap();
  let sw = build_plugin(42);
  let mut tamp = sw.clone();
  *tamp.last_mut().unwrap() ^= 0xFF;
  let env = sign_wasm_artifact(kp.secret_key(), &sw, Some("sc".into()), None).unwrap();
  let sl1 = WasmPluginLoader::with_defaults().unwrap().with_trust_store(ts.clone()).with_disk_cache_dir(sdir.path()).unwrap();
  assert!(matches!(compile_bytes(&sl1, "sc", sw.clone()).await.err().unwrap(), WasmHostError::UnsignedPluginRejected { .. }));
  assert!(matches!(compile_bytes_opts(&sl1, "sc", tamp, CompileOptions { envelope: Some(env.clone()), ..Default::default() }).await.err().unwrap(), WasmHostError::DigestMismatch { .. }));
  assert!(collect_files_recursively(sdir.path()).is_empty() && sl1.disk_cache_hits() == 0 && sl1.disk_cache_misses() == 0);
  compile_bytes_opts(&sl1, "sc", sw.clone(), CompileOptions { envelope: Some(env.clone()), ..Default::default() }).await.unwrap();
  assert!(sl1.disk_cache_misses() >= 1);
  drop(sl1);
  let sl2 = WasmPluginLoader::with_defaults().unwrap().with_trust_store(ts).with_disk_cache_dir(sdir.path()).unwrap();
  compile_bytes_opts(&sl2, "sc", sw, CompileOptions { envelope: Some(env), ..Default::default() }).await.unwrap();
  assert!(sl2.disk_cache_hits() >= 1 && sl2.disk_cache_misses() == 0);
}

// ── 12. Current-thread JIT offload, shared epoch ticker, and WASI filesystem preopen ──

#[tokio::test(flavor = "current_thread")]
async fn epoch_ticker_jit_offload_and_wasi_filesystem_preopen() {
  // Heavy compile_file_async offloads JIT without stalling 1ms current_thread timer.
  let tmp = TempDir::new("jit-offload");
  let hpath = tmp.join("heavy.wasm");
  std::fs::write(&hpath, common::build_heavy_compile_plugin_wasm(400)).unwrap();
  let loader = default_loader();
  let (done, ticks) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
  let (d2, t2) = (Arc::clone(&done), Arc::clone(&ticks));
  let timer = tokio::spawn(async move {
    let mut iv = tokio::time::interval(Duration::from_millis(1));
    iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    iv.tick().await;
    while !d2.load(Ordering::Acquire) {
      iv.tick().await;
      t2.fetch_add(1, Ordering::Relaxed);
    }
  });
  tokio::task::yield_now().await;
  assert_eq!(compile_file(&loader, &hpath, CompileOptions::default()).await.unwrap().name(), "heavy");
  done.store(true, Ordering::Release);
  timer.await.unwrap();
  assert!(ticks.load(Ordering::Relaxed) >= 3);

  // Shared epoch ticker advances 16 loaders, prunes dropped engines, and clamps 1ns -> 1ms.
  let loaders: Vec<_> =
    (0..16).map(|i| WasmPluginLoader::new(WasmResourceLimits { epoch_tick_interval: Some(Duration::from_millis(if i % 2 == 0 { 5 } else { 8 })), ..Default::default() }).unwrap()).collect();
  let weaks: Vec<_> = loaders.iter().map(WasmPluginLoader::tick_epoch_weak).collect();
  assert!(poll_until(Duration::from_secs(3), Duration::from_millis(5), || loaders.iter().all(|l| l.tick_epoch() >= 2)).await);
  assert!(weaks.iter().all(|w| w.strong_count() >= 2));
  drop(loaders);
  assert!(poll_until(Duration::from_secs(3), Duration::from_millis(5), || weaks.iter().all(|w| w.upgrade().is_none())).await);

  let clamped = WasmPluginLoader::new(WasmResourceLimits { epoch_tick_interval: Some(Duration::from_nanos(1)), ..Default::default() }).unwrap();
  assert_eq!(clamped.effective_epoch_tick_interval(), Some(Duration::from_millis(1)));
  assert!(poll_until(Duration::from_secs(2), Duration::from_millis(2), || clamped.tick_epoch() >= 1).await);

  // WASI filesystem component instantiates with valid preopen dir and fails cleanly on missing host dir.
  let wasi_fs_w = wat::parse_str(r#"(component
    (import "wasi:filesystem/types@0.2.0" (instance $ft (export "descriptor" (type (sub resource)))))
    (alias export $ft "descriptor" (type $d)) (type $od (own $d)) (type $pe (tuple $od string))
    (import "wasi:filesystem/preopens@0.2.0" (instance $fp (export "get-directories" (func (result (list $pe))))))
    (core module $m (memory (export "memory") 1) (global $b (mut i32) (i32.const 4096))
      (func (export "realloc") (param i32 i32 i32 i32) (result i32) (local $p i32) (local.set $p (global.get $b)) (global.set $b (i32.add (local.get $p) (local.get 3))) (local.get $p))
      (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
      (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
      (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
      (func (export "dispose")))
    (core instance $i (instantiate $m)) (alias core export $i "memory" (core memory $mem)) (alias core export $i "realloc" (core func $r))
    (func $a (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $r)))
    (func $e (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $r)))
    (func $c (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $r)))
    (func $dp (canon lift (core func $i "dispose")))
    (instance $g (export "apply" (func $a)) (export "on-event" (func $e)) (export "on-call" (func $c)) (export "dispose" (func $dp)))
    (export "cordis:plugin/guest@1.0.0" (instance $g)))"#).unwrap();
  let ctx = Context::new();
  let wl = default_loader().with_wasi_policy(WasmWasiPolicy::new().with_read_only_dir(tmp.path().to_string_lossy().into_owned(), "/data"));
  let (fw, hw, _) = mount_active(&ctx, &wl, "wasi-fs", wasi_fs_w.clone(), Inject::default(), None).await;
  assert!(hw.call_service_bytes("s", "ok", &[]).await.unwrap().is_empty());
  fw.dispose().await.unwrap();

  let bl = default_loader().with_wasi_policy(WasmWasiPolicy::new().with_read_only_dir(tmp.path().join("nope").to_string_lossy().into_owned(), "/data"));
  let bc = compile_bytes(&bl, "wasi-fs-bad", wasi_fs_w).await.unwrap();
  let bf = ctx.components().use_component_with(bl.into_component(bc, ComponentOptions::default()).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_ne!(bf.settle().await, FiberSnapshot::Active);
  let _ = bf.dispose().await;
}

// ── 13. Feature-gated FS streaming & SSR fan-out tests ──────────────────────

#[cfg(feature = "bridges")]
#[tokio::test]
async fn fs_rpc_chunked_write_stream_and_read_file_range_above_one_mib() {
  use cordis_fs::{Fs, MemoryFs};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{
    ReadFileRangeRequest, ReadFileRangeResponse, WriteStreamAbortRequest, WriteStreamAbortResponse, WriteStreamChunkRequest, WriteStreamChunkResponse, WriteStreamFinishRequest,
    WriteStreamOpenRequest, WriteStreamOpenResponse,
  };

  let fs = Fs::new();
  let _m = fs.mount("mem:///", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all(Url::parse("mem:///sandbox/").unwrap()).await.unwrap();
  let svc = fs_rpc_service(WasmFsScope::new(fs.clone(), Url::parse("mem:///sandbox/").unwrap()).unwrap());
  let caller = WasmRpcCallerContext::host();

  let expected: Vec<u8> = (0..(4 * 1024 * 1024usize)).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();
  let open: WriteStreamOpenResponse =
    decode_postcard(&svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "large.bin".into() }).unwrap()).await.unwrap()).unwrap();
  for chunk in expected.chunks(256 * 1024) {
    let r: WriteStreamChunkResponse =
      decode_postcard(&svc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: open.stream_id, chunk: chunk.to_vec() }).unwrap()).await.unwrap())
        .unwrap();
    assert_eq!(r.written as usize, chunk.len());
  }
  svc.call_with_context(&caller, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: open.stream_id }).unwrap()).await.unwrap();

  let (mut actual, mut offset) = (Vec::with_capacity(expected.len()), 0u64);
  loop {
    let r: ReadFileRangeResponse =
      decode_postcard(&svc.call_with_context(&caller, "read_file_range", encode_postcard(&ReadFileRangeRequest { path: "large.bin".into(), offset, length: 256 * 1024 }).unwrap()).await.unwrap())
        .unwrap();
    offset += r.data.len() as u64;
    actual.extend_from_slice(&r.data);
    if r.eof {
      break;
    }
  }
  assert_eq!(actual, expected);

  // Abort leaves no partial file; traversal & oversized range rejected; concurrent stream cap (16) enforced.
  let ab: WriteStreamOpenResponse =
    decode_postcard(&svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "ab.bin".into() }).unwrap()).await.unwrap()).unwrap();
  svc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: ab.stream_id, chunk: vec![0xAA; 1024] }).unwrap()).await.unwrap();
  assert!(
    decode_postcard::<WriteStreamAbortResponse>(&svc.call_with_context(&caller, "write_stream_abort", encode_postcard(&WriteStreamAbortRequest { stream_id: ab.stream_id }).unwrap()).await.unwrap())
      .unwrap()
      .aborted
  );
  assert!(fs.stat(Url::parse("mem:///sandbox/ab.bin").unwrap()).await.is_err());
  assert!(svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "../esc".into() }).unwrap()).await.is_err());
  assert!(svc.call_with_context(&caller, "read_file_range", encode_postcard(&ReadFileRangeRequest { path: "../esc".into(), offset: 0, length: 64 }).unwrap()).await.is_err());
  assert!(
    svc
      .call_with_context(
        &caller,
        "read_file_range",
        encode_postcard(&ReadFileRangeRequest { path: "large.bin".into(), offset: 0, length: u32::try_from(caller.max_payload_bytes() + 1).unwrap() }).unwrap()
      )
      .await
      .is_err()
  );

  let mut opened = Vec::new();
  for i in 0..16 {
    opened.push(
      decode_postcard::<WriteStreamOpenResponse>(&svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: format!("s{i}.bin") }).unwrap()).await.unwrap())
        .unwrap()
        .stream_id,
    );
  }
  assert!(svc.call_with_context(&caller, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "s16.bin".into() }).unwrap()).await.is_err());
  assert!(fs.stat(Url::parse("mem:///sandbox/s16.bin").unwrap()).await.is_err(), "quota-rejected write_stream_open must not create target file");
  for id in opened {
    let _ = svc.call_with_context(&caller, "write_stream_abort", encode_postcard(&WriteStreamAbortRequest { stream_id: id }).unwrap()).await;
  }

  // Per-plugin quota enforcement before disk write (must not create or truncate existing file) & cross-plugin stream ownership isolation.
  let limits_one = WasmResourceLimits { max_open_http_streams: 1, ..WasmResourceLimits::default() };
  let plugin_a = WasmRpcCallerContext::for_plugin(101, Arc::new(HashSet::new()), &limits_one).with_fs_root(Some("plugin_a".into()));
  let plugin_b = WasmRpcCallerContext::for_plugin(202, Arc::new(HashSet::new()), &limits_one).with_fs_root(Some("plugin_b".into()));
  fs.mkdir_all(Url::parse("mem:///sandbox/plugin_a/").unwrap()).await.unwrap();
  fs.mkdir_all(Url::parse("mem:///sandbox/plugin_b/").unwrap()).await.unwrap();
  fs.write_file(Url::parse("mem:///sandbox/plugin_a/existing.bin").unwrap(), cordis_fs::WriteSource::Bytes(b"keep-me".to_vec())).await.unwrap();

  let a_open: WriteStreamOpenResponse =
    decode_postcard(&svc.call_with_context(&plugin_a, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "owned.bin".into() }).unwrap()).await.unwrap()).unwrap();
  // Plugin A is at quota (1): second open must fail without touching existing.bin or creating blocked.bin.
  assert!(svc.call_with_context(&plugin_a, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "existing.bin".into() }).unwrap()).await.unwrap_err().contains("limit exceeded"));
  assert!(svc.call_with_context(&plugin_a, "write_stream_open", encode_postcard(&WriteStreamOpenRequest { path: "blocked.bin".into() }).unwrap()).await.unwrap_err().contains("limit exceeded"));
  assert_eq!(fs.read_bytes(Url::parse("mem:///sandbox/plugin_a/existing.bin").unwrap()).await.unwrap(), b"keep-me");
  assert!(fs.stat(Url::parse("mem:///sandbox/plugin_a/blocked.bin").unwrap()).await.is_err());

  // Cross-plugin ownership rejection: Plugin B cannot write, finish, or abort Plugin A's stream.
  assert!(svc.call_with_context(&plugin_b, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: a_open.stream_id, chunk: b"evil".to_vec() }).unwrap()).await.is_err());
  assert!(svc.call_with_context(&plugin_b, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: a_open.stream_id }).unwrap()).await.is_err());
  let b_abort: WriteStreamAbortResponse =
    decode_postcard(&svc.call_with_context(&plugin_b, "write_stream_abort", encode_postcard(&WriteStreamAbortRequest { stream_id: a_open.stream_id }).unwrap()).await.unwrap()).unwrap();
  assert!(!b_abort.aborted, "cross-plugin abort must not abort another plugin's stream");

  // Plugin A's stream remains intact and completes cleanly.
  svc.call_with_context(&plugin_a, "write_stream_chunk", encode_postcard(&WriteStreamChunkRequest { stream_id: a_open.stream_id, chunk: b"ok-from-a".to_vec() }).unwrap()).await.unwrap();
  svc.call_with_context(&plugin_a, "write_stream_finish", encode_postcard(&WriteStreamFinishRequest { stream_id: a_open.stream_id }).unwrap()).await.unwrap();
  assert_eq!(fs.read_bytes(Url::parse("mem:///sandbox/plugin_a/owned.bin").unwrap()).await.unwrap(), b"ok-from-a");
}

#[cfg(feature = "bridge-ssr")]
#[tokio::test]
async fn ssr_head_hooks_fan_out_concurrently_in_priority_order_and_overlap_render_fragment() {
  use cordis_package_wasm::bridges::{SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::wire::services::SERVICE_SSR;
  use cordis_package_wasm::wire::services::ssr::{
    FragmentBody, HeadElement, HtmlNode, RegisterHeadHookRequest, RegisterSlotProviderRequest, RenderFragmentRequest, RenderFragmentResponse, SlotProviderSource,
  };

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

  let ctx = Context::new();
  let bridge = SsrBridge::new().with_head_hook_concurrency(4);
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
    let resp = encode_postcard(&vec![HeadElement::Meta { name: name.into(), content: format!("p{prio}") }]).unwrap();
    let (f, _, _) = mount_active(
      &ctx,
      &loader,
      name,
      build_ssr_plugin("register_head_hook", &reg, "sg4", &resp, name),
      Inject::from_names([SERVICE_SSR, "sg4"]),
      Some(WasmPluginManifest::new(name).with_inject([SERVICE_SSR, "sg4"])),
    )
    .await;
    fibers.push(f);
  }
  let els = bridge.collect_head_elements("/docs", "Title").await;
  assert_eq!(calls.load(Ordering::SeqCst), 4);
  let names: Vec<_> = els
    .iter()
    .filter_map(|e| match e {
      HeadElement::Meta { name, .. } => Some(name.as_str()),
      _ => None,
    })
    .collect();
  assert_eq!(names, vec!["first", "second", "third", "fourth"]);
  for f in fibers {
    f.dispose().await.unwrap();
  }

  let ctx2 = Context::new();
  let ssr_svc = Arc::new(ssr_rpc_service(SsrBridge::new()));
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
  )
  .await;
  let (fh, _, _) = mount_active(
    &ctx2,
    &l2,
    "hp",
    build_ssr_plugin("register_head_hook", &h_reg, "sg2", &encode_postcard(&vec![HeadElement::Meta { name: "description".into(), content: "parallel".into() }]).unwrap(), "hp"),
    Inject::from_names([SERVICE_SSR, "sg2"]),
    Some(WasmPluginManifest::new("hp").with_inject([SERVICE_SSR, "sg2"])),
  )
  .await;
  let frag: RenderFragmentResponse = decode_postcard(
    &ssr_svc
      .call_with_context(&WasmRpcCallerContext::host(), "render_fragment", encode_postcard(&RenderFragmentRequest { path: "/p".into(), fragment: "hero".into(), props: vec![] }).unwrap())
      .await
      .unwrap(),
  )
  .unwrap();
  assert_eq!((frag.body, frag.head), (FragmentBody::Nodes(vec![HtmlNode::Text("rendered-hero".into())]), vec![HeadElement::Meta { name: "description".into(), content: "parallel".into() }]));
  fs.dispose().await.unwrap();
  fh.dispose().await.unwrap();
}

#[tokio::test]
async fn loader_load_bytes_load_file_and_file_kv_borrowed_persistence() {
  // 1. WasmPluginLoader::load_bytes and load_file one-step DX helpers (with and without manifest).
  let wasm = compile_plugin(
    "dx-echo",
    PluginSpec { on_call: r#"(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (local.get 4)) (i32.store (i32.const 264) (local.get 5)) (i32.const 256)"#, ..Default::default() },
  );
  let loader = default_loader();
  let ctx = Context::new();
  let obs1 = WasmPluginObserver::new();
  let comp1 = loader.load_bytes("dx-bytes", wasm.clone(), ComponentOptions::new().with_observer(obs1.clone())).await.unwrap();
  let f1 = ctx.components().use_component_with(comp1, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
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
  let f2 = ctx.components().use_component_with(comp2, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(f2.settle().await, FiberSnapshot::Active);
  let h2 = obs2.latest_handle().unwrap();
  assert_eq!(h2.call_service_bytes("svc", "echo", b"from-file").await.unwrap(), b"from-file");
  f1.dispose().await.unwrap();
  f2.dispose().await.unwrap();

  // 2. FileKvBackend borrowed-record serialization across set, CAS, increment, set_many, delete_many, and compaction.
  #[cfg(feature = "bridges")]
  {
    use cordis_package_wasm::bridges::{FileKvBackend, KvBackend};
    use cordis_package_wasm::wire::services::kv::{KvCasResult, KvSetEntry};

    let kv_dir = TempDir::new("file-kv-borrowed");
    {
      let fb = FileKvBackend::open(kv_dir.path()).unwrap().with_compact_threshold(4);
      fb.set("s".into(), "k1".into(), b"v1".to_vec(), None).await.unwrap();
      let v1 = fb.get_versioned("s".into(), "k1".into()).await.unwrap().unwrap().version;
      let cas = fb.compare_and_swap("s".into(), "k1".into(), Some(v1), b"v1-cas".to_vec(), None).await.unwrap();
      assert!(matches!(cas, KvCasResult::Swapped { .. }));
      assert_eq!(fb.increment("s".into(), "cnt".into(), 5, None).await.unwrap(), 5);
      fb.set_many(
        "s".into(),
        vec![
          KvSetEntry { key: "m1".into(), value: b"a".to_vec(), ttl_ms: None },
          KvSetEntry { key: "m2".into(), value: b"b".to_vec(), ttl_ms: None },
          KvSetEntry { key: "m1".into(), value: b"a2".to_vec(), ttl_ms: None },
        ],
        None,
      )
      .await
      .unwrap();
      assert_eq!(fb.delete_many("s".into(), vec!["m2".into()]).await.unwrap(), 1);
    }
    let reopened = FileKvBackend::open(kv_dir.path()).unwrap();
    assert_eq!(reopened.get("s".into(), "k1".into()).await.unwrap().as_deref(), Some(b"v1-cas".as_slice()));
    assert_eq!(reopened.get("s".into(), "cnt".into()).await.unwrap().as_deref(), Some(b"5".as_slice()));
    assert_eq!(reopened.get("s".into(), "m1".into()).await.unwrap().as_deref(), Some(b"a2".as_slice()));
    assert_eq!(reopened.get("s".into(), "m2".into()).await.unwrap(), None);
  }
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn file_kv_hardening_expired_increment_corrupt_length_torn_tail_and_rollback() {
  use cordis_package_wasm::bridges::{FileKvBackend, KvBackend};
  use cordis_package_wasm::wire::services::kv::KvSetEntry;
  use std::io::Write;

  // 1. Incrementing an expired counter with ttl_ms = None clears stale wall_expiries so it survives compact + reopen.
  let exp_dir = TempDir::new("file-kv-expired-incr");
  {
    let fb = FileKvBackend::open(exp_dir.path()).unwrap();
    assert_eq!(fb.increment("s".into(), "cnt".into(), 10, Some(1)).await.unwrap(), 10);
    while fb.get("s".into(), "cnt".into()).await.unwrap().is_some() {
      tokio::task::yield_now().await;
    }
    assert_eq!(fb.increment("s".into(), "cnt".into(), 3, None).await.unwrap(), 3);
    fb.compact("s").unwrap();
  }
  {
    let reopened = FileKvBackend::open(exp_dir.path()).unwrap();
    assert_eq!(reopened.get("s".into(), "cnt".into()).await.unwrap().as_deref(), Some(b"3".as_slice()));
  }

  // 2. Corrupt huge-length and zero-length records fail cleanly without OOM.
  let huge_dir = TempDir::new("file-kv-huge-len");
  std::fs::write(huge_dir.join("bad.kvlog"), [&u32::MAX.to_le_bytes()[..], &[0xAA; 8]].concat()).unwrap();
  let err = FileKvBackend::open(huge_dir.path()).err().unwrap();
  assert!(err.contains("exceeds maximum") || err.contains("corrupt"), "unexpected error: {err}");

  let zero_dir = TempDir::new("file-kv-zero-len");
  std::fs::write(zero_dir.join("zero.kvlog"), 0u32.to_le_bytes()).unwrap();
  assert!(FileKvBackend::open(zero_dir.path()).is_err());

  // 3. Torn-tail recovery (truncated 2-byte header and truncated payload) preserves prior records and truncates tail.
  let torn_dir = TempDir::new("file-kv-torn-tail");
  let log_path = torn_dir.join("s.kvlog");
  {
    let fb = FileKvBackend::open(torn_dir.path()).unwrap();
    fb.set("s".into(), "k1".into(), b"v1".to_vec(), None).await.unwrap();
  }
  let valid_len = std::fs::metadata(&log_path).unwrap().len();
  // Case A: truncated 2-byte header.
  {
    let mut f = std::fs::OpenOptions::new().append(true).open(&log_path).unwrap();
    f.write_all(&[0x10, 0x00]).unwrap();
  }
  {
    let fb = FileKvBackend::open(torn_dir.path()).unwrap();
    assert_eq!(std::fs::metadata(&log_path).unwrap().len(), valid_len);
    assert_eq!(fb.get("s".into(), "k1".into()).await.unwrap().as_deref(), Some(b"v1".as_slice()));
    fb.set("s".into(), "k2".into(), b"v2".to_vec(), None).await.unwrap();
  }
  let valid_len_2 = std::fs::metadata(&log_path).unwrap().len();
  // Case B: valid length header (100) with only 12 payload bytes.
  {
    let mut f = std::fs::OpenOptions::new().append(true).open(&log_path).unwrap();
    f.write_all(&100u32.to_le_bytes()).unwrap();
    f.write_all(&[0x55; 12]).unwrap();
  }
  {
    let fb = FileKvBackend::open(torn_dir.path()).unwrap();
    assert_eq!(std::fs::metadata(&log_path).unwrap().len(), valid_len_2);
    assert_eq!(fb.get("s".into(), "k1".into()).await.unwrap().as_deref(), Some(b"v1".as_slice()));
    assert_eq!(fb.get("s".into(), "k2".into()).await.unwrap().as_deref(), Some(b"v2".as_slice()));
  }

  // 4. Failed disk persistence rolls back in-memory KvStore state across all mutating operations.
  let rb_dir = TempDir::new("file-kv-rollback");
  let rb_log = rb_dir.join("s.kvlog");
  let fb = FileKvBackend::open(rb_dir.path()).unwrap();
  fb.set("s".into(), "k1".into(), b"v1".to_vec(), None).await.unwrap();
  fb.set("s".into(), "k2".into(), b"v2".to_vec(), None).await.unwrap();
  assert_eq!(fb.increment("s".into(), "cnt".into(), 10, None).await.unwrap(), 10);
  let ver_k1 = fb.get_versioned("s".into(), "k1".into()).await.unwrap().unwrap().version;

  // Sabotage s.kvlog by replacing it with a directory so OpenOptions::open fails deterministically.
  std::fs::remove_file(&rb_log).unwrap();
  std::fs::create_dir(&rb_log).unwrap();

  assert!(fb.set("s".into(), "k1".into(), b"bad".to_vec(), None).await.is_err());
  assert_eq!(fb.get("s".into(), "k1".into()).await.unwrap().as_deref(), Some(b"v1".as_slice()));

  assert!(fb.delete("s".into(), "k1".into()).await.is_err());
  assert_eq!(fb.get("s".into(), "k1".into()).await.unwrap().as_deref(), Some(b"v1".as_slice()));

  assert!(fb.increment("s".into(), "cnt".into(), 5, None).await.is_err());
  assert_eq!(fb.get("s".into(), "cnt".into()).await.unwrap().as_deref(), Some(b"10".as_slice()));

  assert!(fb.compare_and_swap("s".into(), "k1".into(), Some(ver_k1), b"bad-cas".to_vec(), None).await.is_err());
  let after_cas = fb.get_versioned("s".into(), "k1".into()).await.unwrap().unwrap();
  assert_eq!((after_cas.value.as_slice(), after_cas.version), (b"v1".as_slice(), ver_k1));

  assert!(
    fb.set_many("s".into(), vec![KvSetEntry { key: "k1".into(), value: b"bad-batch".to_vec(), ttl_ms: None }, KvSetEntry { key: "new_k".into(), value: b"nv".to_vec(), ttl_ms: None }], None,)
      .await
      .is_err()
  );
  assert_eq!(fb.get("s".into(), "k1".into()).await.unwrap().as_deref(), Some(b"v1".as_slice()));
  assert_eq!(fb.get("s".into(), "new_k".into()).await.unwrap(), None);

  assert!(fb.delete_many("s".into(), vec!["k1".into(), "k2".into()]).await.is_err());
  assert_eq!(fb.get("s".into(), "k1".into()).await.unwrap().as_deref(), Some(b"v1".as_slice()));
  assert_eq!(fb.get("s".into(), "k2".into()).await.unwrap().as_deref(), Some(b"v2".as_slice()));

  std::fs::remove_dir(&rb_log).unwrap();
}

#[cfg(feature = "bridges")]
#[tokio::test]
async fn fs_read_file_range_at_exact_max_payload_bytes_budget() {
  use cordis_fs::{Fs, MemoryFs};
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{ReadFileRangeRequest, ReadFileRangeResponse};

  let fs = Fs::new();
  let _m = fs.mount("mem:///", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all(Url::parse("mem:///sandbox/sub/").unwrap()).await.unwrap();
  let expected: Vec<u8> = (0..10_000usize).map(|i| (i % 251) as u8).collect();
  fs.write_file(Url::parse("mem:///sandbox/sub/exact.bin").unwrap(), expected.clone()).await.unwrap();
  let svc = fs_rpc_service(WasmFsScope::new(fs, Url::parse("mem:///sandbox/").unwrap()).unwrap());
  let limits = WasmResourceLimits { max_payload_bytes: 4096, ..Default::default() };
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_fs_root(Some("sub".into()));

  // Requesting length == max_payload_bytes must succeed without failing response framing budget.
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

  // Requesting length == max_payload_bytes + 1 must still be rejected.
  assert!(svc.call_with_context(&caller, "read_file_range", encode_postcard(&ReadFileRangeRequest { path: "exact.bin".into(), offset: 0, length: 4097 }).unwrap()).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn paused_time_instance_pin_and_fifo_idle_eviction() {
  let ctx = Context::new();

  // 1. Pinned affinity instance survives max_invocations_per_instance recycling until pin is dropped.
  let l_inv = permissive_loader(WasmResourceLimits { max_concurrent_instances: 2, max_invocations_per_instance: Some(1), ..Default::default() });
  let (f_inv, h_inv, _) = mount_active(&ctx, &l_inv, "pin-inv", compile_plugin("pin-inv", PluginSpec::default()), Inject::default(), None).await;
  let ((), pinned_id, pin) = h_inv.call_service_typed_with_pin::<(), ()>("s", "p", &()).await.unwrap();
  h_inv.call_service_typed_on_instance::<(), ()>(pinned_id, "s", "p", &()).await.unwrap();
  drop(pin);
  assert!(h_inv.call_service_typed_on_instance::<(), ()>(pinned_id, "s", "p", &()).await.unwrap_err().to_string().contains("recycled or disposed"));
  f_inv.dispose().await.unwrap();

  // 2. Pinned affinity instance survives idle_ttl eviction while pinned, and is evicted once unpinned.
  let l_ttl = permissive_loader(WasmResourceLimits { max_concurrent_instances: 2, idle_ttl: Some(Duration::from_secs(10)), ..Default::default() });
  let (f_ttl, h_ttl, _) = mount_active(&ctx, &l_ttl, "pin-ttl", compile_plugin("pin-ttl", PluginSpec::default()), Inject::default(), None).await;
  let ((), ttl_id, ttl_pin) = h_ttl.call_service_typed_with_pin::<(), ()>("s", "p", &()).await.unwrap();
  tokio::time::advance(Duration::from_secs(20)).await;
  h_ttl.call_service_typed_on_instance::<(), ()>(ttl_id, "s", "p", &()).await.unwrap();
  tokio::time::advance(Duration::from_secs(20)).await;
  drop(ttl_pin);
  assert!(h_ttl.call_service_typed_on_instance::<(), ()>(ttl_id, "s", "p", &()).await.unwrap_err().to_string().contains("recycled or disposed"));
  f_ttl.dispose().await.unwrap();

  // 3. FIFO oldest-first idle checkout rotates across idle instances and evicts expired ones promptly.
  let l_fifo = permissive_loader(WasmResourceLimits { max_concurrent_instances: 2, prewarm_instances: 2, idle_ttl: Some(Duration::from_secs(10)), ..Default::default() });
  let (f_fifo, h_fifo, _) = mount_active(&ctx, &l_fifo, "fifo-pool", compile_plugin("fifo-pool", PluginSpec::default()), Inject::default(), None).await;

  // Two sequential calls rotate oldest-first (FIFO) instead of repeatedly popping the newest instance (LIFO).
  tokio::time::advance(Duration::from_secs(1)).await;
  let (_, first_out) = h_fifo.call_service_typed_with_affinity::<(), ()>("s", "p", &()).await.unwrap();
  tokio::time::advance(Duration::from_secs(1)).await;
  let (_, second_out) = h_fifo.call_service_typed_with_affinity::<(), ()>("s", "p", &()).await.unwrap();
  assert_ne!(first_out, second_out);

  // Refresh first_out at +6s (7s idle), then advance 5s so second_out is 11s idle (>10s TTL) and first_out is 5s idle.
  tokio::time::advance(Duration::from_secs(6)).await;
  let (_, refreshed) = h_fifo.call_service_typed_with_affinity::<(), ()>("s", "p", &()).await.unwrap();
  assert_eq!(refreshed, first_out);
  tokio::time::advance(Duration::from_secs(5)).await;
  // Next checkout must evict expired second_out and return still-fresh first_out.
  let (_, survivor) = h_fifo.call_service_typed_with_affinity::<(), ()>("s", "p", &()).await.unwrap();
  assert_eq!(survivor, first_out);
  assert!(h_fifo.call_service_typed_on_instance::<(), ()>(second_out, "s", "p", &()).await.unwrap_err().to_string().contains("recycled or disposed"));
  f_fifo.dispose().await.unwrap();
}
