//! Integration tests for metered WASI 0.2 sockets with deny-by-default manifest policy.
use crate::common::{self, compile_bytes, default_loader, permissive_loader};
use cordis_core::{Context, Inject};
use cordis_package_wasm::{
  CompileOptions, WasmHostError, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmResourceLimits, WasmTrustPolicy, WasmWasiClampLimits, WasmWasiPolicy, encode_postcard,
  manifest_canonical_digest,
};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone, Default, Serialize)]
struct E2eConfig {
  service_name: String,
  subscribe_topic: String,
  greeting: String,
}

fn e2e_cfg(service_name: &str) -> WasmPluginConfig {
  WasmPluginConfig::from_value(&E2eConfig { service_name: service_name.to_owned(), ..Default::default() }).unwrap()
}

#[test]
fn wasi_socket_policy_validation_clamping_and_canonical_digest() {
  // Default policy and resource limits are strictly deny-by-default.
  let default_policy = WasmWasiPolicy::default();
  assert!(!default_policy.allow_tcp && !default_policy.allow_udp && !default_policy.allow_ip_name_lookup);
  assert!(default_policy.allowed_socket_addrs.is_empty());

  let default_limits = WasmResourceLimits::default();
  assert!(!default_limits.wasi_allow_tcp && !default_limits.wasi_allow_udp && !default_limits.wasi_allow_ip_name_lookup);
  assert!(default_limits.max_wasi_socket_addrs > 0);

  // Validation rejects empty, NUL, whitespace, hostnames, and malformed IP:port entries.
  for bad in ["", "   ", "127.0.0.1:80\0", " 127.0.0.1:80", "127.0.0.1:80 ", "127.0.0.1", "localhost:8080", "example.com:443", "999.0.0.1:80", "127.0.0.1:99999"] {
    let p = WasmWasiPolicy::new().with_allowed_socket_addr(bad);
    assert!(matches!(p.validate(), Err(WasmHostError::InvalidManifest(_))), "expected invalid manifest for {bad:?}");
  }

  // Valid IPv4 and IPv6 SocketAddrs pass validation.
  let valid = WasmWasiPolicy::new().with_tcp(true).with_udp(true).with_ip_name_lookup(true).with_allowed_socket_addrs(["127.0.0.1:8080", "[::1]:9090"]);
  valid.validate().unwrap();

  // Clamping intersects booleans and allowed_socket_addrs against ceiling and max_socket_addrs.
  let ceiling = WasmWasiPolicy::new().with_tcp(true).with_udp(false).with_ip_name_lookup(false).with_allowed_socket_addrs(["127.0.0.1:8080", "127.0.0.1:8081", "127.0.0.1:8082", "[::1]:9090"]);
  let req = WasmWasiPolicy::new()
    .with_tcp(true)
    .with_udp(true)
    .with_ip_name_lookup(true)
    .with_allowed_socket_addrs(["127.0.0.1:8082", "127.0.0.1:8080", "127.0.0.1:8081", "10.0.0.1:80", "[0:0:0:0:0:0:0:1]:9090"]);
  let clamped = req.clamp_to(
    &ceiling,
    WasmWasiClampLimits { allow_tcp: true, allow_udp: true, allow_ip_name_lookup: true, max_socket_addrs: 2, max_stdio_line_bytes: 128, max_stdio_buffer_bytes: 512, ..Default::default() },
  );
  assert!(clamped.allow_tcp);
  assert!(!clamped.allow_udp);
  assert!(!clamped.allow_ip_name_lookup);
  assert_eq!(clamped.allowed_socket_addrs.len(), 2);
  assert!(!clamped.allowed_socket_addrs.contains("10.0.0.1:80"));
  assert!(clamped.allowed_socket_addrs.contains("127.0.0.1:8080"));
  assert!(clamped.allowed_socket_addrs.contains("127.0.0.1:8081"));

  // ResourceLimits clamp_to never escalates socket ceilings.
  let host_limits = WasmResourceLimits { wasi_allow_tcp: false, wasi_allow_udp: true, wasi_allow_ip_name_lookup: false, max_wasi_socket_addrs: 3, ..Default::default() };
  let requested_limits = WasmResourceLimits { wasi_allow_tcp: true, wasi_allow_udp: true, wasi_allow_ip_name_lookup: true, max_wasi_socket_addrs: 100, ..Default::default() };
  let eff_limits = requested_limits.clamp_to(&host_limits);
  assert!(!eff_limits.wasi_allow_tcp && eff_limits.wasi_allow_udp && !eff_limits.wasi_allow_ip_name_lookup);
  assert_eq!(eff_limits.max_wasi_socket_addrs, 3);

  // Manifest omitting `wasi` must not inherit ambient socket grants from loader.
  let loader = WasmPluginLoader::new(WasmResourceLimits { wasi_allow_tcp: true, wasi_allow_udp: true, wasi_allow_ip_name_lookup: true, ..Default::default() })
    .unwrap()
    .with_wasi_policy(WasmWasiPolicy::new().with_tcp(true).with_udp(true).with_ip_name_lookup(true).with_allowed_socket_addr("127.0.0.1:8080"));
  let resolved_none = loader.resolve_manifest_wasi_policy(&WasmPluginManifest::new("no-wasi")).unwrap();
  assert!(!resolved_none.allow_tcp && !resolved_none.allow_udp && !resolved_none.allow_ip_name_lookup);
  assert!(resolved_none.allowed_socket_addrs.is_empty());

  // `manifest_canonical_digest` is deterministic regardless of insertion order.
  let m1 = WasmPluginManifest::new("sock-plugin").with_wasi(WasmWasiPolicy::new().with_tcp(true).with_allowed_socket_addrs(["127.0.0.1:9000", "127.0.0.1:8000", "[::1]:7000"]));
  let m2 = WasmPluginManifest::new("sock-plugin").with_wasi(WasmWasiPolicy::new().with_tcp(true).with_allowed_socket_addrs(["[::1]:7000", "127.0.0.1:8000", "127.0.0.1:9000"]));
  assert_eq!(manifest_canonical_digest(&m1), manifest_canonical_digest(&m2));
}

#[tokio::test]
async fn wasi_sockets_instantiates_and_denies_by_default() {
  let ctx = Context::new();
  let loader = default_loader().with_allowed_provides(["sock_deny"]);
  let compiled = compile_bytes(&loader, "sock-deny", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _obs) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), None, e2e_cfg("sock_deny"), None).await;

  // Bind a local listener so TCP failure is strictly due to policy denial, not connection refused.
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap().to_string();

  let tcp_err = handle.call_service("sock_deny", "tcp_roundtrip", encode_postcard(&(addr, b"ping".to_vec())).unwrap()).await.unwrap_err();
  assert!(tcp_err.to_string().contains("tcp connect failed"), "expected tcp connect denial, got: {tcp_err}");

  let udp_err = handle.call_service("sock_deny", "udp_bind", encode_postcard(&"127.0.0.1:0".to_owned()).unwrap()).await.unwrap_err();
  assert!(udp_err.to_string().contains("udp bind failed"), "expected udp bind denial, got: {udp_err}");

  let dns_err = handle.call_service("sock_deny", "dns_lookup", encode_postcard(&"localhost:80".to_owned()).unwrap()).await.unwrap_err();
  assert!(dns_err.to_string().contains("dns lookup failed"), "expected dns lookup denial, got: {dns_err}");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_sockets_allowlisted_loopback_connects_and_denies_unlisted_addrs() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let allowed_addr = listener.local_addr().unwrap().to_string();

  let unlisted_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let unlisted_loopback = unlisted_listener.local_addr().unwrap().to_string();

  let echo_task = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.unwrap();
    let mut buf = Vec::new();
    sock.read_to_end(&mut buf).await.unwrap();
    let mut reply = b"echo:".to_vec();
    reply.extend_from_slice(&buf);
    sock.write_all(&reply).await.unwrap();
    let _ = sock.shutdown().await;
  });

  let limits = WasmResourceLimits { wasi_allow_tcp: true, ..Default::default() };
  let wasi_policy = WasmWasiPolicy::new().with_tcp(true).with_allowed_socket_addr(&allowed_addr);
  let loader = permissive_loader(limits).with_wasi_policy(wasi_policy.clone()).with_allowed_provides(["sock_allow"]);
  let manifest = WasmPluginManifest::new("sock-allow").with_allowed_provides(["sock_allow"]).with_wasi(wasi_policy);

  let ctx = Context::new();
  let compiled = compile_bytes(&loader, "sock-allow", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _obs) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), e2e_cfg("sock_allow"), None).await;

  // Allowlisted loopback succeeds and exchanges bytes.
  let reply = handle.call_service("sock_allow", "tcp_roundtrip", encode_postcard(&(allowed_addr, b"hello-wasi".to_vec())).unwrap()).await.unwrap();
  assert_eq!(reply, b"echo:hello-wasi");
  echo_task.await.unwrap();

  // Non-allowlisted loopback port is denied.
  let denied_loopback = handle.call_service("sock_allow", "tcp_roundtrip", encode_postcard(&(unlisted_loopback, b"nope".to_vec())).unwrap()).await.unwrap_err();
  assert!(denied_loopback.to_string().contains("tcp connect failed"), "expected non-allowlisted loopback denial, got: {denied_loopback}");

  // Private IP and cloud metadata IP are denied immediately by socket_addr_check.
  for blocked in ["10.0.0.1:80", "169.254.169.254:80"] {
    let err = handle.call_service("sock_allow", "tcp_roundtrip", encode_postcard(&(blocked.to_owned(), b"ssrf".to_vec())).unwrap()).await.unwrap_err();
    assert!(err.to_string().contains("tcp connect failed"), "expected denial for {blocked}, got: {err}");
  }

  // UDP and DNS remain denied since only TCP was granted.
  let udp_err = handle.call_service("sock_allow", "udp_bind", encode_postcard(&"127.0.0.1:0".to_owned()).unwrap()).await.unwrap_err();
  assert!(udp_err.to_string().contains("udp bind failed"), "expected udp denial, got: {udp_err}");

  let dns_err = handle.call_service("sock_allow", "dns_lookup", encode_postcard(&"localhost:80".to_owned()).unwrap()).await.unwrap_err();
  assert!(dns_err.to_string().contains("dns lookup failed"), "expected dns denial, got: {dns_err}");

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_sockets_host_calls_are_metered() {
  let limits = WasmResourceLimits { max_host_calls: Some(8), ..Default::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["sock_meter"]);
  let ctx = Context::new();
  let compiled = compile_bytes(&loader, "sock-meter", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _obs) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), None, e2e_cfg("sock_meter"), None).await;

  let err = handle.call_service("sock_meter", "tcp_connect_loop", encode_postcard(&("127.0.0.1:1".to_owned(), 32u32)).unwrap()).await.unwrap_err();
  let msg = err.to_string();
  assert!(msg.contains("WASM host call limit exceeded") || msg.contains("trapped"), "expected host call limit trap on wasi:sockets calls, got: {msg}");

  fiber.dispose().await.unwrap();
}
