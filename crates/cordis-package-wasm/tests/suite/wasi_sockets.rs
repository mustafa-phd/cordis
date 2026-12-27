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
  let wasi_policy = WasmWasiPolicy::new().with_tcp(true).with_allow_loopback(true).with_allowed_socket_addr(&allowed_addr);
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

#[tokio::test]
async fn wasi_sockets_default_denies_loopback_separates_bind_and_enforces_dns_allowlist() {
  use tokio::net::TcpListener;

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let allowed_addr = listener.local_addr().unwrap().to_string();

  // 1. allow_loopback defaults to false: even an explicitly allowlisted loopback address is denied.
  let limits = WasmResourceLimits { wasi_allow_tcp: true, wasi_allow_udp: true, wasi_allow_ip_name_lookup: true, ..Default::default() };
  let no_loopback_policy = WasmWasiPolicy::new().with_tcp(true).with_udp(true).with_ip_name_lookup(true).with_allowed_socket_addr(&allowed_addr).with_allowed_dns_host("localhost");
  assert!(!no_loopback_policy.allow_loopback);
  assert!(no_loopback_policy.block_private_ips);
  let loader = permissive_loader(limits.clone()).with_wasi_policy(no_loopback_policy.clone()).with_allowed_provides(["sock_pol"]);
  let manifest = WasmPluginManifest::new("sock-pol").with_allowed_provides(["sock_pol"]).with_wasi(no_loopback_policy);
  let ctx = Context::new();
  let compiled = compile_bytes(&loader, "sock-pol", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _obs) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), e2e_cfg("sock_pol"), None).await;

  let tcp_err = handle.call_service("sock_pol", "tcp_roundtrip", encode_postcard(&(allowed_addr.clone(), b"hi".to_vec())).unwrap()).await.unwrap_err();
  assert!(tcp_err.to_string().contains("tcp connect failed"), "expected loopback connect denial when allow_loopback=false, got: {tcp_err}");

  let udp_err = handle.call_service("sock_pol", "udp_bind", encode_postcard(&"127.0.0.1:0".to_owned()).unwrap()).await.unwrap_err();
  assert!(udp_err.to_string().contains("udp bind failed"), "expected outbound-only policy to deny udp bind, got: {udp_err}");

  let dns_err = handle.call_service("sock_pol", "dns_lookup", encode_postcard(&"localhost:80".to_owned()).unwrap()).await.unwrap_err();
  assert!(dns_err.to_string().contains("dns lookup failed"), "expected localhost DNS denial when allow_loopback=false, got: {dns_err}");
  fiber.dispose().await.unwrap();

  // 2. Explicit allowed_bind_addrs + allow_loopback + allowed_dns_hosts permits bind and allowlisted DNS while denying unlisted hosts.
  let bind_and_dns = WasmWasiPolicy::new().with_udp(true).with_ip_name_lookup(true).with_allow_loopback(true).with_allowed_bind_addr("127.0.0.1:0").with_allowed_dns_host("localhost");
  let loader2 = permissive_loader(limits).with_wasi_policy(bind_and_dns.clone()).with_allowed_provides(["sock_bind"]);
  let manifest2 = WasmPluginManifest::new("sock-bind").with_allowed_provides(["sock_bind"]).with_wasi(bind_and_dns);
  let compiled2 = compile_bytes(&loader2, "sock-bind", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (fiber2, handle2, _obs2) = common::mount_compiled(&ctx, &loader2, compiled2, Inject::default(), Some(manifest2), e2e_cfg("sock_bind"), None).await;

  let bound_raw = handle2.call_service("sock_bind", "udp_bind", encode_postcard(&"127.0.0.1:0".to_owned()).unwrap()).await.expect("allowlisted loopback udp bind must succeed");
  assert!(!bound_raw.is_empty());

  let unlisted_bind_err = handle2.call_service("sock_bind", "udp_bind", encode_postcard(&"10.0.0.1:0".to_owned()).unwrap()).await.unwrap_err();
  assert!(unlisted_bind_err.to_string().contains("udp bind failed"), "expected private IP bind denial, got: {unlisted_bind_err}");

  let ok_dns = handle2.call_service("sock_bind", "dns_lookup", encode_postcard(&"localhost:80".to_owned()).unwrap()).await.expect("allowlisted localhost DNS must succeed");
  assert!(!ok_dns.is_empty());

  let denied_dns = handle2.call_service("sock_bind", "dns_lookup", encode_postcard(&"example.com:80".to_owned()).unwrap()).await.unwrap_err();
  assert!(denied_dns.to_string().contains("dns lookup failed"), "expected unlisted DNS host denial, got: {denied_dns}");
  fiber2.dispose().await.unwrap();
  drop(listener);
}

#[tokio::test]
async fn wasi_metering_deducts_host_call_fuel_and_bounds_random_bytes() {
  // 1. Tight fuel + high host_call_fuel_cost traps with OutOfFuel on repeated WASI socket calls.
  let limits = WasmResourceLimits { initial_fuel: Some(50_000), host_call_fuel_cost: Some(20_000), max_host_calls: Some(1_000), ..Default::default() };
  let loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_provides(["sock_fuel"]);
  let ctx = Context::new();
  let compiled = compile_bytes(&loader, "sock-fuel", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _obs) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), None, e2e_cfg("sock_fuel"), None).await;

  let err = handle.call_service("sock_fuel", "tcp_connect_loop", encode_postcard(&("127.0.0.1:1".to_owned(), 16u32)).unwrap()).await.unwrap_err();
  assert!(err.to_string().contains("fuel") || err.to_string().contains("OutOfFuel"), "expected OutOfFuel trap from WASI host_call_fuel_cost, got: {err}");
  fiber.dispose().await.unwrap();

  // 2. wasi:random/random.get-random-bytes and wasi:random/insecure.get-insecure-random-bytes reject len > max_payload_bytes.
  let rand_wat = r#"
    (component
      (import "wasi:random/random@0.2.0" (instance $r
        (export "get-random-bytes" (func (param "len" u64) (result (list u8))))
      ))
      (import "wasi:random/insecure@0.2.0" (instance $ir
        (export "get-insecure-random-bytes" (func (param "len" u64) (result (list u8))))
      ))
      (core module $mem_mod
        (memory (export "memory") 2)
        (global $bump (mut i32) (i32.const 4096))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32)
          (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p))
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $r "get-random-bytes" (func $r_fn))
      (alias export $ir "get-insecure-random-bytes" (func $ir_fn))
      (core func $f_rand (canon lower (func $r_fn) (memory $mem) (realloc $realloc)))
      (core func $f_insec (canon lower (func $ir_fn) (memory $mem) (realloc $realloc)))
      (core module $m
        (import "env" "memory" (memory 2))
        (import "r" "get-random-bytes" (func $get_rand (param i64 i32)))
        (import "ir" "get-insecure-random-bytes" (func $get_insec (param i64 i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param $np i32) (param $nl i32) (param $pp i32) (param $pl i32) (result i32)
          (if (i32.eq (local.get $nl) (i32.const 6))
            (then (call $get_rand (i64.const 512) (i32.const 1024)))
            (else (call $get_insec (i64.const 512) (i32.const 1024))))
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "r" (instance (export "get-random-bytes" (func $f_rand))))
        (with "ir" (instance (export "get-insecure-random-bytes" (func $f_insec))))
      ))
      (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
      (func $dispose (canon lift (core func $i "dispose")))
      (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
      (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
      (instance $guest
        (export "apply" (func $apply))
        (export "dispose" (func $dispose))
        (export "on-event" (func $on_event))
        (export "on-call" (func $on_call))
      )
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
    )
  "#;
  let rand_wasm = wat::parse_str(rand_wat).expect("parse rand_wat");
  let rand_limits = WasmResourceLimits { max_payload_bytes: 256, ..Default::default() };
  let rand_loader = WasmPluginLoader::new(rand_limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let rand_compiled = compile_bytes(&rand_loader, "rand-cap", rand_wasm, CompileOptions::default()).await.unwrap();
  let (rf, rh, _) = common::mount_compiled(&ctx, &rand_loader, rand_compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;

  let err1 = rh.call_event("secure", Vec::new()).await.unwrap_err();
  assert!(err1.to_string().contains("max_payload_bytes"), "expected max_payload_bytes trap for get-random-bytes, got: {err1}");
  let err2 = rh.call_event("insec", Vec::new()).await.unwrap_err();
  assert!(err2.to_string().contains("max_payload_bytes"), "expected max_payload_bytes trap for get-insecure-random-bytes, got: {err2}");
  rf.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_sockets_per_invocation_cleanup_reclaims_leaked_sockets() {
  // Component creates 3 TCP sockets per invocation and never drops them.
  // With max_wasi_resources = 10 and 6 pooled invocations (18 total sockets), per-invocation cleanup must reclaim them.
  let leak_wat = r#"
    (component
      (type $af_ty (enum "ipv4" "ipv6"))
      (type $ec_ty (enum "unknown" "access-denied" "not-supported" "invalid-argument" "out-of-memory" "timeout" "concurrency-conflict" "not-in-progress" "would-block" "invalid-state" "new-socket-limit" "address-not-bindable" "address-in-use" "remote-unreachable" "connection-refused" "connection-reset" "connection-aborted" "datagram-too-large" "name-unresolvable" "temporary-resolver-failure" "permanent-resolver-failure"))
      (import "wasi:sockets/network@0.2.0" (instance $net
        (export "ip-address-family" (type $af (eq $af_ty)))
        (export "error-code" (type $ec (eq $ec_ty)))
      ))
      (alias export $net "ip-address-family" (type $ip_af))
      (alias export $net "error-code" (type $err_code))
      (import "wasi:sockets/tcp@0.2.0" (instance $tcp
        (export "tcp-socket" (type $sock (sub resource)))
      ))
      (alias export $tcp "tcp-socket" (type $tcp_sock))
      (import "wasi:sockets/tcp-create-socket@0.2.0" (instance $tc
        (export "create-tcp-socket" (func (param "address-family" $ip_af) (result (result (own $tcp_sock) (error $err_code)))))
      ))
      (core module $mem_mod
        (memory (export "memory") 1)
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $tc "create-tcp-socket" (func $create_fn))
      (core func $f_create (canon lower (func $create_fn) (memory $mem)))
      (core module $m
        (import "env" "memory" (memory 1))
        (import "tc" "create-tcp-socket" (func $create_tcp (param i32 i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (call $create_tcp (i32.const 0) (i32.const 1024))
          (call $create_tcp (i32.const 0) (i32.const 1024))
          (call $create_tcp (i32.const 0) (i32.const 1024))
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "tc" (instance (export "create-tcp-socket" (func $f_create))))
      ))
      (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
      (func $dispose (canon lift (core func $i "dispose")))
      (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
      (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
      (instance $guest
        (export "apply" (func $apply))
        (export "dispose" (func $dispose))
        (export "on-event" (func $on_event))
        (export "on-call" (func $on_call))
      )
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
    )
  "#;
  let leak_wasm = wat::parse_str(leak_wat).expect("parse leak_wat");
  let limits = WasmResourceLimits { wasi_allow_tcp: true, max_wasi_resources: 10, max_concurrent_instances: Some(1), ..Default::default() };
  let wasi_policy = WasmWasiPolicy::new().with_tcp(true);
  let loader = permissive_loader(limits).with_wasi_policy(wasi_policy.clone());
  let manifest = WasmPluginManifest::new("sock-leak").with_wasi(wasi_policy);
  let ctx = Context::new();
  let compiled = compile_bytes(&loader, "sock-leak", leak_wasm, CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), WasmPluginConfig::default(), None).await;

  for i in 0..6 {
    handle.call_event("leak", Vec::new()).await.unwrap_or_else(|e| panic!("invocation {i} failed — leaked sockets were not reclaimed: {e}"));
  }
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_sockets_per_invocation_cleanup_reclaims_active_child_handles() {
  // 1. WAT component leaks:
  //    - 2 TCP sockets + their child pollables (from tcp-socket.subscribe)
  //    - 1 Network + 1 UDP socket + its child pollable + bound Incoming/Outgoing datagram streams + their child pollables
  //    - 1 DNS ResolveAddressStream + its child pollable
  //    That's 12 handles per invocation (with multiple parent->child edges). With max_wasi_resources = 20
  //    and max_concurrent_instances = 1, running 6 pooled invocations (72 handles total) must reclaim
  //    every child and parent cleanly without HasChildren errors or ResourceTable exhaustion.
  let leak_children_wat = r#"
    (component
      (import "wasi:io/poll@0.2.0" (instance $poll
        (export "pollable" (type $pollable (sub resource)))
      ))
      (alias export $poll "pollable" (type $pollable_ty))
      (type $af_ty (enum "ipv4" "ipv6"))
      (type $ec_ty (enum "unknown" "access-denied" "not-supported" "invalid-argument" "out-of-memory" "timeout" "concurrency-conflict" "not-in-progress" "would-block" "invalid-state" "new-socket-limit" "address-not-bindable" "address-in-use" "remote-unreachable" "connection-refused" "connection-reset" "connection-aborted" "datagram-too-large" "name-unresolvable" "temporary-resolver-failure" "permanent-resolver-failure"))
      (type $ipv4_addr (tuple u8 u8 u8 u8))
      (type $ipv6_addr (tuple u16 u16 u16 u16 u16 u16 u16 u16))
      (import "wasi:sockets/network@0.2.0" (instance $net
        (export "network" (type $network (sub resource)))
        (export "ip-address-family" (type $af (eq $af_ty)))
        (export "error-code" (type $ec (eq $ec_ty)))
        (export "ipv4-address" (type $v4 (eq $ipv4_addr)))
        (export "ipv6-address" (type $v6 (eq $ipv6_addr)))
        (type $v4_sa_ty (record (field "port" u16) (field "address" $v4)))
        (export "ipv4-socket-address" (type $v4_sa (eq $v4_sa_ty)))
        (type $v6_sa_ty (record (field "port" u16) (field "flow-info" u32) (field "address" $v6) (field "scope-id" u32)))
        (export "ipv6-socket-address" (type $v6_sa (eq $v6_sa_ty)))
        (type $ip_sa_ty (variant (case "ipv4" $v4_sa) (case "ipv6" $v6_sa)))
        (export "ip-socket-address" (type $isa (eq $ip_sa_ty)))
      ))
      (alias export $net "network" (type $net_ty))
      (alias export $net "ip-address-family" (type $ip_af))
      (alias export $net "error-code" (type $err_code))
      (alias export $net "ip-socket-address" (type $sock_addr))
      (import "wasi:sockets/instance-network@0.2.0" (instance $inet
        (export "network" (type $inet_net (eq $net_ty)))
        (export "instance-network" (func (result (own $inet_net))))
      ))
      (import "wasi:sockets/tcp@0.2.0" (instance $tcp
        (export "pollable" (type $tcp_poll (eq $pollable_ty)))
        (export "tcp-socket" (type $sock (sub resource)))
        (export "[method]tcp-socket.subscribe" (func (param "self" (borrow $sock)) (result (own $tcp_poll))))
      ))
      (alias export $tcp "tcp-socket" (type $tcp_sock))
      (import "wasi:sockets/tcp-create-socket@0.2.0" (instance $tc
        (export "network" (type $tc_net (eq $net_ty)))
        (export "ip-address-family" (type $tc_af (eq $ip_af)))
        (export "error-code" (type $tc_ec (eq $err_code)))
        (export "tcp-socket" (type $tc_sock (eq $tcp_sock)))
        (export "create-tcp-socket" (func (param "address-family" $tc_af) (result (result (own $tc_sock) (error $tc_ec)))))
      ))
      (import "wasi:sockets/udp@0.2.0" (instance $udp
        (export "pollable" (type $udp_poll (eq $pollable_ty)))
        (export "network" (type $udp_net (eq $net_ty)))
        (export "error-code" (type $udp_ec (eq $err_code)))
        (export "ip-socket-address" (type $udp_sa (eq $sock_addr)))
        (export "udp-socket" (type $usock (sub resource)))
        (export "incoming-datagram-stream" (type $in_dg (sub resource)))
        (export "outgoing-datagram-stream" (type $out_dg (sub resource)))
        (export "[method]udp-socket.start-bind" (func (param "self" (borrow $usock)) (param "network" (borrow $udp_net)) (param "local-address" $udp_sa) (result (result (error $udp_ec)))))
        (export "[method]udp-socket.finish-bind" (func (param "self" (borrow $usock)) (result (result (error $udp_ec)))))
        (export "[method]udp-socket.stream" (func (param "self" (borrow $usock)) (param "remote-address" (option $udp_sa)) (result (result (tuple (own $in_dg) (own $out_dg)) (error $udp_ec)))))
        (export "[method]udp-socket.subscribe" (func (param "self" (borrow $usock)) (result (own $udp_poll))))
        (export "[method]incoming-datagram-stream.subscribe" (func (param "self" (borrow $in_dg)) (result (own $udp_poll))))
        (export "[method]outgoing-datagram-stream.subscribe" (func (param "self" (borrow $out_dg)) (result (own $udp_poll))))
      ))
      (alias export $udp "udp-socket" (type $udp_sock))
      (import "wasi:sockets/udp-create-socket@0.2.0" (instance $uc
        (export "ip-address-family" (type $uc_af (eq $ip_af)))
        (export "error-code" (type $uc_ec (eq $err_code)))
        (export "udp-socket" (type $uc_sock (eq $udp_sock)))
        (export "create-udp-socket" (func (param "address-family" $uc_af) (result (result (own $uc_sock) (error $uc_ec)))))
      ))
      (import "wasi:sockets/ip-name-lookup@0.2.0" (instance $dns
        (export "pollable" (type $dns_poll (eq $pollable_ty)))
        (export "network" (type $dns_net (eq $net_ty)))
        (export "error-code" (type $dns_ec (eq $err_code)))
        (export "resolve-address-stream" (type $ras (sub resource)))
        (export "resolve-addresses" (func (param "network" (borrow $dns_net)) (param "name" string) (result (result (own $ras) (error $dns_ec)))))
        (export "[method]resolve-address-stream.subscribe" (func (param "self" (borrow $ras)) (result (own $dns_poll))))
      ))
      (core module $mem_mod
        (memory (export "memory") 1)
        (data (i32.const 512) "localhost")
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $inet "instance-network" (func $inet_fn))
      (alias export $tc "create-tcp-socket" (func $tc_fn))
      (alias export $tcp "[method]tcp-socket.subscribe" (func $tcp_sub_fn))
      (alias export $uc "create-udp-socket" (func $uc_fn))
      (alias export $udp "[method]udp-socket.start-bind" (func $udp_sb_fn))
      (alias export $udp "[method]udp-socket.finish-bind" (func $udp_fb_fn))
      (alias export $udp "[method]udp-socket.stream" (func $udp_stream_fn))
      (alias export $udp "[method]udp-socket.subscribe" (func $udp_sub_fn))
      (alias export $udp "[method]incoming-datagram-stream.subscribe" (func $in_dg_sub_fn))
      (alias export $udp "[method]outgoing-datagram-stream.subscribe" (func $out_dg_sub_fn))
      (alias export $dns "resolve-addresses" (func $dns_res_fn))
      (alias export $dns "[method]resolve-address-stream.subscribe" (func $dns_sub_fn))
      (core func $f_inet (canon lower (func $inet_fn)))
      (core func $f_tc (canon lower (func $tc_fn) (memory $mem)))
      (core func $f_tcp_sub (canon lower (func $tcp_sub_fn)))
      (core func $f_uc (canon lower (func $uc_fn) (memory $mem)))
      (core func $f_udp_sb (canon lower (func $udp_sb_fn) (memory $mem)))
      (core func $f_udp_fb (canon lower (func $udp_fb_fn) (memory $mem)))
      (core func $f_udp_stream (canon lower (func $udp_stream_fn) (memory $mem)))
      (core func $f_udp_sub (canon lower (func $udp_sub_fn)))
      (core func $f_in_dg_sub (canon lower (func $in_dg_sub_fn)))
      (core func $f_out_dg_sub (canon lower (func $out_dg_sub_fn)))
      (core func $f_dns_res (canon lower (func $dns_res_fn) (memory $mem)))
      (core func $f_dns_sub (canon lower (func $dns_sub_fn)))
      (core module $m
        (import "env" "memory" (memory 1))
        (import "s" "inet" (func $inet (result i32)))
        (import "s" "tc" (func $tc (param i32 i32)))
        (import "s" "tcp_sub" (func $tcp_sub (param i32) (result i32)))
        (import "s" "uc" (func $uc (param i32 i32)))
        (import "s" "udp_sb" (func $udp_sb (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "udp_fb" (func $udp_fb (param i32 i32)))
        (import "s" "udp_stream" (func $udp_stream (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "udp_sub" (func $udp_sub (param i32) (result i32)))
        (import "s" "in_dg_sub" (func $in_dg_sub (param i32) (result i32)))
        (import "s" "out_dg_sub" (func $out_dg_sub (param i32) (result i32)))
        (import "s" "dns_res" (func $dns_res (param i32 i32 i32 i32)))
        (import "s" "dns_sub" (func $dns_sub (param i32) (result i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (local $net i32) (local $t1 i32) (local $t2 i32) (local $u i32) (local $in_dg i32) (local $out_dg i32) (local $dns i32)
          (local.set $net (call $inet))
          ;; Leak 2 TCP sockets + child pollables
          (call $tc (i32.const 0) (i32.const 1024))
          (local.set $t1 (i32.load (i32.const 1028)))
          (drop (call $tcp_sub (local.get $t1)))
          (call $tc (i32.const 0) (i32.const 1024))
          (local.set $t2 (i32.load (i32.const 1028)))
          (drop (call $tcp_sub (local.get $t2)))
          ;; Leak UDP socket + bind + incoming/outgoing datagram streams + pollables
          (call $uc (i32.const 0) (i32.const 1024))
          (local.set $u (i32.load (i32.const 1028)))
          (call $udp_sb (local.get $u) (local.get $net) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (call $udp_fb (local.get $u) (i32.const 1024))
          (call $udp_stream (local.get $u) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (local.set $in_dg (i32.load (i32.const 1028)))
          (local.set $out_dg (i32.load (i32.const 1032)))
          (drop (call $udp_sub (local.get $u)))
          (drop (call $in_dg_sub (local.get $in_dg)))
          (drop (call $out_dg_sub (local.get $out_dg)))
          ;; Leak DNS resolve stream + pollable
          (call $dns_res (local.get $net) (i32.const 512) (i32.const 9) (i32.const 1024))
          (local.set $dns (i32.load (i32.const 1028)))
          (drop (call $dns_sub (local.get $dns)))
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "s" (instance
          (export "inet" (func $f_inet))
          (export "tc" (func $f_tc))
          (export "tcp_sub" (func $f_tcp_sub))
          (export "uc" (func $f_uc))
          (export "udp_sb" (func $f_udp_sb))
          (export "udp_fb" (func $f_udp_fb))
          (export "udp_stream" (func $f_udp_stream))
          (export "udp_sub" (func $f_udp_sub))
          (export "in_dg_sub" (func $f_in_dg_sub))
          (export "out_dg_sub" (func $f_out_dg_sub))
          (export "dns_res" (func $f_dns_res))
          (export "dns_sub" (func $f_dns_sub))
        ))
      ))
      (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
      (func $dispose (canon lift (core func $i "dispose")))
      (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
      (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
      (instance $guest
        (export "apply" (func $apply))
        (export "dispose" (func $dispose))
        (export "on-event" (func $on_event))
        (export "on-call" (func $on_call))
      )
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
    )
  "#;
  let leak_wasm = wat::parse_str(leak_children_wat).expect("parse leak_children_wat");
  let limits = WasmResourceLimits { wasi_allow_tcp: true, wasi_allow_udp: true, wasi_allow_ip_name_lookup: true, max_wasi_resources: 20, max_concurrent_instances: Some(1), ..Default::default() };
  let wasi_policy =
    WasmWasiPolicy::new().with_tcp(true).with_udp(true).with_ip_name_lookup(true).with_allow_loopback(true).with_allowed_socket_addr("127.0.0.1:9999").with_allowed_dns_host("localhost");
  let loader = permissive_loader(limits).with_wasi_policy(wasi_policy.clone());
  let manifest = WasmPluginManifest::new("sock-child-leak").with_wasi(wasi_policy);
  let ctx = Context::new();
  let compiled = compile_bytes(&loader, "sock-child-leak", leak_wasm, CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), WasmPluginConfig::default(), None).await;

  for i in 0..6 {
    handle.call_event("leak", Vec::new()).await.unwrap_or_else(|e| panic!("invocation {i} failed — leaked socket child handles were not reclaimed: {e}"));
  }
  fiber.dispose().await.unwrap();

  // 2. Real e2e_guest leaks live connected TCP streams (TcpSocket + InputStream + OutputStream)
  //    both on normal exit and on guest trap across repeated pooled invocations with tight max_wasi_resources.
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let tcp_addr = listener.local_addr().unwrap().to_string();
  let accept_task = tokio::spawn(async move {
    let mut accepted = Vec::new();
    for _ in 0..9 {
      if let Ok((sock, _)) = listener.accept().await {
        accepted.push(sock);
      }
    }
    accepted
  });

  let tcp_limits = WasmResourceLimits { wasi_allow_tcp: true, max_wasi_resources: 12, max_concurrent_instances: Some(1), ..Default::default() };
  let tcp_policy = WasmWasiPolicy::new().with_tcp(true).with_allow_loopback(true).with_allowed_socket_addr(&tcp_addr);
  let tcp_loader = permissive_loader(tcp_limits).with_wasi_policy(tcp_policy.clone()).with_allowed_provides(["sock_tcp_leak"]);
  let tcp_manifest = WasmPluginManifest::new("sock-tcp-leak").with_allowed_provides(["sock_tcp_leak"]).with_wasi(tcp_policy);
  let tcp_compiled = compile_bytes(&tcp_loader, "sock-tcp-leak", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (tcp_fiber, tcp_handle, _) = common::mount_compiled(&ctx, &tcp_loader, tcp_compiled, Inject::default(), Some(tcp_manifest), e2e_cfg("sock_tcp_leak"), None).await;

  // 5 normal exits leaking connected TCP streams + 3 traps leaking connected TCP streams + 1 recovery call.
  for i in 0..5 {
    let res = tcp_handle.call_service("sock_tcp_leak", "tcp_leak_stream", encode_postcard(&(tcp_addr.clone(), false)).unwrap()).await;
    assert_eq!(res.unwrap_or_else(|e| panic!("tcp leak exit {i} failed: {e}")), b"leaked");
  }
  for i in 0..3 {
    let err = tcp_handle.call_service("sock_tcp_leak", "tcp_leak_stream", encode_postcard(&(tcp_addr.clone(), true)).unwrap()).await.expect_err("expected trap");
    assert!(err.to_string().contains("unreachable") || err.to_string().contains("trap"), "trap {i} unexpected error: {err}");
  }
  // Pool remains healthy after traps and leaked streams.
  let recovery = tcp_handle.call_service("sock_tcp_leak", "tcp_leak_stream", encode_postcard(&(tcp_addr.clone(), false)).unwrap()).await;
  assert_eq!(recovery.expect("post-trap call must succeed"), b"leaked");
  accept_task.abort();
  let _ = accept_task.await;
  tcp_fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_sockets_outbound_udp_works_without_bind_allowlist_and_rejects_explicit_binds() {
  use tokio::net::UdpSocket;

  let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
  let peer_addr = peer.local_addr().unwrap().to_string();

  let unlisted_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
  let unlisted_addr = unlisted_peer.local_addr().unwrap().to_string();

  let echo_task = tokio::spawn(async move {
    let mut buf = [0u8; 2048];
    let (n, src) = peer.recv_from(&mut buf).await.unwrap();
    let mut reply = b"udp-echo:".to_vec();
    reply.extend_from_slice(&buf[..n]);
    peer.send_to(&reply, src).await.unwrap();
  });

  // Outbound-only UDP policy: allow_udp=true, allowed_socket_addrs=[peer_addr], allowed_bind_addrs is EMPTY.
  let limits = WasmResourceLimits { wasi_allow_udp: true, ..Default::default() };
  let wasi_policy = WasmWasiPolicy::new().with_udp(true).with_allow_loopback(true).with_allowed_socket_addr(&peer_addr);
  assert!(wasi_policy.allowed_bind_addrs.is_empty());
  let loader = permissive_loader(limits).with_wasi_policy(wasi_policy.clone()).with_allowed_provides(["sock_udp_out"]);
  let manifest = WasmPluginManifest::new("sock-udp-out").with_allowed_provides(["sock_udp_out"]).with_wasi(wasi_policy);

  let ctx = Context::new();
  let compiled = compile_bytes(&loader, "sock-udp-out", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), e2e_cfg("sock_udp_out"), None).await;

  // 1. Outbound UDP datagram roundtrip succeeds via implicit ephemeral bind (0.0.0.0:0) without allowed_bind_addrs.
  let reply = handle.call_service("sock_udp_out", "udp_roundtrip", encode_postcard(&(peer_addr, b"hello-udp".to_vec())).unwrap()).await.expect("outbound UDP must succeed without bind allowlist");
  assert_eq!(reply, b"udp-echo:hello-udp");
  echo_task.await.unwrap();

  // 2. Outbound UDP to an unlisted peer is still rejected.
  let unlisted_err = handle.call_service("sock_udp_out", "udp_roundtrip", encode_postcard(&(unlisted_addr, b"nope".to_vec())).unwrap()).await.unwrap_err();
  assert!(unlisted_err.to_string().contains("udp"), "expected unlisted UDP peer rejection, got: {unlisted_err}");

  // 3. Explicit non-ephemeral / non-unspecified binds are still rejected with AccessDenied.
  for disallowed_bind in ["127.0.0.1:0", "0.0.0.0:54321"] {
    let bind_err = handle.call_service("sock_udp_out", "udp_bind", encode_postcard(&disallowed_bind.to_owned()).unwrap()).await.unwrap_err();
    assert!(
      bind_err.to_string().contains("udp bind failed") && bind_err.to_string().contains("PermissionDenied"),
      "expected PermissionDenied/AccessDenied for explicit bind {disallowed_bind}, got: {bind_err}"
    );
  }

  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_borrowed_wrappers_enforce_budgets_and_caps_before_allocation() {
  use tokio::net::UdpSocket;

  // 1. Poll count cap, blocking-write-and-flush cap, and DNS hostname length/policy checks on borrowed slices.
  let poll_stream_dns_wat = r#"
    (component
      (import "wasi:io/poll@0.2.0" (instance $poll
        (export "pollable" (type (sub resource)))
        (alias outer 0 0 (type $p_self))
        (export "poll" (func (param "in" (list (borrow $p_self))) (result (list u32))))
      ))
      (alias export $poll "pollable" (type $pollable))
      (import "wasi:clocks/monotonic-clock@0.2.0" (instance $clk
        (alias outer 1 $pollable (type $cp))
        (export "subscribe-duration" (func (param "when" u64) (result (own $cp))))
      ))
      (import "wasi:io/error@0.2.0" (instance $io_err
        (export "error" (type (sub resource)))
      ))
      (alias export $io_err "error" (type $error))
      (import "wasi:io/streams@0.2.0" (instance $streams
        (alias outer 1 $error (type $se))
        (type $serr_def (variant (case "last-operation-failed" (own $se)) (case "closed")))
        (export "stream-error" (type $serr (eq $serr_def)))
        (export "output-stream" (type $os_self (sub resource)))
        (export "[method]output-stream.blocking-write-and-flush" (func (param "self" (borrow $os_self)) (param "contents" (list u8)) (result (result (error $serr)))))
      ))
      (alias export $streams "output-stream" (type $out_stream))
      (import "wasi:cli/stdout@0.2.0" (instance $stdout
        (alias outer 1 $out_stream (type $os))
        (export "get-stdout" (func (result (own $os))))
      ))
      (import "wasi:sockets/network@0.2.0" (instance $net
        (export "network" (type (sub resource)))
        (type $net_err_def (enum "unknown" "access-denied" "not-supported" "invalid-argument" "out-of-memory" "timeout" "concurrency-conflict" "not-in-progress" "would-block" "invalid-state" "new-socket-limit" "address-not-bindable" "address-in-use" "remote-unreachable" "connection-refused" "connection-reset" "connection-aborted" "datagram-too-large" "name-unresolvable" "temporary-resolver-failure" "permanent-resolver-failure"))
        (export "error-code" (type (eq $net_err_def)))
      ))
      (alias export $net "network" (type $network))
      (alias export $net "error-code" (type $net_err))
      (import "wasi:sockets/instance-network@0.2.0" (instance $inet
        (alias outer 1 $network (type $nw))
        (export "instance-network" (func (result (own $nw))))
      ))
      (import "wasi:sockets/ip-name-lookup@0.2.0" (instance $dns
        (alias outer 1 $network (type $dnw))
        (alias outer 1 $net_err (type $derr))
        (export "resolve-address-stream" (type (sub resource)))
        (alias outer 0 2 (type $res_stream))
        (export "resolve-addresses" (func (param "network" (borrow $dnw)) (param "name" string) (result (result (own $res_stream) (error $derr)))))
      ))
      (core module $mem_mod
        (memory (export "memory") 2)
        (global $bump (mut i32) (i32.const 65536))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32) (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p))
        (data (i32.const 512) "evil.example")
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $poll "poll" (func $poll_fn))
      (alias export $clk "subscribe-duration" (func $sub_dur_fn))
      (alias export $stdout "get-stdout" (func $stdout_fn))
      (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $bwf_fn))
      (alias export $inet "instance-network" (func $inet_fn))
      (alias export $dns "resolve-addresses" (func $dns_res_fn))
      (core func $f_poll (canon lower (func $poll_fn) (memory $mem) (realloc $realloc)))
      (core func $f_sub_dur (canon lower (func $sub_dur_fn)))
      (core func $f_stdout (canon lower (func $stdout_fn)))
      (core func $f_bwf (canon lower (func $bwf_fn) (memory $mem)))
      (core func $f_inet (canon lower (func $inet_fn)))
      (core func $f_dns_res (canon lower (func $dns_res_fn) (memory $mem)))
      (core module $m
        (import "env" "memory" (memory 2))
        (import "w" "poll" (func $poll (param i32 i32 i32)))
        (import "w" "sub_dur" (func $sub_dur (param i64) (result i32)))
        (import "w" "stdout" (func $stdout (result i32)))
        (import "w" "bwf" (func $bwf (param i32 i32 i32 i32)))
        (import "w" "inet" (func $inet (result i32)))
        (import "w" "dns_res" (func $dns_res (param i32 i32 i32 i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (local $mode i32) (local $p i32) (local $i i32) (local $net i32)
          (local.set $mode (i32.load8_u (local.get 0)))
          ;; 'p' = poll with 32 entries (> max_wasi_resources=16)
          (if (i32.eq (local.get $mode) (i32.const 112)) (then
            (local.set $p (call $sub_dur (i64.const 0)))
            (loop $fill
              (i32.store (i32.add (i32.const 4096) (i32.mul (local.get $i) (i32.const 4))) (local.get $p))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $fill (i32.lt_u (local.get $i) (i32.const 32)))
            )
            (call $poll (i32.const 4096) (i32.const 32) (i32.const 1024))
            (return (i32.const 0))
          ))
          ;; 'w' = blocking-write-and-flush with 5000 bytes (> 4096)
          (if (i32.eq (local.get $mode) (i32.const 119)) (then
            (call $bwf (call $stdout) (i32.const 8192) (i32.const 5000) (i32.const 1024))
            (return (i32.const 0))
          ))
          ;; 'd' = dns resolve with 300-byte hostname (> MAX_HOST_IDENT_BYTES=256) -> expect Err(InvalidArgument=3)
          (if (i32.eq (local.get $mode) (i32.const 100)) (then
            (local.set $net (call $inet))
            (loop $fill_name
              (i32.store8 (i32.add (i32.const 8192) (local.get $i)) (i32.const 97))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $fill_name (i32.lt_u (local.get $i) (i32.const 300)))
            )
            (call $dns_res (local.get $net) (i32.const 8192) (i32.const 300) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
            (if (i32.ne (i32.load8_u (i32.const 1028)) (i32.const 3)) (then (unreachable)))
            (return (i32.const 0))
          ))
          ;; 'x' = dns resolve with denied hostname "evil.example" -> expect Err(AccessDenied=1)
          (if (i32.eq (local.get $mode) (i32.const 120)) (then
            (local.set $net (call $inet))
            (call $dns_res (local.get $net) (i32.const 512) (i32.const 12) (i32.const 1024))
            ;; result tag must be 1 (Err) and error code must be 1 (access-denied)
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
            (if (i32.ne (i32.load8_u (i32.const 1028)) (i32.const 1)) (then (unreachable)))
            (return (i32.const 0))
          ))
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "w" (instance
          (export "poll" (func $f_poll))
          (export "sub_dur" (func $f_sub_dur))
          (export "stdout" (func $f_stdout))
          (export "bwf" (func $f_bwf))
          (export "inet" (func $f_inet))
          (export "dns_res" (func $f_dns_res))
        ))
      ))
      (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
      (func $dispose (canon lift (core func $i "dispose")))
      (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
      (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
      (instance $guest
        (export "apply" (func $apply))
        (export "dispose" (func $dispose))
        (export "on-event" (func $on_event))
        (export "on-call" (func $on_call))
      )
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
    )
  "#;
  let wasm = wat::parse_str(poll_stream_dns_wat).expect("parse poll_stream_dns_wat");
  let limits = WasmResourceLimits { wasi_allow_ip_name_lookup: true, max_wasi_resources: 16, ..Default::default() };
  let policy = WasmWasiPolicy::new().with_ip_name_lookup(true).with_allowed_dns_host("localhost");
  let loader = permissive_loader(limits).with_wasi_policy(policy.clone());
  let manifest = WasmPluginManifest::new("borrowed-caps").with_wasi(policy);
  let ctx = Context::new();
  let compiled = compile_bytes(&loader, "borrowed-caps", wasm.clone(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), WasmPluginConfig::default(), None).await;

  let poll_err = handle.call_event("p", vec![]).await.expect_err("oversized poll list must trap").to_string();
  assert!(poll_err.contains("max_wasi_resources"), "expected max_wasi_resources trap, got: {poll_err}");

  let write_err = handle.call_event("w", vec![]).await.expect_err("oversized blocking-write-and-flush must trap").to_string();
  assert!(write_err.contains("blocking-write-and-flush"), "expected blocking-write-and-flush trap, got: {write_err}");

  handle.call_event("d", vec![]).await.expect("oversized DNS hostname must return InvalidArgument cleanly");

  handle.call_event("x", vec![]).await.expect("denied DNS hostname must return AccessDenied cleanly");
  fiber.dispose().await.unwrap();

  // Exhausted host-call budget traps before lifting poll list.
  let tight_limits = WasmResourceLimits { max_host_calls: Some(1), max_wasi_resources: 16, ..Default::default() };
  let tight_loader = permissive_loader(tight_limits);
  let tight_compiled = compile_bytes(&tight_loader, "borrowed-caps-tight", wasm, CompileOptions::default()).await.unwrap();
  let (tf, th, _) = common::mount_compiled(&ctx, &tight_loader, tight_compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  let hc_err = th.call_event("p", vec![]).await.expect_err("host-call limit must trap before poll lifting").to_string();
  assert!(hc_err.contains("host call limit"), "expected host call limit trap, got: {hc_err}");
  tf.dispose().await.unwrap();

  // 2. UDP aliased-list amplification blocked before host buffer allocation, while valid send succeeds.
  let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
  let peer_port = peer.local_addr().unwrap().port();
  let peer_addr = peer.local_addr().unwrap().to_string();
  let udp_alias_wat = format!(
    r#"
    (component
      (import "wasi:sockets/network@0.2.0" (instance $net
        (export "network" (type (sub resource)))
        (type $net_err_def (enum "unknown" "access-denied" "not-supported" "invalid-argument" "out-of-memory" "timeout" "concurrency-conflict" "not-in-progress" "would-block" "invalid-state" "new-socket-limit" "address-not-bindable" "address-in-use" "remote-unreachable" "connection-refused" "connection-reset" "connection-aborted" "datagram-too-large" "name-unresolvable" "temporary-resolver-failure" "permanent-resolver-failure"))
        (export "error-code" (type (eq $net_err_def)))
        (type $af_def (enum "ipv4" "ipv6"))
        (export "ip-address-family" (type (eq $af_def)))
        (type $v4sa_def (record (field "port" u16) (field "address" (tuple u8 u8 u8 u8))))
        (export "ipv4-socket-address" (type $v4sa (eq $v4sa_def)))
        (type $v6sa_def (record (field "port" u16) (field "flow-info" u32) (field "address" (tuple u16 u16 u16 u16 u16 u16 u16 u16)) (field "scope-id" u32)))
        (export "ipv6-socket-address" (type $v6sa (eq $v6sa_def)))
        (type $ipsa_def (variant (case "ipv4" $v4sa) (case "ipv6" $v6sa)))
        (export "ip-socket-address" (type (eq $ipsa_def)))
      ))
      (alias export $net "network" (type $network))
      (alias export $net "error-code" (type $net_err))
      (alias export $net "ip-address-family" (type $af))
      (alias export $net "ip-socket-address" (type $ipsa))
      (import "wasi:sockets/instance-network@0.2.0" (instance $inet
        (alias outer 1 $network (type $nw))
        (export "instance-network" (func (result (own $nw))))
      ))
      (import "wasi:sockets/udp@0.2.0" (instance $udp
        (alias outer 1 $network (type $unw))
        (alias outer 1 $net_err (type $uerr))
        (alias outer 1 $ipsa (type $uipsa))
        (type $out_dg_rec_def (record (field "data" (list u8)) (field "remote-address" (option $uipsa))))
        (export "outgoing-datagram" (type $out_dg_rec (eq $out_dg_rec_def)))
        (export "udp-socket" (type $udp_sock (sub resource)))
        (export "incoming-datagram-stream" (type $in_dg (sub resource)))
        (export "outgoing-datagram-stream" (type $out_dg (sub resource)))
        (export "[method]udp-socket.start-bind" (func (param "self" (borrow $udp_sock)) (param "network" (borrow $unw)) (param "local-address" $uipsa) (result (result (error $uerr)))))
        (export "[method]udp-socket.finish-bind" (func (param "self" (borrow $udp_sock)) (result (result (error $uerr)))))
        (export "[method]udp-socket.stream" (func (param "self" (borrow $udp_sock)) (param "remote-address" (option $uipsa)) (result (result (tuple (own $in_dg) (own $out_dg)) (error $uerr)))))
        (export "[method]outgoing-datagram-stream.check-send" (func (param "self" (borrow $out_dg)) (result (result u64 (error $uerr)))))
        (export "[method]outgoing-datagram-stream.send" (func (param "self" (borrow $out_dg)) (param "datagrams" (list $out_dg_rec)) (result (result u64 (error $uerr)))))
      ))
      (alias export $udp "udp-socket" (type $udp_sock))
      (import "wasi:sockets/udp-create-socket@0.2.0" (instance $uc
        (alias outer 1 $af (type $uaf))
        (alias outer 1 $udp_sock (type $us))
        (alias outer 1 $net_err (type $ucerr))
        (export "create-udp-socket" (func (param "address-family" $uaf) (result (result (own $us) (error $ucerr)))))
      ))
      (core module $mem_mod
        (memory (export "memory") 2)
        (global $bump (mut i32) (i32.const 65536))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32) (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p))
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $inet "instance-network" (func $inet_fn))
      (alias export $uc "create-udp-socket" (func $uc_fn))
      (alias export $udp "[method]udp-socket.start-bind" (func $sb_fn))
      (alias export $udp "[method]udp-socket.finish-bind" (func $fb_fn))
      (alias export $udp "[method]udp-socket.stream" (func $st_fn))
      (alias export $udp "[method]outgoing-datagram-stream.check-send" (func $cs_fn))
      (alias export $udp "[method]outgoing-datagram-stream.send" (func $send_fn))
      (core func $f_inet (canon lower (func $inet_fn)))
      (core func $f_uc (canon lower (func $uc_fn) (memory $mem)))
      (core func $f_sb (canon lower (func $sb_fn) (memory $mem)))
      (core func $f_fb (canon lower (func $fb_fn) (memory $mem)))
      (core func $f_st (canon lower (func $st_fn) (memory $mem)))
      (core func $f_cs (canon lower (func $cs_fn) (memory $mem)))
      (core func $f_send (canon lower (func $send_fn) (memory $mem)))
      (core module $m
        (import "env" "memory" (memory 2))
        (import "s" "inet" (func $inet (result i32)))
        (import "s" "uc" (func $uc (param i32 i32)))
        (import "s" "sb" (func $sb (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "fb" (func $fb (param i32 i32)))
        (import "s" "st" (func $st (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "cs" (func $cs (param i32 i32)))
        (import "s" "send" (func $send (param i32 i32 i32 i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (local $net i32) (local $u i32) (local $out i32) (local $i i32) (local $base i32) (local $count i32)
          (local.set $net (call $inet))
          (call $uc (i32.const 0) (i32.const 1024))
          (local.set $u (i32.load (i32.const 1028)))
          (call $sb (local.get $u) (local.get $net) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (call $fb (local.get $u) (i32.const 1024))
          ;; connect stream to 127.0.0.1:{peer_port}
          (call $st (local.get $u) (i32.const 1) (i32.const 0) (i32.const {peer_port}) (i32.const 127) (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (local.set $out (i32.load (i32.const 1032)))
          (call $cs (local.get $out) (i32.const 1024))
          ;; 'a' = 5 aliased 512-byte datagrams (2560 > max_payload_bytes=2048); 'v' = 1 valid 512-byte datagram
          (local.set $count (select (i32.const 5) (i32.const 1) (i32.eq (i32.load8_u (local.get 0)) (i32.const 97))))
          ;; outgoing-datagram layout in cabi: [ptr:u32, len:u32, opt_tag:u8, pad.., ip_socket_address(32 bytes)] = 44 bytes stride
          (loop $fill
            (local.set $base (i32.add (i32.const 4096) (i32.mul (local.get $i) (i32.const 44))))
            (i32.store (local.get $base) (i32.const 16384)) ;; aliased pointer to same 512-byte buffer
            (i32.store (i32.add (local.get $base) (i32.const 4)) (i32.const 512))
            (i32.store8 (i32.add (local.get $base) (i32.const 8)) (i32.const 0)) ;; remote-address: None
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $fill (i32.lt_u (local.get $i) (local.get $count)))
          )
          (call $send (local.get $out) (i32.const 4096) (local.get $count) (i32.const 1024))
          (if (i32.eq (i32.load8_u (local.get 0)) (i32.const 97))
            (then
              ;; aliased list exceeding max_payload_bytes must return Err(DatagramTooLarge = 17)
              (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
              (if (i32.ne (i32.load8_u (i32.const 1032)) (i32.const 17)) (then (unreachable)))
            )
            (else
              (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            )
          )
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "s" (instance
          (export "inet" (func $f_inet))
          (export "uc" (func $f_uc))
          (export "sb" (func $f_sb))
          (export "fb" (func $f_fb))
          (export "st" (func $f_st))
          (export "cs" (func $f_cs))
          (export "send" (func $f_send))
        ))
      ))
      (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
      (func $dispose (canon lift (core func $i "dispose")))
      (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
      (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
      (instance $guest
        (export "apply" (func $apply))
        (export "dispose" (func $dispose))
        (export "on-event" (func $on_event))
        (export "on-call" (func $on_call))
      )
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
    )
  "#
  );
  let udp_wasm = wat::parse_str(&udp_alias_wat).expect("parse udp_alias_wat");
  let udp_limits = WasmResourceLimits { wasi_allow_udp: true, max_payload_bytes: 2048, ..Default::default() };
  let udp_policy = WasmWasiPolicy::new().with_udp(true).with_allow_loopback(true).with_allowed_socket_addr(&peer_addr);
  let udp_loader = permissive_loader(udp_limits).with_wasi_policy(udp_policy.clone());
  let udp_manifest = WasmPluginManifest::new("udp-alias").with_wasi(udp_policy);
  let udp_compiled = compile_bytes(&udp_loader, "udp-alias", udp_wasm, CompileOptions::default()).await.unwrap();
  let (uf, uh, _) = common::mount_compiled(&ctx, &udp_loader, udp_compiled, Inject::default(), Some(udp_manifest), WasmPluginConfig::default(), None).await;

  uh.call_event("a", vec![]).await.expect("aliased UDP datagram amplification must return DatagramTooLarge cleanly");
  uh.call_event("v", vec![]).await.expect("valid single UDP datagram within max_payload_bytes must succeed");
  let mut rx = [0u8; 600];
  let (n, _) = peer.recv_from(&mut rx).await.unwrap();
  assert_eq!(n, 512);
  uf.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_transient_handle_reclamation_and_high_water_recycling() {
  let ctx = Context::new();

  // 1. Default deny-all WasmWasiPolicy: leak stdin, stdout, stderr, subscribe-duration, subscribe-instant,
  //    stream.subscribe, and instance-network across > max_wasi_resources pooled invocations without ResourceTableError::Full.
  let default_leak_wat = r#"
    (component
      (import "wasi:io/poll@0.2.0" (instance $poll
        (export "pollable" (type (sub resource)))
      ))
      (alias export $poll "pollable" (type $pollable))
      (import "wasi:io/streams@0.2.0" (instance $streams
        (alias outer 1 $pollable (type $sp))
        (export "input-stream" (type (sub resource)))
        (export "output-stream" (type $out_stream_s (sub resource)))
        (export "[method]output-stream.subscribe" (func (param "self" (borrow $out_stream_s)) (result (own $sp))))
      ))
      (alias export $streams "input-stream" (type $in_stream))
      (alias export $streams "output-stream" (type $out_stream))
      (import "wasi:clocks/monotonic-clock@0.2.0" (instance $clk
        (alias outer 1 $pollable (type $cp))
        (export "subscribe-duration" (func (param "when" u64) (result (own $cp))))
        (export "subscribe-instant" (func (param "when" u64) (result (own $cp))))
      ))
      (import "wasi:cli/stdin@0.2.0" (instance $stdin
        (alias outer 1 $in_stream (type $is))
        (export "get-stdin" (func (result (own $is))))
      ))
      (import "wasi:cli/stdout@0.2.0" (instance $stdout
        (alias outer 1 $out_stream (type $os))
        (export "get-stdout" (func (result (own $os))))
      ))
      (import "wasi:cli/stderr@0.2.0" (instance $stderr
        (alias outer 1 $out_stream (type $es))
        (export "get-stderr" (func (result (own $es))))
      ))
      (import "wasi:sockets/network@0.2.0" (instance $net
        (export "network" (type (sub resource)))
      ))
      (alias export $net "network" (type $network))
      (import "wasi:sockets/instance-network@0.2.0" (instance $inet
        (alias outer 1 $network (type $nw))
        (export "instance-network" (func (result (own $nw))))
      ))
      (core module $mem_mod
        (memory (export "memory") 1)
        (global $bump (mut i32) (i32.const 4096))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32) (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p))
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $stdin "get-stdin" (func $stdin_fn))
      (alias export $stdout "get-stdout" (func $stdout_fn))
      (alias export $stderr "get-stderr" (func $stderr_fn))
      (alias export $streams "[method]output-stream.subscribe" (func $osub_fn))
      (alias export $clk "subscribe-duration" (func $sdur_fn))
      (alias export $clk "subscribe-instant" (func $sinst_fn))
      (alias export $inet "instance-network" (func $inet_fn))
      (core func $f_stdin (canon lower (func $stdin_fn)))
      (core func $f_stdout (canon lower (func $stdout_fn)))
      (core func $f_stderr (canon lower (func $stderr_fn)))
      (core func $f_osub (canon lower (func $osub_fn)))
      (core func $f_sdur (canon lower (func $sdur_fn)))
      (core func $f_sinst (canon lower (func $sinst_fn)))
      (core func $f_inet (canon lower (func $inet_fn)))
      (core module $m
        (import "w" "stdin" (func $stdin (result i32)))
        (import "w" "stdout" (func $stdout (result i32)))
        (import "w" "stderr" (func $stderr (result i32)))
        (import "w" "osub" (func $osub (param i32) (result i32)))
        (import "w" "sdur" (func $sdur (param i64) (result i32)))
        (import "w" "sinst" (func $sinst (param i64) (result i32)))
        (import "w" "inet" (func $inet (result i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (local $out i32)
          (drop (call $stdin))
          (local.set $out (call $stdout))
          (drop (call $stderr))
          (drop (call $osub (local.get $out)))
          (drop (call $sdur (i64.const 1000)))
          (drop (call $sinst (i64.const 1000)))
          (drop (call $inet))
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m
        (with "w" (instance
          (export "stdin" (func $f_stdin))
          (export "stdout" (func $f_stdout))
          (export "stderr" (func $f_stderr))
          (export "osub" (func $f_osub))
          (export "sdur" (func $f_sdur))
          (export "sinst" (func $f_sinst))
          (export "inet" (func $f_inet))
        ))
      ))
      (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
      (func $dispose (canon lift (core func $i "dispose")))
      (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
      (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
      (instance $guest
        (export "apply" (func $apply))
        (export "dispose" (func $dispose))
        (export "on-event" (func $on_event))
        (export "on-call" (func $on_call))
      )
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
    )
  "#;
  let default_leak_wasm = wat::parse_str(default_leak_wat).expect("parse default_leak_wat");
  let deny_all_limits = WasmResourceLimits { max_wasi_resources: 16, max_concurrent_instances: Some(1), ..Default::default() };
  let deny_all_loader = permissive_loader(deny_all_limits);
  let compiled = compile_bytes(&deny_all_loader, "default-leak", default_leak_wasm, CompileOptions::default()).await.unwrap();
  let (f1, h1, _) = common::mount_compiled(&ctx, &deny_all_loader, compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  for i in 0..24 {
    h1.call_event("leak", vec![]).await.unwrap_or_else(|e| panic!("default-policy leak call {i} failed: {e}"));
  }
  f1.dispose().await.unwrap();

  // 2. apply() leaking WASI handles beyond max_wasi_resources / 2 fails initialization with high-water mark error.
  let apply_leak_wat = r#"
    (component
      (import "wasi:io/streams@0.2.0" (instance $streams
        (export "output-stream" (type (sub resource)))
      ))
      (alias export $streams "output-stream" (type $out_stream))
      (import "wasi:cli/stdout@0.2.0" (instance $stdout
        (alias outer 1 $out_stream (type $os))
        (export "get-stdout" (func (result (own $os))))
      ))
      (core module $mem_mod
        (memory (export "memory") 1)
        (global $bump (mut i32) (i32.const 4096))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32) (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p))
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $stdout "get-stdout" (func $stdout_fn))
      (core func $f_stdout (canon lower (func $stdout_fn)))
      (core module $m
        (import "w" "stdout" (func $stdout (result i32)))
        (func (export "apply") (param i32 i32) (result i32)
          (local $i i32)
          (loop $l
            (drop (call $stdout))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $l (i32.lt_u (local.get $i) (i32.const 10)))
          )
          (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m (with "w" (instance (export "stdout" (func $f_stdout))))))
      (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
      (func $dispose (canon lift (core func $i "dispose")))
      (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
      (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
      (instance $guest
        (export "apply" (func $apply))
        (export "dispose" (func $dispose))
        (export "on-event" (func $on_event))
        (export "on-call" (func $on_call))
      )
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
    )
  "#;
  let apply_leak_wasm = wat::parse_str(apply_leak_wat).expect("parse apply_leak_wat");
  let apply_loader = permissive_loader(WasmResourceLimits { max_wasi_resources: 16, ..Default::default() });
  let apply_compiled = compile_bytes(&apply_loader, "apply-leak", apply_leak_wasm, CompileOptions::default()).await.unwrap();
  let apply_comp = apply_loader.into_component(apply_compiled, cordis_package_wasm::ComponentOptions::default()).unwrap();
  let apply_fiber = ctx.use_component_with(apply_comp, std::sync::Arc::new(WasmPluginConfig::default()), cordis_core::FiberOptions::default()).unwrap();
  match apply_fiber.settle().await {
    cordis_core::FiberSnapshot::Failed { reason } => assert!(reason.contains("high-water mark"), "expected high-water mark init failure, got: {reason}"),
    other => panic!("expected Failed on apply() handle leak, got: {other:?}"),
  }

  // 3. Compliant plugin caching instance-network and get-stdout across pooled invocations continues to succeed.
  let cached_wat = r#"
    (component
      (import "wasi:io/error@0.2.0" (instance $io_err
        (export "error" (type (sub resource)))
      ))
      (alias export $io_err "error" (type $error))
      (import "wasi:io/streams@0.2.0" (instance $streams
        (alias outer 1 $error (type $se))
        (type $serr_def (variant (case "last-operation-failed" (own $se)) (case "closed")))
        (export "stream-error" (type $serr (eq $serr_def)))
        (export "output-stream" (type $os_self (sub resource)))
        (export "[method]output-stream.blocking-write-and-flush" (func (param "self" (borrow $os_self)) (param "contents" (list u8)) (result (result (error $serr)))))
      ))
      (alias export $streams "output-stream" (type $out_stream))
      (import "wasi:cli/stdout@0.2.0" (instance $stdout
        (alias outer 1 $out_stream (type $os))
        (export "get-stdout" (func (result (own $os))))
      ))
      (import "wasi:sockets/network@0.2.0" (instance $net
        (export "network" (type (sub resource)))
      ))
      (alias export $net "network" (type $network))
      (import "wasi:sockets/instance-network@0.2.0" (instance $inet
        (alias outer 1 $network (type $nw))
        (export "instance-network" (func (result (own $nw))))
      ))
      (core module $mem_mod
        (memory (export "memory") 1)
        (global $bump (mut i32) (i32.const 4096))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32) (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p))
        (data (i32.const 512) "ok")
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $stdout "get-stdout" (func $stdout_fn))
      (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $bwf_fn))
      (alias export $inet "instance-network" (func $inet_fn))
      (core func $f_stdout (canon lower (func $stdout_fn)))
      (core func $f_bwf (canon lower (func $bwf_fn) (memory $mem)))
      (core func $f_inet (canon lower (func $inet_fn)))
      (core module $m
        (import "env" "memory" (memory 1))
        (import "w" "stdout" (func $stdout (result i32)))
        (import "w" "bwf" (func $bwf (param i32 i32 i32 i32)))
        (import "w" "inet" (func $inet (result i32)))
        (global $cached_out (mut i32) (i32.const 0))
        (global $cached_net (mut i32) (i32.const 0))
        (global $calls (mut i32) (i32.const 0))
        (func (export "apply") (param i32 i32) (result i32)
          (global.set $cached_out (call $stdout))
          (global.set $cached_net (call $inet))
          (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (call $bwf (global.get $cached_out) (i32.const 512) (i32.const 2) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (global.set $calls (i32.add (global.get $calls) (i32.const 1)))
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 280))
          (i32.store (i32.const 264) (i32.const 1))
          (i32.store8 (i32.const 280) (global.get $calls))
          (i32.const 256))
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "w" (instance (export "stdout" (func $f_stdout)) (export "bwf" (func $f_bwf)) (export "inet" (func $f_inet))))
      ))
      (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
      (func $dispose (canon lift (core func $i "dispose")))
      (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
      (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
      (instance $guest
        (export "apply" (func $apply))
        (export "dispose" (func $dispose))
        (export "on-event" (func $on_event))
        (export "on-call" (func $on_call))
      )
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
    )
  "#;
  let cached_wasm = wat::parse_str(cached_wat).expect("parse cached_wat");
  let cached_loader = permissive_loader(WasmResourceLimits { max_wasi_resources: 16, max_concurrent_instances: Some(1), ..Default::default() });
  let cached_compiled = compile_bytes(&cached_loader, "cached-handles", cached_wasm, CompileOptions::default()).await.unwrap();
  let (fc, hc, _) = common::mount_compiled(&ctx, &cached_loader, cached_compiled, Inject::default(), None, WasmPluginConfig::default(), None).await;
  for _ in 0..5 {
    hc.call_event("go", vec![]).await.expect("cached stdout/network handles must survive across pooled calls");
  }
  let count = hc.call_service("s", "m", vec![]).await.unwrap();
  assert_eq!(count, vec![5], "compliant plugin caching 2 handles must reuse the same pooled instance");
  fc.dispose().await.unwrap();

  // 4. Preopened directory leaking open-at, read-directory, read-via-stream, write-via-stream across pooled invocations.
  let tmp = std::env::temp_dir().join(format!("cordis-wasi-fs-leak-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&tmp);
  std::fs::create_dir_all(&tmp).unwrap();
  std::fs::write(tmp.join("f.txt"), b"hi").unwrap();
  let fs_leak_wat = r#"
    (component
      (import "wasi:io/streams@0.2.0" (instance $streams
        (export "input-stream" (type (sub resource)))
        (export "output-stream" (type (sub resource)))
      ))
      (alias export $streams "input-stream" (type $in_stream))
      (alias export $streams "output-stream" (type $out_stream))
      (import "wasi:filesystem/types@0.2.0" (instance $fs
        (alias outer 1 $in_stream (type $fis))
        (alias outer 1 $out_stream (type $fos))
        (export "descriptor" (type $desc (sub resource)))
        (export "directory-entry-stream" (type $dir_stream (sub resource)))
        (type $fs_err_def (enum "access" "would-block" "already" "bad-descriptor" "busy" "deadlock" "quota" "exist" "file-too-large" "illegal-byte-sequence" "in-progress" "interrupted" "invalid" "io" "is-directory" "loop" "too-many-links" "message-size" "name-too-long" "no-device" "no-entry" "no-lock" "insufficient-memory" "insufficient-space" "not-directory" "not-empty" "not-recoverable" "unsupported" "no-tty" "no-such-device" "overflow" "not-permitted" "pipe" "read-only" "invalid-seek" "text-file-busy" "cross-device"))
        (export "error-code" (type $fs_err (eq $fs_err_def)))
        (type $pflags_def (flags "symlink-follow"))
        (export "path-flags" (type $pflags (eq $pflags_def)))
        (type $oflags_def (flags "create" "directory" "exclusive" "truncate"))
        (export "open-flags" (type $oflags (eq $oflags_def)))
        (type $dflags_def (flags "read" "write" "file-integrity-sync" "data-integrity-sync" "requested-write-sync" "mutate-directory"))
        (export "descriptor-flags" (type $dflags (eq $dflags_def)))
        (export "[method]descriptor.open-at" (func (param "self" (borrow $desc)) (param "path-flags" $pflags) (param "path" string) (param "open-flags" $oflags) (param "flags" $dflags) (result (result (own $desc) (error $fs_err)))))
        (export "[method]descriptor.read-directory" (func (param "self" (borrow $desc)) (result (result (own $dir_stream) (error $fs_err)))))
        (export "[method]descriptor.read-via-stream" (func (param "self" (borrow $desc)) (param "offset" u64) (result (result (own $fis) (error $fs_err)))))
        (export "[method]descriptor.write-via-stream" (func (param "self" (borrow $desc)) (param "offset" u64) (result (result (own $fos) (error $fs_err)))))
        (export "[method]descriptor.write" (func (param "self" (borrow $desc)) (param "buffer" (list u8)) (param "offset" u64) (result (result u64 (error $fs_err)))))
      ))
      (alias export $fs "descriptor" (type $desc))
      (import "wasi:filesystem/preopens@0.2.0" (instance $pre
        (alias outer 1 $desc (type $pd))
        (export "get-directories" (func (result (list (tuple (own $pd) string)))))
      ))
      (core module $mem_mod
        (memory (export "memory") 2)
        (global $bump (mut i32) (i32.const 65536))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32) (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p))
        (data (i32.const 512) "f.txt")
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $pre "get-directories" (func $get_dirs_fn))
      (alias export $fs "[method]descriptor.open-at" (func $open_at_fn))
      (alias export $fs "[method]descriptor.read-directory" (func $read_dir_fn))
      (alias export $fs "[method]descriptor.read-via-stream" (func $rvs_fn))
      (alias export $fs "[method]descriptor.write-via-stream" (func $wvs_fn))
      (alias export $fs "[method]descriptor.write" (func $write_fn))
      (core func $f_get_dirs (canon lower (func $get_dirs_fn) (memory $mem) (realloc $realloc)))
      (core func $f_open_at (canon lower (func $open_at_fn) (memory $mem)))
      (core func $f_read_dir (canon lower (func $read_dir_fn) (memory $mem)))
      (core func $f_rvs (canon lower (func $rvs_fn) (memory $mem)))
      (core func $f_wvs (canon lower (func $wvs_fn) (memory $mem)))
      (core func $f_write (canon lower (func $write_fn) (memory $mem)))
      (core module $m
        (import "env" "memory" (memory 2))
        (import "f" "get_dirs" (func $get_dirs (param i32)))
        (import "f" "open_at" (func $open_at (param i32 i32 i32 i32 i32 i32 i32)))
        (import "f" "read_dir" (func $read_dir (param i32 i32)))
        (import "f" "rvs" (func $rvs (param i32 i64 i32)))
        (import "f" "wvs" (func $wvs (param i32 i64 i32)))
        (import "f" "write" (func $write (param i32 i32 i32 i64 i32)))
        (global $dir (mut i32) (i32.const 0))
        (func (export "apply") (param i32 i32) (result i32)
          (call $get_dirs (i32.const 1024))
          (global.set $dir (i32.load (i32.load (i32.const 1024))))
          (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (local $mode i32) (local $fd i32) (local $i i32)
          (local.set $mode (i32.load8_u (local.get 0)))
          ;; 'p' = oversized path (> 4096) in open-at -> expect Err(NameTooLong=18)
          (if (i32.eq (local.get $mode) (i32.const 112)) (then
            (loop $fill
              (i32.store8 (i32.add (i32.const 8192) (local.get $i)) (i32.const 97))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $fill (i32.lt_u (local.get $i) (i32.const 5000)))
            )
            (call $open_at (global.get $dir) (i32.const 0) (i32.const 8192) (i32.const 5000) (i32.const 0) (i32.const 1) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
            (if (i32.ne (i32.load8_u (i32.const 1028)) (i32.const 18)) (then (unreachable)))
            (return (i32.const 0))
          ))
          ;; open f.txt (flags: read|write = 3)
          (call $open_at (global.get $dir) (i32.const 0) (i32.const 512) (i32.const 5) (i32.const 0) (i32.const 3) (i32.const 1024))
          (local.set $fd (i32.load (i32.const 1028)))
          ;; 'b' = oversized write buffer (> max_payload_bytes=2048)
          (if (i32.eq (local.get $mode) (i32.const 98)) (then
            (call $write (local.get $fd) (i32.const 8192) (i32.const 3000) (i64.const 0) (i32.const 1024))
            (return (i32.const 0))
          ))
          ;; 'l' = leak open-at descriptor + read-directory + read-via-stream + write-via-stream
          (call $read_dir (global.get $dir) (i32.const 1024))
          (call $rvs (local.get $fd) (i64.const 0) (i32.const 1024))
          (call $wvs (local.get $fd) (i64.const 0) (i32.const 1024))
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "f" (instance
          (export "get_dirs" (func $f_get_dirs))
          (export "open_at" (func $f_open_at))
          (export "read_dir" (func $f_read_dir))
          (export "rvs" (func $f_rvs))
          (export "wvs" (func $f_wvs))
          (export "write" (func $f_write))
        ))
      ))
      (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
      (func $dispose (canon lift (core func $i "dispose")))
      (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
      (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
      (instance $guest
        (export "apply" (func $apply))
        (export "dispose" (func $dispose))
        (export "on-event" (func $on_event))
        (export "on-call" (func $on_call))
      )
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
    )
  "#;
  let fs_wasm = wat::parse_str(fs_leak_wat).expect("parse fs_leak_wat");
  let fs_limits = WasmResourceLimits { max_wasi_resources: 16, max_payload_bytes: 2048, max_concurrent_instances: Some(1), ..Default::default() };
  let fs_policy = WasmWasiPolicy::new().with_preopened_dir(cordis_package_wasm::WasmWasiPreopenDir::read_write(tmp.to_string_lossy().into_owned(), "/data"));
  let fs_loader = permissive_loader(fs_limits).with_wasi_policy(fs_policy.clone());
  let fs_manifest = WasmPluginManifest::new("fs-leak").with_wasi(fs_policy);
  let fs_compiled = compile_bytes(&fs_loader, "fs-leak", fs_wasm, CompileOptions::default()).await.unwrap();
  let (ff, fh, _) = common::mount_compiled(&ctx, &fs_loader, fs_compiled, Inject::default(), Some(fs_manifest), WasmPluginConfig::default(), None).await;

  fh.call_event("p", vec![]).await.expect("oversized fs path must return NameTooLong cleanly");
  let buf_err = fh.call_event("b", vec![]).await.expect_err("oversized fs write buffer must trap").to_string();
  assert!(buf_err.contains("max_payload_bytes"), "expected fs write buffer cap trap, got: {buf_err}");
  for i in 0..20 {
    fh.call_event("l", vec![]).await.unwrap_or_else(|e| panic!("fs leak call {i} failed: {e}"));
  }
  ff.dispose().await.unwrap();
  let _ = std::fs::remove_dir_all(&tmp);
}
